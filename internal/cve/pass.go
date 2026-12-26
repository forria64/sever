// Package cve runs the end-of-run vulnerability pass: inputs merged
// target-wide (the decomposed tech_versions inventory, bundle_deps
// path-marker inventory, InternetDB CPEs), memoized per product, paced
// against NVD with CIRCL fallback and OSV batches, enriched with CISA
// KEV, EPSS, and npms.io, sorted KEV-first.
package cve

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sort"
	"sync"
	"time"
)

// ProductInput is one deduped product-version pair to evaluate.
type ProductInput struct {
	Product string
	Version string // empty means unpinned
	Source  string // tech_version | bundle_dep | internetdb_cpe
}

// Finding is one CVE result row for the store.
type Finding struct {
	ID              string
	Sources         []string
	Published       string
	CVSS            float64
	KEV             bool
	EPSS            float64
	NPMSScore       float64
	Description     string
	MatchedPackages []string
}

// Passer owns the HTTP endpoints; tests point at httptest servers.
type Passer struct {
	HTTP          *http.Client
	NVDTimeout    time.Duration
	CIRCLBase     string
	NVDBase       string
	OSVBase       string
	EPSSBase      string
	KEVBase       string
	NpmsBase      string
	NVDPace       time.Duration
	EPSSPace      time.Duration
	EPSSBatchSize int
	// UserAgent is the identity header every enrichment and advisory
	// GET sends; empty means Go's default UA.
	UserAgent string
	// Logger receives warning-level degradation events; nil discards.
	Logger *slog.Logger
	// Synonyms carries the product_synonym signature table, normalized
	// token to normalized CPE segments; nil means no equivalence data.
	Synonyms cpeSynonyms

	// kevMu memoizes the CISA KEV catalog after a successful load and
	// rate-limits retries after a failed load.
	kevMu        sync.Mutex
	kevSet       map[string]bool
	kevLoaded    bool
	kevLastTried time.Time
}

// advisory is the normalized advisory record.
type advisory struct {
	ID          string
	Sources     []string
	Published   string
	CVSS        float64
	Description string
	// config carries the CPE configuration nodes the record shipped
	// with; nil means no CPE range evidence.
	config nvdConfigurations
	// cna carries the CNA "affected" array, the assigning source's own
	// range statement; nil means no CNA range evidence. Records carry
	// one shape or the other, never both with overlapping claims.
	cna []cnaAffected
	// allVersionsAffected marks advisories that hit any version of the
	// product, so unpinned products may report them.
	allVersionsAffected bool
}

// RunReport describes what one pass evaluated and whether caps cut work.
type RunReport struct {
	ProductsEvaluated int
	ResultsTruncated  bool
}

// Run evaluates every product under the caps, memoized per product.
// OnProduct, when set, fires after each product evaluates (concurrent
// use must be safe) so the caller can report live progress.
func (p *Passer) Run(
	ctx context.Context, inputs []ProductInput, memo MemoStore, maxProducts, resultCap int,
	onProduct ...func(product string, index, total int),
) ([]Finding, error) {
	findings, _, err := p.RunReport(ctx, inputs, memo, maxProducts, resultCap, onProduct...)
	return findings, err
}

// RunReport runs the pass and reports how many products were evaluated
// and whether the result cap truncated the findings.
func (p *Passer) RunReport(
	ctx context.Context, inputs []ProductInput, memo MemoStore, maxProducts, resultCap int,
	onProduct ...func(product string, index, total int),
) ([]Finding, RunReport, error) {
	var progressFn func(product string, index, total int)
	if len(onProduct) > 0 {
		progressFn = onProduct[0]
	}
	// The pinned-variant collapse: when a product arrives both pinned
	// and unpinned, the pinned input replaces the unpinned one so range
	// matching sees precise evidence.
	indexByProduct := map[string]int{}
	var products []ProductInput
	for _, input := range inputs {
		if idx, exists := indexByProduct[input.Product]; exists {
			if products[idx].Version == "" && input.Version != "" {
				products[idx] = input
			}
			continue
		}
		indexByProduct[input.Product] = len(products)
		products = append(products, input)
	}
	sort.Slice(products, func(i, j int) bool {
		// Pinned first: range matching on a pinned version is precise,
		// so the cap must never truncate it in favor of unpinned
		// products whose only advisories are all-version-affected.
		if (products[i].Version != "") != (products[j].Version != "") {
			return products[i].Version != ""
		}
		return products[i].Product < products[j].Product
	})
	if len(products) > maxProducts {
		products = products[:maxProducts]
	}

	var findings []Finding
	var report RunReport
	// failedProducts counts the per-product evaluations that errored:
	// an all-sources-down pass must log as degraded, not as a clean
	// "0 findings" run.
	failedProducts := 0
	for i, product := range products {
		select {
		case <-ctx.Done():
			return findings, report, ctx.Err()
		default:
		}
		productFindings, err := p.evaluate(ctx, product, memo)
		if err != nil {
			// Per-product fail-soft: one broken source never aborts
			// the pass.
			failedProducts++
			continue
		}
		findings = append(findings, productFindings...)
		report.ProductsEvaluated++
		if progressFn != nil {
			progressFn(product.Product, i+1, len(products))
		}
		if len(findings) >= resultCap {
			report.ResultsTruncated = len(findings) > resultCap || i < len(products)-1
			findings = findings[:resultCap]
			break
		}
	}
	if failedProducts > 0 && progressFn != nil {
		progressFn(fmt.Sprintf("%d products failed evaluation", failedProducts), -1, -1)
	}
	SortFindings(findings)
	return findings, report, nil
}

// evaluate applies the conservatism rule: pinned versions match against
// affected ranges (via OSV), unpinned products only report advisories
// that affect all versions.
func (p *Passer) evaluate(ctx context.Context, product ProductInput, memo MemoStore) ([]Finding, error) {
	queryKey := queryKeyFor(product)
	if memo != nil {
		if cached, err := memo.Get(ctx, product.Product, queryKey); err == nil {
			var findings []Finding
			if json.Unmarshal([]byte(cached), &findings) == nil {
				return findings, nil
			}
		}
	}

	advisories, err := p.fetchAdvisories(ctx, product)
	if err != nil {
		return nil, err
	}

	var findings []Finding
	for _, advisoryRecord := range advisories {
		if !advisoryApplies(advisoryRecord, product, p.Synonyms) {
			// The keyword search matched the phrase, but the record's
			// own CPE configuration says this product and version are
			// not affected.
			continue
		}
		findings = append(findings, Finding{
			ID:              advisoryRecord.ID,
			Sources:         advisoryRecord.Sources,
			Published:       advisoryRecord.Published,
			CVSS:            advisoryRecord.CVSS,
			Description:     advisoryRecord.Description,
			MatchedPackages: []string{product.Product},
		})
	}

	if len(findings) > 0 {
		p.enrich(ctx, findings, product)
	}
	SortFindings(findings)

	if memo != nil {
		if encoded, err := json.Marshal(findings); err == nil {
			_ = memo.Put(ctx, product.Product, queryKey, string(encoded), time.Now())
		}
	}
	return findings, nil
}

// configNamesProduct reports whether any CPE criterion in the
// configuration names the product; the tie-breaker between the CPE
// and CNA evidence tiers.
func configNamesProduct(config nvdConfigurations, token string, synonyms cpeSynonyms) bool {
	identity := identityOf(token)
	for _, entry := range config {
		for _, node := range entry.Nodes {
			for _, match := range node.CpeMatch {
				if matchNamesProduct(match, identity, synonyms) {
					return true
				}
			}
		}
	}
	return false
}

// advisoryApplies decides whether one advisory reports for the
// product. Pinned products check the record's own version evidence in
// tier order: a CPE configuration naming the product decides (NVD's
// curated enrichment); without one, the CNA "affected" array does;
// a record carrying neither reports fail-soft. Unpinned products
// report only advisories that affect every version (OSV results, or
// an unbounded positive criterion / affected entry for the product).
// The synonym table from the product_synonym signature set widens
// product-name matching on both tiers.
func advisoryApplies(adv advisory, product ProductInput, synonyms cpeSynonyms) bool {
	if product.Version == "" {
		if adv.allVersionsAffected {
			return true
		}
		if configNamesProduct(adv.config, product.Product, synonyms) {
			return configAffectsAllVersions(adv.config, product.Product, synonyms)
		}
		if len(adv.cna) != 0 {
			return cnaAffectsAllVersions(adv.cna, product.Product, synonyms)
		}
		return false
	}
	if configNamesProduct(adv.config, product.Product, synonyms) {
		return affectsPinnedVersion(adv.config, product.Product, product.Version, synonyms)
	}
	if len(adv.cna) != 0 {
		return cnaAffectsVersion(adv.cna, product.Product, product.Version, synonyms)
	}
	return affectsPinnedVersion(adv.config, product.Product, product.Version, synonyms)
}

// queryKeyFor separates memo entries per pinned version.
func queryKeyFor(product ProductInput) string {
	return "v=" + product.Version
}

// fetchAdvisories queries NVD first (paced), falls back to CIRCL, then
// batches OSV for package products.
func (p *Passer) fetchAdvisories(ctx context.Context, product ProductInput) ([]advisory, error) {
	records, err := p.nvdSearch(ctx, product.Product)
	if err == nil {
		return records, nil
	}
	records, circlErr := p.circlSearch(ctx, product.Product)
	if circlErr == nil {
		return records, nil
	}
	if product.Source == "bundle_dep" {
		osvMatches, osvErr := p.osvBatch(ctx, []string{product.Product}, []string{product.Version})
		if osvErr == nil {
			if matches, ok := osvMatches[product.Product]; ok && len(matches) > 0 {
				return matches, nil
			}
		}
	}
	return nil, errors.Join(
		fmt.Errorf("nvd: %w", err),
		fmt.Errorf("circl: %w", circlErr),
	)
}
