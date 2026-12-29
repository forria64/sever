package jobs

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/forria64/sever/internal/cve"
	"github.com/forria64/sever/internal/extract"
	"github.com/forria64/sever/internal/stagekit"
	"github.com/forria64/sever/internal/store"
)

// stageCVE runs the end-of-run vulnerability pass.
func (r *StageRunner) stageCVE(
	ctx context.Context, db *store.DB, domain Domain, progress Progress, runID int64,
) error {
	deps := r.Deps
	target := string(domain)

	var inputs []cve.ProductInput
	seenVersions := map[string]bool{}
	originsByPackage := map[string][]store.CVEOrigin{}
	addOrigin := func(product, version, source, kind, key, evidenceURL string) {
		key = strings.ToLower(strings.TrimSpace(key))
		if product == "" || key == "" {
			return
		}
		originsByPackage[product] = append(originsByPackage[product], store.CVEOrigin{
			OriginKind: kind, OriginKey: key, Product: product, Version: version,
			Source: source, EvidenceURL: evidenceURL,
		})
	}
	// Decomposed tech_versions inventory: the primary CVE input, built
	// by the crawl's tech regex, custom field, and asset URL evidence.
	techVersions, err := db.ListTechVersions(ctx, "", stagekit.MaxListRows)
	if err != nil {
		return err
	}
	for _, record := range techVersions {
		host := extract.URLHost(record.SourceURL)
		addOrigin(record.Product, record.Version, "tech_version", "host", host, record.SourceURL)
		key := record.Product + "\x00" + record.Version
		if seenVersions[key] {
			continue
		}
		seenVersions[key] = true
		inputs = append(inputs, cve.ProductInput{
			Product: record.Product, Version: record.Version, Source: "tech_version",
		})
	}
	// Bundle dependency inventory. License-banner captures name
	// products ("jQuery Zoom"), not npm packages, so only path-marker
	// deps carry npm identity into CVE matching.
	bundleDeps, err := db.ListBundleDeps(ctx, stagekit.MaxListRows)
	if err != nil {
		return err
	}
	for _, dep := range bundleDeps {
		if dep.Provenance != bundleDepProvenancePath {
			continue
		}
		if dep.PinnedVersion == "" {
			continue
		}
		host := dep.Hostname
		if host == "" {
			host = extract.URLHost(dep.BundleURL)
		}
		addOrigin(dep.Package, dep.PinnedVersion, "bundle_dep", "host", host, dep.BundleURL)
		inputs = append(inputs, cve.ProductInput{
			Product: dep.Package, Version: dep.PinnedVersion, Source: "bundle_dep",
		})
	}
	// InternetDB CPEs.
	ipRecords, err := db.ListIPRecords(ctx, "", deps.Config.IP.MaxUniqueIPs)
	if err != nil {
		return err
	}
	for _, record := range ipRecords {
		for _, cpe := range record.InternetDBCPEs {
			addOrigin(cpe, "", "internetdb_cpe", "ip", record.IP, "")
			inputs = append(inputs, cve.ProductInput{
				Product: cpe, Source: "internetdb_cpe",
			})
		}
	}

	productInventory := map[string]bool{}
	for _, input := range inputs {
		productInventory[input.Product] = true
	}
	productCount := len(productInventory)
	// Truncation is visible: the pass caps by pinned-first priority, so
	// the warn names the inventory size against the cap before the walk.
	if productCount > deps.Config.CVE.MaxProductsPerPass {
		progress.Logf(ctx, "cve", "warn", target, "cve inventory truncated",
			"%d products > cap %d", productCount, deps.Config.CVE.MaxProductsPerPass)
	}
	evaluatedCap := productCount
	if evaluatedCap > deps.Config.CVE.MaxProductsPerPass {
		evaluatedCap = deps.Config.CVE.MaxProductsPerPass
	}

	passer := deps.Passer
	memo := dbMemo{db: db, ttlHours: deps.Config.CVE.MemoTTLHours}
	// CVE progress runs through the single counter: evaluated products
	// out of the product total. The totals are known before the pass
	// starts, so the display is honest from the first poll.
	progress.SetStage(ctx, "cve", 0, evaluatedCap)
	findings, report, err := passer.RunReport(ctx, inputs, memo,
		deps.Config.CVE.MaxProductsPerPass, deps.Config.CVE.ResultCap,
		func(product string, index, total int) {
			// index -1 is the pass's failure summary, not a progress
			// tick: SetStage would corrupt the counter, so it only logs.
			if index < 0 {
				progress.Logf(ctx, "cve", "warn", target, "cve products failed", "%s", product)
				return
			}
			progress.SetStage(ctx, "cve", index, total)
		})
	if err != nil && ctx.Err() == nil {
		return err
	}
	if report.ResultsTruncated {
		progress.Logf(ctx, "cve", "warn", target, "cve findings truncated",
			"result cap %d", deps.Config.CVE.ResultCap)
	}
	// One advisory can match several products in the same pass (keyword
	// search overlap). Merge the product sets before writing so the
	// stored row attributes the CVE to every product it matched, not
	// just the last writer.
	byID := map[string]*store.CVE{}
	var ordered []*store.CVE
	for _, finding := range findings {
		if existing, ok := byID[finding.ID]; ok {
			merged := make([]string, 0, len(existing.MatchedPackages)+len(finding.MatchedPackages))
			merged = append(merged, existing.MatchedPackages...)
			merged = append(merged, finding.MatchedPackages...)
			slices.Sort(merged)
			existing.MatchedPackages = slices.Compact(merged)
			continue
		}
		row := &store.CVE{
			ID: finding.ID, Sources: finding.Sources, Published: finding.Published,
			CVSS: finding.CVSS, KEV: finding.KEV, EPSS: finding.EPSS,
			NPMSScore: finding.NPMSScore, Description: finding.Description,
			MatchedPackages: finding.MatchedPackages,
		}
		byID[finding.ID] = row
		ordered = append(ordered, row)
	}
	for _, row := range ordered {
		if err := db.UpsertCVE(ctx, *row, runID); err != nil {
			return err
		}
		var origins []store.CVEOrigin
		seenOrigins := map[string]bool{}
		for _, pkg := range row.MatchedPackages {
			for _, origin := range originsByPackage[pkg] {
				origin.CVEID = row.ID
				key := origin.OriginKind + "\x00" + origin.OriginKey + "\x00" + origin.Product +
					"\x00" + origin.Version + "\x00" + origin.Source
				if seenOrigins[key] {
					continue
				}
				seenOrigins[key] = true
				origins = append(origins, origin)
			}
		}
		if len(origins) > 0 {
			if err := db.UpsertCVEOrigins(ctx, origins, runID); err != nil {
				return err
			}
		}
	}
	progress.Logf(ctx, "cve", "info", target, "cve pass done",
		"%d products, %d findings", report.ProductsEvaluated, len(findings))
	return nil
}

// dbMemo adapts the store's cve_memo table to the cve.MemoStore
// interface.
type dbMemo struct {
	db       *store.DB
	ttlHours int
}

func (m dbMemo) Get(ctx context.Context, product, queryKey string) (string, error) {
	return m.db.GetCVEMemo(ctx, product, queryKey,
		time.Duration(m.ttlHours)*time.Hour)
}

func (m dbMemo) Put(ctx context.Context, product, queryKey, resultJSON string, fetchedAt time.Time) error {
	return m.db.PutCVEMemo(ctx, product, queryKey, resultJSON, fetchedAt)
}
