package surface

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/forria64/sever/internal/extract"
	"github.com/forria64/sever/internal/fetch"
	"github.com/forria64/sever/internal/pacing"
	"github.com/forria64/sever/internal/signatures"
	"github.com/forria64/sever/internal/store"
)

// fakeMiner records Doc callbacks only; the probeDocPaths test reads
// them back.
type fakeMiner struct {
	docs []store.Doc
}

func (m *fakeMiner) Page(_ context.Context, _ store.Page, _ extract.Harvested) {}
func (m *fakeMiner) Bundle(_ context.Context, _, _ string, _ []byte, _ int, _ bool, _ string) {
}
func (m *fakeMiner) SourceMap(_ context.Context, _ store.SourceMap, _ []byte) {}
func (m *fakeMiner) SourceMapAbsent(_ context.Context, _ string)              {}
func (m *fakeMiner) TechVersion(_ context.Context, _ store.TechVersion)       {}
func (m *fakeMiner) Doc(_ context.Context, record store.Doc) {
	m.docs = append(m.docs, record)
}

// TestProbeDocPathsAttributesOffApexDoc pins the attribution rule: a
// doc-path
// link pointing at another host is recorded under that host, and the
// doc type classifies from the response Content-Type, not the crawl
// context.
func TestProbeDocPathsAttributesOffApexDoc(t *testing.T) {
	docServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/pdf")
		_, _ = w.Write([]byte("%PDF-1.4 fake"))
	}))
	defer docServer.Close()

	html := `<html><body><a href="` + docServer.URL + `/docs/annual-report.pdf">report</a></body></html>`
	target2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(html))
		default:
			http.Error(w, "not found", http.StatusNotFound)
		}
	}))
	defer target2.Close()

	client := fetch.New(fetch.Config{Timeout: 5 * time.Second, MaxBodyBytes: 1 << 20})
	miner := &fakeMiner{}
	crawler := NewCrawler(client, &signatures.Sets{}, Limits{
		MaxDepth: 1, MaxPagesPerHost: 2, MaxLinksPerPage: 10,
		MaxDocPaths: 5, RatePerSecond: 100, Burst: 10,
	}, miner, nil, 0)

	host := extract.URLHost(target2.URL)
	_ = crawler.Crawl(context.Background(), host, target2.URL+"/")

	if len(miner.docs) == 0 {
		t.Fatal("doc path was not probed")
	}
	doc := miner.docs[0]
	if doc.Hostname != extract.URLHost(docServer.URL) {
		t.Fatalf("doc attributed to %q, want the doc's own host %q",
			doc.Hostname, extract.URLHost(docServer.URL))
	}
	if doc.DocType != "pdf" {
		t.Fatalf("doc type: got %q want pdf (from Content-Type)", doc.DocType)
	}
}

// TestProbeDocPathsErrorConsumesBudget pins the doc budget: a failed
// doc fetch is still a probe and must count against the per-host cap.
func TestProbeDocPathsErrorConsumesBudget(t *testing.T) {
	dropped := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err == nil {
			_ = conn.Close()
		}
	}))
	defer dropped.Close()

	client := fetch.New(fetch.Config{Timeout: 2 * time.Second, MaxBodyBytes: 1 << 20})
	miner := &fakeMiner{}
	crawler := NewCrawler(client, &signatures.Sets{}, Limits{
		MaxDocPaths: 1, RatePerSecond: 100, Burst: 10,
	}, miner, nil, 0)
	links := []string{
		dropped.URL + "/a.pdf", dropped.URL + "/b.pdf", dropped.URL + "/c.pdf",
	}
	probed, skipped := crawler.probeDocPaths(
		context.Background(), pacing.NewThrottle(100, 10, 0), "example.com", links, 1, nil)
	if probed != 1 {
		t.Fatalf("probed %d, want 1 (failed fetches count against the budget)", probed)
	}
	if skipped != 2 {
		t.Fatalf("skipped %d, want 2 remaining doc links", skipped)
	}
	if len(miner.docs) != 1 || miner.docs[0].DocType != "pdf" {
		t.Fatalf("docs = %+v, want one error row for the first probe", miner.docs)
	}
}

func (m *fakeMiner) Cat(_ context.Context, _ store.CatRow) {}
