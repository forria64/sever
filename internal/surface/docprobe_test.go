package surface

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/forria/sever/internal/fetch"
	"github.com/forria/sever/internal/signatures"
	"github.com/forria/sever/internal/store"
)

// fakeMiner records Doc callbacks only; the probeDocPaths test reads
// them back.
type fakeMiner struct {
	docs []store.Doc
}

func (m *fakeMiner) Page(_ context.Context, _ store.Page, _ Harvested) {}
func (m *fakeMiner) Bundle(_ context.Context, _, _ string, _ []byte, _ int, _ string) {
}
func (m *fakeMiner) SourceMap(_ context.Context, _ store.SourceMap)     {}
func (m *fakeMiner) TechVersion(_ context.Context, _ store.TechVersion) {}
func (m *fakeMiner) Doc(_ context.Context, record store.Doc) {
	m.docs = append(m.docs, record)
}

// TestProbeDocPathsAttributesOffApexDoc pins the attribution rule: a
// doc-path
// link pointing at another host is recorded under that host, and the
// doc type classifies from the response Content-Type, not the crawl
// context.
func TestProbeDocPathsAttributesOffApexDoc(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/page":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><body><a href="other.example.com/report.pdf">x</a></body></html>`))
		default:
			http.Error(w, "not found", http.StatusNotFound)
		}
	}))
	defer target.Close()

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

	client := fetch.New(fetch.Config{Timeout: 5_000_000_000, MaxBodyBytes: 1 << 20})
	miner := &fakeMiner{}
	crawler := NewCrawler(client, &signatures.Sets{}, Limits{
		MaxDepth: 1, MaxPagesPerHost: 2, MaxLinksPerPage: 10,
		MaxDocPaths: 5, RatePerSecond: 100, Burst: 10,
	}, miner, nil, 0)

	host := URLHost(target2.URL)
	_ = crawler.Crawl(context.Background(), host, target2.URL+"/")

	if len(miner.docs) == 0 {
		t.Fatal("doc path was not probed")
	}
	doc := miner.docs[0]
	if doc.Hostname != URLHost(docServer.URL) {
		t.Fatalf("doc attributed to %q, want the doc's own host %q",
			doc.Hostname, URLHost(docServer.URL))
	}
	if doc.DocType != "pdf" {
		t.Fatalf("doc type: got %q want pdf (from Content-Type)", doc.DocType)
	}
}
