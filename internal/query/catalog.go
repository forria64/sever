package query

import (
	"context"
)

// SectionParams carries the caller-supplied section filters and row cap.
type SectionParams struct {
	Query  string
	Host   string
	IP     string
	Group  string
	Cursor int64
	Limit  int
}

// SectionResult is the typed payload returned by one section query.
type SectionResult struct {
	Hosts   *HostList
	Host    *HostDetail
	IPs     *IPList
	IP      *IPDetail
	Summary *SummaryView
	Logs    *LogsView
}

type sectionLoader func(context.Context, *Target, SectionParams) (SectionResult, error)

// SectionSpec describes one readable section and its loader. The loader
// stays unexported so presenters render metadata without calling it.
type SectionSpec struct {
	Name           string
	Label          string
	Description    string
	SupportsQuery  bool
	SupportsHost   bool
	SupportsIP     bool
	SupportsGroup  bool
	SupportsCursor bool
	SupportsLimit  bool
	load           sectionLoader
}

type sectionCatalog []SectionSpec

var sectionSpecs = sectionCatalog{
	{
		Name:           "hosts",
		Label:          "Hosts",
		Description:    "Host inventory with per-host grouped evidence",
		SupportsQuery:  true,
		SupportsHost:   true,
		SupportsGroup:  true,
		SupportsCursor: true,
		SupportsLimit:  true,
		load: func(ctx context.Context, t *Target, p SectionParams) (SectionResult, error) {
			if p.Host != "" {
				detail, err := t.HostDetail(ctx, p.Host, DetailOptions{
					Group: p.Group, Limit: p.Limit, Cursor: int(p.Cursor),
				})
				if err != nil {
					return SectionResult{}, err
				}
				return SectionResult{Host: &detail}, nil
			}
			list, err := t.Hosts(ctx, p.Query, p.Limit)
			if err != nil {
				return SectionResult{}, err
			}
			return SectionResult{Hosts: &list}, nil
		},
	},
	{
		Name:           "ips",
		Label:          "IPs",
		Description:    "Known IP inventory with attribution and crawl health",
		SupportsQuery:  true,
		SupportsIP:     true,
		SupportsGroup:  true,
		SupportsCursor: true,
		SupportsLimit:  true,
		load: func(ctx context.Context, t *Target, p SectionParams) (SectionResult, error) {
			if p.IP != "" {
				detail, err := t.IPDetail(ctx, p.IP, DetailOptions{
					Group: p.Group, Limit: p.Limit, Cursor: int(p.Cursor),
				})
				if err != nil {
					return SectionResult{}, err
				}
				return SectionResult{IP: &detail}, nil
			}
			list, err := t.IPs(ctx, p.Query, p.Limit)
			if err != nil {
				return SectionResult{}, err
			}
			return SectionResult{IPs: &list}, nil
		},
	},
	{
		Name:        "summary",
		Label:       "Summary",
		Description: "Evidence counts, source health, delta counts, and latest run state",
		load: func(ctx context.Context, t *Target, _ SectionParams) (SectionResult, error) {
			view, err := t.SummaryView(ctx)
			if err != nil {
				return SectionResult{}, err
			}
			return SectionResult{Summary: &view}, nil
		},
	},
	{
		Name:           "logs",
		Label:          "Logs",
		Description:    "All-run all-source target log, recent first",
		SupportsQuery:  true,
		SupportsCursor: true,
		SupportsLimit:  true,
		load: func(ctx context.Context, t *Target, p SectionParams) (SectionResult, error) {
			view, err := t.LogsAll(ctx, p.Query, p.Cursor, p.Limit)
			if err != nil {
				return SectionResult{}, err
			}
			return SectionResult{Logs: &view}, nil
		},
	},
}

// Sections returns a copy of the ordered section catalog.
func Sections() []SectionSpec {
	return append([]SectionSpec(nil), sectionSpecs...)
}

// LookupSection finds one section by name; the empty name aliases summary.
func LookupSection(name string) (SectionSpec, bool) {
	if name == "" {
		name = "summary"
	}
	for _, spec := range sectionSpecs {
		if spec.Name == name {
			return spec, true
		}
	}
	return SectionSpec{}, false
}
