package query

import "context"

// Section executes one catalog section query for the open target.
func (t *Target) Section(ctx context.Context, name string, params SectionParams) (SectionResult, error) {
	spec, ok := LookupSection(name)
	if !ok {
		return SectionResult{}, ErrUnknownSection
	}
	return spec.load(ctx, t, params)
}
