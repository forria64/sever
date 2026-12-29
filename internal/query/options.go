package query

import "github.com/forria64/sever/internal/config"

// fallbackMaxSectionRecords caps view rows when the config cap is unset.
const fallbackMaxSectionRecords = 5000

// Options carries the configured read limits shared by all presenters.
type Options struct {
	DefaultViewLimit        int
	DefaultDetailGroupLimit int
	DefaultLogTail          int
	MaxSectionRecords       int
}

func (o Options) maxSectionRecords() int {
	if o.MaxSectionRecords > 0 {
		return o.MaxSectionRecords
	}
	return fallbackMaxSectionRecords
}

// OptionsFromConfig builds read limits from the loaded configuration.
func OptionsFromConfig(cfg *config.Config) Options {
	return Options{
		DefaultViewLimit:        cfg.Fetch.DefaultViewLimit,
		DefaultDetailGroupLimit: cfg.Fetch.DefaultDetailGroupLimit,
		DefaultLogTail:          cfg.Fetch.DefaultLogTail,
		MaxSectionRecords:       cfg.Storage.MaxSectionRecords,
	}
}
