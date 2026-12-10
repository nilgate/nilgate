package version

import (
	"fmt"
	"runtime"
)

// Build-time metadata populated via -ldflags by GoReleaser.
var (
	Version = "0.0.0-dev"
	Commit  = "none"
	Date    = "unknown"
	BuiltBy = "source"
)

// Info describes the compiled nilgate binary.
type Info struct {
	Version   string `json:"version"`
	Commit    string `json:"commit"`
	Date      string `json:"date"`
	BuiltBy   string `json:"builtBy"`
	GoVersion string `json:"goVersion"`
	Platform  string `json:"platform"`
}

// Current returns structured version metadata for this binary.
func Current() Info {
	return Info{
		Version:   Version,
		Commit:    Commit,
		Date:      Date,
		BuiltBy:   BuiltBy,
		GoVersion: runtime.Version(),
		Platform:  runtime.GOOS + "/" + runtime.GOARCH,
	}
}

// String renders a single-line human-readable version banner.
func (i Info) String() string {
	return fmt.Sprintf("nilgate %s (commit=%s, built=%s, by=%s, %s %s)",
		i.Version, i.Commit, i.Date, i.BuiltBy, i.GoVersion, i.Platform)
}
