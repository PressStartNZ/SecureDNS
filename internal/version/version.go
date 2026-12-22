package version

import "strings"

// Set at build time via -ldflags="-X securedns/internal/version.Version=... -X securedns/internal/version.Commit=... -X securedns/internal/version.BuildDate=...".
var (
	Version   = "v2.2.0"
	Commit    = "dev"
	BuildDate = ""
)

// ShortCommit returns the first 7 characters of Commit (or Commit if shorter).
func ShortCommit() string {
	c := strings.TrimSpace(Commit)
	if len(c) > 7 {
		return c[:7]
	}
	return c
}

// Display returns a compact build identifier such as "v1.0.4 · a1b2c3d".
func Display() string {
	v := strings.TrimSpace(Version)
	c := ShortCommit()
	if v == "" {
		v = "dev"
	}
	if c == "" {
		return v
	}
	return v + " · " + c
}
