// Author: Majid Mousavian Nezhadsadeghi
//
// Package version exposes build identity for Dependency Guard.
package version

// Version is the semantic version of Dependency Guard.
const Version = "1.0.0"

// Build metadata injected at link time via -ldflags.
var (
	Commit    = "unknown"
	BuildDate = "unknown"
)

// String returns a human readable version line.
func String() string {
	return "depguard " + Version + " (commit " + Commit + ", built " + BuildDate + ")"
}
