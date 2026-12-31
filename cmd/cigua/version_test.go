package main

import (
	"runtime/debug"
	"testing"
)

// A release build reports the version of its build flag. A build that `go install` made from
// a tag has no flag and reports the tag Go stamped into it. A build from a commit between
// tags, from a changed tree, or from a checkout stays the development version.
func TestAGoInstallBuildReportsItsTag(t *testing.T) {
	for _, tc := range []struct{ flag, module, want string }{
		{devVersion, "v0.1.0", "0.1.0"},
		{devVersion, "v0.1.0-rc.1", "0.1.0-rc.1"},
		{devVersion, "v0.1.1-0.20261230120000-0123456789ab", devVersion},
		{devVersion, "v0.2.0-rc.1.0.20261230120000-0123456789ab", devVersion},
		{devVersion, "v0.1.0+dirty", devVersion},
		{devVersion, "(devel)", devVersion},
		{devVersion, "", devVersion},
		{"0.1.0", "v0.2.0", "0.1.0"},
	} {
		oldInfo, oldVersion := buildInfo, version
		version = tc.flag
		buildInfo = func() (*debug.BuildInfo, bool) {
			return &debug.BuildInfo{Main: debug.Module{Version: tc.module}}, true
		}
		got := releaseVersion()
		buildInfo, version = oldInfo, oldVersion
		if got != tc.want {
			t.Errorf("flag %q, module %q: version %q, want %q", tc.flag, tc.module, got, tc.want)
		}
	}
	old := buildInfo
	defer func() { buildInfo = old }()
	buildInfo = func() (*debug.BuildInfo, bool) { return nil, false }
	if got := releaseVersion(); got != version {
		t.Errorf("no build information: version %q, want %q", got, version)
	}
}
