package ghclient

import (
	"runtime/debug"
	"testing"
)

// TC-1222-11: SystemInfo and ClientVersion from a BuildInfo with the scaleset
// dependency, one without it, and nil.
func TestIdentity(t *testing.T) {
	with := &debug.BuildInfo{
		Main: debug.Module{Path: "github.com/geekdojo/rasputin-control-plane/runnerpool", Version: "v2026.12.1"},
		Deps: []*debug.Module{
			{Path: "github.com/google/uuid", Version: "v1.6.0"},
			{Path: "github.com/actions/scaleset", Version: "v0.5.0"},
		},
		Settings: []debug.BuildSetting{{Key: "vcs.revision", Value: "abc123"}},
	}
	without := &debug.BuildInfo{Main: debug.Module{Version: "(devel)"}}
	replaced := &debug.BuildInfo{Deps: []*debug.Module{
		{Path: "github.com/actions/scaleset", Version: "v0.5.0", Replace: &debug.Module{Path: "../fork", Version: "v0.5.1"}},
	}}

	cases := []struct {
		name                    string
		bi                      *debug.BuildInfo
		version, commit, client string
	}{
		{"with scaleset", with, "v2026.12.1", "abc123", "v0.5.0"},
		{"without scaleset", without, "(devel)", "", "unknown"},
		{"replaced scaleset", replaced, "unknown", "", "v0.5.1"},
		{"nil", nil, "unknown", "", "unknown"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := SystemInfo(c.bi)
			if got.System != "rasputin-runner-pool" || got.Subsystem != "coordinator" {
				t.Errorf("SystemInfo names %q/%q, want rasputin-runner-pool/coordinator", got.System, got.Subsystem)
			}
			if got.Version != c.version || got.CommitSHA != c.commit {
				t.Errorf("SystemInfo version %q commit %q, want %q %q", got.Version, got.CommitSHA, c.version, c.commit)
			}
			if v := ClientVersion(c.bi); v != c.client {
				t.Errorf("ClientVersion = %q, want %q", v, c.client)
			}
		})
	}
}

// TC-1222-33: self-update is disabled on every scale set the pool creates.
func TestRunnerSetting_DisablesUpdate(t *testing.T) {
	if !RunnerSetting().DisableUpdate {
		t.Fatal("RunnerSetting().DisableUpdate is false; the runner would update itself to unscanned code")
	}
}
