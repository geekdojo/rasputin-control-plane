// Package ghclient is the small adapter in front of the pinned GitHub scale
// set client (github.com/actions/scaleset). It holds what the pool tells
// GitHub about itself and the one runner setting every scale set it creates
// must carry, so neither is written out twice by the scale set code of
// geekdojo/geekdojo-brain#1224 and #1225.
package ghclient

import (
	"runtime/debug"

	"github.com/actions/scaleset"
)

// scalesetModule is the module path of the pinned client.
const scalesetModule = "github.com/actions/scaleset"

// unknown is reported for a version the build information does not carry.
const unknown = "unknown"

// SystemInfo is the identity the coordinator reports to GitHub: the system
// and subsystem names, and the coordinator's own module version and VCS
// revision from bi. A nil bi (a binary built without module support) yields
// version "unknown" and no revision.
func SystemInfo(bi *debug.BuildInfo) scaleset.SystemInfo {
	info := scaleset.SystemInfo{
		System:    "rasputin-runner-pool",
		Subsystem: "coordinator",
		Version:   unknown,
	}
	if bi == nil {
		return info
	}
	if bi.Main.Version != "" {
		info.Version = bi.Main.Version
	}
	for _, s := range bi.Settings {
		if s.Key == "vcs.revision" {
			info.CommitSHA = s.Value
		}
	}
	return info
}

// ClientVersion is the version of the scale set client linked into this
// binary, or "unknown" when bi is nil or does not list it.
func ClientVersion(bi *debug.BuildInfo) string {
	if bi == nil {
		return unknown
	}
	for _, d := range bi.Deps {
		if d.Path != scalesetModule {
			continue
		}
		if d.Replace != nil && d.Replace.Version != "" {
			return d.Replace.Version
		}
		return d.Version
	}
	return unknown
}

// RunnerSetting is the runner setting every scale set the pool creates or
// updates carries. It is the single home of the self-update decision.
//
// Self-update is DISABLED. A runner that updates itself would run runner code
// that no image build scanned and no worker image policy admitted (the runner
// starts a self-update on an AgentRefreshMessage), so the runner moves only by
// a reviewed image bump (runnerpool/scripts/bump-pins.sh, a reviewed PR and a
// runner-pool-v* release). The setting lives on the scale set, and a JIT
// runner takes it from the server-supplied .runner file; that GitHub copies it
// into each JIT runner is proven by #1225, not here.
//
// The cost is a deadline. GitHub stops assigning jobs to a runner 63 days
// after the first runner release newer than it, and at once when it marks a
// release a critical security update. The runner-version job in
// .github/workflows/runner-pool.yml raises the bump alarm for that.
func RunnerSetting() scaleset.RunnerSetting {
	return scaleset.RunnerSetting{DisableUpdate: true}
}
