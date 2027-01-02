package runnerworker

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/geekdojo/rasputin-control-plane/agent/internal/docker"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// The worker's fixed settings, from the #1213 spike's measured flag set
// (TC-1213-03 and its writable set). The tmpfs layout and uid 1001 are the
// image contract geekdojo/geekdojo-brain#1219 must meet: the runner in
// /opt/runner, its home, work, temp and diagnostic directories and the
// credential directory on these five mounts. Docker makes a tmpfs root's,
// mode 755, unless told otherwise, so every mount the runner writes to names
// uid 1001: without it the listener cannot create its _diag log and aborts
// as it starts (F-1219-27). /tmp takes the image's 1777.
const (
	workerUser       = "1001:1001"
	workerSysctlKey  = "net.ipv6.conf.all.disable_ipv6"
	workerSysctlVal  = "1"
	workerLogMaxSize = "10m"
)

// workerName is the worker's deterministic container name.
func workerName(s proto.RunnerWorkerScope) string {
	return fmt.Sprintf("rasputin-runner-%s-%d", strings.ToLower(s.PoolID), s.Generation)
}

// workerLabels are the worker label and the scope labels.
func workerLabels(nodeID string, s proto.RunnerWorkerScope) map[string]string {
	l := proto.RunnerWorkerScopeLabels(nodeID, s)
	l[proto.RunnerWorkerLabel] = proto.RunnerWorkerLabelValue
	return l
}

// workerRef is the policy's name for the command's worker.
func workerRef(nodeID string, cmd proto.RunnerWorkerAdmitCmd) WorkerRef {
	return WorkerRef{Scope: cmd.Scope, Name: workerName(cmd.Scope), Labels: workerLabels(nodeID, cmd.Scope), Reach: cmd.Reach}
}

// allowedAttachmentEnv is every key an attachment's Env may hold: the six
// proxy variables, matched exactly. Every other key, any ACTIONS_RUNNER_* or
// RASPUTIN_* one included, is refused before a spec is built, so no worker
// environment can override the image's job-started hook (#1224 condition 2).
var allowedAttachmentEnv = map[string]bool{
	"HTTP_PROXY": true, "HTTPS_PROXY": true, "http_proxy": true, "https_proxy": true,
	"NO_PROXY": true, "no_proxy": true,
}

// imageHookEnv is the board check's environment, exactly as #1224's runner
// Dockerfile sets it with ENV. They are twin literals of that line: verify
// requires both on every worker, so an image without the hook is refused,
// and TC-1219-41 runs verify against the image CI builds, so the two cannot
// drift apart unseen.
var imageHookEnv = map[string]string{
	"ACTIONS_RUNNER_HOOK_JOB_STARTED": "/usr/local/lib/rasputin-runner-pool/job-started.sh",
	"RASPUTIN_JOBGATE_CONTAINER":      "1",
}

// specFor is the one spec a command produces with budget b on att, after
// refusing an attachment environment key outside allowedAttachmentEnv or an
// attachment with no network. It is the only way the Service builds a spec.
func specFor(nodeID string, cmd proto.RunnerWorkerAdmitCmd, b Budget, att NetworkAttachment) (docker.WorkerSpec, *Refusal) {
	if len(att.Networks) == 0 {
		return docker.WorkerSpec{}, refuse(proto.RunnerWorkerNetworkPolicyUnavailable, "the attachment names no network")
	}
	for k := range att.Env {
		if !allowedAttachmentEnv[k] {
			return docker.WorkerSpec{}, refuse(proto.RunnerWorkerNetworkPolicyUnavailable, "the attachment sets %q, which is not a proxy variable", k)
		}
	}
	return buildSpec(nodeID, cmd, b, att), nil
}

// buildSpec is the spec a command produces with budget b on att: every value
// from the node's budget, the command's validated image, the attachment, or
// the constants above. A replay, a recheck and a start rebuild it from the
// same command and the same node totals, so what they verify is what the
// admission made, never what the container says. Call it through specFor.
func buildSpec(nodeID string, cmd proto.RunnerWorkerAdmitCmd, b Budget, att NetworkAttachment) docker.WorkerSpec {
	sc := b.Scratch
	return docker.WorkerSpec{
		Name:        workerName(cmd.Scope),
		Image:       cmd.Image.Ref(),
		User:        workerUser,
		Labels:      workerLabels(nodeID, cmd.Scope),
		Networks:    slices.Clone(att.Networks),
		Env:         maps.Clone(att.Env),
		MemoryBytes: b.MemoryBytes,
		NanoCPUs:    b.CPUMillis * 1_000_000,
		PidsLimit:   b.Pids,
		Tmpfs: []docker.WorkerTmpfs{
			{Path: "/home/runner", Options: fmt.Sprintf("exec,size=%d,uid=1001", sc.HomeBytes)},
			{Path: "/opt/runner/_work", Options: fmt.Sprintf("exec,size=%d,uid=1001", sc.WorkBytes)},
			{Path: "/tmp", Options: fmt.Sprintf("exec,size=%d", sc.TmpBytes)},
			{Path: "/opt/runner/_diag", Options: fmt.Sprintf("noexec,size=%d,uid=1001", sc.DiagBytes)},
			{Path: "/rrp/cred", Options: fmt.Sprintf("noexec,size=%d,mode=0700,uid=1001", sc.CredBytes)},
		},
		Sysctl:     workerSysctlKey + "=" + workerSysctlVal,
		Ulimit:     docker.WorkerUlimit{Name: "core", Soft: 0, Hard: 0},
		LogMaxSize: workerLogMaxSize,
	}
}

// verify compares what Docker reports against the spec and returns the name
// of every field that differs, or that must be empty or off and is not. An
// empty result is a worker whose limits are enforced.
func verify(spec docker.WorkerSpec, o docker.ObservedWorker) []string {
	var bad []string
	check := func(ok bool, field string) {
		if !ok {
			bad = append(bad, field)
		}
	}
	check(o.Name == spec.Name, "Name")
	check(o.Image == spec.Image, "Config.Image")
	check(o.User == spec.User, "Config.User")
	check(o.OpenStdin, "Config.OpenStdin")
	for k, v := range spec.Labels {
		if o.Labels[k] != v {
			bad = append(bad, "Config.Labels["+k+"]")
		}
	}
	check(o.PidsLimit != nil && sameCount(*o.PidsLimit, spec.PidsLimit), "PidsLimit")
	check(o.Memory > 0 && sameCount(o.Memory, spec.MemoryBytes), "Memory")
	check(sameCount(o.MemorySwap, spec.MemoryBytes), "MemorySwap")
	check(sameCount(o.NanoCPUs, spec.NanoCPUs), "NanoCpus")
	check(len(o.Binds) == 0, "Binds")
	check(len(o.HostMounts) == 0, "HostConfig.Mounts")
	check(len(o.Mounts) == 0, "Mounts")
	check(len(o.Devices) == 0, "Devices")
	check(len(o.VolumesFrom) == 0, "VolumesFrom")
	check(len(o.PortBindings) == 0, "PortBindings")
	check(!o.Privileged, "Privileged")
	check(len(o.CapAdd) == 0, "CapAdd")
	check(slices.Equal(o.CapDrop, []string{docker.WorkerCapDrop}), "CapDrop")
	check(slices.Equal(o.SecurityOpt, []string{docker.WorkerSecurityOpt}), "SecurityOpt")
	check(o.ReadonlyRootfs, "ReadonlyRootfs")
	want := map[string]string{}
	for _, t := range spec.Tmpfs {
		want[t.Path] = t.Options
	}
	check(maps.Equal(o.Tmpfs, want), "Tmpfs")
	check(o.PidMode == "", "PidMode")
	check(o.UTSMode == "", "UTSMode")
	check(o.UsernsMode == "", "UsernsMode")
	check(o.IpcMode == "private" || o.IpcMode == "shareable" || o.IpcMode == "none", "IpcMode")
	check(o.CgroupnsMode == "private", "CgroupnsMode")
	check(len(spec.Networks) > 0 && o.NetworkMode == spec.Networks[0], "NetworkMode")
	wantNets := slices.Sorted(slices.Values(spec.Networks))
	check(slices.Equal(o.Networks, wantNets), "Networks")
	for _, k := range slices.Sorted(maps.Keys(spec.Env)) {
		if v, ok := envValue(o.Env, k); !ok || v != spec.Env[k] {
			bad = append(bad, "Config.Env["+k+"]")
		}
	}
	for _, k := range slices.Sorted(maps.Keys(imageHookEnv)) {
		if v, ok := envValue(o.Env, k); !ok || v != imageHookEnv[k] {
			bad = append(bad, "Config.Env["+k+"]")
		}
	}
	check(maps.Equal(o.LogConfig, map[string]string{"max-size": spec.LogMaxSize}), "LogConfig")
	check(o.RestartPolicy == docker.WorkerRestart, "RestartPolicy")
	check(o.OOMScoreAdj == docker.WorkerOOMScoreAdj, "OomScoreAdj")
	check(slices.Equal(o.Ulimits, []docker.WorkerUlimit{spec.Ulimit}), "Ulimits")
	k, v, _ := strings.Cut(spec.Sysctl, "=")
	check(maps.Equal(o.Sysctls, map[string]string{k: v}), "Sysctls")
	return bad
}

// envValue is key's value in a Config.Env list: the last entry for it, as
// the process sees it.
func envValue(env []string, key string) (string, bool) {
	var v string
	var found bool
	for _, e := range env {
		if k, val, ok := strings.Cut(e, "="); ok && k == key {
			v, found = val, true
		}
	}
	return v, found
}

// sameCount reports whether Docker's signed reading equals the spec's
// unsigned value. It converts only a reading already known to be
// non-negative, so nothing wraps: a negative reading never equals a spec
// value, and the field is reported as differing.
func sameCount(observed int64, want uint64) bool {
	if observed < 0 {
		return false
	}
	return uint64(observed) == want
}
