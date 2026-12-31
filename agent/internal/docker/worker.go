package docker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// The runner-pool worker's container-runtime adapter
// (geekdojo/geekdojo-brain#1217). It turns a typed WorkerSpec into one
// `docker create` and reads back what Docker made of it. It holds no runner
// policy: which values a worker gets, and whether what Docker reports is
// acceptable, is agent/internal/runnerworker's. The flags that harden every
// worker are not fields of the spec, so no spec can turn them off; they are
// the Worker* constants below, which the verifier compares against.
//
// Every argument is built here from constants and the spec, and run through
// runDocker's argv exec (no shell). The image reference and every id or name
// sit after `--`.

// The hardening every worker is created with.
const (
	WorkerCapDrop     = "ALL"
	WorkerSecurityOpt = "no-new-privileges"
	WorkerRestart     = "no"
)

// WorkerTmpfs is one tmpfs mount: its path and its mount options, exactly as
// `--tmpfs path:options` takes them and HostConfig.Tmpfs reports them.
type WorkerTmpfs struct {
	Path    string
	Options string
}

// WorkerUlimit is one ulimit.
type WorkerUlimit struct {
	Name string `json:"Name"`
	Soft int64  `json:"Soft"`
	Hard int64  `json:"Hard"`
}

// WorkerSpec is everything a worker is created with beyond the fixed
// hardening. It has no bind, mount, device, privilege, port or environment
// field.
type WorkerSpec struct {
	Name        string
	Image       string
	User        string
	Labels      map[string]string
	Network     string
	MemoryBytes uint64
	NanoCPUs    uint64
	PidsLimit   uint64
	Tmpfs       []WorkerTmpfs
	// Sysctl is one key=value.
	Sysctl string
	Ulimit WorkerUlimit
	// LogMaxSize bounds the json-file log, the worker's one disk write.
	LogMaxSize string
}

// WorkerInfo is the subset of `docker info` the runner worker reads.
type WorkerInfo struct {
	NCPU            int      `json:"NCPU"`
	DockerRootDir   string   `json:"DockerRootDir"`
	CgroupVersion   string   `json:"CgroupVersion"`
	SecurityOptions []string `json:"SecurityOptions"`
}

// WorkerContainer is one container on the node: its id, name and labels.
type WorkerContainer struct {
	ID     string
	Name   string
	Labels map[string]string
}

// ObservedWorker is a created container as Docker reports it: every field a
// worker's spec sets, and every field that must stay empty or off.
type ObservedWorker struct {
	ID        string
	Name      string
	State     string
	Image     string
	User      string
	Labels    map[string]string
	OpenStdin bool

	Privileged     bool
	ReadonlyRootfs bool
	CapAdd         []string
	CapDrop        []string
	SecurityOpt    []string
	PidsLimit      *int64
	NanoCPUs       int64
	Memory         int64
	MemorySwap     int64
	Tmpfs          map[string]string
	Ulimits        []WorkerUlimit
	Sysctls        map[string]string
	RestartPolicy  string
	LogConfig      map[string]string
	NetworkMode    string

	Binds        []string
	HostMounts   []json.RawMessage
	Mounts       []json.RawMessage
	Devices      []json.RawMessage
	VolumesFrom  []string
	PortBindings map[string]json.RawMessage
	PidMode      string
	IpcMode      string
	UTSMode      string
	UsernsMode   string
	CgroupnsMode string
}

// WorkerRuntime is the Docker CLI as the runner worker uses it.
type WorkerRuntime struct {
	exec dockerExec
}

// NewWorkerRuntime is the runtime over the real docker CLI.
func NewWorkerRuntime() *WorkerRuntime { return &WorkerRuntime{exec: runDocker} }

// Info reads the daemon's CPU count, root directory, cgroup version and
// security options.
func (w *WorkerRuntime) Info(ctx context.Context) (WorkerInfo, error) {
	out, err := w.exec(ctx, "info", "--format", "{{json .}}")
	if err != nil {
		return WorkerInfo{}, errors.New(formatCmdErr("docker info", out, err))
	}
	var info WorkerInfo
	if err := json.Unmarshal(lastLine(out), &info); err != nil {
		return WorkerInfo{}, fmt.Errorf("parse docker info: %w", err)
	}
	return info, nil
}

// Containers lists every container on the node, in any state, with its name
// and labels. An inspect that fails, a container removed between the list
// and the inspect included, is an error: the caller cannot know what it did
// not see.
func (w *WorkerRuntime) Containers(ctx context.Context) ([]WorkerContainer, error) {
	out, err := w.exec(ctx, "ps", "--all", "--quiet", "--no-trunc")
	if err != nil {
		return nil, errors.New(formatCmdErr("docker ps", out, err))
	}
	ids := splitLines(out)
	if len(ids) == 0 {
		return nil, nil
	}
	out, err = w.exec(ctx, containerInspectArgs(ids...)...)
	if err != nil {
		return nil, errors.New(formatCmdErr("docker container inspect", out, err))
	}
	lines := splitLines(out)
	if len(lines) != len(ids) {
		return nil, fmt.Errorf("docker container inspect: %d records for %d containers", len(lines), len(ids))
	}
	cs := make([]WorkerContainer, 0, len(lines))
	for _, l := range lines {
		var ci struct {
			ID string `json:"Id"`
			containerInspect
		}
		if err := json.Unmarshal([]byte(l), &ci); err != nil {
			return nil, fmt.Errorf("parse docker container inspect: %w", err)
		}
		cs = append(cs, WorkerContainer{ID: ci.ID, Name: strings.TrimPrefix(ci.Name, "/"), Labels: ci.Config.Labels})
	}
	return cs, nil
}

// ImagePresent reports whether ref is in the node's image store and, when it
// is, the image's own architecture and OS. "No such image" is absent; any
// other failure is an error.
func (w *WorkerRuntime) ImagePresent(ctx context.Context, ref string) (present bool, arch, os string, err error) {
	out, err := w.exec(ctx, "image", "inspect", "--format", "{{json .}}", "--", ref)
	if err != nil {
		if strings.Contains(string(out), "No such image") {
			return false, "", "", nil
		}
		return false, "", "", errors.New(formatCmdErr("docker image inspect", out, err))
	}
	var img struct {
		Architecture string `json:"Architecture"`
		Os           string `json:"Os"`
	}
	if err := json.Unmarshal(lastLine(out), &img); err != nil {
		return false, "", "", fmt.Errorf("parse docker image inspect: %w", err)
	}
	return true, img.Architecture, img.Os, nil
}

// createArgs is the one `docker create` a worker gets: the fixed hardening,
// then the spec's limits, mounts, labels, name and network, then the image.
func createArgs(s WorkerSpec) []string {
	args := []string{
		"create", "-i",
		"--user", s.User,
		"--read-only",
		"--cap-drop", WorkerCapDrop,
		"--security-opt", WorkerSecurityOpt,
		"--pids-limit", strconv.FormatUint(s.PidsLimit, 10),
		"--cpus", formatCPUs(s.NanoCPUs),
		"--memory", strconv.FormatUint(s.MemoryBytes, 10),
		"--memory-swap", strconv.FormatUint(s.MemoryBytes, 10),
		"--ulimit", fmt.Sprintf("%s=%d", s.Ulimit.Name, s.Ulimit.Hard),
		"--sysctl", s.Sysctl,
		"--restart", WorkerRestart,
		"--log-opt", "max-size=" + s.LogMaxSize,
	}
	for _, t := range s.Tmpfs {
		args = append(args, "--tmpfs", t.Path+":"+t.Options)
	}
	keys := make([]string, 0, len(s.Labels))
	for k := range s.Labels {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		args = append(args, "--label", k+"="+s.Labels[k])
	}
	return append(args, "--name", s.Name, "--network", s.Network, "--", s.Image)
}

// formatCPUs renders nano-CPUs as the decimal `--cpus` takes, exactly: Docker
// parses it as a rational, so 1500000000 is "1.5" and reads back as such.
func formatCPUs(nano uint64) string {
	whole, frac := nano/1e9, nano%1e9
	if frac == 0 {
		return strconv.FormatUint(whole, 10)
	}
	return strings.TrimRight(fmt.Sprintf("%d.%09d", whole, frac), "0")
}

// Create creates, and does not start, the worker. It returns the new
// container's id.
func (w *WorkerRuntime) Create(ctx context.Context, s WorkerSpec) (string, error) {
	out, err := w.exec(ctx, createArgs(s)...)
	if err != nil {
		return "", errors.New(formatCmdErr("docker create", out, err))
	}
	id := string(lastLine(out))
	if !isContainerID(id) {
		return "", fmt.Errorf("docker create: the output does not end with a container id")
	}
	return id, nil
}

// isContainerID reports whether s is a full container id: 64 lowercase hex.
func isContainerID(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, r := range s {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return false
		}
	}
	return true
}

// Inspect reads the container id back from Docker.
func (w *WorkerRuntime) Inspect(ctx context.Context, id string) (ObservedWorker, error) {
	out, err := w.exec(ctx, containerInspectArgs(id)...)
	if err != nil {
		return ObservedWorker{}, errors.New(formatCmdErr("docker container inspect", out, err))
	}
	return parseObservedWorker(lastLine(out))
}

func parseObservedWorker(b []byte) (ObservedWorker, error) {
	var ci struct {
		ID    string `json:"Id"`
		Name  string `json:"Name"`
		State struct {
			Status string `json:"Status"`
		} `json:"State"`
		Config struct {
			Image     string            `json:"Image"`
			User      string            `json:"User"`
			Labels    map[string]string `json:"Labels"`
			OpenStdin bool              `json:"OpenStdin"`
		} `json:"Config"`
		HostConfig struct {
			Privileged     bool              `json:"Privileged"`
			ReadonlyRootfs bool              `json:"ReadonlyRootfs"`
			CapAdd         []string          `json:"CapAdd"`
			CapDrop        []string          `json:"CapDrop"`
			SecurityOpt    []string          `json:"SecurityOpt"`
			PidsLimit      *int64            `json:"PidsLimit"`
			NanoCpus       int64             `json:"NanoCpus"`
			Memory         int64             `json:"Memory"`
			MemorySwap     int64             `json:"MemorySwap"`
			Tmpfs          map[string]string `json:"Tmpfs"`
			Ulimits        []WorkerUlimit    `json:"Ulimits"`
			Sysctls        map[string]string `json:"Sysctls"`
			RestartPolicy  struct {
				Name string `json:"Name"`
			} `json:"RestartPolicy"`
			LogConfig struct {
				Config map[string]string `json:"Config"`
			} `json:"LogConfig"`
			NetworkMode  string                     `json:"NetworkMode"`
			Binds        []string                   `json:"Binds"`
			Mounts       []json.RawMessage          `json:"Mounts"`
			Devices      []json.RawMessage          `json:"Devices"`
			VolumesFrom  []string                   `json:"VolumesFrom"`
			PortBindings map[string]json.RawMessage `json:"PortBindings"`
			PidMode      string                     `json:"PidMode"`
			IpcMode      string                     `json:"IpcMode"`
			UTSMode      string                     `json:"UTSMode"`
			UsernsMode   string                     `json:"UsernsMode"`
			CgroupnsMode string                     `json:"CgroupnsMode"`
		} `json:"HostConfig"`
		Mounts []json.RawMessage `json:"Mounts"`
	}
	if err := json.Unmarshal(b, &ci); err != nil {
		return ObservedWorker{}, fmt.Errorf("parse docker container inspect: %w", err)
	}
	h := ci.HostConfig
	return ObservedWorker{
		ID: ci.ID, Name: strings.TrimPrefix(ci.Name, "/"), State: ci.State.Status,
		Image: ci.Config.Image, User: ci.Config.User, Labels: ci.Config.Labels, OpenStdin: ci.Config.OpenStdin,
		Privileged: h.Privileged, ReadonlyRootfs: h.ReadonlyRootfs, CapAdd: h.CapAdd, CapDrop: h.CapDrop,
		SecurityOpt: h.SecurityOpt, PidsLimit: h.PidsLimit, NanoCPUs: h.NanoCpus, Memory: h.Memory,
		MemorySwap: h.MemorySwap, Tmpfs: h.Tmpfs, Ulimits: h.Ulimits, Sysctls: h.Sysctls,
		RestartPolicy: h.RestartPolicy.Name, LogConfig: h.LogConfig.Config, NetworkMode: h.NetworkMode,
		Binds: h.Binds, HostMounts: h.Mounts, Mounts: ci.Mounts, Devices: h.Devices, VolumesFrom: h.VolumesFrom,
		PortBindings: h.PortBindings, PidMode: h.PidMode, IpcMode: h.IpcMode, UTSMode: h.UTSMode,
		UsernsMode: h.UsernsMode, CgroupnsMode: h.CgroupnsMode,
	}, nil
}

// Remove force-removes the container idOrName. A container that is already
// gone is success.
func (w *WorkerRuntime) Remove(ctx context.Context, idOrName string) error {
	out, err := w.exec(ctx, "rm", "-f", "--", idOrName)
	if err != nil {
		if strings.Contains(string(out), "No such container") {
			return nil
		}
		return errors.New(formatCmdErr("docker rm", out, err))
	}
	return nil
}

// lastLine is the last non-empty line of out: the JSON or id a command
// prints after any warning lines it writes first.
func lastLine(out []byte) []byte {
	lines := splitLines(out)
	if len(lines) == 0 {
		return nil
	}
	return []byte(lines[len(lines)-1])
}
