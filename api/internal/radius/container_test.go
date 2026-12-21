package radius

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
)

var twoLAN = []netip.Addr{netip.MustParseAddr("192.168.1.10"), netip.MustParseAddr("10.0.0.5")}

func runInput(radsec bool) RunInput {
	return RunInput{LANIPs: twoLAN, RadSec: radsec, GenDir: "/run/rasputin/radius/0123456789abcdef", Owner: Owner{UID: 1812, GID: 1812}, Image: "sha256:img"}
}

// pairs returns the value after every occurrence of flag.
func pairs(args []string, flag string) []string {
	var out []string
	for i, a := range args {
		if a == flag && i+1 < len(args) {
			out = append(out, args[i+1])
		}
	}
	return out
}

// TC-1042-03: the argument list.
func TestRunArgs(t *testing.T) {
	for _, radsec := range []bool{false, true} {
		t.Run("radsec="+strconv.FormatBool(radsec), func(t *testing.T) {
			args, err := RunArgs(runInput(radsec))
			if err != nil {
				t.Fatal(err)
			}
			ports := pairs(args, "-p")
			for _, ip := range twoLAN {
				for _, p := range []string{":1812:1812/udp", ":1813:1813/udp"} {
					if n := slices.Index(ports, ip.String()+p); n < 0 || strings.Count(strings.Join(ports, " "), ip.String()+p) != 1 {
						t.Errorf("%s%s not published exactly once: %v", ip, p, ports)
					}
				}
				if slices.Contains(ports, ip.String()+":2083:2083/tcp") != radsec {
					t.Errorf("2083/tcp on %s: want %v (%v)", ip, radsec, ports)
				}
			}
			wantPorts := 4
			if radsec {
				wantPorts = 6
			}
			if len(ports) != wantPorts {
				t.Errorf("%d -p, want %d", len(ports), wantPorts)
			}
			for _, p := range ports {
				if strings.HasPrefix(p, "0.0.0.0") || strings.HasPrefix(p, "::") || strings.HasPrefix(p, "[::]") || strings.HasPrefix(p, "*") || strings.Count(p, ":") != 2 {
					t.Errorf("-p %s is not bound to one address", p)
				}
			}
			if slices.Contains(args, "-v") || slices.Contains(args, "--volume") {
				t.Error("a -v mount")
			}
			if m := pairs(args, "--mount"); len(m) != 1 || !strings.HasPrefix(m[0], "type=bind,") || !strings.HasSuffix(m[0], ",readonly") {
				t.Errorf("--mount = %v", m)
			}
			if u := pairs(args, "--user"); len(u) != 1 || strings.HasPrefix(u[0], "0:") || u[0] == "0" {
				t.Errorf("--user = %v", u)
			}
			for _, want := range [][]string{
				{"--read-only"}, {"--cap-drop", "ALL"}, {"--security-opt", "no-new-privileges"},
				{"--memory", strconv.Itoa(radiusMemoryLimit)}, {"--pids-limit", strconv.Itoa(radiusPIDsLimit)},
				{"--restart", "unless-stopped"}, {"--network", "rasputin-radius", "--ip", "10.255.18.2"},
				{"--entrypoint", "/opt/sbin/radiusd"},
			} {
				if !containsSeq(args, want) {
					t.Errorf("args lack %v: %v", want, args)
				}
			}
			img := slices.Index(args, "sha256:img")
			if img < 0 || !slices.Equal(args[img+1:], []string{"-f", "-l", "stdout", "-d", "/etc/rasputin-radius"}) {
				t.Errorf("command after the image = %v", args[img+1:])
			}
			for _, a := range args {
				if a == "-X" || a == "-x" || a == "--label" || strings.Contains(a, "device-shared-secret") {
					t.Errorf("argument %q", a)
				}
			}
		})
	}
}

func containsSeq(args, seq []string) bool {
	for i := 0; i+len(seq) <= len(args); i++ {
		if slices.Equal(args[i:i+len(seq)], seq) {
			return true
		}
	}
	return false
}

// TC-1042-04 (RunArgs half): no address, a loopback and 0.0.0.0 are refused.
func TestRunArgs_Refusals(t *testing.T) {
	for name, ips := range map[string][]netip.Addr{
		"empty":       nil,
		"loopback":    {netip.MustParseAddr("127.0.0.1")},
		"unspecified": {netip.MustParseAddr("0.0.0.0")},
		"ipv6":        {netip.MustParseAddr("fe80::1")},
	} {
		in := runInput(false)
		in.LANIPs = ips
		if _, err := RunArgs(in); !errors.Is(err, errNoLANIPv4) {
			t.Errorf("%s: err = %v, want errNoLANIPv4", name, err)
		}
	}
	in := runInput(false)
	in.Owner = Owner{}
	if _, err := RunArgs(in); err == nil {
		t.Error("root owner accepted")
	}
}

// TC-1042-05: the hash moves with every fact, the templates and each
// argument, and not with the generation path.
func TestSpecHash(t *testing.T) {
	base := Facts{Enabled: true, LANIPs: twoLAN, CAFingerprint: "ca", LeafFingerprint: "leaf", ImageID: "sha256:img",
		DeviceGeneration: 1, Devices: oneDevice}
	args, err := RunArgs(runInput(false))
	if err != nil {
		t.Fatal(err)
	}
	h0 := specHash("sha256:img", base, "tmpl", args)
	if h0 != specHash("sha256:img", base, "tmpl", args) || len(h0) != 64 {
		t.Fatal("not stable")
	}
	mut := func(f func(*Facts)) Facts { c := base; f(&c); return c }
	for name, f := range map[string]Facts{
		"Enabled":          mut(func(f *Facts) { f.Enabled = false }),
		"PasswordWiFi":     mut(func(f *Facts) { f.PasswordWiFi = true }),
		"LANIPs":           mut(func(f *Facts) { f.LANIPs = twoLAN[:1] }),
		"CAFingerprint":    mut(func(f *Facts) { f.CAFingerprint = "ca2" }),
		"LeafFingerprint":  mut(func(f *Facts) { f.LeafFingerprint = "leaf2" }),
		"ImageID":          mut(func(f *Facts) { f.ImageID = "sha256:other" }),
		"DeviceGeneration": mut(func(f *Facts) { f.DeviceGeneration = 2 }),
		"Devices": mut(func(f *Facts) {
			f.Devices = append([]Client{{Addr: netip.MustParseAddr("192.168.1.21")}}, oneDevice...)
		}),
		"RadSec": mut(func(f *Facts) { f.RadSec = true }),
	} {
		if specHash("sha256:img", f, "tmpl", args) == h0 {
			t.Errorf("changing %s kept the hash", name)
		}
	}
	if specHash("sha256:img", base, "tmpl2", args) == h0 {
		t.Error("a template change kept the hash")
	}
	if specHash("sha256:other", base, "tmpl", args) == h0 {
		t.Error("an image change kept the hash")
	}
	replace := func(old, new string) []string {
		out := slices.Clone(args)
		i := slices.Index(out, old)
		if i < 0 {
			t.Fatalf("no %q", old)
		}
		out[i] = new
		return out
	}
	for name, a := range map[string][]string{
		"memory":    replace(strconv.Itoa(radiusMemoryLimit), "1"),
		"pids":      replace(strconv.Itoa(radiusPIDsLimit), "1"),
		"user":      replace("1812:1812", "1813:1813"),
		"hardening": replace("--read-only", "--init"),
		"bridge IP": replace(containerIP, "10.255.18.3"),
	} {
		if specHash("sha256:img", base, "tmpl", a) == h0 {
			t.Errorf("changing the %s argument kept the hash", name)
		}
	}
	other := runInput(false)
	other.GenDir = "/run/rasputin/radius/fedcba9876543210"
	args2, _ := RunArgs(other)
	if specHash("sha256:img", base, "tmpl", args2) != h0 {
		t.Error("the generation path moved the hash")
	}
	// The Wi-Fi names are not a fact, and the status secret is drawn into
	// the generation, never into Facts or the arguments: neither is an
	// input to the hash, so neither can move it. The label is added after
	// hashing (TestWithLabel).
	if SpecHash("sha256:img", base, args) != SpecHash("sha256:img", base, args) {
		t.Error("SpecHash not stable")
	}
}

// TC-1042-18: the label is added after hashing, once, before the image.
func TestWithLabel(t *testing.T) {
	a, err := RunArgs(runInput(true))
	if err != nil {
		t.Fatal(err)
	}
	h := SpecHash("sha256:img", Facts{}, a)
	l := WithLabel(a, h)
	if got := pairs(l, "--label"); !slices.Equal(got, []string{GenerationLabel + "=" + h}) {
		t.Errorf("labels = %v", got)
	}
	if slices.Index(l, "--label") > slices.Index(l, "sha256:img") {
		t.Error("the label is after the image")
	}
	i := slices.Index(l, "--label")
	stripped := append(slices.Clone(l[:i]), l[i+2:]...)
	if !slices.Equal(stripped, a) {
		t.Errorf("other arguments changed:\n%v\n%v", stripped, a)
	}
	if SpecHash("sha256:img", Facts{}, stripped) != h {
		t.Error("hash differs with the label removed")
	}
}

// fakeStream is a StreamFunc over fixed text that records close and wait.
type fakeStream struct {
	mu            sync.Mutex
	text          string
	block         bool
	closed, waits int
}

type streamBody struct {
	io.Reader
	f    *fakeStream
	done chan struct{}
}

func (b *streamBody) Read(p []byte) (int, error) {
	n, err := b.Reader.Read(p)
	if err == io.EOF && b.f.block {
		<-b.done
		return 0, io.EOF
	}
	return n, err
}

func (b *streamBody) Close() error {
	b.f.mu.Lock()
	defer b.f.mu.Unlock()
	if b.f.closed == 0 {
		close(b.done)
	}
	b.f.closed++
	return nil
}

func (f *fakeStream) stream(ctx context.Context, name string, args ...string) (io.ReadCloser, func() error, error) {
	if !slices.Equal(args, []string{"logs", "--follow", ContainerName}) {
		return nil, nil, errors.New("unexpected args")
	}
	return &streamBody{Reader: bytes.NewBufferString(f.text), f: f, done: make(chan struct{})},
		func() error { f.mu.Lock(); f.waits++; f.mu.Unlock(); return nil }, nil
}

// TC-1042-41: the ready line, a stream that ends without it, and a ctx that
// ends first; the stream is closed and waited for every time. No sleep or
// poll: the ctx case is a context already cancelled.
func TestAwaitLine(t *testing.T) {
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	for _, tc := range []struct {
		name    string
		f       *fakeStream
		ctx     context.Context
		wantErr string
	}{
		{"ready", &fakeStream{text: "Listening on auth\nReady to process requests\n", block: true}, context.Background(), ""},
		{"ended", &fakeStream{text: "Errors reading config\n"}, context.Background(), ContainerName},
		{"ctx", &fakeStream{block: true}, cancelled, "context canceled"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := Docker{Bin: "docker", Stream: tc.f.stream}
			err := d.AwaitReady(tc.ctx)
			if tc.wantErr == "" && err != nil || tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Errorf("err = %v, want %q", err, tc.wantErr)
			}
			if tc.f.closed < 1 || tc.f.waits != 1 {
				t.Errorf("closed %d, waits %d; want closed and waited", tc.f.closed, tc.f.waits)
			}
		})
	}
}

// Docker's CLI calls: inspect, network, rm and run on a fake runner.
func TestDocker_CLI(t *testing.T) {
	var calls []string
	answers := map[string]struct {
		out string
		err error
	}{}
	d := Docker{Bin: "docker", Run: func(_ context.Context, _ string, args ...string) ([]byte, error) {
		c := strings.Join(args, " ")
		calls = append(calls, c)
		for k, v := range answers {
			if strings.HasPrefix(c, k) {
				return []byte(v.out), v.err
			}
		}
		return nil, nil
	}}
	answers["inspect"] = struct {
		out string
		err error
	}{"Error: No such container: rasputin-radius", errors.New("exit 1")}
	if st, err := d.Inspect(ctx); err != nil || st.Exists {
		t.Errorf("missing: %+v %v", st, err)
	}
	answers["inspect"] = struct {
		out string
		err error
	}{"true abc\n", nil}
	if st, err := d.Inspect(ctx); err != nil || !st.Running || st.Label != "abc" {
		t.Errorf("running: %+v %v", st, err)
	}
	answers["inspect"] = struct {
		out string
		err error
	}{"", errors.New("daemon down")}
	if _, err := d.Inspect(ctx); err == nil {
		t.Error("daemon error swallowed")
	}
	answers["network inspect"] = struct {
		out string
		err error
	}{"Error: network rasputin-radius not found", errors.New("exit 1")}
	calls = nil
	if err := d.EnsureNetwork(ctx); err != nil || !slices.Contains(calls, "network create --driver bridge --subnet 10.255.18.0/29 rasputin-radius") {
		t.Errorf("create: %v %v", err, calls)
	}
	answers["network inspect"] = struct {
		out string
		err error
	}{"172.18.0.0/16 ", nil}
	if err := d.EnsureNetwork(ctx); err == nil {
		t.Error("a mismatched subnet accepted")
	}
	answers["network inspect"] = struct {
		out string
		err error
	}{"10.255.18.0/29 ", nil}
	if err := d.EnsureNetwork(ctx); err != nil {
		t.Error(err)
	}
	answers["rm"] = struct {
		out string
		err error
	}{"Error: No such container", errors.New("exit 1")}
	if err := d.Remove(ctx); err != nil {
		t.Errorf("rm of nothing = %v", err)
	}
	answers["rm"] = struct {
		out string
		err error
	}{"", fmt.Errorf("docker rm -f: %w", exec.ErrNotFound)}
	if err := d.Remove(ctx); err != nil {
		t.Errorf("rm with no docker CLI = %v", err)
	}
	calls = nil
	if err := d.Start(ctx, []string{"--name", "x"}); err != nil || calls[0] != "run -d --name x" {
		t.Errorf("run: %v %v", err, calls)
	}
}
