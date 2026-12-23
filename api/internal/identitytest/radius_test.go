package identitytest

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/functest"
	"github.com/geekdojo/rasputin-control-plane/api/internal/mesh"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
)

// These tests need no docker, FreeRADIUS or eapol_test: the runner is a
// fake that answers as the real tools were read to answer
// (radclient.c, eapol_test.c, radius_client.c, listen.c). What the real
// tools print is proven by TestRadius_Rig and TestRadius_CIR in CI.

const (
	fakeServerIP = "172.18.0.2"
	fakeSibling  = "172.18.0.3"
	fakeGateway  = "172.18.0.1"
)

func unknownClient(addr string) string {
	return "Error: Ignoring request to auth address * port 1812 bound to server default from unknown client " + addr + " port 40000 proto udp\n"
}

// radiusFake answers every call the rig makes. Its fields shape the
// answers; calls records each call in order, with the time left on its ctx.
type radiusFake struct {
	mu        sync.Mutex
	calls     []string
	deadlines []time.Duration
	network   string // the name `network create` was given

	eapolPath      string
	infoErr        error
	imageErr       error
	runDetachedErr error
	notRunning     bool
	readyAfter     int // `docker logs` calls before the ready line appears
	logsCalls      int
	logs           string // the server's log after the ready line
	siblingOut     string
	siblingErr     error
	execOut        string
	execErr        error
	eapolOut       string
	eapolErr       error
	leftContainers string
	leftNetworks   string
}

func noReplyOut() string {
	return "Sent Access-Request Id 1 from 0.0.0.0:40000 to 172.18.0.2:1812 length 50\n(0) No reply from server for ID 1 socket 3\n"
}

func timedOutOut() string {
	return "EAPOL test timed out\nEAPOL: deinit\nMPPE keys OK: 0  mismatch: 0\nFAILURE\n"
}

func newRadiusFake(eapolPath string) *radiusFake {
	return &radiusFake{
		eapolPath:  eapolPath,
		logs:       unknownClient(fakeSibling) + unknownClient(fakeGateway),
		siblingOut: noReplyOut(), siblingErr: errors.New("exit status 1"),
		execOut:  "Sent Access-Request Id 7\nReceived Access-Reject Id 7 from 127.0.0.1:1812 to 127.0.0.1:41000 length 20\n",
		eapolOut: timedOutOut(), eapolErr: errors.New("exit status 254"),
	}
}

func (f *radiusFake) run(ctx context.Context, name string, args ...string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, filepath.Base(name)+" "+strings.Join(args, " "))
	left := time.Duration(-1)
	if d, ok := ctx.Deadline(); ok {
		left = time.Until(d)
	}
	f.deadlines = append(f.deadlines, left)
	if name == f.eapolPath {
		if len(args) == 1 && args[0] == "-v" {
			return []byte("eapol_test v2.12.2\n"), nil
		}
		return []byte(f.eapolOut), f.eapolErr
	}
	switch args[0] {
	case "info":
		return []byte("29.0.0"), f.infoErr
	case "image":
		return []byte("Error: No such image"), f.imageErr
	case "network":
		switch args[1] {
		case "create":
			f.network = args[len(args)-1]
			return []byte("net123\n"), nil
		case "inspect":
			return []byte(`[{"Subnet":"172.18.0.0/16","Gateway":"` + fakeGateway + `"}]` + "\n"), nil
		case "ls":
			return []byte(f.leftNetworks), nil
		case "rm":
			return []byte(args[2]), nil
		}
	case "run":
		if args[1] == "-d" {
			if f.runDetachedErr != nil {
				return nil, f.runDetachedErr
			}
			return []byte("frcontainer1\n"), nil
		}
		return []byte(f.siblingOut), f.siblingErr
	case "logs":
		f.logsCalls++
		if f.notRunning || f.logsCalls <= f.readyAfter {
			return []byte("Starting - reading configuration files ...\n"), nil
		}
		return []byte("Starting\n" + radiusReadyLine + "\n" + f.logs), nil
	case "inspect":
		if strings.Contains(strings.Join(args, " "), "{{.State.Running}}") {
			if f.notRunning {
				return []byte("false\n"), nil
			}
			return []byte("true\n"), nil
		}
		return []byte(`{"` + f.network + `":{"IPAddress":"` + fakeServerIP + `"}}` + "\n"), nil
	case "port":
		if args[2] == "1812/udp" {
			return []byte("127.0.0.1:41812\n"), nil
		}
		return []byte("127.0.0.1:42083\n"), nil
	case "exec":
		return []byte(f.execOut), f.execErr
	case "ps":
		return []byte(f.leftContainers), nil
	case "rm":
		return []byte(args[len(args)-1]), nil
	}
	return nil, fmt.Errorf("radius fake: no answer for %s %v", name, args)
}

func (f *radiusFake) log() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

func (f *radiusFake) callsMatching(prefix string) []string {
	var out []string
	for _, c := range f.log() {
		if strings.HasPrefix(c, prefix) {
			out = append(out, c)
		}
	}
	return out
}

// radiusInstalled lays out a docker CLI and an eapol_test, and a Config
// whose runner is a radiusFake.
func radiusInstalled(t *testing.T) (Config, *radiusFake) {
	t.Helper()
	home := t.TempDir()
	writeExec(t, filepath.Join(home, "bin", "docker"), "exit 0\n")
	eapol := filepath.Join(home, "eapol_test", "eapol_test")
	writeExec(t, eapol, "exit 0\n")
	f := newRadiusFake(eapol)
	return Config{
		DockerBin:     filepath.Join(home, "bin", "docker"),
		EapolTestPath: eapol,
		TempParent:    t.TempDir(),
		Logger:        slog.New(slog.DiscardHandler),
		Now:           time.Now,
		Rand:          rand.Reader,
		Run:           f.run,
	}, f
}

// startedRig is a rig started on the fake.
func startedRig(t *testing.T, cfg Config) *RadiusRig {
	t.Helper()
	r, err := startRadiusRig(t.Context(), cfg)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	return r
}

func noRunOrNetwork(t *testing.T, f *radiusFake) {
	t.Helper()
	for _, c := range f.log() {
		if strings.HasPrefix(c, "docker run") || strings.HasPrefix(c, "docker network") {
			t.Errorf("a failed preflight still issued %q", c)
		}
	}
}

// TC-1041-01: a missing image fails under required, or skips when the
// switch is unset, naming the image reference and install-radius.sh, and
// nothing starts.
func TestRadius_MissingImage(t *testing.T) {
	for _, required := range []bool{true, false} {
		t.Run(fmt.Sprintf("required=%v", required), func(t *testing.T) {
			if required {
				t.Setenv(SwitchEnv, functest.Required)
			} else {
				t.Setenv(SwitchEnv, "")
			}
			cfg, f := radiusInstalled(t)
			f.imageErr = errors.New("exit status 1")
			p := NewPackage(func() (Config, error) { return cfg, nil })
			tb := &recTB{ctx: t.Context()}
			if rig := p.Radius(tb); rig != nil {
				t.Fatal("Radius returned a rig with no image")
			}
			got := tb.fatals
			if !required {
				got = tb.skips
				if len(tb.fatals) != 0 {
					t.Errorf("fatals with the switch unset: %q", tb.fatals)
				}
			}
			if len(got) != 1 || !strings.Contains(got[0], FreeRADIUSImage) || !strings.Contains(got[0], "scripts/install-radius.sh") {
				t.Errorf("reports = %q, want one naming %s and scripts/install-radius.sh", got, FreeRADIUSImage)
			}
			noRunOrNetwork(t, f)
		})
	}
}

// TC-1041-02: a missing or non-executable eapol_test, a missing docker CLI
// and a docker info that fails each fail under required, or skip, naming
// what is missing, and nothing starts.
func TestRadius_MissingTool(t *testing.T) {
	for _, tc := range []struct {
		name    string
		breakIt func(t *testing.T, cfg *Config, f *radiusFake)
		want    []string
	}{
		{"eapol_test absent", func(t *testing.T, cfg *Config, _ *radiusFake) {
			if err := os.Remove(cfg.EapolTestPath); err != nil {
				t.Fatal(err)
			}
		}, []string{"eapol_test", "scripts/install-radius.sh"}},
		{"eapol_test not executable", func(t *testing.T, cfg *Config, _ *radiusFake) {
			if err := os.Chmod(cfg.EapolTestPath, 0o600); err != nil {
				t.Fatal(err)
			}
		}, []string{"eapol_test", "scripts/install-radius.sh"}},
		{"no docker CLI", func(_ *testing.T, cfg *Config, _ *radiusFake) {
			cfg.DockerBin = filepath.Join(cfg.TempParent, "no-such-docker")
		}, []string{"docker CLI", "the RADIUS server needs docker"}},
		{"docker info fails", func(_ *testing.T, _ *Config, f *radiusFake) {
			f.infoErr = errors.New("Cannot connect to the Docker daemon")
		}, []string{"info found no daemon", "the RADIUS server needs docker"}},
	} {
		for _, required := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/required=%v", tc.name, required), func(t *testing.T) {
				if required {
					t.Setenv(SwitchEnv, functest.Required)
				} else {
					t.Setenv(SwitchEnv, "")
				}
				cfg, f := radiusInstalled(t)
				tc.breakIt(t, &cfg, f)
				p := NewPackage(func() (Config, error) { return cfg, nil })
				tb := &recTB{ctx: t.Context()}
				if rig := p.Radius(tb); rig != nil {
					t.Fatal("Radius returned a rig")
				}
				got := tb.fatals
				if !required {
					got = tb.skips
				}
				if len(got) != 1 {
					t.Fatalf("reports = fatals %q skips %q, want one of the expected kind", tb.fatals, tb.skips)
				}
				for _, w := range tc.want {
					if !strings.Contains(got[0], w) {
						t.Errorf("report %q does not name %q", got[0], w)
					}
				}
				if strings.Contains(tc.name, "eapol") && !strings.Contains(got[0], cfg.EapolTestPath) {
					t.Errorf("report %q does not name the path %s", got[0], cfg.EapolTestPath)
				}
				noRunOrNetwork(t, f)
			})
		}
	}
}

// TC-1041-03: a present but broken rig fails both calls with the same
// cause, is started once, and keeps the ids it got for teardown.
func TestRadius_BrokenStartFailsEveryCaller(t *testing.T) {
	t.Setenv(SwitchEnv, functest.Required)
	for _, tc := range []struct {
		name          string
		breakIt       func(f *radiusFake)
		cause         string
		wantContainer string
	}{
		{"docker run fails", func(f *radiusFake) { f.runDetachedErr = errors.New("port is already allocated") }, "port is already allocated", ""},
		{"container stops before ready", func(f *radiusFake) { f.notRunning = true }, "is not running", "frcontainer1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, f := radiusInstalled(t)
			tc.breakIt(f)
			p := NewPackage(func() (Config, error) { return cfg, nil })
			tb := &recTB{ctx: t.Context()}
			p.Radius(tb)
			p.Radius(tb)
			if len(tb.fatals) != 2 || tb.fatals[0] != tb.fatals[1] {
				t.Fatalf("fatals = %q, want two identical", tb.fatals)
			}
			if !strings.Contains(tb.fatals[0], "the RADIUS server did not start") || !strings.Contains(tb.fatals[0], tc.cause) {
				t.Errorf("fatal = %q, want the start failure and %q", tb.fatals[0], tc.cause)
			}
			if p.radiusStarts != 1 || len(f.callsMatching("docker run -d")) != 1 {
				t.Errorf("starts = %d, docker run -d calls = %d; want 1 and 1", p.radiusStarts, len(f.callsMatching("docker run -d")))
			}
			if p.radius == nil || p.radius.networkID != "net123" || p.radius.containerID != tc.wantContainer {
				t.Fatalf("rig = %+v, want network net123 and container %q recorded", p.radius, tc.wantContainer)
			}
			// Run tears down what the failed start made.
			var stderr bytes.Buffer
			p.stderr = &stderr
			if code := p.Run(fakeM{code: 0}); code != 0 {
				t.Errorf("Run = %d after a clean teardown, stderr %q", code, stderr.String())
			}
			if len(f.callsMatching("docker network rm net123")) != 1 {
				t.Errorf("teardown did not remove the network: %q", f.log())
			}
		})
	}
}

// TC-1041-04: the start's arguments, the readiness wait on the log line,
// a not-running container ending the wait at once, and the INFO record.
func TestRadius_Start(t *testing.T) {
	cfg, f := radiusInstalled(t)
	log, rec := logkittest.New()
	cfg.Logger = log
	f.readyAfter = 2
	r := startedRig(t, cfg)

	create := f.callsMatching("docker network create")
	if len(create) != 1 || !strings.Contains(create[0], "--label "+r.label) || !strings.HasSuffix(create[0], " "+r.name) {
		t.Errorf("network create = %q, want one with --label %s and the name %s", create, r.label, r.name)
	}
	run := f.callsMatching("docker run -d")
	want := "docker run -d --name " + r.name + " --label " + r.label + " --network " + r.name +
		" -p 127.0.0.1::1812/udp -p 127.0.0.1::2083/tcp " + FreeRADIUSImage + " radiusd -f -l stdout"
	if len(run) != 1 || run[0] != want {
		t.Errorf("docker run = %q\nwant %q", run, want)
	}
	if !strings.HasPrefix(r.label, radiusLabelKey+"=") {
		t.Errorf("label = %q", r.label)
	}
	if f.logsCalls != 3 {
		t.Errorf("docker logs calls = %d, want 3: the wait ends on the third, the first with the ready line", f.logsCalls)
	}
	if r.udpPort != 41812 || r.tlsPort != 42083 || r.serverIP.String() != fakeServerIP || r.gateway.String() != fakeGateway || r.subnet.String() != "172.18.0.0/16" {
		t.Errorf("rig = udp %d tls %d server %s gateway %s subnet %s", r.udpPort, r.tlsPort, r.serverIP, r.gateway, r.subnet)
	}
	infos := rec.Matching(slog.LevelInfo, "RADIUS server started")
	if len(infos) != 1 {
		t.Fatalf("INFO records = %d, want 1", len(infos))
	}
	attrs := map[string]string{}
	infos[0].Attrs(func(a slog.Attr) bool { attrs[a.Key] = a.Value.String(); return true })
	if attrs["container"] != "frcontainer1" || attrs["image"] != FreeRADIUSImage || attrs["addr"] != "127.0.0.1:41812" {
		t.Errorf("INFO attrs = %v", attrs)
	}

	// A container that is not running ends the wait at once, before ctx.
	cfg2, f2 := radiusInstalled(t)
	f2.notRunning = true
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	began := time.Now()
	_, err := startRadiusRig(ctx, cfg2)
	if err == nil || !strings.Contains(err.Error(), "frcontainer1 is not running") || ctx.Err() != nil {
		t.Errorf("start with a stopped container = %v (ctx %v), want the not-running error before ctx ends", err, ctx.Err())
	}
	if time.Since(began) > 10*time.Second {
		t.Errorf("the not-running wait took %s", time.Since(began))
	}
}

// TC-1041-05: Close removes every labelled container (the sibling ones
// too) and the network, and its proof names a straggler; Run writes that
// to stderr and returns 1, with no Env.
func TestRadius_CloseProvesTeardown(t *testing.T) {
	cfg, f := radiusInstalled(t)
	r := startedRig(t, cfg)
	f.leftContainers = "frcontainer1\nsibling9\n"
	if err := r.Close(t.Context()); err == nil ||
		!strings.Contains(err.Error(), "teardown left RADIUS container frcontainer1 behind") ||
		!strings.Contains(err.Error(), "teardown left RADIUS container sibling9 behind") {
		t.Errorf("Close with stragglers = %v, want both named", err)
	}
	for _, want := range []string{"docker rm -f -v frcontainer1", "docker rm -f -v sibling9", "docker network rm net123",
		"docker ps -aq --no-trunc --filter label=" + r.label, "docker network ls -q --no-trunc --filter label=" + r.label} {
		if len(f.callsMatching(want)) == 0 {
			t.Errorf("no %q in %q", want, f.log())
		}
	}
	if _, err := os.Stat(r.root); !os.IsNotExist(err) {
		t.Errorf("root %s still there: %v", r.root, err)
	}
	// The recorded id and the labelled listing's are the same id, so it is
	// removed once: a second docker network rm fails "not found".
	if got := len(f.callsMatching("docker rm -f -v frcontainer1")); got != 1 {
		t.Errorf("frcontainer1 removed %d times, want once", got)
	}
	cfg, f = radiusInstalled(t)
	r = startedRig(t, cfg)
	f.leftNetworks = "net123\n"
	_ = r.Close(t.Context())
	if got := len(f.callsMatching("docker network rm net123")); got != 1 {
		t.Errorf("net123 removed %d times, want once", got)
	}

	cfg, f = radiusInstalled(t)
	r = startedRig(t, cfg)
	f.leftNetworks = "net123\n"
	var stderr bytes.Buffer
	p := &Package{stderr: &stderr, radius: r}
	if code := p.Run(fakeM{code: 0}); code != 1 {
		t.Errorf("Run with a left network = %d, want 1", code)
	}
	if !strings.Contains(stderr.String(), "teardown proof failed") || !strings.Contains(stderr.String(), "teardown left RADIUS network net123 behind") {
		t.Errorf("stderr = %q", stderr.String())
	}

	cfg, _ = radiusInstalled(t)
	r = startedRig(t, cfg)
	stderr.Reset()
	p = &Package{stderr: &stderr, radius: r}
	if code := p.Run(fakeM{code: 4}); code != 4 || stderr.Len() != 0 {
		t.Errorf("Run with a clean teardown = %d, stderr %q; want 4 and nothing", code, stderr.String())
	}
	if err := r.Close(t.Context()); err != nil {
		t.Errorf("a second Close = %v, want the first's nil", err)
	}
}

// TC-1041-06: radclient's classifier is strict, and both senders pass
// -x -t 5 -r 1 under a 15 s bound.
func TestRadius_ClassifyRadclient(t *testing.T) {
	exit1 := errors.New("exit status 1")
	for _, tc := range []struct {
		name    string
		out     string
		err     error
		reply   RadiusReply
		noReply bool
	}{
		{"accept", "Sent Access-Request Id 1\nReceived Access-Accept Id 1 from 127.0.0.1:1812 to 127.0.0.1:4000 length 20\n", nil, AccessAccept, false},
		{"reject", "Received Access-Reject Id 1 from 127.0.0.1:1812 to 127.0.0.1:4000 length 20\n", exit1, AccessReject, false},
		{"no reply", noReplyOut(), exit1, 0, true},
		{"no reply line with exit 0", noReplyOut(), nil, 0, false},
		{"non-zero exit, no line", "Sent Access-Request Id 1\n", exit1, 0, false},
		{"decode error", "Received bad packet: Malformed RADIUS packet\n", exit1, 0, false},
		{"usage", "Usage: radclient [options] server[:port] <command> [<secret>]\n", exit1, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reply, err := classifyRadclient([]byte(tc.out), tc.err)
			if reply != tc.reply {
				t.Errorf("reply = %v, want %v", reply, tc.reply)
			}
			if got := errors.Is(err, ErrNoReply); got != tc.noReply {
				t.Errorf("errors.Is(%v, ErrNoReply) = %v, want %v", err, got, tc.noReply)
			}
			if tc.reply == 0 && (err == nil || !strings.Contains(err.Error(), strings.TrimSpace(tc.out))) {
				t.Errorf("err = %v, want one carrying the output", err)
			}
		})
	}

	cfg, f := radiusInstalled(t)
	r := startedRig(t, cfg)
	req := RadiusRequest{Code: "auth", Secret: "s3", Attrs: []string{`User-Name = "u"`}}
	if _, err := r.Radclient(t.Context(), req); !errors.Is(err, ErrNoReply) {
		t.Errorf("Radclient = %v", err)
	}
	if _, err := r.RadclientLoopback(t.Context(), req); err != nil {
		t.Errorf("RadclientLoopback = %v", err)
	}
	calls := f.log()
	n := len(calls)
	sibling, loopback := calls[n-2], calls[n-1]
	flags := radclientPath + " -x -t 5 -r 1 "
	if !strings.HasPrefix(sibling, "docker run --rm --label "+r.label+" --network "+r.name+" "+FreeRADIUSImage+" sh -c ") ||
		!strings.Contains(sibling, flags) || !strings.Contains(sibling, " sh "+fakeServerIP+":1812 auth s3 User-Name = \"u\"") {
		t.Errorf("sibling call = %q", sibling)
	}
	if !strings.HasPrefix(loopback, "docker exec frcontainer1 sh -c ") || !strings.Contains(loopback, flags) ||
		!strings.Contains(loopback, " sh 127.0.0.1:1812 auth s3 ") {
		t.Errorf("loopback call = %q", loopback)
	}
	for _, left := range f.deadlines[n-2:] {
		if left <= radiusToolTimeout*time.Second || left > radiusCallBound {
			t.Errorf("a radclient call's bound = %s, want above -t %ds and at most %s", left, radiusToolTimeout, radiusCallBound)
		}
	}
	if _, err := r.Radclient(t.Context(), RadiusRequest{Code: "disconnect", Port: 3799, Secret: "s"}); !errors.Is(err, ErrNoReply) {
		t.Error(err)
	}
	if last := f.log()[len(f.log())-1]; !strings.Contains(last, fakeServerIP+":3799 disconnect s") {
		t.Errorf("disconnect call = %q", last)
	}
}

// radclientStubs lays out a date that repeats one second five times before
// it reports the next, and a radclient that records what it was given, and
// whether the second had changed when its first attribute arrived.
func radclientStubs(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	writeExec(t, filepath.Join(dir, "date"), `[ "$*" = +%s ] || exit 2
cd "$STUB_DIR" || exit 2
echo call >>date-calls
if [ "$(wc -l <date-calls)" -le 5 ]; then echo 1700000000; else : >ticked; echo 1700000001; fi
`)
	writeExec(t, filepath.Join(dir, "radclient"), `cd "$STUB_DIR" || exit 2
printf '%s\n' "$@" >args
IFS= read -r first
if [ -e ticked ]; then echo after >fed; else echo before >fed; fi
{ printf '%s\n' "$first"; cat; } >stdin
exit "$STUB_EXIT"
`)
	return dir
}

// TC-1036-29: the script holds the request until the clock has ticked, then
// feeds every attribute unaltered, and exits with radclient's status.
func TestRadius_RadclientScriptWaitsForTheTick(t *testing.T) {
	attrs := []string{
		`User-Name = "a 'quoted' $HOME ` + "`id`" + ` \\ %s user"`,
		`Message-Authenticator = 0x00`,
		`NAS-Identifier = "two  spaces "`,
	}
	req := RadiusRequest{Code: "auth", Secret: "s3 $x", Attrs: attrs}
	for _, tc := range []struct {
		name  string
		extra []string
		exit  int
	}{
		{"default flags, exit 0", nil, 0},
		{"default flags, exit 1", nil, 1},
		{"-x -x, exit 0", []string{"-x", "-x"}, 0},
		{"-x -x, exit 1", []string{"-x", "-x"}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := radclientStubs(t)
			argv := radclientArgsWith("192.0.2.1", req, tc.extra)
			if !strings.Contains(argv[2], radclientPath) {
				t.Fatalf("the script does not run %s: %s", radclientPath, argv[2])
			}
			argv[2] = strings.Replace(argv[2], radclientPath, `"$STUB_DIR/radclient"`, 1)

			ctx, cancel := context.WithTimeout(t.Context(), radiusCallBound)
			defer cancel()
			cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
			cmd.WaitDelay = time.Second // a killed sh can leave a child holding the output
			cmd.Env = append(os.Environ(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"),
				"STUB_DIR="+dir, fmt.Sprintf("STUB_EXIT=%d", tc.exit))
			out, err := cmd.CombinedOutput()
			if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != tc.exit {
				t.Errorf("the script ended with %v, want radclient's exit %d; output %q", err, tc.exit, out)
			}

			read := func(name string) string {
				b, err := os.ReadFile(filepath.Join(dir, name))
				if err != nil {
					t.Fatalf("the stubs' record: %v; output %q", err, out)
				}
				return string(b)
			}
			if got := read("fed"); got != "after\n" {
				t.Errorf("radclient got its first attribute %s the second changed, want after", strings.TrimSpace(got))
			}
			if got, want := read("stdin"), strings.Join(attrs, "\n")+"\n"; got != want {
				t.Errorf("radclient read %q, want %q", got, want)
			}
			wantArgs := slices.Concat(radclientFlags, tc.extra, []string{"192.0.2.1:1812", req.Code, req.Secret})
			if got, want := read("args"), strings.Join(wantArgs, "\n")+"\n"; got != want {
				t.Errorf("radclient's arguments = %q, want %q", got, want)
			}
		})
	}
}

// TC-1036-30: the default call and the call with extra flags run one script,
// and neither the call's bound nor the classifier is loosened.
func TestRadius_OneRadclientScript(t *testing.T) {
	req := RadiusRequest{Code: "status", Port: 18121, Secret: "s3", Attrs: []string{`User-Name = "u"`, "NAS-Port = 1"}}
	plain := radclientArgs("192.0.2.1", req)
	extra := radclientArgsWith("192.0.2.1", req, []string{"-x", "-x"})

	const flags = " -x -t 5 -r 1 "
	if got := strings.Replace(plain[2], flags, flags+"-x -x ", 1); got == plain[2] || got != extra[2] {
		t.Errorf("the scripts differ by more than the extra flags:\n%s\n%s", plain[2], extra[2])
	}
	for _, argv := range [][]string{plain, extra} {
		if !strings.Contains(argv[2], `while [ "$(date +%s)" = "$s" ]`) {
			t.Errorf("the script does not wait for the clock to tick: %s", argv[2])
		}
		want := []string{"sh", "-c", argv[2], "sh", "192.0.2.1:18121", "status", "s3", `User-Name = "u"`, "NAS-Port = 1"}
		if !slices.Equal(argv, want) {
			t.Errorf("arguments = %q, want %q", argv, want)
		}
	}

	// What the radclient bug prints: the request, no verdict, exit 0.
	cfg, f := radiusInstalled(t)
	r := startedRig(t, cfg)
	f.siblingOut, f.siblingErr = "Sent Status-Server Id 1 from 0.0.0.0:40000 to 172.18.0.2:1812 length 38\n", nil
	reply, err := r.Radclient(t.Context(), req)
	if reply != 0 || err == nil || errors.Is(err, ErrNoReply) || !strings.Contains(err.Error(), "gave no answer it names") {
		t.Errorf("a silent exit 0 = %v, %v, want an unclassified error", reply, err)
	}
	if left := f.deadlines[len(f.deadlines)-1]; left <= 5*time.Second || left > 15*time.Second {
		t.Errorf("the call's bound = %s, want above 5s and at most 15s", left)
	}
}

// TC-1041-07: eapol_test's classifier is strict and ordered, and EapolTest
// passes -t 5 below the bound.
func TestRadius_ClassifyEapol(t *testing.T) {
	fail := errors.New("exit status 254")
	// The shape CI observed against the published 2083 (radius.go,
	// radsecClosedLines): two attempts, each closed before any TLS record.
	attempt := "RADIUS: TCP connection established - start TLS handshake (sock=3)\nRADIUS: Sending 1501 bytes of TLS handshake\n" +
		"RADIUS: No TCP data available\nRADIUS: Closing TCP connection (sock 3)\n"
	radsec := attempt + "No response from Authentication server 127.0.0.1:32784 - failover\n" + attempt + timedOutOut()
	for _, tc := range []struct {
		name    string
		out     string
		err     error
		verdict EapolVerdict
		want    error // nil: no sentinel
	}{
		{"success", "EAP: Received EAP-Success\nMPPE keys OK: 1  mismatch: 0\nSUCCESS\n", nil, EapolSuccess, nil},
		{"failure", "EAP: Received EAP-Failure\nMPPE keys OK: 0  mismatch: 0\nFAILURE\n", fail, EapolFailure, nil},
		{"timed out then FAILURE", timedOutOut(), fail, 0, ErrEapolTimedOut},
		{"RadSec closed outranks the timeout", radsec, fail, 0, ErrRadSecFailed},
		{"RadSec reset", "recvmsg[RADIUS]: Connection reset by peer\n" + timedOutOut(), fail, 0, ErrRadSecFailed},
		{"a refused connect is not the proxy's close", "connect[radius]: Connection refused\n" + timedOutOut(), fail, 0, ErrEapolTimedOut},
		{"a closed line after a server TLS record", "RADIUS: Process 1200 bytes of received TLS handshake message\nRADIUS: No TCP data available\n" + timedOutOut(), fail, 0, ErrEapolTimedOut},
		{"first ClientHello failed", "RADIUS: TLS handshake failed\nRADIUS: Failed to perform TLS handshake\n" + timedOutOut(), fail, 0, nil},
		{"no RADIUS over TLS", "RADIUS: TLS not supported\n" + timedOutOut(), fail, 0, nil},
		{"usage", "usage:\neapol_test [-enWSv] -c<conf> [-a<AS IP>]\n", fail, 0, nil},
		{"bad conf", "Failed to parse configuration file '/x.conf'.\n", fail, 0, nil},
		{"SUCCESS with a non-zero exit", "SUCCESS\n", fail, 0, nil},
		{"nothing", "", fail, 0, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v, err := classifyEapol([]byte(tc.out), tc.err)
			if v != tc.verdict {
				t.Errorf("verdict = %v, want %v", v, tc.verdict)
			}
			for _, s := range []error{ErrEapolTimedOut, ErrRadSecFailed, ErrNoReply} {
				if got := errors.Is(err, s); got != (s == tc.want) {
					t.Errorf("errors.Is(%v, %v) = %v", err, s, got)
				}
			}
			if tc.verdict == 0 && (err == nil || !strings.Contains(err.Error(), strings.TrimSpace(tc.out))) {
				t.Errorf("err = %v, want one carrying the output", err)
			}
		})
	}

	cfg, f := radiusInstalled(t)
	r := startedRig(t, cfg)
	if _, err := r.EapolTest(t.Context(), EapolRun{Conf: "network={}\n", Secret: "s4"}); !errors.Is(err, ErrEapolTimedOut) {
		t.Errorf("EapolTest = %v", err)
	}
	calls := f.log()
	last := calls[len(calls)-1]
	if !strings.HasPrefix(last, "eapol_test -c "+r.root) || !strings.Contains(last, " -a 127.0.0.1 -t 5 -p 41812 -s s4") {
		t.Errorf("eapol_test call = %q", last)
	}
	if left := f.deadlines[len(calls)-1]; left <= radiusToolTimeout*time.Second || left > radiusCallBound {
		t.Errorf("eapol_test's bound = %s", left)
	}
	f.eapolOut = radsec
	if _, err := r.EapolTest(t.Context(), EapolRun{Conf: "network={}\n", RadSec: true}); !errors.Is(err, ErrRadSecFailed) {
		t.Errorf("RadSec EapolTest = %v", err)
	}
	last = f.log()[len(f.log())-1]
	files, err := r.radsecClientFiles()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(last, " -X TLS -p 42083 -s radsec -j "+files.ca+" -J "+files.cert+" -k "+files.key) {
		t.Errorf("RadSec call = %q", last)
	}
	for _, p := range []string{files.ca, files.cert, files.key} {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("RadSec client file: %v", err)
		}
	}
	if v, err := r.EapolVersion(t.Context()); err != nil || v != "eapol_test v2.12.2" {
		t.Errorf("EapolVersion = %q, %v", v, err)
	}
}

// pendRec is a pendingTB recorder.
type pendRec struct{ logs, errs []string }

func (p *pendRec) Helper() {}
func (p *pendRec) Logf(format string, args ...any) {
	p.logs = append(p.logs, fmt.Sprintf(format, args...))
}
func (p *pendRec) Errorf(format string, args ...any) {
	p.errs = append(p.errs, fmt.Sprintf(format, args...))
}

// TC-1041-08: checkPending's four outcomes.
func TestRadius_CheckPending(t *testing.T) {
	other := errors.New("docker: no such network")
	row := func(pending bool, err error) ciRCase {
		return ciRCase{id: "CI-RX", owner: ownerIdentity92, pending: pending, want: ErrNoReply,
			body: func(context.Context, *RadiusRig) error { return err }}
	}
	for _, tc := range []struct {
		name    string
		c       ciRCase
		wantLog []string
		wantErr []string
	}{
		{"pending, fails for its reason", row(true, fmt.Errorf("probe: %w", ErrNoReply)), []string{"CI-RX pending", ownerIdentity92, ErrNoReply.Error()}, nil},
		{"pending but passes", row(true, nil), nil, []string{"remove the mark", ownerIdentity92}},
		{"pending, fails for another reason", row(true, other), nil, []string{ErrNoReply.Error(), other.Error(), "another reason"}},
		{"not pending, fails", row(false, other), nil, []string{other.Error()}},
		{"not pending, passes", row(false, nil), nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := &pendRec{}
			checkPending(rec, t.Context(), tc.c, nil)
			check := func(kind string, got, want []string) {
				if len(want) == 0 {
					if len(got) != 0 {
						t.Errorf("%s = %q, want none", kind, got)
					}
					return
				}
				if len(got) != 1 {
					t.Fatalf("%s = %q, want one", kind, got)
				}
				for _, w := range want {
					if !strings.Contains(got[0], w) {
						t.Errorf("%s %q lacks %q", kind, got[0], w)
					}
				}
			}
			check("logs", rec.logs, tc.wantLog)
			check("errors", rec.errs, tc.wantErr)
		})
	}
}

// TC-1041-09: the case table holds CI-R1 to CI-R12 once each, nothing
// else, every pending row has its reason and an owner, and every row is
// implemented once: a body, or the test cases its owner wrote.
func TestRadius_CaseTable(t *testing.T) {
	seen := map[string]int{}
	owners := []string{"geekdojo/geekdojo-brain#1042", "geekdojo/geekdojo-brain#1043", "geekdojo/geekdojo-brain#1045", "geekdojo/geekdojo-brain#1046"}
	for _, c := range ciRCases {
		seen[c.id]++
		// A pending row carries its reason; a row whose mark its owner
		// removed carries none, since checkPending never reads it
		// (geekdojo/geekdojo-brain#1042 removed CI-R2's and CI-R9's).
		if c.proves == "" || c.pending != (c.want != nil) || (c.body == nil) == (len(c.tcs) == 0) || (c.pending && len(c.tcs) > 0) {
			t.Errorf("%s: proves %q, pending %v with want %v, body nil %v, %d test cases", c.id, c.proves, c.pending, c.want, c.body == nil, len(c.tcs))
		}
		for _, tc := range c.tcs {
			if !strings.HasPrefix(tc.id, "TC-") || tc.body == nil {
				t.Errorf("%s: test case %q has body nil %v", c.id, tc.id, tc.body == nil)
			}
		}
		if c.pending && !containsString(owners, c.owner) {
			t.Errorf("%s: owner %q is not one of %v", c.id, c.owner, owners)
		}
	}
	for i := 1; i <= 12; i++ {
		if id := fmt.Sprintf("CI-R%d", i); seen[id] != 1 {
			t.Errorf("%s appears %d times, want once", id, seen[id])
		}
	}
	if len(seen) != 12 || len(ciRCases) != 12 {
		t.Errorf("table has %d rows, ids %v; want exactly CI-R1 to CI-R12 (no CI-R13, CI-R14)", len(ciRCases), seen)
	}
}

// TC-1041-11: ConfigFromEnv sets EapolTestPath under the home, and still
// refuses an unset home.
func TestRadius_ConfigFromEnvWiresEapolTest(t *testing.T) {
	home := t.TempDir()
	t.Setenv(HomeEnv, home)
	cfg, err := ConfigFromEnv()
	if err != nil || cfg.EapolTestPath != filepath.Join(home, "eapol_test", "eapol_test") {
		t.Errorf("ConfigFromEnv = %q, %v", cfg.EapolTestPath, err)
	}
	t.Setenv(HomeEnv, "")
	if _, err := ConfigFromEnv(); err == nil || !strings.Contains(err.Error(), HomeEnv) {
		t.Errorf("ConfigFromEnv with no home = %v", err)
	}
}

// TC-1041-18: the delivery control fails, naming the source, when either
// unknown-client line is missing or is from the wrong address; it probes
// in order, and runs once.
func TestRadius_ProveDelivery(t *testing.T) {
	for _, tc := range []struct {
		name string
		logs string
		want string // "" passes
	}{
		{"both lines", unknownClient(fakeSibling) + unknownClient(fakeGateway), ""},
		{"no sibling line", unknownClient(fakeGateway), "from the sibling container"},
		{"no gateway line", unknownClient(fakeSibling), "from the host"},
		{"only the server's own address", unknownClient(fakeServerIP) + unknownClient(fakeGateway), "from the sibling container"},
		{"an address outside the subnet", unknownClient("10.9.9.9") + unknownClient(fakeGateway), "from the sibling container"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, f := radiusInstalled(t)
			f.logs = tc.logs
			r := startedRig(t, cfg)
			err := r.ProveDelivery(t.Context())
			if tc.want == "" {
				if err != nil {
					t.Fatalf("ProveDelivery = %v", err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("ProveDelivery = %v, want %q", err, tc.want)
			}
		})
	}

	for _, tc := range []struct {
		name    string
		breakIt func(f *radiusFake)
		want    string
	}{
		{"the sibling probe is answered", func(f *radiusFake) { f.siblingOut, f.siblingErr = "Received Access-Reject Id 1\n", nil }, "sibling container's radclient probe"},
		{"the host probe is answered", func(f *radiusFake) { f.eapolOut, f.eapolErr = "FAILURE\n", errors.New("exit status 1") }, "host's eapol_test probe"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, f := radiusInstalled(t)
			r := startedRig(t, cfg)
			tc.breakIt(f)
			if err := r.ProveDelivery(t.Context()); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("ProveDelivery = %v, want %q", err, tc.want)
			}
		})
	}

	cfg, f := radiusInstalled(t)
	r := startedRig(t, cfg)
	before := len(f.log())
	if err := r.ProveDelivery(t.Context()); err != nil {
		t.Fatal(err)
	}
	probes := f.log()[before:]
	if len(probes) != 3 || !strings.HasPrefix(probes[0], "docker run --rm") || !strings.HasPrefix(probes[1], "eapol_test -c") || probes[2] != "docker logs frcontainer1" {
		t.Errorf("the control's calls = %q, want the sibling probe, then eapol_test, then the log", probes)
	}
	if err := r.ProveDelivery(t.Context()); err != nil || len(f.log()) != before+3 {
		t.Errorf("a second ProveDelivery = %v and %d more calls, want the cached nil and none", err, len(f.log())-before-3)
	}
}

// TC-1042-22: one pin. The rig's FreeRADIUS image is the freeradius entry of
// mesh-images.json, and pin.go names no FreeRADIUS constant.
func TestRadius_OnePin(t *testing.T) {
	ref, ok := mesh.BakedImageRef("freeradius")
	if !ok || ref == "" || FreeRADIUSImage != ref {
		t.Errorf("FreeRADIUSImage = %q, mesh.BakedImageRef(freeradius) = %q, %v", FreeRADIUSImage, ref, ok)
	}
	src, err := os.ReadFile("pin.go")
	if err != nil {
		t.Fatal(err)
	}
	if regexp.MustCompile(`(?m)^\s*FreeRADIUS\w*\s*=`).Match(src) || strings.Contains(string(src), "freeradius-server:") {
		t.Error("pin.go still pins FreeRADIUS")
	}
}
