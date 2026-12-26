//go:build linux

package proxy

// TC-1293-14: with a real kernel and a real Caddy, the served config follows
// the tailnet address as it appears and goes away, the LAN address as it
// moves, and the default route as it goes and comes back, driven only by the
// kernel's address and route events (NetlinkAddressWatcher).
//
// It runs in a private network namespace (rerunInLANNetns, setUpLANNetns: LAN
// 192.0.2.2/24 on c831lan, default dev c831lan), so it changes no address or
// route of the host. The tailnet resolver is the agent's own,
// InterfaceIPv4("tailscale0"), on a dummy interface of that name inside the
// namespace. It needs root and a caddy binary (requireFunctional): CI's
// "caddy admin socket" job runs it with RASPUTIN_CADDY_FUNCTIONAL=required.
// Every wait is on a checkable fact with a deadline that names it.

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/agent/internal/host"
	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
)

const (
	c1293Tailnet = "100.100.12.93"
	c1293NewLAN  = "198.51.100.2"
)

func TestAddressFollow_TC1293_14_RealKernelRealCaddy(t *testing.T) {
	caddyBin := requireFunctional(t)
	if os.Getenv(netnsChildEnv) != "1" {
		rerunInLANNetns(t, "TestAddressFollow_TC1293_14_RealKernelRealCaddy")
		return
	}
	setUpLANNetns(t)

	base, err := os.MkdirTemp("", "c1293")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	// Caddy's autosave and data dirs follow XDG; keep them out of the checkout.
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(base, "xdg-config"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(base, "xdg-data"))
	sock := filepath.Join(base, "caddy", "admin.sock")

	r := NewReconciler(NewLeafStore(filepath.Join(base, "state", "proxy")), sock,
		InterfaceIPv4("tailscale0"), host.PrimaryLANIP)
	logger, logs := logkittest.New()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	// As StartNodeProxy does: subscribed before Caddy starts.
	changes, err := NewNetlinkAddressWatcher(logger).Subscribe(ctx)
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	go newAddressFollower(r, changes, logger).run()
	superviseCaddy(t, r, caddyBin)

	client := newAdminClient(sock)
	ip := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %s: %v: %s", strings.Join(args, " "), err, out)
		}
	}
	served := func(what string, want map[string]string) {
		t.Helper()
		var last map[string][]string
		waitForOr(t, convergeWithin, what, func() bool {
			got, ok := liveListens(client)
			last = got
			return ok && listensAre(got, want)
		}, func(logf func(format string, args ...any)) {
			logf("last served listeners: %v; want %v\nlogs:\n%s", last, want, logs.Text())
		})
	}

	// 1. Converged: lan on the namespace LAN address, no tailnet server.
	served("lan on "+netnsLANIP+":443 and no tailnet server", map[string]string{"lan": netnsLANIP})

	// 2. The tailnet address appears.
	ip("link", "add", "tailscale0", "type", "dummy")
	ip("link", "set", "tailscale0", "up")
	ip("addr", "add", c1293Tailnet+"/32", "dev", "tailscale0")
	served("tailnet on "+c1293Tailnet+":443", map[string]string{"lan": netnsLANIP, "tailnet": c1293Tailnet})
	wantAccepts(t, c1293Tailnet)

	// 3. The LAN address moves.
	ip("addr", "add", c1293NewLAN+"/24", "dev", "c831lan")
	ip("addr", "del", netnsLANIP+"/24", "dev", "c831lan")
	if out, err := exec.Command("ip", "route", "show", "default").Output(); err != nil || len(strings.TrimSpace(string(out))) == 0 {
		ip("route", "add", "default", "dev", "c831lan") // setup, should the kernel have dropped it
	}
	served("lan on "+c1293NewLAN+":443", map[string]string{"lan": c1293NewLAN, "tailnet": c1293Tailnet})
	wantAccepts(t, c1293NewLAN)
	wantNoListener(t, netnsLANIP)

	// 4. A route-only change: the default route goes, then comes back.
	ip("route", "del", "default")
	served("no lan server while there is no default route", map[string]string{"tailnet": c1293Tailnet})
	ip("route", "add", "default", "dev", "c831lan")
	served("lan back on "+c1293NewLAN+":443 with the default route", map[string]string{"lan": c1293NewLAN, "tailnet": c1293Tailnet})
	wantAccepts(t, c1293NewLAN)

	// 5. The tailnet address goes away.
	ip("addr", "del", c1293Tailnet+"/32", "dev", "tailscale0")
	served("no tailnet server once its address is gone", map[string]string{"lan": c1293NewLAN})
	wantNoListener(t, c1293Tailnet)

	if recs := logs.Matching(slog.LevelError, "address subscription ended"); len(recs) != 0 {
		t.Errorf("the address subscription ended during the test:\n%s", logs.Text())
	}
}

// liveListens reads Caddy's live config over the admin socket and returns each
// HTTP server's listen addresses. ok is false when it cannot be read.
func liveListens(client *http.Client) (map[string][]string, bool) {
	resp, err := client.Get(adminURL("/config/"))
	if err != nil {
		return nil, false
	}
	defer resp.Body.Close()
	var cfg struct {
		Apps struct {
			HTTP struct {
				Servers map[string]struct {
					Listen []string `json:"listen"`
				} `json:"servers"`
			} `json:"http"`
		} `json:"apps"`
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(resp.Body).Decode(&cfg) != nil {
		return nil, false
	}
	out := map[string][]string{}
	for name, s := range cfg.Apps.HTTP.Servers {
		out[name] = s.Listen
	}
	return out, true
}

// listensAre reports whether got is exactly one server per want entry, each
// listening on want's address at port 443 only.
func listensAre(got map[string][]string, want map[string]string) bool {
	if len(got) != len(want) {
		return false
	}
	for name, ip := range want {
		ls := got[name]
		if len(ls) != 1 || ls[0] != net.JoinHostPort(ip, strconv.Itoa(certPort)) {
			return false
		}
	}
	return true
}

// wantAccepts waits for a TCP connect to ip:443 to be accepted.
func wantAccepts(t *testing.T, ip string) {
	t.Helper()
	addr := net.JoinHostPort(ip, strconv.Itoa(certPort))
	waitFor(t, convergeWithin, "a TCP connect to "+addr+" accepted", func() bool {
		c, err := net.DialTimeout("tcp", addr, time.Second)
		if err != nil {
			return false
		}
		_ = c.Close()
		return true
	})
}

// wantNoListener waits until the namespace's /proc/net/tcp holds no LISTEN
// socket on ip:443. A connect is no test here: to an address the node no
// longer has it fails with EHOSTUNREACH whether or not a socket is still
// bound there.
func wantNoListener(t *testing.T, ip string) {
	t.Helper()
	waitFor(t, convergeWithin, "no LISTEN socket left on "+ip+":443", func() bool {
		listening, err := listens443(ip)
		return err == nil && !listening
	})
}

// listens443 reports whether /proc/net/tcp holds a LISTEN row on ip:443.
func listens443(ip string) (bool, error) {
	b, err := os.ReadFile("/proc/net/tcp")
	if err != nil {
		return false, err
	}
	want := net.ParseIP(ip).To4()
	for _, line := range strings.Split(string(b), "\n")[1:] {
		f := strings.Fields(line)
		if len(f) < 4 || f[3] != "0A" {
			continue
		}
		hexIP, hexPort, ok := strings.Cut(f[1], ":")
		if !ok {
			continue
		}
		port, err := strconv.ParseUint(hexPort, 16, 16)
		if err != nil || port != certPort {
			continue
		}
		// The kernel prints the address's network-order bytes as a host-order
		// 32-bit hex number.
		v, err := strconv.ParseUint(hexIP, 16, 32)
		if err != nil {
			continue
		}
		var got [4]byte
		binary.NativeEndian.PutUint32(got[:], uint32(v))
		if net.IP(got[:]).Equal(want) {
			return true, nil
		}
	}
	return false, nil
}
