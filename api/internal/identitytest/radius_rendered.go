package identitytest

// The rendered RADIUS server (geekdojo/geekdojo-brain#1042): the product's
// own radius.Converger, on real docker, rendering its own configuration for
// the pinned image and publishing it on the runner's LAN IPv4. CI-R2 and
// CI-R9 run against it; every other CI-R case runs against the stock server
// in radius.go.
//
// One device is registered: the runner's own LAN IPv4, with nasSecret. A
// probe from `docker run --network host` reaches the published port from
// that address, so the server knows it; a probe from a container on the
// server's bridge comes from an address no device holds, so the server
// drops it as an unknown client.
//
// The container and bridge carry the product's names (radius.ContainerName,
// radius.NetworkName), not the rig's label: the converger names them. One
// mutex serialises every user, because CI-R9 recreates and disables the
// server that CI-R2 probes. Teardown disables it, removes the bridge, and
// proves both are gone.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/lanaddr"
	"github.com/geekdojo/rasputin-control-plane/api/internal/radius"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// renderedSiblingIP is the unregistered sibling's fixed address on the
// server's bridge (10.255.18.0/29; the server is .2).
const renderedSiblingIP = "10.255.18.5"

// renderedBridgeHost is the name the rendered server reaches the api by,
// mapped to the host gateway.
const renderedBridgeHost = "identitytest.local"

// renderedStatusPort is the server's statistics listener, on its own
// loopback.
const renderedStatusPort = 18121

// renderedState is the rig's rendered server, made on first use.
type renderedState struct {
	mu      sync.Mutex
	started bool
	srv     *RenderedServer
	err     error
}

// RenderedServer is the product's converger and the facts a case reads.
type RenderedServer struct {
	rig    *RadiusRig
	store  *radius.Store
	conv   *radius.Converger
	root   string
	runDir string
	// bridgeKeyDir holds the bridge key the converger made.
	bridgeKeyDir string
	// HostIP is the runner's LAN IPv4: the address the ports are published
	// on, and the one registered device.
	HostIP net.IP
	// devices is the converger's device source: the fixed devices, and a
	// case's device registry beside them (geekdojo/geekdojo-brain#1045).
	devices *renderedSource
	lan     lanaddr.Snapshot
}

// The registered devices (geekdojo/geekdojo-brain#1043). The runner's own
// address is gear and an access point with the Standard profile; on the
// server's bridge, renderedAccessIP is an access point only and
// renderedCustomIP is gear with a Custom profile. renderedSiblingIP holds
// none.
const (
	renderedHostDevice   = "identitytest-gear"
	renderedAccessDevice = "identitytest-ap"
	renderedCustomDevice = "identitytest-custom"
	renderedAccessIP     = "10.255.18.6"
	renderedCustomIP     = "10.255.18.3"
)

// renderedCustomProfile is the Custom device's gear-read attributes. The
// Reply-Message is a literal %{User-Password}: the answer must carry it
// unexpanded (TC-1043-07, FR-REST-XLAT).
var renderedCustomProfile = radius.Profile{Custom: map[radius.Level][]radius.Attr{
	radius.LevelGearRead: {{Name: "Service-Type", Value: "NAS-Prompt-User"}, {Name: "Reply-Message", Value: "%{User-Password}"}},
}}

// renderedDevices is the device registry the converger renders clients
// from and the decider looks devices up in: the runner's address host, and
// one synthetic shared secret for all three.
type renderedDevices struct {
	host   netip.Addr
	secret string
}

func (d renderedDevices) list() []radius.Client {
	return []radius.Client{
		{Device: radius.Device{ID: renderedHostDevice, Uses: radius.Uses{Gear: true, Access: true}}, Addr: netip.PrefixFrom(d.host, 32)},
		{Device: radius.Device{ID: renderedAccessDevice, Uses: radius.Uses{Access: true}}, Addr: netip.MustParsePrefix(renderedAccessIP + "/32")},
		{Device: radius.Device{ID: renderedCustomDevice, Uses: radius.Uses{Gear: true}, Profile: renderedCustomProfile}, Addr: netip.MustParsePrefix(renderedCustomIP + "/32")},
	}
}

// Devices is the converger's DeviceSource.
func (d renderedDevices) Devices(context.Context) (int64, []radius.Client, bool, error) {
	clients := d.list()
	for i := range clients {
		clients[i].Secret = secret.New([]byte(d.secret))
	}
	return 1, clients, false, nil
}

// DeviceInfo is the decider's device lookup.
func (d renderedDevices) DeviceInfo(_ context.Context, id string) (radius.Device, error) {
	for _, c := range d.list() {
		if c.ID == id {
			return c.Device, nil
		}
	}
	return radius.Device{}, radius.ErrDeviceNotFound
}

// Seen is the decider's device lookup's record that a device was heard
// from: the fixed devices keep no record.
func (renderedDevices) Seen(context.Context, string, time.Time) error { return nil }

// renderedSource is the fixed devices and, while a case has set one, a
// device registry's devices beside them: the CI-R9 registry cases
// (geekdojo/geekdojo-brain#1045) register devices on the bridge through the
// product's Registry. The generation is the fixed devices' 1 plus the
// registry's, so a registry change changes the facts.
type renderedSource struct {
	fixed renderedDevices
	mu    sync.Mutex
	extra radius.DeviceSource
}

// Devices is the converger's DeviceSource: the registry's partial list and
// its ErrStoreUnavailable pass through.
func (d *renderedSource) Devices(ctx context.Context) (int64, []radius.Client, bool, error) {
	gen, clients, radsec, err := d.fixed.Devices(ctx)
	d.mu.Lock()
	extra := d.extra
	d.mu.Unlock()
	if extra == nil {
		return gen, clients, radsec, err
	}
	g, more, rs, err := extra.Devices(ctx)
	return gen + g, append(clients, more...), radsec || rs, err
}

// deviceLookup is the decider's device lookup a registry also is.
type deviceLookup interface {
	DeviceInfo(ctx context.Context, id string) (radius.Device, error)
	Seen(ctx context.Context, id string, at time.Time) error
}

// DeviceInfo is the decider's lookup: a fixed device, else the registry's.
func (d *renderedSource) DeviceInfo(ctx context.Context, id string) (radius.Device, error) {
	dev, err := d.fixed.DeviceInfo(ctx, id)
	if !errors.Is(err, radius.ErrDeviceNotFound) {
		return dev, err
	}
	if l, ok := d.lookup(); ok {
		return l.DeviceInfo(ctx, id)
	}
	return dev, err
}

// Seen records a registry device as heard from; a fixed one keeps no record.
func (d *renderedSource) Seen(ctx context.Context, id string, at time.Time) error {
	if l, ok := d.lookup(); ok {
		return l.Seen(ctx, id, at)
	}
	return nil
}

func (d *renderedSource) lookup() (deviceLookup, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	l, ok := d.extra.(deviceLookup)
	return l, ok
}

// Lookup is the decider's device lookup over the fixed devices and a
// case's registry.
func (s *RenderedServer) Lookup() deviceLookup { return s.devices }

// SetRegistry renders src's devices beside the fixed ones from the next
// converge on; nil renders the fixed ones alone. The rendered server's lock
// is the caller's (Rendered).
func (s *RenderedServer) SetRegistry(src radius.DeviceSource) {
	s.devices.mu.Lock()
	defer s.devices.mu.Unlock()
	s.devices.extra = src
}

// renderedBridge is how the rendered server reaches the api: the URL of
// the bridge listener under renderedBridgeHost, and the registration of
// the bridge key at the node registry. The CI cases set it before the
// server is first made (radius_bridge_test.go); without it the server is
// rendered with a key registered nowhere and a URL where nothing listens.
type renderedBridge struct {
	url      string
	register func(ctx context.Context, spki string) error
}

// Rendered returns the rendered server, enabled and converged, with the
// rig's rendered-server lock held; the caller runs release when done. The
// server is made once, registering the runner's address with deviceSecret
// (synthetic test data); a later call converges it again, so a case that
// disabled it hands the next one a running server.
func (r *RadiusRig) Rendered(ctx context.Context, deviceSecret string) (*RenderedServer, func(), error) {
	st := &r.rendered
	st.mu.Lock()
	if !st.started {
		st.started = true
		st.srv, st.err = r.newRendered(ctx, deviceSecret)
	}
	if st.err != nil {
		st.mu.Unlock()
		return nil, func() {}, st.err
	}
	s := st.srv
	if err := s.store.SetEnabled(ctx, true); err != nil {
		st.mu.Unlock()
		return nil, func() {}, err
	}
	if err := s.conv.Converge(ctx); err != nil {
		logs, _ := s.Logs(ctx) // the server's own account of why, when it ran at all
		st.mu.Unlock()
		return nil, func() {}, fmt.Errorf("identitytest: converge the rendered RADIUS server: %w; its log: %s", err, strings.TrimSpace(string(logs)))
	}
	return s, st.mu.Unlock, nil
}

// renderedCADir is the rendered server's controlplane CA: the CA its
// mods/rest verifies the api's listener by.
func (r *RadiusRig) renderedCADir() string { return filepath.Join(r.root, "rendered", "cp") }

// renderedTrustDir is the rendered server's network-access CA, which issues
// the device certificates its EAP-TLS accepts.
func (r *RadiusRig) renderedTrustDir() string { return filepath.Join(r.root, "rendered", "trust") }

func (r *RadiusRig) newRendered(ctx context.Context, deviceSecret string) (*RenderedServer, error) {
	addrs, err := lanaddr.SystemSource().List()
	if err != nil {
		return nil, fmt.Errorf("identitytest: the runner's addresses: %w", err)
	}
	snap := lanaddr.Select(addrs)
	host := snap.PrimaryIP()
	if host == nil {
		return nil, errors.New("identitytest: the runner has no usable LAN IPv4 for the rendered RADIUS server")
	}
	hostAddr, _ := netip.AddrFromSlice(host.To4())
	root := filepath.Join(r.root, "rendered")
	deps := tlsca.Deps{Now: r.cfg.Now, Rand: r.cfg.Rand, Log: r.cfg.Logger}
	cp, err := tlsca.Ensure(tlsca.ControlplaneConfig(), r.renderedCADir(), "identitytest", deps)
	if err != nil {
		return nil, fmt.Errorf("identitytest: the rendered server's controlplane CA: %w", err)
	}
	trust := r.renderedTrustDir()
	if _, err := tlsca.Ensure(tlsca.NetworkAccessConfig(), trust, "identitytest", deps); err != nil {
		return nil, fmt.Errorf("identitytest: the rendered server's network-access CA: %w", err)
	}
	store, err := radius.OpenStore(ctx, filepath.Join(root, "rasputin.db"))
	if err != nil {
		return nil, err
	}
	s := &RenderedServer{rig: r, store: store, root: root, runDir: filepath.Join(root, "run"),
		bridgeKeyDir: filepath.Join(root, "tls", "radius-bridge"), HostIP: host,
		devices: &renderedSource{fixed: renderedDevices{host: hostAddr, secret: deviceSecret}}}
	bridge := renderedBridge{url: "https://" + renderedBridgeHost + ":8443", register: func(context.Context, string) error { return nil }}
	if r.bridge != nil {
		bridge = *r.bridge
	}
	conv, err := radius.NewConverger(radius.ConvergerDeps{
		Store:  store,
		Docker: radius.Docker{Bin: r.cfg.DockerBin, Run: radius.CmdRunner(r.cfg.Run), Stream: radius.ExecStream},
		ResolveImage: func(ctx context.Context) (string, string, error) {
			out, err := r.cfg.Run(ctx, r.cfg.DockerBin, "image", "inspect", "--format", "{{.Id}}", FreeRADIUSImage)
			if err != nil {
				return "", "", fmt.Errorf("docker image inspect %s: %w", FreeRADIUSImage, err)
			}
			return FreeRADIUSImage, strings.TrimSpace(string(out)), nil
		},
		NetworkCA:      func() (*tlsca.CA, error) { return tlsca.Load(tlsca.NetworkAccessConfig(), trust, deps) },
		ControlplaneCA: cp, LeafDir: filepath.Join(root, "tls", "radius"),
		LAN:     func() lanaddr.Snapshot { return snap },
		Devices: s.devices,
		RunDir:  s.runDir, ClusterID: "identitytest",
		Owner: radius.Owner{UID: os.Getuid(), GID: os.Getgid()}, Chown: os.Chown,
		// The bridge to the api (geekdojo/geekdojo-brain#1043).
		BridgeKeyDir: s.bridgeKeyDir, RegisterBridgeKey: bridge.register,
		BridgeHost: renderedBridgeHost, BridgeURL: bridge.url,
		Rand: r.cfg.Rand, Log: r.cfg.Logger,
	})
	if err != nil {
		_ = store.Close()
		return nil, err
	}
	s.conv = conv
	s.lan = snap
	return s, nil
}

// Converge runs the product's converge once.
func (s *RenderedServer) Converge(ctx context.Context) error { return s.conv.Converge(ctx) }

// Disable runs the product's disable.
func (s *RenderedServer) Disable(ctx context.Context) error { return s.conv.Disable(ctx) }

// SetPasswordWiFi sets the flag and converges, as radius.set_password_wifi
// and its converge child do.
func (s *RenderedServer) SetPasswordWiFi(ctx context.Context, on bool) error {
	if err := s.store.SetPasswordWiFi(ctx, on); err != nil {
		return err
	}
	return s.conv.Converge(ctx)
}

// Generation is the directory the running container mounts.
func (s *RenderedServer) Generation(ctx context.Context) (string, error) {
	st, err := s.store.Get(ctx)
	if err != nil {
		return "", err
	}
	if len(st.Hash) < 16 {
		return "", errors.New("identitytest: the rendered server has no converged generation")
	}
	return filepath.Join(s.runDir, st.Hash[:16]), nil
}

// RemoveGeneration deletes the mounted generation from the host, as a
// reboot clears tmpfs.
func (s *RenderedServer) RemoveGeneration(ctx context.Context) error {
	gen, err := s.Generation(ctx)
	if err != nil {
		return err
	}
	return radius.RemoveGenerationDir(gen)
}

// ContainerState is the server container's id, label, state and error, as
// docker inspect reports them. A missing container is Exists false.
type ContainerState struct {
	Exists, Running bool
	ID, Label       string
	Error           string
}

// State inspects the server container.
func (s *RenderedServer) State(ctx context.Context) (ContainerState, error) {
	out, err := s.rig.cfg.Run(ctx, s.rig.cfg.DockerBin, "inspect", "--type", "container", "--format",
		`{{json .Id}} {{json .State.Running}} {{json (index .Config.Labels "`+radius.GenerationLabel+`")}} {{json .State.Error}}`, radius.ContainerName)
	if err != nil {
		if strings.Contains(strings.ToLower(string(out)+err.Error()), "no such") {
			return ContainerState{}, nil
		}
		return ContainerState{}, fmt.Errorf("identitytest: inspect %s: %w: %s", radius.ContainerName, err, strings.TrimSpace(string(out)))
	}
	dec := json.NewDecoder(bytes.NewReader(out))
	st := ContainerState{Exists: true}
	for _, v := range []any{&st.ID, &st.Running, &st.Label, &st.Error} {
		if err := dec.Decode(v); err != nil {
			return ContainerState{}, fmt.Errorf("identitytest: inspect %s: %q: %w", radius.ContainerName, strings.TrimSpace(string(out)), err)
		}
	}
	return st, nil
}

// Inspect is the server container's docker inspect JSON object.
func (s *RenderedServer) Inspect(ctx context.Context) (map[string]any, error) {
	out, err := s.rig.cfg.Run(ctx, s.rig.cfg.DockerBin, "inspect", "--type", "container", radius.ContainerName)
	if err != nil {
		return nil, fmt.Errorf("identitytest: inspect %s: %w", radius.ContainerName, err)
	}
	var list []map[string]any
	if err := json.Unmarshal(out, &list); err != nil || len(list) != 1 {
		return nil, fmt.Errorf("identitytest: inspect %s: %d objects (%v)", radius.ContainerName, len(list), err)
	}
	return list[0], nil
}

// Restart is docker restart of the server container; its error is docker's.
func (s *RenderedServer) Restart(ctx context.Context) ([]byte, error) {
	return s.rig.cfg.Run(ctx, s.rig.cfg.DockerBin, "restart", radius.ContainerName)
}

// Logs is the server container's log.
func (s *RenderedServer) Logs(ctx context.Context) ([]byte, error) {
	return s.rig.cfg.Run(ctx, s.rig.cfg.DockerBin, "logs", radius.ContainerName)
}

// RadclientHost sends req from the runner's own network namespace
// (`docker run --network host`) to the published 1812 on HostIP: the
// registered device. extra are radclient flags added before the server
// (-x -x to print the sent packet's bytes). It returns the answer and
// radclient's output.
func (s *RenderedServer) RadclientHost(ctx context.Context, req RadiusRequest, extra ...string) (RadiusReply, string, error) {
	return s.radclient(ctx, []string{"--network", "host"}, s.HostIP.String(), req, extra)
}

// RadclientSibling sends req from a container on the server's bridge at
// renderedSiblingIP, an address no device holds, straight to the server.
func (s *RenderedServer) RadclientSibling(ctx context.Context, req RadiusRequest) (RadiusReply, string, error) {
	return s.radclient(ctx, []string{"--network", radius.NetworkName, "--ip", renderedSiblingIP}, "10.255.18.2", req, nil)
}

// RadclientFrom sends req from a container on the server's bridge at ip,
// straight to the server: a registered device's address there, or not.
func (s *RenderedServer) RadclientFrom(ctx context.Context, ip string, req RadiusRequest, extra ...string) (RadiusReply, string, error) {
	return s.radclient(ctx, []string{"--network", radius.NetworkName, "--ip", ip}, "10.255.18.2", req, extra)
}

// EapolTest runs eapol_test on the runner against the published 1812 on
// HostIP: from the runner's own address, the registered host device. It
// returns the verdict and eapol_test's output, which dumps every RADIUS
// message it receives.
func (s *RenderedServer) EapolTest(ctx context.Context, run EapolRun) (EapolVerdict, string, error) {
	conf := filepath.Join(s.rig.root, "eapol-"+strconv.FormatInt(s.rig.confs.Add(1), 10)+".conf")
	if err := os.WriteFile(conf, []byte(run.Conf), 0o600); err != nil {
		return 0, "", fmt.Errorf("identitytest: eapol_test configuration: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, radiusCallBound)
	defer cancel()
	out, err := s.rig.cfg.Run(ctx, s.rig.cfg.EapolTestPath, "-c", conf, "-a", s.HostIP.String(), "-p", "1812",
		"-s", run.Secret, "-t", strconv.Itoa(radiusToolTimeout))
	v, cerr := classifyEapol(out, err)
	return v, string(out), cerr
}

// EapolTestRadSec runs eapol_test on the runner over RadSec (-X TLS) to
// the published 2083 on HostIP: from the runner's own address, presenting
// cert and key as the RadSec client and verifying the server by ca
// (geekdojo/geekdojo-brain#1045).
func (s *RenderedServer) EapolTestRadSec(ctx context.Context, conf, ca, cert, key string) (EapolVerdict, string, error) {
	path := filepath.Join(s.rig.root, "eapol-"+strconv.FormatInt(s.rig.confs.Add(1), 10)+".conf")
	if err := os.WriteFile(path, []byte(conf), 0o600); err != nil {
		return 0, "", fmt.Errorf("identitytest: eapol_test configuration: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, radiusCallBound)
	defer cancel()
	out, err := s.rig.cfg.Run(ctx, s.rig.cfg.EapolTestPath, "-c", path, "-a", s.HostIP.String(), "-p", "2083",
		"-s", radsecSecret, "-X", "TLS", "-j", ca, "-J", cert, "-k", key, "-t", strconv.Itoa(radiusToolTimeout))
	v, cerr := classifyEapol(out, err)
	return v, string(out), cerr
}

// BridgeKey is the bridge key the converger made and registered.
func (s *RenderedServer) BridgeKey() (radius.BridgeKey, error) {
	return radius.EnsureBridgeKey(s.bridgeKeyDir, s.rig.cfg.Rand)
}

// Store is the server's RADIUS store: its state, which the decider reads,
// and the failure counts the decider writes.
func (s *RenderedServer) Store() *radius.Store { return s.store }

// StorePath is the server's RADIUS store's SQLite file, which a case
// byte-searches (geekdojo/geekdojo-brain#1045).
func (s *RenderedServer) StorePath() string { return filepath.Join(s.root, "rasputin.db") }

// LAN is the runner's LAN snapshot the server is published on.
func (s *RenderedServer) LAN() lanaddr.Snapshot { return s.lan }

// Alerts is the alert service's RADIUS list: the converger's and the
// decider's alerts together, as the composition root joins them.
func (s *RenderedServer) Alerts(dec radius.AlertSource) radius.AlertSource {
	return radius.JoinAlerts(s.conv.Alerts, dec)
}

func (s *RenderedServer) radclient(ctx context.Context, net []string, host string, req RadiusRequest, extra []string) (RadiusReply, string, error) {
	ctx, cancel := context.WithTimeout(ctx, radiusCallBound)
	defer cancel()
	args := append(append([]string{"run", "--rm", "--label", s.rig.label}, net...), FreeRADIUSImage)
	args = append(args, radclientArgsWith(host, req, extra)...)
	out, err := s.rig.cfg.Run(ctx, s.rig.cfg.DockerBin, args...)
	reply, cerr := classifyRadclient(out, err)
	return reply, string(out), cerr
}

// radclientArgsWith is radclientArgs with extra radclient flags.
func radclientArgsWith(host string, req RadiusRequest, extra []string) []string {
	if len(extra) == 0 {
		return radclientArgs(host, req)
	}
	port := req.Port
	if port == 0 {
		port = 1812
	}
	script := `server="$1" code="$2" secret="$3"; shift 3; printf '%s\n' "$@" | ` +
		radclientPath + " " + strings.Join(append(append([]string{}, radclientFlags...), extra...), " ") + ` "$server" "$code" "$secret"`
	return append([]string{"sh", "-c", script, "sh", net.JoinHostPort(host, strconv.Itoa(port)), req.Code, req.Secret}, req.Attrs...)
}

// statsLine is one "FreeRADIUS-Total-… = N" line of a statistics reply.
var statsLine = regexp.MustCompile(`(FreeRADIUS-Total-[A-Za-z-]+) = (\d+)`)

// Stats asks the statistics listener, from inside the container, for the
// authentication counters (FreeRADIUS-Statistics-Type = 1), with the
// generation's own status secret.
func (s *RenderedServer) Stats(ctx context.Context) (map[string]int, error) {
	gen, err := s.Generation(ctx)
	if err != nil {
		return nil, err
	}
	line, err := os.ReadFile(filepath.Join(gen, radius.StatusSecretFile))
	if err != nil {
		return nil, fmt.Errorf("identitytest: the status secret: %w", err)
	}
	sec := strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(string(line)), `secret = "`), `"`)
	ctx, cancel := context.WithTimeout(ctx, radiusCallBound)
	defer cancel()
	out, err := s.rig.docker.exec(ctx, radius.ContainerName, radclientArgs("127.0.0.1", RadiusRequest{
		Code: "status", Port: renderedStatusPort, Secret: sec, Attrs: []string{"FreeRADIUS-Statistics-Type = 1"},
	})...)
	if _, cerr := classifyRadclient(out, err); cerr != nil {
		return nil, fmt.Errorf("identitytest: the statistics request: %w", cerr)
	}
	stats := map[string]int{}
	for _, m := range statsLine.FindAllStringSubmatch(string(out), -1) {
		n, _ := strconv.Atoi(m[2])
		stats[m[1]] = n
	}
	if len(stats) == 0 {
		return nil, fmt.Errorf("identitytest: the statistics reply holds no counter: %s", strings.TrimSpace(string(out)))
	}
	return stats, nil
}

// hexAttr is an attribute's type and length at the start of a line of
// radclient's packet dump (rad_print_hex: "\t\t%02x  %02x  ").
var hexAttr = regexp.MustCompile(`^(?:  Data:)?\t\t([0-9a-f]{2})  ([0-9a-f]{2})  `)

// SentAttributeTypes are the attribute types in every packet dump in a
// radclient -x -x -x output, in order.
func SentAttributeTypes(out string) []int {
	var types []int
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		if m := hexAttr.FindStringSubmatch(sc.Text()); m != nil {
			n, _ := strconv.ParseUint(m[1], 16, 8)
			types = append(types, int(n))
		}
	}
	return types
}

// CgroupPeaks are the container's memory.peak (bytes) and pids.peak, read
// from its own cgroup.
func (s *RenderedServer) CgroupPeaks(ctx context.Context) (memory, pids int64, err error) {
	out, err := s.rig.docker.exec(ctx, radius.ContainerName, "cat", "/sys/fs/cgroup/memory.peak", "/sys/fs/cgroup/pids.peak")
	if err != nil {
		return 0, 0, fmt.Errorf("identitytest: read the cgroup peaks: %w: %s", err, strings.TrimSpace(string(out)))
	}
	f := strings.Fields(string(out))
	if len(f) != 2 {
		return 0, 0, fmt.Errorf("identitytest: the cgroup peaks: %q", strings.TrimSpace(string(out)))
	}
	if memory, err = strconv.ParseInt(f[0], 10, 64); err != nil {
		return 0, 0, err
	}
	if pids, err = strconv.ParseInt(f[1], 10, 64); err != nil {
		return 0, 0, err
	}
	return memory, pids, nil
}

// UDPListeners is `ss -Hlun` on the runner.
func (s *RenderedServer) UDPListeners(ctx context.Context) (string, error) {
	out, err := s.rig.cfg.Run(ctx, "ss", "-Hlun")
	if err != nil {
		return "", fmt.Errorf("identitytest: ss -Hlun: %w", err)
	}
	return string(out), nil
}

// closeRendered disables the rendered server, removes its bridge and its
// files, and proves the container and the bridge are gone.
func (r *RadiusRig) closeRendered(ctx context.Context) []error {
	st := &r.rendered
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.srv == nil {
		return nil
	}
	s := st.srv
	var errs []error
	if err := s.conv.Disable(ctx); err != nil {
		errs = append(errs, fmt.Errorf("identitytest: disable the rendered RADIUS server: %w", err))
	}
	if out, err := r.cfg.Run(ctx, r.cfg.DockerBin, "network", "rm", radius.NetworkName); err != nil &&
		!strings.Contains(strings.ToLower(string(out)+err.Error()), "not found") {
		errs = append(errs, fmt.Errorf("identitytest: remove network %s: %w: %s", radius.NetworkName, err, strings.TrimSpace(string(out))))
	}
	if err := s.store.Close(); err != nil {
		errs = append(errs, err)
	}
	if c, err := s.State(ctx); err != nil || c.Exists {
		errs = append(errs, fmt.Errorf("identitytest: teardown left container %s behind (%v)", radius.ContainerName, err))
	}
	if out, err := r.cfg.Run(ctx, r.cfg.DockerBin, "network", "inspect", radius.NetworkName); err == nil {
		errs = append(errs, fmt.Errorf("identitytest: teardown left network %s behind", radius.NetworkName))
	} else if !strings.Contains(strings.ToLower(string(out)+err.Error()), "not found") {
		errs = append(errs, fmt.Errorf("identitytest: cannot show teardown removed network %s: %w", radius.NetworkName, err))
	}
	return errs
}
