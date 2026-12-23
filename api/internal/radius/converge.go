package radius

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/geekdojo/rasputin-control-plane/api/internal/lanaddr"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// stateStore is the slice of Store the converger uses.
type stateStore interface {
	Get(ctx context.Context) (State, error)
	SetEnabled(ctx context.Context, on bool) error
	RecordOutcome(ctx context.Context, hash, outcome, reason string) error
	RebindLAN(ctx context.Context, lan []netip.Addr) (LANRebind, error)
}

// containerRuntime is the slice of Docker the converger uses.
type containerRuntime interface {
	Inspect(ctx context.Context) (ContainerState, error)
	EnsureNetwork(ctx context.Context) error
	Remove(ctx context.Context) error
	Start(ctx context.Context, args []string) error
	AwaitReady(ctx context.Context) error
}

// ResolveImageFunc settles the image the container runs: the reference
// docker run is given, and the image ID it resolves to.
type ResolveImageFunc func(ctx context.Context) (runRef, imageID string, err error)

// ConvergerDeps are the converger's collaborators, from the composition
// root.
type ConvergerDeps struct {
	Store        stateStore
	Docker       containerRuntime
	ResolveImage ResolveImageFunc
	// NetworkCA loads the network-access CA; it never creates one
	// (tlsca.Load), so an absent CA is tlsca.ErrCAAbsent.
	NetworkCA func() (*tlsca.CA, error)
	// ControlplaneCA signs the server leaf, kept in LeafDir.
	ControlplaneCA *tlsca.CA
	LeafDir        string
	// LAN is the node's current LAN addresses; LinkIPs are published.
	LAN     func() lanaddr.Snapshot
	Devices DeviceSource
	// RunDir holds the generations; on an appliance it is on tmpfs.
	RunDir    string
	ClusterID string
	Owner     Owner
	Chown     ChownFunc
	// BridgeKeyDir keeps the bridge key (EnsureBridgeKey), and
	// RegisterBridgeKey records its SPKI for the control plane's own node
	// under proto.NodeKeyRadius, so the node listener admits it.
	BridgeKeyDir      string
	RegisterBridgeKey func(ctx context.Context, spki string) error
	// BridgeHost is the name the api's node listener is reached by, and
	// BridgeURL that listener's base URL under it. Both are "" when this api
	// runs no node listener (HTTPS off, a dev box): every converge is then
	// refused with reasonNoNodeListener.
	BridgeHost, BridgeURL string
	// Rand draws each generation's status secret, and the bridge key.
	Rand io.Reader
	Log  *slog.Logger
}

// Converger makes the container match the recorded state. One mutex covers
// Converge and Disable, and each reads enabled under it, so a converge that
// races a disable either finishes first or finds RADIUS off.
type Converger struct {
	d  ConvergerDeps
	mu sync.Mutex
}

// NewConverger returns a converger over d.
func NewConverger(d ConvergerDeps) (*Converger, error) {
	if d.Store == nil || d.Docker == nil || d.ResolveImage == nil || d.NetworkCA == nil || d.ControlplaneCA == nil ||
		d.LeafDir == "" || d.LAN == nil || d.Devices == nil || d.RunDir == "" || d.Chown == nil || d.Rand == nil || d.Log == nil ||
		d.BridgeKeyDir == "" || d.RegisterBridgeKey == nil || (d.BridgeHost == "") != (d.BridgeURL == "") {
		return nil, errors.New("radius: NewConverger: a collaborator is missing")
	}
	return &Converger{d: d}, nil
}

// The recorded reasons of a refusal.
const (
	reasonCAAbsent  = "ca_absent"
	reasonNoLANIPv4 = "no_lan_ipv4"
	// reasonBridge is a converge that could not make or register the
	// bridge key.
	reasonBridge = "bridge"
	// reasonNoNodeListener is an api with no node listener: RADIUS would
	// have nobody to ask for a decision.
	reasonNoNodeListener = "no_node_listener"
	// reasonStoreUnavailable is a kept generation: the secret store did not
	// answer, so the running container keeps serving (F-1045-08).
	reasonStoreUnavailable = "store_unavailable"
)

// Converge makes the container match the state. Disabled: the container and
// every generation are removed. Enabled: the CA is loaded and the leaf
// kept, the image resolved and the hash computed; a running container with
// that label is left alone; otherwise a generation is rendered and put in
// place, and only then is the old container removed and the new one run and
// awaited. Resolving and rendering come before the remove, so a failure in
// either leaves the old container serving. Each outcome is recorded.
func (c *Converger) Converge(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	st, err := c.d.Store.Get(ctx)
	if err != nil {
		return err
	}
	if !st.Enabled {
		return c.removeAll(ctx)
	}
	return c.converge(ctx, st)
}

// removeAll removes the container, then every generation.
func (c *Converger) removeAll(ctx context.Context) error {
	if err := c.d.Docker.Remove(ctx); err != nil {
		c.d.Log.ErrorContext(ctx, "radius converge: remove the container", "err", err.Error())
		return err
	}
	if err := removeGenerations(c.d.RunDir, ""); err != nil {
		c.d.Log.ErrorContext(ctx, "radius converge: remove the generations", "err", err.Error())
		return err
	}
	return nil
}

func (c *Converger) converge(ctx context.Context, st State) error {
	fail := func(outcome, reason, hash string, err error, attrs ...any) error {
		if rerr := c.d.Store.RecordOutcome(ctx, hash, outcome, reason); rerr != nil {
			err = errors.Join(err, rerr)
		}
		args := append([]any{"outcome", outcome, "reason", reason, "err", err.Error()}, attrs...)
		if reason == reasonNoLANIPv4 {
			c.d.Log.WarnContext(ctx, "radius converge: refused", args...)
		} else {
			c.d.Log.ErrorContext(ctx, "radius converge: failed", args...)
		}
		return err
	}
	netCA, err := c.d.NetworkCA()
	if errors.Is(err, tlsca.ErrCAAbsent) {
		return fail(OutcomeRefused, reasonCAAbsent, "", err)
	}
	if err != nil {
		return fail(OutcomeFailed, "ca", "", err)
	}
	cp := c.d.ControlplaneCA
	leafPaths, err := cp.MintLeafToDisk(c.d.LeafDir, cp.Fit(ServerLeafSpec(c.d.ClusterID)))
	if err != nil {
		return fail(OutcomeFailed, "leaf", "", err)
	}
	leafCert, err := os.ReadFile(leafPaths.CertPath)
	if err != nil {
		return fail(OutcomeFailed, "leaf", "", fmt.Errorf("radius: read the server leaf: %w", err))
	}
	if c.d.BridgeURL == "" {
		return fail(OutcomeRefused, reasonNoNodeListener, "", errors.New("radius: the api runs no node listener for RADIUS to ask"))
	}
	bridge, err := EnsureBridgeKey(c.d.BridgeKeyDir, c.d.Rand)
	if err != nil {
		return fail(OutcomeFailed, reasonBridge, "", err)
	}
	defer bridge.Key.Destroy()
	if err := c.d.RegisterBridgeKey(ctx, bridge.SPKI); err != nil {
		return fail(OutcomeFailed, reasonBridge, "", fmt.Errorf("radius: register the bridge key: %w", err))
	}
	runRef, imageID, err := c.d.ResolveImage(ctx)
	if err != nil {
		return fail(OutcomeFailed, "image", "", err)
	}
	gen, devices, radsec, devErr := c.d.Devices.Devices(ctx)
	// Every returned secret is destroyed when the converge ends, on every
	// path: the generation holds its own copies.
	defer destroyClients(devices)
	storeDown := errors.Is(devErr, ErrStoreUnavailable)
	if devErr != nil && !storeDown {
		return fail(OutcomeFailed, "devices", "", devErr)
	}
	lan := linkIPv4s(c.d.LAN())
	c.rebindLAN(ctx, lan)
	facts := Facts{
		Enabled: true, PasswordWiFi: st.PasswordWiFi, LANIPs: lan,
		CAFingerprint: fingerprint(netCA.Cert.Raw), LeafFingerprint: pemFingerprint(leafCert),
		ImageID: imageID, DeviceGeneration: gen, Devices: devices, RadSec: radsec,
		BridgeURL: c.d.BridgeURL, BridgeKeySPKI: bridge.SPKI, ControlplaneCAFingerprint: fingerprint(cp.Cert.Raw),
	}
	in := RunInput{LANIPs: lan, RadSec: radsec, Owner: c.d.Owner, Image: runRef, GenDir: genPlaceholder, BridgeHost: c.d.BridgeHost}
	unlabelled, err := RunArgs(in)
	if errors.Is(err, errNoLANIPv4) {
		return fail(OutcomeRefused, reasonNoLANIPv4, "", err)
	}
	if err != nil {
		return fail(OutcomeFailed, "args", "", err)
	}
	hash := SpecHash(imageID, facts, unlabelled)
	genName := hash[:16]
	cur, err := c.d.Docker.Inspect(ctx)
	if err != nil {
		return fail(OutcomeFailed, "inspect", hash, err)
	}
	if cur.Running && cur.Label == hash {
		c.d.Log.DebugContext(ctx, "radius converge", "outcome", "unchanged", "generation", genName)
		return c.d.Store.RecordOutcome(ctx, hash, OutcomeOK, "")
	}
	if storeDown && cur.Running {
		// The devices it could not read would be dropped: keep the running
		// container serving the generation it was built from (radius.md
		// §6), before anything is removed.
		return c.keep(ctx, cur.Label, devErr)
	}
	if err := c.renderGeneration(facts, netCA, leafPaths, leafCert, bridge, genName); err != nil {
		return fail(OutcomeFailed, "render", hash, err, "generation", genName)
	}
	in.GenDir = filepath.Join(c.d.RunDir, genName)
	args, err := RunArgs(in)
	if err != nil {
		return fail(OutcomeFailed, "args", hash, err, "generation", genName)
	}
	args = WithLabel(args, hash)
	steps := []struct {
		reason string
		do     func(context.Context) error
	}{
		{"network", c.d.Docker.EnsureNetwork},
		{"remove", c.d.Docker.Remove},
		{"run", func(ctx context.Context) error { return c.d.Docker.Start(ctx, args) }},
		{"ready", c.d.Docker.AwaitReady},
	}
	for _, s := range steps {
		if err := s.do(ctx); err != nil {
			return fail(OutcomeFailed, s.reason, hash, err, "generation", genName)
		}
	}
	if err := removeGenerations(c.d.RunDir, genName); err != nil {
		// The new container is serving; a stale generation left behind is
		// removed by the next converge.
		c.d.Log.WarnContext(ctx, "radius converge: remove old generations", "generation", genName, "err", err.Error())
	}
	if err := c.d.Store.RecordOutcome(ctx, hash, OutcomeOK, ""); err != nil {
		return err
	}
	c.d.Log.InfoContext(ctx, "radius converge", "outcome", "recreated", "generation", genName,
		"image", imageID, "ports", strings.Join(addrStrings(lan), ","))
	return nil
}

// keep records the running container's generation as kept, with its
// label as the hash, logs one WARN and returns err (F-1045-08).
func (c *Converger) keep(ctx context.Context, label string, err error) error {
	gen := label
	if len(gen) > 16 {
		gen = gen[:16]
	}
	if rerr := c.d.Store.RecordOutcome(ctx, label, OutcomeKept, reasonStoreUnavailable); rerr != nil {
		err = errors.Join(err, rerr)
	}
	c.d.Log.WarnContext(ctx, "radius converge: kept the running generation: the secret store is unavailable",
		"generation", gen, "err", err.Error())
	return err
}

// rebindLAN records the LAN addresses and, when one the devices may point
// at is gone, says so once. A record that fails is a WARN: the warnings it
// feeds are late, and the converge goes on.
func (c *Converger) rebindLAN(ctx context.Context, lan []netip.Addr) {
	rb, err := c.d.Store.RebindLAN(ctx, lan)
	if err != nil {
		c.d.Log.WarnContext(ctx, "radius converge: record the LAN addresses", "err", err.Error())
		return
	}
	if rb.Moved {
		c.d.Log.InfoContext(ctx, "radius: the LAN address changed", "old", strings.Join(addrStrings(rb.Old), ","),
			"new", strings.Join(addrStrings(lan), ","), "devices_warned", rb.Warned)
	}
}

// destroyClients destroys every client's secret.
func destroyClients(cs []Client) {
	for _, c := range cs {
		c.Secret.Destroy()
	}
}

// renderGeneration renders the generation and writes it as genName.
func (c *Converger) renderGeneration(f Facts, netCA *tlsca.CA, leaf tlsca.LeafPaths, leafCert []byte, bridge BridgeKey, genName string) error {
	keyBytes, err := os.ReadFile(leaf.KeyPath)
	if err != nil {
		return fmt.Errorf("radius: read the server leaf key: %w", err)
	}
	key := secret.New(keyBytes)
	clear(keyBytes)
	defer key.Destroy()
	// The generation holds the bridge key itself, and destroys it with
	// the generation; the caller's Destroy of it is then a no-op.
	g, err := Render(RenderInput{
		Facts: f, ServerCert: leafCert, ServerKey: key, NetworkCA: netCA.Cert,
		BridgeCert: bridge.CertPEM, BridgeKey: bridge.Key,
		ControlplaneCA: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.d.ControlplaneCA.Cert.Raw}),
	}, c.d.Rand)
	if err != nil {
		return err
	}
	defer g.Destroy()
	if err := os.MkdirAll(c.d.RunDir, 0o700); err != nil {
		return fmt.Errorf("radius: run dir: %w", err)
	}
	return writeGeneration(c.d.RunDir, genName, g, c.d.Owner, c.d.Chown)
}

// Disable removes the container, then sets enabled false and clears the
// recorded converge, then removes every generation, all under the
// converger's lock. A container that cannot be removed is an error and
// changes nothing. With the outcome cleared, a later enable reads as
// starting, with no alert, until its own converge records one
// (geekdojo/geekdojo-brain#1047, F-1047-07).
func (c *Converger) Disable(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.d.Docker.Remove(ctx); err != nil {
		c.d.Log.ErrorContext(ctx, "radius disable: remove the container", "err", err.Error())
		return err
	}
	if err := c.d.Store.SetEnabled(ctx, false); err != nil {
		c.d.Log.ErrorContext(ctx, "radius disable: record disabled", "err", err.Error())
		return err
	}
	if err := c.d.Store.RecordOutcome(ctx, "", "", ""); err != nil {
		c.d.Log.ErrorContext(ctx, "radius disable: clear the recorded converge", "err", err.Error())
		return err
	}
	if err := removeGenerations(c.d.RunDir, ""); err != nil {
		c.d.Log.ErrorContext(ctx, "radius disable: remove the generations", "err", err.Error())
		return err
	}
	c.d.Log.InfoContext(ctx, "radius disabled")
	return nil
}

// linkIPv4s is snap's link addresses as netip IPv4 addresses.
func linkIPv4s(snap lanaddr.Snapshot) []netip.Addr {
	var out []netip.Addr
	for _, ip := range snap.LinkIPs() {
		if a, ok := netip.AddrFromSlice(ip.To4()); ok {
			out = append(out, a)
		}
	}
	return out
}

func addrStrings(as []netip.Addr) []string {
	out := make([]string, len(as))
	for i, a := range as {
		out[i] = a.String()
	}
	return out
}

func fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// pemFingerprint is the sha256 of the first certificate in b's DER, or of
// b itself when it holds none.
func pemFingerprint(b []byte) string {
	if block, _ := pem.Decode(b); block != nil {
		if _, err := x509.ParseCertificate(block.Bytes); err == nil {
			return fingerprint(block.Bytes)
		}
	}
	return fingerprint(b)
}
