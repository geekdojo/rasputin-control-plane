package bmc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/geekdojo/rasputin-control-plane/agent/internal/atrest"
	"github.com/geekdojo/rasputin-control-plane/agent/internal/mdns"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// The BMC's network endpoint (geekdojo/geekdojo-brain#1300).
//
// A network BMC — today the Turing Pi's — sits on the LAN at an address it
// takes by DHCP. The runner pool denies it to every worker through the
// cluster roster, as a RosterRoleBMC line under the BMC host's id, and the
// api builds that line only from what the configured BMC host reports. So the
// BMC host's agent resolves the endpoint and reports the addresses under
// proto.MetadataBMCEndpointAddrs.
//
// The reported set fails closed: a failed resolve, a backend swap to an
// endpoint that does not resolve yet, and an agent restart all keep the last
// good set, persisted beside config.json. Only a deconfigure clears it.

// endpointAddrsFile persists the last good endpoint set in the BMC state dir.
const endpointAddrsFile = "endpoint-addrs.json"

// mdnsResolveTimeout bounds the one mDNS query a resolve makes: the same
// bound the Turing Pi dialer uses.
const mdnsResolveTimeout = 3 * time.Second

// networkEndpoint is a backend whose BMC is reached over the network. It
// returns the endpoint's host part, a name or a literal address, with no
// port. A backend on a local bus (BitScope, the mock) does not implement it,
// so it has no endpoint set.
type networkEndpoint interface {
	Endpoint() string
}

// Endpoint is the Turing Pi's host: "tp.local" for "https://tp.local:8443".
func (t *TuringPiBackend) Endpoint() string { return t.base.Hostname() }

// Resolver resolves a BMC endpoint's name to its addresses.
type Resolver interface {
	Resolve(ctx context.Context, host string) ([]netip.Addr, error)
}

// hostResolver is the one resolution order the BMC code uses, for the
// Turing Pi dialer and for the endpoint watch alike: a literal address as
// is, mDNS first for a .local name, then the OS resolver.
type hostResolver struct {
	mdns        func(name string, timeout time.Duration) (string, error)
	lookup      func(ctx context.Context, host string) ([]netip.Addr, error)
	mdnsTimeout time.Duration
}

// systemHostResolver is hostResolver over the real mDNS and OS resolvers.
func systemHostResolver(mdnsTimeout time.Duration) hostResolver {
	return hostResolver{
		mdns: mdns.Resolve,
		lookup: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		},
		mdnsTimeout: mdnsTimeout,
	}
}

// resolveHost resolves host. mdnsErr is why mDNS gave no answer for a .local
// name before the OS resolver was asked; err is the final failure.
func (r hostResolver) resolveHost(ctx context.Context, host string) (addrs []netip.Addr, mdnsErr, err error) {
	if a, perr := netip.ParseAddr(host); perr == nil {
		return []netip.Addr{a}, nil, nil
	}
	if strings.HasSuffix(strings.ToLower(host), ".local") {
		ip, rerr := r.mdns(host, r.mdnsTimeout)
		if rerr == nil && ip != "" {
			a, perr := netip.ParseAddr(ip)
			if perr == nil {
				return []netip.Addr{a}, nil, nil
			}
			rerr = fmt.Errorf("mdns: the answer is not an address")
		}
		mdnsErr = rerr
	}
	addrs, err = r.lookup(ctx, host)
	return addrs, mdnsErr, err
}

// resolver is the Resolver the agent's composition root builds.
type resolver struct {
	hr  hostResolver
	log *slog.Logger
}

// NewResolver returns the BMC endpoint resolver over the real mDNS and OS
// resolvers, logging an mDNS fallback through log.
func NewResolver(log *slog.Logger) Resolver {
	return resolver{hr: systemHostResolver(mdnsResolveTimeout), log: log}
}

func (r resolver) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	addrs, mdnsErr, err := r.hr.resolveHost(ctx, host)
	if mdnsErr != nil {
		// Debug, not warn: the watch re-resolves every minute, and the
		// outcome that matters is logged by the watch itself.
		r.log.DebugContext(ctx, "bmc: mDNS did not resolve the BMC endpoint; trying the OS resolver",
			"endpoint", host, "err", mdnsErr.Error())
	}
	return addrs, err
}

// persistedEndpoint is endpointAddrsFile's content.
type persistedEndpoint struct {
	Endpoint string   `json:"endpoint"`
	Addrs    []string `json:"addrs"`
}

// loadEndpointSet reads the persisted set. A missing file is an empty set;
// a malformed or unreadable one is an empty set and a warn line.
func loadEndpointSet(stateDir string, log *slog.Logger) (string, []netip.Addr) {
	path := filepath.Join(stateDir, endpointAddrsFile)
	buf, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	var p persistedEndpoint
	if err == nil {
		err = json.Unmarshal(buf, &p)
	}
	var addrs []netip.Addr
	for _, s := range p.Addrs {
		if err != nil {
			break
		}
		var a netip.Addr
		a, err = proto.ParseRosterAddr(s)
		addrs = append(addrs, a)
	}
	if err != nil {
		log.Warn("bmc: the persisted BMC endpoint addresses could not be read; none are reported until the endpoint resolves",
			"path", path, "err", err.Error())
		return "", nil
	}
	return p.Endpoint, addrs
}

// persistEndpointSet writes the set at 0600 through atrest.
func persistEndpointSet(stateDir, endpoint string, addrs []netip.Addr) error {
	buf, err := json.MarshalIndent(persistedEndpoint{Endpoint: endpoint, Addrs: addrStrings(addrs)}, "", "  ")
	if err != nil {
		return err
	}
	return atrest.WriteSecretFile(filepath.Join(stateDir, endpointAddrsFile), buf)
}

func clearEndpointSet(stateDir string) error {
	err := os.Remove(filepath.Join(stateDir, endpointAddrsFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func addrStrings(as []netip.Addr) []string {
	if len(as) == 0 {
		return nil
	}
	out := make([]string, len(as))
	for i, a := range as {
		out[i] = a.String()
	}
	return out
}

// WatchEndpoint keeps the reported endpoint set current. It resolves once at
// entry, on every backend swap, and on every recheck signal, and returns when
// ctx is done. Where recheck comes from, and how often it fires, is the
// caller's: this package holds no clock.
//
// A resolve that succeeds with a different set replaces the set, persists it
// and re-registers. A failed resolve keeps the set, so the BMC stays denied
// at its last known address (ERR-CLOSED). After a swap to a new endpoint the
// old set stays reported until the new one resolves.
func (h *Host) WatchEndpoint(ctx context.Context, r Resolver, recheck <-chan struct{}, log *slog.Logger) {
	h.refreshEndpoint(ctx, r, log)
	for {
		select {
		case <-ctx.Done():
			return
		case <-recheck:
		case <-h.swapped:
		}
		h.refreshEndpoint(ctx, r, log)
	}
}

// currentEndpoint is the active backend's endpoint, "" for none.
func (h *Host) currentEndpoint() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	if ne, ok := h.backend.(networkEndpoint); ok {
		return ne.Endpoint()
	}
	return ""
}

func (h *Host) refreshEndpoint(ctx context.Context, r Resolver, log *slog.Logger) {
	ep := h.currentEndpoint()
	if ep == "" {
		return
	}
	var got []netip.Addr
	var err error
	if a, perr := netip.ParseAddr(ep); perr == nil {
		got = []netip.Addr{a}
	} else {
		got, err = r.Resolve(ctx, ep)
	}
	if ctx.Err() != nil {
		return
	}
	var valid []netip.Addr
	if err == nil {
		for _, a := range got {
			a = a.Unmap()
			if verr := proto.ValidRosterAddr(a); verr != nil {
				log.WarnContext(ctx, "bmc: a resolved BMC endpoint address is dropped: the roster cannot list it",
					"endpoint", ep, "err", "address "+a.String()+" "+verr.Error())
				continue
			}
			valid = append(valid, a)
		}
		slices.SortFunc(valid, func(x, y netip.Addr) int { return x.Compare(y) })
		valid = slices.Compact(valid)
		if len(valid) == 0 {
			err = errors.New("no usable address")
		}
	}

	h.mu.Lock()
	if err != nil {
		kept := addrStrings(h.addrs)
		h.mu.Unlock()
		log.WarnContext(ctx, "bmc: the BMC endpoint could not be resolved; the last resolved addresses stay reported",
			"endpoint", ep, "err", err.Error(), "kept", kept)
		return
	}
	if ne, ok := h.backend.(networkEndpoint); !ok || ne.Endpoint() != ep {
		// Swapped or deconfigured during the resolve; the swap's own signal
		// resolves the new endpoint.
		h.mu.Unlock()
		return
	}
	if ep == h.endpoint && slices.Equal(valid, h.addrs) {
		h.mu.Unlock()
		return
	}
	h.endpoint, h.addrs = ep, valid
	if perr := persistEndpointSet(h.stateDir, ep, valid); perr != nil {
		log.ErrorContext(ctx, "bmc: the BMC endpoint addresses could not be persisted; they are still reported",
			"path", filepath.Join(h.stateDir, endpointAddrsFile), "err", perr.Error())
	}
	rereg := h.rereg
	h.mu.Unlock()
	log.InfoContext(ctx, "bmc: the BMC endpoint resolves to new addresses", "endpoint", ep, "addrs", addrStrings(valid))
	if rereg != nil {
		rereg()
	}
}

// signalSwap asks the watch to resolve the new backend's endpoint.
func (h *Host) signalSwap() {
	select {
	case h.swapped <- struct{}{}:
	default:
	}
}
