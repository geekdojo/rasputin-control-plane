package runnernet

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/geekdojo/rasputin-control-plane/agent/internal/atrest"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/tileschema"
)

// Netfilter is what the Service needs from the host's packet filter.
type Netfilter interface {
	Restore(ctx context.Context, f Family, input []byte) error
	Check(ctx context.Context, r Rule) (bool, error)
	Delete(ctx context.Context, r Rule) error
	FlushChain(ctx context.Context, f Family, table, chain string) error
	DeleteChain(ctx context.Context, f Family, table, chain string) error
	Save(ctx context.Context, f Family) ([]byte, error)
}

// Engine is what the Service needs from the container engine.
type Engine interface {
	Up(ctx context.Context, project, composePath string) error
	Down(ctx context.Context, project string) error
	WaitReady(ctx context.Context, container string) error
	CreateNetwork(ctx context.Context, name string, labels map[string]string) error
	RemoveNetwork(ctx context.Context, name string) error
	Leftovers(ctx context.Context, id UnitID) ([]string, error)
}

// Signal opens one subscription: a channel that receives when what the
// Service follows may have changed, and closes when the subscription ends.
type Signal func(ctx context.Context) (<-chan struct{}, error)

// The bounds #1219 passes. Each is far outside a normal start and only marks
// the step dead (ARCH-FACTS): a proxy is ready in seconds.
const (
	DefaultUpBound    = 10 * time.Minute
	DefaultReadyBound = 2 * time.Minute
)

// maxDeletes bounds Teardown's -D loop for one rule. A rule still present
// after that many deletes is reported, never looped on.
const maxDeletes = 64

// Options are the Service's collaborators and settings, all required.
type Options struct {
	// NodeID is this node's roster ID.
	NodeID string
	// RosterPath is the roster file (proto.RosterFilePath).
	RosterPath string
	// ReadFile reads the roster and each unit's policy.json.
	ReadFile func(string) ([]byte, error)
	// LANPrefix returns the node's LAN prefix (host.PrimaryLanCIDR), or "".
	LANPrefix func() string
	// RunDir holds each unit's directory (/run, a tmpfs).
	RunDir string
	// ProxyImage is the digest-pinned Squid image.
	ProxyImage string
	Netfilter  Netfilter
	Engine     Engine
	Logger     *slog.Logger
	Now        func() time.Time
	// UpBound bounds compose up, ReadyBound the wait for Squid's ready line.
	UpBound, ReadyBound time.Duration
	// OnBroken is told when a live unit can no longer be confirmed. It is
	// called with no lock held.
	OnBroken func(UnitID, error)
}

type unitState struct {
	policy      Policy
	fingerprint string
	rules       RuleSet
	rendered    bool  // rules match what was installed
	preparing   bool  // inside Prepare
	broken      error // non-nil: never confirmed again
	// att is what Prepare returned; nil for a unit this Service reloaded.
	att *Attachment
}

// Service prepares, verifies, rechecks and removes egress units.
type Service struct {
	o Options

	// nfMu serialises every change and check of the unit rules, so a
	// Recheck never re-creates a chain a Teardown is removing.
	nfMu sync.Mutex

	mu       sync.Mutex
	units    map[UnitID]*unitState
	watching bool
}

type persisted struct {
	Unit        string `json:"unit"`
	Spec        *Spec  `json:"spec"`
	LAN         string `json:"lan"`
	Fingerprint string `json:"fingerprint"`
}

// New builds a Service and reloads the units a previous agent left in
// RunDir. A unit whose policy.json is missing, unreadable or malformed is
// recorded as broken, logged, and reported to OnBroken: it fails Verify,
// refuses Prepare, is skipped by Recheck and is still removed by Teardown.
func New(o Options) (*Service, error) {
	var missing []string
	need := func(ok bool, name string) {
		if !ok {
			missing = append(missing, name)
		}
	}
	need(o.NodeID != "", "NodeID")
	need(o.RosterPath != "", "RosterPath")
	need(o.ReadFile != nil, "ReadFile")
	need(o.LANPrefix != nil, "LANPrefix")
	need(o.RunDir != "", "RunDir")
	need(o.Netfilter != nil, "Netfilter")
	need(o.Engine != nil, "Engine")
	need(o.Logger != nil, "Logger")
	need(o.Now != nil, "Now")
	need(o.UpBound > 0, "UpBound")
	need(o.ReadyBound > 0, "ReadyBound")
	need(o.OnBroken != nil, "OnBroken")
	if len(missing) > 0 {
		return nil, fmt.Errorf("runnernet: New is missing %s", strings.Join(missing, ", "))
	}
	if err := tileschema.ValidateImagePin(o.ProxyImage); err != nil {
		return nil, fmt.Errorf("runnernet: proxy image: %w", err)
	}
	s := &Service{o: o, units: map[UnitID]*unitState{}}
	broken, err := s.reload()
	if err != nil {
		return nil, err
	}
	for _, b := range broken {
		o.OnBroken(b.id, b.err)
	}
	return s, nil
}

type brokenUnit struct {
	id  UnitID
	err error
}

func (s *Service) reload() ([]brokenUnit, error) {
	entries, err := os.ReadDir(s.o.RunDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("runnernet: list %s: %w", s.o.RunDir, err)
	}
	var inv *Inventory
	if data, err := s.o.ReadFile(s.o.RosterPath); err == nil {
		if i, err := NewInventory(data, s.o.NodeID); err == nil {
			inv = &i
		}
		// An unreadable roster leaves the units unrendered: Verify refuses
		// them until a Recheck renders them from a roster it can read.
	}
	var broken []brokenUnit
	for _, e := range entries {
		k, id, ok := decodeName(e.Name())
		if !ok || k != kindProject || !e.IsDir() {
			continue
		}
		st, err := s.loadUnit(id, inv)
		if err != nil {
			r := refuse(ReasonNotConfirmed, id, fmt.Errorf("unit %s state: %w", id, err))
			s.o.Logger.Error("worker network unit state unreadable; the unit is broken",
				"unit", string(id), "reason", string(ReasonNotConfirmed), "err", err.Error())
			s.units[id] = &unitState{broken: r}
			broken = append(broken, brokenUnit{id, r})
			continue
		}
		s.units[id] = st
	}
	return broken, nil
}

func (s *Service) loadUnit(id UnitID, inv *Inventory) (*unitState, error) {
	data, err := s.o.ReadFile(filepath.Join(unitDir(s.o.RunDir, id), policyName))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", policyName, err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var p persisted
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("parse %s: %w", policyName, err)
	}
	if p.Unit != string(id) {
		return nil, fmt.Errorf("%s names unit %q", policyName, p.Unit)
	}
	var lan netip.Prefix
	if p.LAN != "" {
		if lan, err = netip.ParsePrefix(p.LAN); err != nil {
			return nil, fmt.Errorf("%s LAN prefix: %w", policyName, err)
		}
	}
	pol, err := ParsePolicy(p.Spec, lan)
	if err != nil {
		return nil, fmt.Errorf("%s policy: %w", policyName, err)
	}
	st := &unitState{policy: pol}
	if inv != nil && inv.Fingerprint == p.Fingerprint {
		st.rules, st.rendered, st.fingerprint = RenderRules(id, pol, *inv), true, p.Fingerprint
	}
	// Otherwise the fingerprint stays "", so the next Recheck re-renders.
	return st, nil
}

// lanPrefix is the node's LAN prefix now. One that does not parse is treated
// as none, which refuses Home network (no_lan).
func (s *Service) lanPrefix() netip.Prefix {
	p, err := netip.ParsePrefix(s.o.LANPrefix())
	if err != nil {
		return netip.Prefix{}
	}
	return p
}

// failure is a refused step, for the log and the returned Refusal.
type failure struct {
	reason       Reason
	step         string
	table, chain string
	err          error
}

func (s *Service) logRefusal(msg string, id UnitID, f failure) {
	errText := f.err.Error()
	var ee *proto.RunnerEntryError
	if errors.As(f.err, &ee) {
		errText = ee.LogRedacted() // no entry value is ever logged
	}
	args := []any{"unit", string(id), "reason", string(f.reason), "step", f.step}
	if f.table != "" {
		args = append(args, "table", f.table)
	}
	if f.chain != "" {
		args = append(args, "chain", f.chain)
	}
	args = append(args, "err", errText)
	s.o.Logger.Error(msg, args...)
}

// proxyLabelPrefix is the one prefix a proxy label may carry: the worker's
// scope labels (proto.RunnerWorkerScopeLabels).
const proxyLabelPrefix = "io.rasputin.runner."

// workerLabel is the label that marks a worker; a proxy never carries it.
const workerLabel = "io.rasputin.runner.worker"

// checkProxyLabels refuses a key outside proxyLabelPrefix, the worker label,
// and the unit label. Its errors name the key, never its value.
func checkProxyLabels(labels map[string]string) error {
	for _, k := range slices.Sorted(maps.Keys(labels)) {
		switch {
		case k == LabelUnit:
			return sentencef("The proxy label %q would override the unit label.", k)
		case k == workerLabel:
			return sentencef("The proxy may not carry the worker label %q.", k)
		case !strings.HasPrefix(k, proxyLabelPrefix):
			return sentencef("The proxy label %q is outside %s.", k, proxyLabelPrefix)
		}
	}
	return nil
}

// Prepare builds and confirms the unit for one worker and returns how the
// worker attaches to it. labels go on the proxy beside LabelUnit: the
// worker's scope labels, so the agent's exclusivity check counts the proxy as
// the worker's own. It refuses before running any command when the labels
// are not scope labels, the Service is not watching, the unit exists, the
// policy or the LAN prefix is missing or invalid, or the roster cannot be
// read. Every rule is installed and confirmed before any bridge exists; on
// any later failure the unit is torn down and the teardown's error joined.
func (s *Service) Prepare(ctx context.Context, id UnitID, spec *Spec, labels map[string]string) (Attachment, error) {
	start := s.o.Now()
	refused := func(f failure) (Attachment, error) {
		s.logRefusal("worker network not prepared", id, f)
		return Attachment{}, refuse(f.reason, id, f.err)
	}
	if !id.valid() {
		return refused(failure{reason: ReasonUnknownUnit, step: "unit", err: sentencef("The worker network unit ID %q is not valid.", string(id))})
	}
	if err := checkProxyLabels(labels); err != nil {
		return refused(failure{reason: ReasonInvalidLabels, step: "labels", err: err})
	}
	s.mu.Lock()
	watching, exists := s.watching, s.units[id] != nil
	s.mu.Unlock()
	if !watching {
		return refused(failure{reason: ReasonNotWatching, step: "watch", err: sentencef("The worker network service is not following the cluster roster, so no worker can start.")})
	}
	if exists {
		return refused(failure{reason: ReasonExists, step: "unit", err: sentencef("The worker network unit %s already exists.", id)})
	}
	pol, err := ParsePolicy(spec, s.lanPrefix())
	if err != nil {
		return refused(failure{reason: ReasonOf(err), step: "policy", err: err})
	}
	data, err := s.o.ReadFile(s.o.RosterPath)
	if err != nil {
		return refused(failure{reason: ReasonNoInventory, step: "roster", err: fmt.Errorf("read cluster roster: %w", err)})
	}
	inv, err := NewInventory(data, s.o.NodeID)
	if err != nil {
		return refused(failure{reason: ReasonNoInventory, step: "roster", err: err})
	}

	// Checked again under the lock that claims the unit: a concurrent
	// Prepare of the same ID, or the watch ending, while the inputs were read.
	s.mu.Lock()
	watching, exists = s.watching, s.units[id] != nil
	if watching && !exists {
		s.units[id] = &unitState{policy: pol, preparing: true}
	}
	s.mu.Unlock()
	if !watching {
		return refused(failure{reason: ReasonNotWatching, step: "watch", err: sentencef("The worker network service is not following the cluster roster, so no worker can start.")})
	}
	if exists {
		return refused(failure{reason: ReasonExists, step: "unit", err: sentencef("The worker network unit %s already exists.", id)})
	}

	// From here every failure tears the unit down.
	failed := func(f failure) (Attachment, error) {
		s.logRefusal("worker network not prepared", id, f)
		r := refuse(f.reason, id, f.err)
		if terr := s.Teardown(context.WithoutCancel(ctx), id); terr != nil {
			s.setBroken(id, r)
			return Attachment{}, errors.Join(r, terr)
		}
		return Attachment{}, r
	}

	rs := RenderRules(id, pol, inv)
	if f, ok := s.install(ctx, rs); !ok {
		return failed(f)
	}

	dir := unitDir(s.o.RunDir, id)
	composePath := filepath.Join(dir, composeName)
	if f, ok := s.writeFiles(id, pol, inv, dir, composePath, labels); !ok {
		return failed(f)
	}

	upCtx, cancel := context.WithTimeout(ctx, s.o.UpBound)
	err = s.o.Engine.Up(upCtx, names(id).Project, composePath)
	cancel()
	if err != nil {
		return failed(failure{reason: ReasonProxy, step: "up", err: err})
	}
	readyCtx, cancel := context.WithTimeout(ctx, s.o.ReadyBound)
	err = s.o.Engine.WaitReady(readyCtx, names(id).Proxy)
	cancel()
	if err != nil {
		return failed(failure{reason: ReasonProxy, step: "ready", err: err})
	}
	if pol.anySwitch() {
		if err := s.o.Engine.CreateNetwork(ctx, names(id).Switch, map[string]string{LabelUnit: string(id)}); err != nil {
			return failed(failure{reason: ReasonProxy, step: "switch network", err: err})
		}
	}

	s.nfMu.Lock()
	f, ok := s.verifyRules(ctx, rs)
	s.nfMu.Unlock()
	if !ok {
		return failed(f)
	}

	att := attachment(id, pol, inv, composePath)
	kept := att.clone()
	s.mu.Lock()
	s.units[id] = &unitState{policy: pol, fingerprint: inv.Fingerprint, rules: rs, rendered: true, att: &kept}
	s.mu.Unlock()

	s.o.Logger.Info("worker network prepared",
		"unit", string(id),
		"home", pol.Home, "mesh", pol.Mesh, "console", pol.Console,
		"mode", pol.Mode,
		"home_entries", len(pol.spec.HomeEntries), "mesh_entries", len(pol.spec.MeshEntries),
		"egress_entries", pol.ownerEgress,
		"fingerprint", inv.Fingerprint[:12],
		"rules", len(rs.Checks),
		"duration", s.o.Now().Sub(start))
	return att, nil
}

// Attachment is what Prepare returned for id, read-only: a copy, with no
// command run. A unit that is not prepared by this Service (never prepared,
// torn down, broken, or reloaded from the run directory by a new Service) is
// unknown_unit.
func (s *Service) Attachment(id UnitID) (Attachment, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.units[id]
	if st == nil || st.att == nil || st.broken != nil {
		return Attachment{}, refuse(ReasonUnknownUnit, id, sentencef("The worker network unit %q is not prepared.", string(id)))
	}
	return st.att.clone(), nil
}

// install commits both families and confirms every rule.
func (s *Service) install(ctx context.Context, rs RuleSet) (failure, bool) {
	s.nfMu.Lock()
	defer s.nfMu.Unlock()
	if err := s.o.Netfilter.Restore(ctx, IPv4, rs.Restore4); err != nil {
		return failure{reason: ReasonRules, step: "restore", table: "ipv4 raw,mangle", err: err}, false
	}
	if err := s.o.Netfilter.Restore(ctx, IPv6, rs.Restore6); err != nil {
		return failure{reason: ReasonRules, step: "restore", table: "ipv6 mangle", err: err}, false
	}
	return s.confirm(ctx, rs, "confirm")
}

func (s *Service) confirm(ctx context.Context, rs RuleSet, step string) (failure, bool) {
	for _, r := range rs.Checks {
		ok, err := s.o.Netfilter.Check(ctx, r)
		if err == nil && !ok {
			err = fmt.Errorf("rule %q is not present", r.saveLine())
		}
		if err != nil {
			return failure{reason: ReasonNotConfirmed, step: step, table: familyName(r.Family) + " " + r.Table, chain: r.Chain, err: err}, false
		}
	}
	return failure{}, true
}

func (s *Service) writeFiles(id UnitID, pol Policy, inv Inventory, dir, composePath string, labels map[string]string) (failure, bool) {
	fail := func(err error) (failure, bool) {
		return failure{reason: ReasonProxy, step: "files", err: err}, false
	}
	if err := atrest.EnsureSecretDir(dir); err != nil {
		return fail(err)
	}
	// Public by design: Squid reads it as uid 13 (proxy) through a read-only
	// bind of the file itself, which checks only the file's own mode, and it
	// holds the mode's host list, never a secret.
	if err := atrest.WritePublicFile(filepath.Join(dir, squidConfName), RenderSquidConf(pol, inv)); err != nil {
		return fail(err)
	}
	cj, err := RenderCompose(id, pol, s.o.ProxyImage, s.o.RunDir, labels)
	if err != nil {
		return fail(err)
	}
	if err := atrest.WriteSecretFile(composePath, cj); err != nil {
		return fail(err)
	}
	spec := cloneSpec(pol.spec)
	pj, err := json.Marshal(persisted{Unit: string(id), Spec: &spec, LAN: prefixText(pol.LAN), Fingerprint: inv.Fingerprint})
	if err != nil {
		return fail(fmt.Errorf("encode %s: %w", policyName, err))
	}
	if err := atrest.WriteSecretFile(filepath.Join(dir, policyName), pj); err != nil {
		return fail(err)
	}
	return failure{}, true
}

func prefixText(p netip.Prefix) string {
	if !p.IsValid() {
		return ""
	}
	return p.String()
}

// Verify confirms a prepared unit: every rule passes -C, and nothing ahead of
// its rules in raw PREROUTING, mangle FORWARD and ip6 mangle PREROUTING can
// let a packet past them. Call it immediately before the JIT is written.
func (s *Service) Verify(ctx context.Context, id UnitID) error {
	s.mu.Lock()
	st := s.units[id]
	var cp unitState
	if st != nil {
		cp = *st
	}
	s.mu.Unlock()
	switch {
	case !id.valid() || st == nil:
		return refuse(ReasonUnknownUnit, id, sentencef("The worker network unit %q is not known.", string(id)))
	case cp.broken != nil:
		return refuse(ReasonNotConfirmed, id, fmt.Errorf("unit %s is broken: %w", id, cp.broken))
	case cp.preparing || !cp.rendered:
		return refuse(ReasonNotConfirmed, id, fmt.Errorf("unit %s is not prepared", id))
	}
	s.nfMu.Lock()
	f, ok := s.verifyRules(ctx, cp.rules)
	s.nfMu.Unlock()
	if !ok {
		return refuse(ReasonNotConfirmed, id, f.err)
	}
	return nil
}

// verifyRules is Verify's check; the caller holds nfMu.
func (s *Service) verifyRules(ctx context.Context, rs RuleSet) (failure, bool) {
	if f, ok := s.confirm(ctx, rs, "verify"); !ok {
		return f, false
	}
	type at struct {
		f            Family
		table, chain string
	}
	ours := map[at][]string{}
	for _, r := range rs.Checks {
		if r.Chain == chainPre || r.Chain == chainFwd {
			k := at{r.Family, r.Table, r.Chain}
			ours[k] = append(ours[k], r.saveLine())
		}
	}
	for _, fam := range []Family{IPv4, IPv6} {
		out, err := s.o.Netfilter.Save(ctx, fam)
		if err != nil {
			return failure{reason: ReasonNotConfirmed, step: "verify", table: familyName(fam), err: err}, false
		}
		sv, err := parseSave(out)
		if err != nil {
			return failure{reason: ReasonNotConfirmed, step: "verify", table: familyName(fam), err: err}, false
		}
		keys := make([]at, 0, len(ours))
		for k := range ours {
			if k.f == fam {
				keys = append(keys, k)
			}
		}
		sort.Slice(keys, func(i, j int) bool { return keys[i].table+keys[i].chain < keys[j].table+keys[j].chain })
		for _, k := range keys {
			if err := checkOrder(fam, k.table, k.chain, sv[k.table][k.chain], ours[k]); err != nil {
				return failure{reason: ReasonNotConfirmed, step: "verify", table: familyName(fam) + " " + k.table, chain: k.chain, err: err}, false
			}
		}
	}
	return failure{}, true
}

func (s *Service) setBroken(id UnitID, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if st := s.units[id]; st != nil {
		st.broken, st.preparing = err, false
	}
}

// Recheck brings every live unit in line with the roster. When the roster's
// fingerprint has changed, each unit's chains are re-rendered from its frozen
// policy and committed in one mangle restore whose declarations flush and
// refill them at once; then every unit is verified. A failed restore or
// verify logs ERROR and calls OnBroken. An absent or malformed roster keeps
// every rule and logs ERROR; Prepare then refuses (no_inventory).
func (s *Service) Recheck(ctx context.Context) {
	data, err := s.o.ReadFile(s.o.RosterPath)
	var inv Inventory
	if err == nil {
		inv, err = NewInventory(data, s.o.NodeID)
	}
	if err != nil {
		s.o.Logger.Error("worker network recheck: cluster roster unreadable; the rules are kept",
			"reason", string(ReasonNoInventory), "err", err.Error())
		return
	}
	var broken []brokenUnit
	s.nfMu.Lock()
	s.mu.Lock()
	ids := make([]UnitID, 0, len(s.units))
	for id, st := range s.units {
		if !st.preparing && st.broken == nil {
			ids = append(ids, id)
		}
	}
	s.mu.Unlock()
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	for _, id := range ids {
		s.mu.Lock()
		cp := *s.units[id]
		s.mu.Unlock()
		if cp.fingerprint != inv.Fingerprint {
			rs := RenderRules(id, cp.policy, inv)
			if err := s.o.Netfilter.Restore(ctx, IPv4, rs.Chains4); err != nil {
				broken = append(broken, s.breakUnit(id, failure{reason: ReasonRules, step: "rerender", table: "ipv4 mangle", err: err}))
				continue
			}
			cp.rules, cp.rendered, cp.fingerprint = rs, true, inv.Fingerprint
			s.mu.Lock()
			*s.units[id] = cp
			s.mu.Unlock()
			s.o.Logger.Info("worker network re-rendered for a roster change",
				"unit", string(id), "fingerprint", inv.Fingerprint[:12], "rules", len(rs.Checks))
		}
		if f, ok := s.verifyRules(ctx, cp.rules); !ok {
			broken = append(broken, s.breakUnit(id, f))
		}
	}
	s.nfMu.Unlock()
	for _, b := range broken {
		s.o.OnBroken(b.id, b.err)
	}
}

func (s *Service) breakUnit(id UnitID, f failure) brokenUnit {
	s.logRefusal("worker network unit broken", id, f)
	r := refuse(f.reason, id, f.err)
	s.setBroken(id, r)
	return brokenUnit{id, r}
}

// Teardown removes a unit: the Compose project first, then the switch
// network (one that does not exist is fine), and only when nothing of the
// unit remains, every exact rule, its chains and its directory. While
// anything remains it keeps every rule and returns residue naming it. It is
// idempotent and needs no state, so it removes a unit Prepare never finished.
func (s *Service) Teardown(ctx context.Context, id UnitID) error {
	if !id.valid() {
		return refuse(ReasonUnknownUnit, id, sentencef("The worker network unit ID %q is not valid.", string(id)))
	}
	n := names(id)
	var remain []string
	if err := s.o.Engine.Down(ctx, n.Project); err != nil {
		remain = append(remain, "compose project "+n.Project+" ("+err.Error()+")")
	}
	if err := s.o.Engine.RemoveNetwork(ctx, n.Switch); err != nil {
		remain = append(remain, "network "+n.Switch+" ("+err.Error()+")")
	}
	left, err := s.o.Engine.Leftovers(ctx, id)
	if err != nil {
		remain = append(remain, "unknown objects ("+err.Error()+")")
	}
	remain = append(remain, left...)
	if len(remain) > 0 {
		s.o.Logger.Error("worker network residue; the rules are kept",
			"unit", string(id), "reason", string(ReasonResidue), "objects", strings.Join(remain, "; "))
		return refuse(ReasonResidue, id, fmt.Errorf("unit %s still has %s; its rules are kept", id, strings.Join(remain, "; ")))
	}

	s.nfMu.Lock()
	defer s.nfMu.Unlock()
	var errs []error
	// The save output says which rules exist. -C is run only on those: on a
	// rule whose jump target or table is absent it fails rather than
	// answering "absent".
	present := map[Family]saved{}
	for _, fam := range []Family{IPv4, IPv6} {
		out, err := s.o.Netfilter.Save(ctx, fam)
		var sv saved
		if err == nil {
			sv, err = parseSave(out)
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		present[fam] = sv
	}
	if len(errs) == 0 {
		for _, r := range topRules(id, true) {
			if !contains(present[r.Family][r.Table][r.Chain], r.saveLine()) {
				continue
			}
			if err := s.deleteAll(ctx, r); err != nil {
				errs = append(errs, err)
			}
		}
	}
	if len(errs) == 0 {
		for _, ch := range []string{n.WorkerChain, n.EgressChain} {
			if _, ok := present[IPv4][tableMangle][ch]; !ok {
				continue
			}
			if err := s.o.Netfilter.FlushChain(ctx, IPv4, tableMangle, ch); err != nil {
				errs = append(errs, err)
			} else if err := s.o.Netfilter.DeleteChain(ctx, IPv4, tableMangle, ch); err != nil {
				errs = append(errs, err)
			}
		}
	}
	if len(errs) == 0 {
		if err := os.RemoveAll(unitDir(s.o.RunDir, id)); err != nil {
			errs = append(errs, fmt.Errorf("remove the unit directory: %w", err))
		}
	}
	var residue []string
	if len(errs) == 0 {
		for _, fam := range []Family{IPv4, IPv6} {
			out, err := s.o.Netfilter.Save(ctx, fam)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			residue = append(residue, residueIn(out, id)...)
		}
	}
	if len(errs) > 0 || len(residue) > 0 {
		e := errors.Join(errs...)
		if len(residue) > 0 {
			e = errors.Join(e, fmt.Errorf("rules remain: %s", strings.Join(residue, "; ")))
		}
		s.o.Logger.Error("worker network residue after removing its rules",
			"unit", string(id), "reason", string(ReasonResidue), "objects", strings.Join(residue, "; "), "err", e.Error())
		r := refuse(ReasonResidue, id, fmt.Errorf("unit %s: %w", id, e))
		s.setBroken(id, r)
		return r
	}
	s.mu.Lock()
	delete(s.units, id)
	s.mu.Unlock()
	s.o.Logger.Info("worker network removed", "unit", string(id))
	return nil
}

// deleteAll deletes every copy of r, checking with -C before each -D.
func (s *Service) deleteAll(ctx context.Context, r Rule) error {
	for i := 0; i < maxDeletes; i++ {
		ok, err := s.o.Netfilter.Check(ctx, r)
		if err != nil {
			return err
		}
		if !ok {
			return nil
		}
		if err := s.o.Netfilter.Delete(ctx, r); err != nil {
			return err
		}
	}
	return fmt.Errorf("rule %q is still present after %d deletes", r.saveLine(), maxDeletes)
}

// Run subscribes to every signal, then sets the Service watching and calls
// one Recheck per signal until ctx ends. A subscription that fails or ends
// stops the watch: Run logs ERROR and returns, and Prepare refuses from then
// on (not_watching).
func (s *Service) Run(ctx context.Context, signals ...Signal) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var chans []<-chan struct{}
	for i, sig := range signals {
		ch, err := sig(ctx)
		if err != nil {
			s.o.Logger.Error("worker network watch could not subscribe; no worker can start", "signal", i, "err", err.Error())
			return fmt.Errorf("runnernet: subscribe signal %d: %w", i, err)
		}
		chans = append(chans, ch)
	}
	if len(chans) == 0 {
		return errors.New("runnernet: Run needs at least one signal")
	}
	s.setWatching(true)
	defer s.setWatching(false)

	fired := make(chan struct{}, 1)
	ended := make(chan int, len(chans))
	for i, ch := range chans {
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case _, ok := <-ch:
					if !ok {
						ended <- i
						return
					}
					select {
					case fired <- struct{}{}:
					default: // one is pending; the Recheck reads everything
					}
				}
			}
		}()
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-fired:
			s.Recheck(ctx)
		case i := <-ended:
			if ctx.Err() != nil {
				return nil
			}
			s.o.Logger.Error("worker network watch ended; no worker can start", "signal", i)
			return fmt.Errorf("runnernet: signal %d ended", i)
		}
	}
}

func (s *Service) setWatching(v bool) {
	s.mu.Lock()
	s.watching = v
	s.mu.Unlock()
}

func contains(lines []string, l string) bool {
	for _, x := range lines {
		if x == l {
			return true
		}
	}
	return false
}
