package runnerpools

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// BMCHost reads the cluster's configured BMC host, the setup setting
// bmc.host_node_id (geekdojo/geekdojo-brain#1233). "" with a nil error is no
// BMC host configured; an error is a setting that could not be read, which is
// never taken as "". FormerHosts reads the former BMC hosts not yet confirmed
// switched off (bmc.former_hosts, parsed by bmc.FormerHosts); an error is a
// list that could not be read or parsed, never an empty list.
type BMCHost interface {
	Host(ctx context.Context) (string, error)
	FormerHosts(ctx context.Context) ([]string, error)
}

// hostFacts are the cluster facts neverAllowed reads, gathered before it is
// called so the rule stays pure.
type hostFacts struct {
	// BMCHost is the configured BMC host, "" when none is configured.
	BMCHost string
	// FormerHosts are the former BMC hosts not yet confirmed switched off
	// (geekdojo/geekdojo-brain#1233, F-1233-73).
	FormerHosts []string
}

// isBMCHost reports whether id is the configured BMC host.
func (f hostFacts) isBMCHost(id string) bool { return f.BMCHost != "" && id == f.BMCHost }

// isFormerHost reports whether id is a former BMC host still switching off.
func (f hostFacts) isFormerHost(id string) bool { return slices.Contains(f.FormerHosts, id) }

// readHostFacts is the one read of the facts neverAllowed and
// coordinatorRefusal take: the BMC host, then the former hosts. Either read
// failing is an error, never "no BMC host" or "no former host" (ERR-CLOSED).
// The reader's error is returned as it is: each caller wraps it, and
// bmc.FormerHosts' error already names its setting.
func readHostFacts(ctx context.Context, b BMCHost) (hostFacts, error) {
	host, err := b.Host(ctx)
	if err != nil {
		return hostFacts{}, err
	}
	former, err := b.FormerHosts(ctx)
	if err != nil {
		return hostFacts{}, err
	}
	return hostFacts{BMCHost: host, FormerHosts: former}, nil
}

// The sentences for the BMC host kept away from a runner pool, one source
// for the boards rule and the coordinator's: the node, then what it cannot
// be. Bryce, 2027-01-01: "keep the bmc host away from the github runners
// regardless of coordinator or job runner".
const (
	msgBMCHostIs          = "Node %s is the cluster's BMC host, so "
	msgBMCHostBoard       = msgBMCHostIs + "it cannot also be one of its boards."
	msgBMCHostCoordinator = msgBMCHostIs + "the runner pool's coordinator cannot run on it."
	// A former BMC host stays barred until it confirms its BMC is off
	// (F-1233-73). There is no remedy to offer: the control plane sends the
	// off itself, again each time the node registers.
	msgFormerHostIs          = "Node %s is still switching off from being the cluster's BMC host, so "
	msgFormerHostBoard       = msgFormerHostIs + "it cannot be one of its boards yet."
	msgFormerHostCoordinator = msgFormerHostIs + "the runner pool's coordinator cannot run on it yet."
)

// coordinatorRefusal is why node cannot run a runner pool's coordinator
// under f, or "" when the BMC host rule allows it.
func coordinatorRefusal(node string, f hostFacts) string {
	switch {
	case f.isBMCHost(node):
		return fmt.Sprintf(msgBMCHostCoordinator, node)
	case f.isFormerHost(node):
		return fmt.Sprintf(msgFormerHostCoordinator, node)
	}
	return ""
}

// CoordinatorRefusal is why node cannot run a runner pool's coordinator, or
// "" when it can: the catalog install's check. It reads the BMC host through
// the same injected reader as the boards rule, so the install, the drawer's
// CoordinatorExclusion and SetMembers share one reader of it. A BMC host
// setting or former-host list that cannot be read is an error, never "no BMC
// host".
func (h *Holds) CoordinatorRefusal(ctx context.Context, node string) (string, error) {
	f, err := readHostFacts(ctx, h.d.BMC)
	if err != nil {
		return "", fmt.Errorf("runnerpools: read the BMC host: %w", err)
	}
	return coordinatorRefusal(node, f), nil
}

// msgBMCHostRunsCoordinator is why a node running a runner pool's
// coordinator cannot become the BMC host: the node, then the app.
const msgBMCHostRunsCoordinator = "Node %s runs the runner pool coordinator %s, so it cannot be the BMC host. Remove the coordinator's app, or choose another node."

// isCoordinator reports whether a is a runner pool's coordinator: the grant
// grants it, or its version's record is pending. A check that failed is an
// error, never "not a coordinator".
func isCoordinator(ctx context.Context, g GrantChecker, a *apps.App) (bool, error) {
	_, err := g.Check(ctx, a)
	var gr *GrantRefusal
	switch {
	case err == nil:
		return true, nil
	case errors.As(err, &gr):
		return errors.Is(gr.Err, ErrRecordPending), nil
	}
	return false, err
}

// BMCHostRefusals is, for each of nodes that runs a runner pool's
// coordinator, why it cannot become the BMC host (the other direction of
// CoordinatorRefusal). An error is an app list or grant check that failed,
// which the caller refuses on, never "no coordinator".
func (h *Holds) BMCHostRefusals(ctx context.Context, nodes []string) (map[string]string, error) {
	all, err := h.d.Apps.List(ctx)
	if err != nil {
		return nil, fmt.Errorf("runnerpools: list apps: %w", err)
	}
	out := map[string]string{}
	for _, a := range all {
		if _, done := out[a.TargetNode]; done || !slices.Contains(nodes, a.TargetNode) {
			continue
		}
		coord, err := isCoordinator(ctx, h.d.Grant, a)
		if err != nil {
			return nil, fmt.Errorf("runnerpools: check app %s: %w", a.ID, err)
		}
		if coord {
			out[a.TargetNode] = fmt.Sprintf(msgBMCHostRunsCoordinator, a.TargetNode, a.Name)
		}
	}
	return out, nil
}

// neverAllowed is the one rule for hosts that may never be a pool's boards:
// a node whose role takes no apps (the control plane, the firewall, storage)
// and the configured BMC host, each its own case. It answers the owner's
// sentence, or "" for a host it does not refuse; an absent node (n nil) is
// not its question. The product has no per-node protected flag: these two
// are what "protected" means. The pool's coordinator node is not refused;
// the docs advise a separate node for it (Bryce, 2027-01-01: "for higher
// security, run your coordinator on an independent ndoe" [sic]). The BMC
// host is still refused.
func neverAllowed(id string, n *proto.Node, f hostFacts) string {
	switch {
	case n == nil:
		return ""
	case !proto.AcceptsApps(n.Role):
		return fmt.Sprintf("Node %s is a %s node; a runner pool takes compute nodes only.", id, n.Role)
	case f.isBMCHost(n.ID):
		return fmt.Sprintf(msgBMCHostBoard, id)
	case f.isFormerHost(n.ID):
		return fmt.Sprintf(msgFormerHostBoard, id)
	}
	return ""
}

// memberRefusal is why node id (n, nil when inventory has no such node)
// cannot be one of a pool's boards of architecture arch, or "" when it can.
// Its order is SetMembers' (F-1233-13): absent, the role, the BMC host, no
// reported architecture, another architecture. arch is "" only before a pool
// exists, when any architecture may still be chosen: then
// a node with no reported architecture gets a sentence with no pool clause
// (F-1233-16), and no node is refused for its architecture.
func memberRefusal(id string, n *proto.Node, f hostFacts, arch string) string {
	if r := neverAllowed(id, n, f); r != "" {
		return r
	}
	switch {
	case n == nil:
		return fmt.Sprintf("Node %s is not a node of this cluster.", id)
	case n.Architecture == "" && arch == "":
		return fmt.Sprintf("Node %s has not reported its architecture.", id)
	case n.Architecture == "":
		return fmt.Sprintf("Node %s has not reported its architecture; this pool runs %s.", id, arch)
	case arch != "" && n.Architecture != arch:
		return fmt.Sprintf("Node %s is an %s node; this pool runs %s.", id, n.Architecture, arch)
	}
	return ""
}

// msgBMCHostUnread is the owner's sentence when SetMembers cannot read the
// BMC host setting. The cause goes to the api log, never to the owner.
const msgBMCHostUnread = "The boards were not changed, because the cluster's BMC host setting could not be read. Try again; the api log names the cause."

// Candidate is one node as the Boards step shows it: its facts, whether it
// is a member now, why it cannot be one ("" when it can), and, for a member
// the static rule allows, why it is not a free eligible board now ("" when
// it is): offline, an unconfirmed image, a fleet update, update or BMC
// hold, another pool's runner, and the rest of Eligible's live reasons.
type Candidate struct {
	NodeID              string           `json:"nodeId"`
	Hostname            string           `json:"hostname"`
	Architecture        string           `json:"architecture"`
	Role                proto.NodeRole   `json:"role"`
	Status              proto.NodeStatus `json:"status"`
	AgentVersion        string           `json:"agentVersion"`
	ImageVersion        string           `json:"imageVersion"`
	PersistentFreeBytes uint64           `json:"persistentFreeBytes"`
	Member              bool             `json:"member"`
	Excluded            string           `json:"excluded,omitempty"`
	NotEligibleNow      string           `json:"notEligibleNow,omitempty"`
	// CoordinatorExclusion is why the node cannot run the pool's
	// coordinator ("" when the BMC host rule allows it), set by
	// NewPoolCandidates for the drawer's coordinator picker
	// (geekdojo/geekdojo-brain#1233).
	CoordinatorExclusion string `json:"coordinatorExclusion,omitempty"`
}

// CandidatesView is what GET /api/apps/{id}/runner-pool/candidates answers:
// the pool's architecture ("" before a pool exists) and every node of the
// cluster, plus any member inventory no longer has.
type CandidatesView struct {
	PoolArch   string      `json:"poolArch"`
	Candidates []Candidate `json:"candidates"`
}

// Candidates is every node an owner could choose as appID's boards, each with
// SetMembers' own refusal sentence for it, so the console never offers a node
// the pool would refuse. A BMC host setting that cannot be read is an error,
// never "no BMC host".
func (s *Service) Candidates(ctx context.Context, appID string) (CandidatesView, error) {
	app, err := s.d.Apps.Get(ctx, appID)
	if err != nil {
		return CandidatesView{}, fmt.Errorf("runnerpools: read app %s: %w", appID, err)
	}
	if app == nil {
		return CandidatesView{}, ErrNoApp
	}
	p, exists, err := s.d.Store.Pool(ctx, appID)
	if err != nil {
		return CandidatesView{}, err
	}
	nodes, f, err := s.hosts(ctx)
	if err != nil {
		return CandidatesView{}, err
	}
	v := CandidatesView{}
	var members []string
	var live map[string]string
	if exists {
		v.PoolArch, members = p.Arch, p.Members
		if live, err = s.liveReasons(ctx, app, p.ID); err != nil {
			return CandidatesView{}, err
		}
	}
	v.Candidates = candidatesOf(nodes, f, v.PoolArch, members, live)
	return v, nil
}

// hosts lists every node and reads the host facts neverAllowed needs. A BMC
// host setting that cannot be read is an error, never "no BMC host".
func (s *Service) hosts(ctx context.Context) ([]*proto.Node, hostFacts, error) {
	nodes, err := s.d.Nodes.List(ctx)
	if err != nil {
		return nil, hostFacts{}, fmt.Errorf("runnerpools: list nodes: %w", err)
	}
	f, err := readHostFacts(ctx, s.d.BMC)
	if err != nil {
		return nil, hostFacts{}, errors.Join(errBMCHostRead, err)
	}
	return nodes, f, nil
}

// candidatesOf is every node as a candidate for a pool of arch ("" before a
// pool exists) whose boards are members, each with memberRefusal's sentence
// and, for a member the rule allows, its live reason (live, nil before a pool
// exists), then each member inventory no longer has.
func candidatesOf(nodes []*proto.Node, f hostFacts, arch string, members []string, live map[string]string) []Candidate {
	out := []Candidate{}
	seen := map[string]bool{}
	for _, n := range nodes {
		seen[n.ID] = true
		c := Candidate{NodeID: n.ID, Hostname: n.Hostname, Architecture: n.Architecture, Role: n.Role, Status: n.Status,
			AgentVersion: n.AgentVersion, ImageVersion: n.ImageVersion, Member: slices.Contains(members, n.ID),
			Excluded: memberRefusal(n.ID, n, f, arch)}
		if n.Storage != nil {
			c.PersistentFreeBytes = n.Storage.PersistentFreeBytes
		}
		if c.Member && c.Excluded == "" {
			c.NotEligibleNow = live[n.ID]
		}
		out = append(out, c)
	}
	for _, id := range members {
		if !seen[id] {
			out = append(out, Candidate{NodeID: id, Member: true, Excluded: memberRefusal(id, nil, f, arch)})
		}
	}
	return out
}

// msgMaxMembers is what the owner reads when more nodes are picked for a new
// pool than MaxMembers: the pool, and so its job limit, stops at 64.
var msgMaxMembers = fmt.Sprintf("A runner pool takes at most %d nodes, so it runs at most %d jobs at once. Pick %d nodes or fewer.",
	MaxMembers, MaxRunning, MaxMembers)

// NewPoolView is what GET /api/runner-pool/candidates answers for a pool
// that does not exist yet (geekdojo/geekdojo-brain#1233): every node with
// the refusal SetMembers would give it, the network a new pool starts with,
// and how many nodes a pool takes, with the sentence the console shows when
// more are picked.
type NewPoolView struct {
	Candidates         []Candidate             `json:"candidates"`
	Reach              proto.RunnerWorkerReach `json:"reach"`
	EgressModes        []EgressMode            `json:"egressModes"`
	MaxMembers         int                     `json:"maxMembers"`
	MaxMembersSentence string                  `json:"maxMembersSentence"`
}

// NewPoolCandidates is every node an owner could choose for a new pool,
// before its app exists: any architecture may still be chosen, so a node is
// refused only by neverAllowed (the role and the BMC host) or for reporting
// no architecture. The coordinator's node is not refused as a board (Bryce,
// 2027-01-01); each candidate carries, as CoordinatorExclusion, why it cannot
// run the coordinator, the sentence the catalog install refuses with. It
// writes nothing. A BMC host setting that cannot be read is an error, never
// "no BMC host".
func (s *Service) NewPoolCandidates(ctx context.Context) (NewPoolView, error) {
	nodes, f, err := s.hosts(ctx)
	if err != nil {
		return NewPoolView{}, err
	}
	cs := candidatesOf(nodes, f, "", nil, nil)
	for i := range cs {
		cs[i].CoordinatorExclusion = coordinatorRefusal(cs[i].NodeID, f)
	}
	return NewPoolView{Candidates: cs, Reach: DefaultReach(), EgressModes: EgressModes(),
		MaxMembers: MaxMembers, MaxMembersSentence: msgMaxMembers}, nil
}

// liveReasons is, by node, why each of the pool's members is not a free
// eligible board now: Eligible's reasons under the pool's current settings
// and grant. A state of the whole pool (no grant, no worker image for its
// architecture, a control plane that cannot start workers yet) is no one
// board's reason and gives none. Any other failed read is an error, never
// "no reason" (ERR-CLOSED). The static rule's sentences are in the map too;
// Candidates shows them as Excluded, not here.
func (s *Service) liveReasons(ctx context.Context, app *apps.App, poolID string) (map[string]string, error) {
	b, err := s.d.Grant.Check(ctx, app)
	var gr *GrantRefusal
	switch {
	case errors.As(err, &gr):
		return nil, nil
	case err != nil:
		return nil, err
	}
	set, err := s.d.Store.Snapshot(ctx, poolID)
	if err != nil {
		return nil, err
	}
	set.Binding = b
	_, excl, err := s.Eligible(ctx, set)
	switch {
	case errors.Is(err, ErrNoWorkerPath), errors.Is(err, errNoWorkerImage):
		return nil, nil
	case err != nil:
		return nil, err
	}
	out := make(map[string]string, len(excl))
	for _, e := range excl {
		out[e.NodeID] = e.Reason
	}
	return out, nil
}

// errBMCHostRead marks a Candidates failure to read the BMC host setting.
var errBMCHostRead = errors.New("runnerpools: read the BMC host setting")

// EgressMode is one egress mode as the Network step offers it, with the
// sentence saying what a job can reach in it.
type EgressMode struct {
	Mode        string `json:"mode"`
	Recommended bool   `json:"recommended"`
	Reaches     string `json:"reaches"`
}

// egressRefused is what every egress mode's sentence ends with.
const egressRefused = " Only ports 80 and 443 pass, and private, cluster, link-local and metadata addresses stay refused, including a public name that resolves to one."

// egressModes are the three modes, GitHub only first and recommended.
var egressModes = []EgressMode{
	{Mode: proto.RunnerEgressGitHub, Recommended: true,
		Reaches: "A job can reach only the hosts GitHub documents for self-hosted runners, and the entries you add." + egressRefused},
	{Mode: proto.RunnerEgressRegistries,
		Reaches: "A job can reach GitHub's hosts and the common package registries (npm, PyPI, Go, crates, RubyGems, Maven Central and NuGet), and the entries you add." + egressRefused},
	{Mode: proto.RunnerEgressOpen,
		Reaches: "A job can reach any internet host." + egressRefused},
}

// EgressModes are the egress modes with what each lets a job reach.
func EgressModes() []EgressMode { return slices.Clone(egressModes) }

// workerArches are b's worker image platforms, in the recorded order.
func workerArches(b Binding) []string {
	var arches []string
	for _, pd := range b.Worker.Platforms {
		arches = append(arches, pd.Arch)
	}
	return arches
}
