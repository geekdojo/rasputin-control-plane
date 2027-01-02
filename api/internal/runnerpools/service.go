package runnerpools

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/runnerstart"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// PoolStore is what the service needs of the model service (*Store).
type PoolStore interface {
	Pool(ctx context.Context, appID string) (Pool, bool, error)
	SetMembers(ctx context.Context, appID, newPoolID, arch string, members []string, now time.Time) (Pool, error)
	SetReach(ctx context.Context, appID string, reach proto.RunnerWorkerReach, now time.Time) (uint64, error)
	SetMaxRunning(ctx context.Context, appID string, n int, now time.Time) (uint64, error)
	Snapshot(ctx context.Context, poolID string) (Settings, error)
}

// AppReader reads an app's row; a missing app is (nil, nil) (*apps.Store).
type AppReader interface {
	Get(ctx context.Context, id string) (*apps.App, error)
}

// NodeReader reads a node, a missing one being (nil, nil), lists every
// node, and annotates nodes with their derived status (*inventory.Store).
type NodeReader interface {
	Get(ctx context.Context, id string) (*proto.Node, error)
	List(ctx context.Context) ([]*proto.Node, error)
	Presence(ctx context.Context, nodes []*proto.Node)
}

// GrantChecker is the grant (*Grant).
type GrantChecker interface {
	Check(ctx context.Context, app *apps.App) (Binding, error)
}

// JobSubmitter submits the start job (*jobs.Runner).
type JobSubmitter interface {
	SubmitPrepared(ctx context.Context, kind string, spec any, createdBy string, prepare func(jobID string) error) (*jobs.Job, error)
}

// JobReader reads a job; a missing job is (nil, nil) (*jobs.Store).
type JobReader interface {
	GetJob(ctx context.Context, id string) (*jobs.Job, error)
}

// Cleaner takes reservations' runners down (*Cleanup): the relay's release
// and retire, and the resubmission of freed rows GitHub still counts.
type Cleaner interface {
	Release(ctx context.Context, poolID, attemptID string) (uint64, error)
	Retire(ctx context.Context, poolID, attemptID string) (uint64, error)
	ResubmitKept(ctx context.Context, poolID string) error
}

// Starter admits and starts one runner (*runnerstart.Service). Admit asks
// the node to create the worker; Start mints the registration and delivers
// it.
type Starter interface {
	Admit(ctx context.Context, nodeID string, cmd proto.RunnerWorkerAdmitCmd) (proto.RunnerWorkerAdmitAck, error)
	Start(ctx context.Context, req runnerstart.Request) (runnerstart.Result, error)
}

// Deps is everything a Service needs; every field is required. NewID mints a
// pool's ULID; Now stamps the settings' changes.
type Deps struct {
	Store     PoolStore
	Apps      AppReader
	Nodes     NodeReader
	BMC       BMCHost
	Workers   WorkerPath
	Grant     GrantChecker
	Jobs      JobSubmitter
	JobStatus JobReader
	Ledger    Ledger
	Cleanup   Cleaner
	Starter   Starter
	NewID     func() string
	Now       func() time.Time
	Log       *slog.Logger
}

// Service is the runner pool's business service. startsOff logs, once per
// process, that no pool has usable capacity while starts are off.
type Service struct {
	d         Deps
	startsOff sync.Once
}

// New refuses a Deps with a nil field.
func New(d Deps) (*Service, error) {
	switch {
	case d.Store == nil:
		return nil, errors.New("runnerpools: New: Deps.Store is nil")
	case d.Apps == nil:
		return nil, errors.New("runnerpools: New: Deps.Apps is nil")
	case d.Nodes == nil:
		return nil, errors.New("runnerpools: New: Deps.Nodes is nil")
	case d.BMC == nil:
		return nil, errors.New("runnerpools: New: Deps.BMC is nil")
	case d.Workers == nil:
		return nil, errors.New("runnerpools: New: Deps.Workers is nil")
	case d.Grant == nil:
		return nil, errors.New("runnerpools: New: Deps.Grant is nil")
	case d.Jobs == nil:
		return nil, errors.New("runnerpools: New: Deps.Jobs is nil")
	case d.JobStatus == nil:
		return nil, errors.New("runnerpools: New: Deps.JobStatus is nil")
	case d.Ledger == nil:
		return nil, errors.New("runnerpools: New: Deps.Ledger is nil")
	case d.Cleanup == nil:
		return nil, errors.New("runnerpools: New: Deps.Cleanup is nil")
	case d.Starter == nil:
		return nil, errors.New("runnerpools: New: Deps.Starter is nil")
	case d.NewID == nil:
		return nil, errors.New("runnerpools: New: Deps.NewID is nil")
	case d.Now == nil:
		return nil, errors.New("runnerpools: New: Deps.Now is nil")
	case d.Log == nil:
		return nil, errors.New("runnerpools: New: Deps.Log is nil")
	}
	return &Service{d: d}, nil
}

// ---- Owner operations, called from the owner jobs ----

// OwnerRefusal is an owner change the service refused. Its message is a
// sentence the owner reads on the job.
type OwnerRefusal struct{ msg string }

func (r *OwnerRefusal) Error() string { return r.msg }

func ownerRefusal(format string, args ...any) error {
	return &OwnerRefusal{msg: fmt.Sprintf(format, args...)}
}

// MaxMembers and MaxRunning bound a pool's boards and its running-job limit.
const (
	MaxMembers = 64
	MaxRunning = 64
)

// The owner operations' fixed sentences.
const (
	msgNoPool = "This app has no runner pool yet; choose its architecture and boards with runner_pool.set_members first."
)

// The two statements the owner reads before turning Home network on
// (geekdojo/geekdojo-brain#1300).
var homeNetworkWarnings = []string{
	"A Super4C on stock DeskPi firmware is exposed to jobs: its power API has no authentication, and Rasputin cannot deny workers its address yet.",
	"Turning BMC off in Settings removes the BMC's deny, while the hardware stays on the LAN.",
}

// HomeNetworkWarnings are the statements an owner reads before turning Home
// network on.
func HomeNetworkWarnings() []string { return slices.Clone(homeNetworkWarnings) }

// app reads appID, refusing an absent one.
func (s *Service) app(ctx context.Context, appID string) (*apps.App, error) {
	app, err := s.d.Apps.Get(ctx, appID)
	if err != nil {
		return nil, fmt.Errorf("runnerpools: read app %s: %w", appID, err)
	}
	if app == nil {
		return nil, ownerRefusal("The app %s does not exist.", appID)
	}
	return app, nil
}

// SetMembers replaces the pool's boards with nodeIDs: 0 to 64 distinct
// compute nodes of arch, never the configured BMC host (neverAllowed); the
// coordinator's own node may be one (Bryce, 2027-01-01). A BMC host setting
// that cannot be read refuses the whole change, logged with its cause. It is
// the only operation that creates a pool, and creating one needs the grant, with arch
// one the recorded worker image has a digest for. An existing pool keeps its
// arch, and can be changed whether or not its coordinator is still granted.
func (s *Service) SetMembers(ctx context.Context, appID, arch string, nodeIDs []string) (Pool, error) {
	app, err := s.app(ctx, appID)
	if err != nil {
		return Pool{}, err
	}
	p, exists, err := s.d.Store.Pool(ctx, appID)
	if err != nil {
		return Pool{}, err
	}
	if exists {
		if arch != p.Arch {
			return Pool{}, ownerRefusal("This pool runs %s; its architecture is fixed when the pool is created.", p.Arch)
		}
	} else {
		b, err := s.d.Grant.Check(ctx, app)
		var gr *GrantRefusal
		if errors.As(err, &gr) {
			return Pool{}, ownerRefusal("%s", gr.Reason)
		}
		if err != nil {
			return Pool{}, err
		}
		arches := workerArches(b)
		if !slices.Contains(arches, arch) {
			return Pool{}, ownerRefusal("This app's runner-pool version has no %q worker image; choose one of: %s.", arch, strings.Join(arches, ", "))
		}
	}
	if len(nodeIDs) > MaxMembers {
		return Pool{}, ownerRefusal("A runner pool takes at most %d boards; %d were listed.", MaxMembers, len(nodeIDs))
	}
	f, err := readHostFacts(ctx, s.d.BMC)
	if err != nil {
		// Never taken as "no BMC host" or "no former host" (ERR-CLOSED):
		// the owner reads the plain sentence, and the cause is here, under
		// the job's ID.
		s.d.Log.LogAttrs(ctx, slog.LevelError, "runner pool boards not changed: the BMC host setting could not be read",
			slog.String("component", "runnerpools"),
			slog.String("event", "runnerpools.bmc_host_unread"),
			slog.String("app_id", appID),
			slog.String("job_id", jobs.JobIDFromContext(ctx)),
			slog.String("err", err.Error()))
		return Pool{}, ownerRefusal(msgBMCHostUnread)
	}
	seen := map[string]bool{}
	for _, id := range nodeIDs {
		if seen[id] {
			return Pool{}, ownerRefusal("Node %s is listed twice.", id)
		}
		seen[id] = true
		n, err := s.d.Nodes.Get(ctx, id)
		if err != nil {
			return Pool{}, fmt.Errorf("runnerpools: read node %s: %w", id, err)
		}
		if r := memberRefusal(id, n, f, arch); r != "" {
			return Pool{}, &OwnerRefusal{msg: r}
		}
	}
	p, err = s.d.Store.SetMembers(ctx, appID, s.d.NewID(), arch, nodeIDs, s.d.Now())
	if errors.Is(err, ErrArchFixed) {
		return Pool{}, ownerRefusal("This pool's architecture is fixed when the pool is created.")
	}
	return p, err
}

// anyRange is the range a Home entry is parsed against at the api: the node
// alone knows its LAN, and refuses an entry outside it (TC-1228-33).
var anyRange = netip.MustParsePrefix("0.0.0.0/0")

var meshRange = netip.MustParsePrefix(proto.RunnerMeshRange)

// SetReach replaces the pool's network reach. The entries are parsed with the
// node's own parsers (proto.ParseRunnerSwitchEntry and
// ParseRunnerEgressEntry), Mesh entries against the mesh range; only the node
// checks a Home entry against its LAN. Turning Home network on from off
// needs ack, the owner's acknowledgement of HomeNetworkWarnings. A refused
// entry is logged by its list and position only, never its value.
func (s *Service) SetReach(ctx context.Context, appID string, reach proto.RunnerWorkerReach, ack bool) (uint64, error) {
	if _, err := s.app(ctx, appID); err != nil {
		return 0, err
	}
	p, exists, err := s.d.Store.Pool(ctx, appID)
	if err != nil {
		return 0, err
	}
	if !exists {
		return 0, ownerRefusal(msgNoPool)
	}
	if err := ValidateReach(reach); err != nil {
		var ee *proto.RunnerEntryError
		if errors.As(err, &ee) {
			s.d.Log.LogAttrs(ctx, slog.LevelInfo, "runner pool network settings refused",
				slog.String("component", "runnerpools"),
				slog.String("event", "runnerpools.reach_refused"),
				slog.String("app_id", appID),
				slog.String("reason", ee.LogRedacted()))
		}
		return 0, &OwnerRefusal{msg: err.Error()}
	}
	if reach.Home && !p.Reach.Home && !ack {
		return 0, ownerRefusal("Turning Home network on lets a job reach devices on your LAN. Before you turn it on: %s Send acknowledgeHomeNetworkWarnings as true to turn it on.",
			strings.Join(homeNetworkWarnings, " "))
	}
	return s.d.Store.SetReach(ctx, appID, reach, s.d.Now())
}

// ValidateReach checks reach as the node will: its egress mode, its shape,
// and every entry with the node's own parsers. A Home entry is not checked
// against a LAN, which only the node knows.
func ValidateReach(reach proto.RunnerWorkerReach) error {
	switch reach.EgressMode {
	case proto.RunnerEgressGitHub, proto.RunnerEgressRegistries, proto.RunnerEgressOpen:
	case "":
		return proto.NewRunnerEntryError("egress mode", 0, "The egress mode is empty. It must be github, registries or open.")
	default:
		return proto.NewRunnerEntryError("egress mode", 0, "The egress mode %q is not github, registries or open.", reach.EgressMode)
	}
	if err := reach.Validate(); err != nil {
		return ownerRefusal("The network settings are too large: each list holds at most %d entries, each at most %d characters long.",
			proto.RunnerWorkerMaxReachEntries, proto.RunnerWorkerMaxReachEntryLen)
	}
	for i, e := range reach.HomeEntries {
		if _, err := proto.ParseRunnerSwitchEntry("home", "Home network entry", i+1, e, anyRange, "IPv4"); err != nil {
			return err
		}
	}
	for i, e := range reach.MeshEntries {
		if _, err := proto.ParseRunnerSwitchEntry("mesh", "Mesh entry", i+1, e, meshRange, "the mesh range "+meshRange.String()); err != nil {
			return err
		}
	}
	for i, e := range reach.EgressEntries {
		if _, err := proto.ParseRunnerEgressEntry(i+1, e, reach.EgressMode); err != nil {
			return err
		}
	}
	return nil
}

// SetMaxRunning sets the pool's running-job limit, 0 to 64; 0 pauses it.
func (s *Service) SetMaxRunning(ctx context.Context, appID string, n int) (uint64, error) {
	if n < 0 || n > MaxRunning {
		return 0, ownerRefusal("The running-job limit must be 0 to %d; 0 pauses the pool.", MaxRunning)
	}
	if _, err := s.app(ctx, appID); err != nil {
		return 0, err
	}
	gen, err := s.d.Store.SetMaxRunning(ctx, appID, n, s.d.Now())
	if errors.Is(err, ErrNoPool) {
		return 0, ownerRefusal(msgNoPool)
	}
	return gen, err
}

// ---- The owner's read ----

// ErrNoApp is View's answer for an app that does not exist.
var ErrNoApp = errors.New("runnerpools: no such app")

// View is what GET /api/apps/{id}/runner-pool answers: the settings, the
// members, the grant and the statements the console shows (ARCH-PARITY).
type View struct {
	AppID               string                  `json:"appId"`
	PoolID              string                  `json:"poolId,omitempty"`
	Arch                string                  `json:"arch"`
	Generation          uint64                  `json:"generation"`
	MaxRunning          int                     `json:"maxRunning"`
	Reach               proto.RunnerWorkerReach `json:"reach"`
	Members             []ViewMember            `json:"members"`
	Grant               ViewGrant               `json:"grant"`
	HomeNetworkWarnings []string                `json:"homeNetworkWarnings"`
	SwitchExposures     []SwitchExposure        `json:"switchExposures"`
	EgressModes         []EgressMode            `json:"egressModes"`
}

// ViewMember is one of the pool's boards.
type ViewMember struct {
	NodeID       string `json:"nodeId"`
	Hostname     string `json:"hostname"`
	Architecture string `json:"architecture"`
}

// ViewGrant is the grant's status: its reason when refused, and the recorded
// version's catalog version when granted.
type ViewGrant struct {
	Granted        bool   `json:"granted"`
	Reason         string `json:"reason,omitempty"`
	CatalogVersion int    `json:"catalogVersion,omitempty"`
	// Arches are the recorded version's worker platforms, the
	// architectures a new pool may be created with, as SetMembers reads
	// them.
	Arches []string `json:"arches,omitempty"`
}

// SwitchExposure says what a switch opens to a job when it is on.
type SwitchExposure struct {
	Switch string `json:"switch"`
	Opens  string `json:"opens"`
	DNS    string `json:"dns"`
}

// dnsExposure is the statement every switch carries.
const dnsExposure = "Turning this switch on also lets a job's DNS lookups reach the host's resolver, so a job can carry data out through DNS."

var switchExposures = []SwitchExposure{
	{Switch: "home", Opens: "A job can reach the devices on your LAN that the entries allow, or the whole LAN on any port when there are none.", DNS: dnsExposure},
	{Switch: "mesh", Opens: "A job can reach the devices and apps on the private mesh (" + proto.RunnerMeshRange + ") that the entries allow, or the whole mesh on any port when there are none.", DNS: dnsExposure},
	{Switch: "console", Opens: "A job can reach the Rasputin console's address on port 443, still behind its sign-in.", DNS: dnsExposure},
}

// View is appID's pool as its owner reads it. A granted app with no pool
// answers the defaults.
func (s *Service) View(ctx context.Context, appID string) (View, error) {
	app, err := s.d.Apps.Get(ctx, appID)
	if err != nil {
		return View{}, fmt.Errorf("runnerpools: read app %s: %w", appID, err)
	}
	if app == nil {
		return View{}, ErrNoApp
	}
	v := View{AppID: appID, Reach: DefaultReach(), Members: []ViewMember{}, HomeNetworkWarnings: HomeNetworkWarnings(),
		SwitchExposures: slices.Clone(switchExposures), EgressModes: EgressModes()}
	b, err := s.d.Grant.Check(ctx, app)
	var gr *GrantRefusal
	switch {
	case errors.As(err, &gr):
		v.Grant = ViewGrant{Reason: gr.Reason}
	case err != nil:
		return View{}, err
	default:
		v.Grant = ViewGrant{Granted: true, CatalogVersion: b.CatalogVersion, Arches: workerArches(b)}
	}
	p, ok, err := s.d.Store.Pool(ctx, appID)
	if err != nil {
		return View{}, err
	}
	if !ok {
		return v, nil
	}
	v.PoolID, v.Arch, v.Generation, v.MaxRunning, v.Reach = p.ID, p.Arch, p.Generation, p.MaxRunning, p.Reach
	for _, id := range p.Members {
		m := ViewMember{NodeID: id}
		n, err := s.d.Nodes.Get(ctx, id)
		if err != nil {
			return View{}, fmt.Errorf("runnerpools: read node %s: %w", id, err)
		}
		if n != nil {
			m.Hostname, m.Architecture = n.Hostname, n.Architecture
		}
		v.Members = append(v.Members, m)
	}
	return v, nil
}

// ---- Coordinator operations, called from the relay's pool handler ----

// Caller is who made a pool call: the node its agent published it from, and
// the app the agent stamped on it.
type Caller struct {
	Node  string
	AppID string
}

// Refusal is a pool call the service refused: a proto code, the sentence the
// coordinator reads, the reason for the log, and the pool's current
// generation on stale_generation.
type Refusal struct {
	Code              string
	Message           string
	Reason            string
	CurrentGeneration uint64
}

func (r *Refusal) Error() string { return "runnerpools: " + r.Code + ": " + r.Reason }

// The coordinator refusals' sentences.
const (
	msgForbidden         = "The call was refused: a coordinator may reach only its own app's runner pool, from the node it runs on."
	msgUnbound           = "This app has no runner pool yet; its owner chooses its architecture and boards first."
	msgPaused            = "The runner pool is paused: its running-job limit is 0."
	msgStaleGeneration   = "The pool's settings changed; read its capacity again and use generation %d."
	msgStaleGrantRefused = "This app's compose changed after the reservation was made; reserve again."
	msgBadTarget         = "The target key must be group:<id> or repo:<id>, with a positive id and no leading zero."
	msgBadIDs            = "The pool ID or the attempt ID is not valid."
	MsgUnsupported       = "This control plane does not handle runner reservations yet."
	msgStarting          = "The reservation is already starting."
	msgPastStarting      = "The reservation is past starting, so it cannot start again."
	msgNoReservation     = "The reservation does not exist."
)

func refusal(code, message, reason string) *Refusal {
	return &Refusal{Code: code, Message: message, Reason: reason}
}

// targetKeyRE is a reservation's target: a runner group or a repository, by
// positive ID with no leading zero.
var targetKeyRE = regexp.MustCompile(`^(group|repo):[1-9][0-9]{0,18}$`)

// identify runs the checks every call makes: the app exists, it runs on the
// calling node, it has a pool, and poolID (when the op names one) is that
// pool. It reads nothing else.
func (s *Service) identify(ctx context.Context, c Caller, poolID string, named bool) (*apps.App, Pool, error) {
	app, err := s.d.Apps.Get(ctx, c.AppID)
	if err != nil {
		return nil, Pool{}, fmt.Errorf("runnerpools: read app %s: %w", c.AppID, err)
	}
	if app == nil {
		return nil, Pool{}, refusal(proto.RunnerPoolForbidden, msgForbidden, "no such app")
	}
	if app.TargetNode != c.Node {
		return nil, Pool{}, refusal(proto.RunnerPoolForbidden, msgForbidden, "the app does not run on the calling node")
	}
	p, ok, err := s.d.Store.Pool(ctx, c.AppID)
	if err != nil {
		return nil, Pool{}, err
	}
	if !ok {
		return nil, Pool{}, refusal(proto.RunnerPoolUnbound, msgUnbound, "the app has no pool")
	}
	if named && poolID != p.ID {
		return nil, Pool{}, refusal(proto.RunnerPoolForbidden, msgForbidden, "the pool is not the app's")
	}
	return app, p, nil
}

// granted is the grant check of capacity, reserve and start.
func (s *Service) granted(ctx context.Context, app *apps.App) (Binding, error) {
	b, err := s.d.Grant.Check(ctx, app)
	var gr *GrantRefusal
	if errors.As(err, &gr) {
		return Binding{}, refusal(proto.RunnerPoolForbidden, gr.Reason, gr.Err.Error())
	}
	return b, err
}

// ledgerErr maps a Ledger error to its refusal, or returns it as a failure.
func ledgerErr(err error) error {
	var r *Refusal
	switch {
	case errors.As(err, &r):
		return r
	case errors.Is(err, ErrNoReservation):
		return refusal(proto.RunnerPoolNotFound, msgNoReservation, "no such reservation")
	case errors.Is(err, ErrAlreadyStarting):
		return refusal(proto.RunnerPoolStarting, msgStarting, "already starting")
	case errors.Is(err, ErrPastStarting):
		return refusal(proto.RunnerPoolConflict, msgPastStarting, "past starting")
	}
	return err
}

func staleGeneration(current uint64) *Refusal {
	r := refusal(proto.RunnerPoolStaleGeneration, fmt.Sprintf(msgStaleGeneration, current), "the call's generation is not the pool's")
	r.CurrentGeneration = current
	return r
}

// Capacity is the pool's limit and its eligible boards. A limit of 0 is
// paused. Each call first resubmits the pool's freed rows GitHub still
// counts a runner for, whose job has ended (hand-off item 5); a failure
// there is logged and the answer stands.
func (s *Service) Capacity(ctx context.Context, c Caller) (proto.RunnerPoolReply, error) {
	app, p, err := s.identify(ctx, c, "", false)
	if err != nil {
		return proto.RunnerPoolReply{}, err
	}
	if err := s.d.Cleanup.ResubmitKept(ctx, p.ID); err != nil {
		s.d.Log.LogAttrs(ctx, slog.LevelWarn, "kept runner registrations could not be resubmitted",
			slog.String("component", "runnerpools"), slog.String("event", "runnerpools.resubmit_failed"),
			slog.String("pool_id", p.ID), slog.String("err", err.Error()))
	}
	b, err := s.granted(ctx, app)
	if err != nil {
		return proto.RunnerPoolReply{}, err
	}
	set, err := s.d.Store.Snapshot(ctx, p.ID)
	if err != nil {
		return proto.RunnerPoolReply{}, err
	}
	if set.Limit == 0 {
		return proto.RunnerPoolReply{}, refusal(proto.RunnerPoolPaused, msgPaused, "the limit is 0")
	}
	set.Binding = b
	n, err := s.eligibleCount(ctx, set)
	if err != nil {
		return proto.RunnerPoolReply{}, err
	}
	return proto.RunnerPoolReply{Code: proto.RunnerPoolOK, Generation: set.Generation,
		Capacity: &proto.RunnerPoolCapacity{PoolID: set.PoolID, Generation: set.Generation, Limit: set.Limit, Eligible: n}}, nil
}

// Reserve asks the ledger for one reservation at the pool's current
// generation, with the snapshot and the checked binding.
func (s *Service) Reserve(ctx context.Context, c Caller, poolID string, generation uint64, targetKey string) (proto.RunnerPoolReply, error) {
	app, p, err := s.identify(ctx, c, poolID, true)
	if err != nil {
		return proto.RunnerPoolReply{}, err
	}
	b, err := s.granted(ctx, app)
	if err != nil {
		return proto.RunnerPoolReply{}, err
	}
	set, err := s.d.Store.Snapshot(ctx, p.ID)
	if err != nil {
		return proto.RunnerPoolReply{}, err
	}
	if generation != set.Generation {
		return proto.RunnerPoolReply{}, staleGeneration(set.Generation)
	}
	if !targetKeyRE.MatchString(targetKey) {
		return proto.RunnerPoolReply{}, refusal(proto.RunnerPoolInvalid, msgBadTarget, "the target key is not group:<id> or repo:<id>")
	}
	set.Binding = b
	cands, _, err := s.candidates(ctx, set)
	switch {
	case errors.Is(err, ErrNoWorkerPath):
		s.startsUnavailable(ctx, set.PoolID)
		return proto.RunnerPoolReply{}, refusal(proto.RunnerPoolUnsupported, MsgUnsupported, "this control plane cannot start runner workers yet")
	case errors.Is(err, errNoWorkerImage):
		return proto.RunnerPoolReply{}, refusal(proto.RunnerPoolNoEligibleNode, fmt.Sprintf(msgNoWorkerImage, set.Arch), "no worker image for "+set.Arch)
	case err != nil:
		return proto.RunnerPoolReply{}, err
	}
	res, seq, err := s.d.Ledger.Reserve(ctx, ReserveRequest{AppID: app.ID, TargetKey: targetKey, Settings: set, Candidates: cands})
	if err != nil {
		return proto.RunnerPoolReply{}, ledgerErr(err)
	}
	return proto.RunnerPoolReply{Code: proto.RunnerPoolOK, Generation: set.Generation, Seq: seq, Reservation: &res}, nil
}

// eligibleCount is Capacity's eligible boards: 0 while starts are off
// (logged once) and for a version with no worker image for the pool's
// architecture, else the ledger's count over the candidates.
func (s *Service) eligibleCount(ctx context.Context, set Settings) (int, error) {
	n, _, err := s.Eligible(ctx, set)
	switch {
	case errors.Is(err, ErrNoWorkerPath):
		s.startsUnavailable(ctx, set.PoolID)
		return 0, nil
	case errors.Is(err, errNoWorkerImage):
		return 0, nil
	}
	return n, err
}

// Eligible is the pool's eligible count under set and why each member that
// is not a free eligible board now is not, the static rule's reason first,
// then the live facts, then the transaction's. ErrNoWorkerPath and a
// version with no worker image pass through as errors.
func (s *Service) Eligible(ctx context.Context, set Settings) (int, []Exclusion, error) {
	cands, excl, err := s.candidates(ctx, set)
	if err != nil {
		return 0, nil, err
	}
	n, more, err := s.d.Ledger.Eligible(ctx, set.PoolID, cands)
	if err != nil {
		return 0, nil, ledgerErr(err)
	}
	return n, append(excl, more...), nil
}

// StartKind is the system-only job that starts one reserved runner.
const StartKind = "runner_pool.start"

// startSpec is the start job's spec: identifiers only.
type startSpec struct {
	AppID     string `json:"appId"`
	PoolID    string `json:"poolId"`
	AttemptID string `json:"attemptId"`
}

// Start hands one admitted reservation to a start job, once. The job's ID is
// bound to the reservation by the ledger before the job exists
// (SubmitPrepared), so a second Start of the same attempt answers starting
// or conflict and creates nothing. A reservation made under an older
// generation answers stale_generation, and one made under another compose
// stale_grant.
func (s *Service) Start(ctx context.Context, c Caller, poolID string, generation uint64, attemptID string) (proto.RunnerPoolReply, error) {
	if !proto.ValidAppID(attemptID) {
		return proto.RunnerPoolReply{}, refusal(proto.RunnerPoolInvalid, msgBadIDs, "the attempt ID is not a ULID")
	}
	app, p, err := s.identify(ctx, c, poolID, true)
	if err != nil {
		return proto.RunnerPoolReply{}, err
	}
	if _, err := s.granted(ctx, app); err != nil {
		return proto.RunnerPoolReply{}, err
	}
	if generation != p.Generation {
		return proto.RunnerPoolReply{}, staleGeneration(p.Generation)
	}
	rec, err := s.d.Ledger.StartRecord(ctx, attemptID)
	if err != nil {
		return proto.RunnerPoolReply{}, ledgerErr(err)
	}
	if rec.PoolID != p.ID || rec.Generation != p.Generation {
		return proto.RunnerPoolReply{}, staleGeneration(p.Generation)
	}
	if rec.ComposeSHA256 != app.ComposeSHA256 {
		return proto.RunnerPoolReply{}, refusal(proto.RunnerPoolStaleGrantCode, msgStaleGrantRefused, "the app's compose changed after the reservation")
	}
	var seq uint64
	prepared := false
	job, err := s.d.Jobs.SubmitPrepared(ctx, StartKind, startSpec{AppID: app.ID, PoolID: p.ID, AttemptID: attemptID}, "runnerpools",
		func(jobID string) error {
			n, err := s.d.Ledger.BeginStart(ctx, p.ID, attemptID, jobID)
			if err != nil {
				return err
			}
			seq, prepared = n, true
			return nil
		})
	if err != nil {
		if !prepared {
			return proto.RunnerPoolReply{}, ledgerErr(err)
		}
		// The row is starting and no job will ever run for it: finish it, so
		// no attempt stays in starting (F-1228-03).
		if ferr := s.d.Ledger.FinishStart(ctx, attemptID, nil, &runnerstart.Refusal{Code: RefusalSubmitFailed,
			Message: "The start job could not be recorded.", Cause: err}); ferr != nil {
			err = errors.Join(err, ferr)
		}
		return proto.RunnerPoolReply{}, fmt.Errorf("runnerpools: submit the start of %s: %w", attemptID, err)
	}
	return proto.RunnerPoolReply{Code: proto.RunnerPoolAccepted, Generation: p.Generation, Seq: seq, JobID: job.ID}, nil
}

// Release gives a reservation back. It needs no grant: cleanup works after a
// grant is lost (F-1228-01).
func (s *Service) Release(ctx context.Context, c Caller, poolID, attemptID string) (proto.RunnerPoolReply, error) {
	return s.cleanup(ctx, c, poolID, attemptID, s.d.Cleanup.Release)
}

// Retire removes a reservation's runner. It needs no grant.
func (s *Service) Retire(ctx context.Context, c Caller, poolID, attemptID string) (proto.RunnerPoolReply, error) {
	return s.cleanup(ctx, c, poolID, attemptID, s.d.Cleanup.Retire)
}

func (s *Service) cleanup(ctx context.Context, c Caller, poolID, attemptID string, op func(ctx context.Context, poolID, attemptID string) (uint64, error)) (proto.RunnerPoolReply, error) {
	if !proto.ValidAppID(attemptID) {
		return proto.RunnerPoolReply{}, refusal(proto.RunnerPoolInvalid, msgBadIDs, "the attempt ID is not a ULID")
	}
	_, p, err := s.identify(ctx, c, poolID, true)
	if err != nil {
		return proto.RunnerPoolReply{}, err
	}
	seq, err := op(ctx, p.ID, attemptID)
	if err != nil {
		return proto.RunnerPoolReply{}, ledgerErr(err)
	}
	return proto.RunnerPoolReply{Code: proto.RunnerPoolOK, Generation: p.Generation, Seq: seq}, nil
}

// Reservations lists the pool's rows changed after afterSeq. It needs no
// grant. The ledger may hold it for at most 10 s, waiting for a change.
func (s *Service) Reservations(ctx context.Context, c Caller, poolID string, afterSeq uint64) (proto.RunnerPoolReply, error) {
	_, p, err := s.identify(ctx, c, poolID, true)
	if err != nil {
		return proto.RunnerPoolReply{}, err
	}
	seq, rows, err := s.d.Ledger.List(ctx, p.ID, afterSeq)
	if err != nil {
		return proto.RunnerPoolReply{}, ledgerErr(err)
	}
	return proto.RunnerPoolReply{Code: proto.RunnerPoolOK, Generation: p.Generation, Seq: seq, Reservations: rows}, nil
}

// ReconcileStarts finishes, with job_failed, every row left starting whose
// job is missing or has ended: what an api that died between BeginStart and
// the job's end leaves. main runs it once at start, after jobs.Runner.Recover.
// A row whose job is queued or running is left to that job.
func (s *Service) ReconcileStarts(ctx context.Context) error {
	rows, err := s.d.Ledger.Starting(ctx)
	if err != nil {
		return fmt.Errorf("runnerpools: reconcile starts: %w", err)
	}
	var errs []error
	for _, r := range rows {
		j, err := s.d.JobStatus.GetJob(ctx, r.JobID)
		if err != nil {
			errs = append(errs, fmt.Errorf("read job %s: %w", r.JobID, err))
			continue
		}
		if j != nil && (j.Status == jobs.StatusQueued || j.Status == jobs.StatusRunning) {
			continue
		}
		if err := s.d.Ledger.FinishStartByJob(ctx, r.JobID, CodeJobFailed); err != nil {
			errs = append(errs, fmt.Errorf("finish the start of job %s: %w", r.JobID, err))
			continue
		}
		status := "missing"
		if j != nil {
			status = string(j.Status)
		}
		s.d.Log.LogAttrs(ctx, slog.LevelWarn, "runner start left starting by an earlier run was finished as job_failed",
			slog.String("component", "runnerpools"),
			slog.String("event", "runnerpools.start_reconciled"),
			slog.String("pool_id", r.PoolID),
			slog.String("job_id", r.JobID),
			slog.String("job_status", status))
	}
	if len(errs) > 0 {
		return fmt.Errorf("runnerpools: reconcile starts: %w", errors.Join(errs...))
	}
	return nil
}
