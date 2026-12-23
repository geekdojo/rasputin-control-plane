package mesh

import (
	"context"
	"errors"
	"io"
	"log"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/geekdojo/rasputin-control-plane/secret"
)

// Config is what the package needs from main beyond what its constructor
// args carry.
type Config struct {
	// LoginServer is the public address people add a device at, the one
	// /api/mesh/state shows: on the self-hosted appliance the port-less
	// https://<cid>.local, which the api's :443 relays to Headscale
	// (geekdojo/geekdojo-brain#1039, C30). On every other backend it is also
	// the address nodes enrol at.
	LoginServer string
	// NodeLoginServer is the address every node but the control plane
	// enrols at, Headscale's own listener (https://<cid>.local:18080). ""
	// means LoginServer.
	NodeLoginServer string
	// SelfLoginServer is the address the control plane enrols at, Headscale
	// on loopback (https://127.0.0.1:18080). "" means NodeLoginServer (or
	// LoginServer) rewritten to loopback.
	SelfLoginServer string
	// DefaultUser is the Headscale user name new pre-auth keys default to.
	// Per decision #9 in mesh.md, v0 maps everything to one user;
	// per-IAM-user mapping is post-v0 schema-ready.
	DefaultUser string
	// HeadplaneURL is the base URL of a Headplane instance the operator
	// runs alongside Headscale. When set, the UI surfaces a sibling-tab
	// link from the Mesh page; "" hides it. Per decision #6 in
	// mesh.md we do not iframe Headplane — the cross-origin auth pain
	// isn't worth it — so this is just a link target.
	HeadplaneURL string
	// ReconcileInterval — how often to drift-check against Headscale.
	// Default 5 min if zero.
	ReconcileInterval time.Duration
	// Trust delivers the node trust bundle on trust.install, which enroll
	// does before it mints a key, and TrustFingerprint is that bundle's
	// fingerprint. Both are the nodetrust service in production. nil means
	// this mesh delivers no trust (tests that do not exercise it).
	Trust            TrustDeliverer
	TrustFingerprint TrustFingerprinter
	// LegacyTrustBundle is the same bundle, carried in mesh.enroll to an
	// agent that predates trust.install (proto.MeshEnrollCmd
	// .LegacyTrustBundlePEM) and re-delivered to those agents alone by
	// converge_trust. Never sent to a current agent.
	LegacyTrustBundle []byte
	// ClusterID is the bare cluster id (RASPUTIN_CLUSTER_ID, e.g. "home1"),
	// used to derive the MagicDNS base domain for the tailnet app-name
	// projection (<app>.<cluster-id>.internal). "" → the baseDomainFor dev
	// fallback ("rasputin.internal"). Matches the supervisor's ClusterID.
	ClusterID string

	// AppDoorHost is the app sign-in door's host, signin.<cid>.internal,
	// from the door table main builds (geekdojo/geekdojo-brain#983). With
	// SelfNodeID it adds the door's MagicDNS record, pointing at the control
	// plane's own tailnet IP. "" (doors off) adds no record.
	AppDoorHost string
	// SelfNodeID is the control plane's own rasputin node id, whose bound
	// device carries the door's tailnet IP.
	SelfNodeID string
	// AppDoorWithheld is main's one withheld predicate: true while an app
	// holds a reserved name, or while the apps list cannot be read. A nil
	// predicate withholds (fail closed).
	AppDoorWithheld func() bool
	// DeviceRenamed is told about each tailnet device the reconcile renamed
	// off a reserved name. nil only logs.
	DeviceRenamed func(ctx context.Context, hsID, from, to string)
	// Log receives the door and rename records. nil discards them.
	Log *slog.Logger
	// SignInIssuer is the home sign-in door's issuer, when the self-hosted
	// Headscale signs people in there. A device is a person's when its owner
	// id is this issuer, a slash and their account id. "" means nobody can
	// have joined by signing in (geekdojo/geekdojo-brain#1036).
	SignInIssuer string
	// Now is the clock a person's devices are read and their owed expiries
	// dated by. nil is time.Now.
	Now func() time.Time
}

// Service ties together the store + the Headscale client + the supervisor.
// It owns the periodic reconcile loop. Workflows (apply/reconcile/enroll)
// take the Service as a dependency so they share the same client/cfg.
//
// The client is read through a mutex because self-hosted mesh swaps it: it
// starts as a notReadyClient and is replaced by the real Headscale client
// once the background bring-up (container up → admin key minted) completes.
type Service struct {
	cfg   Config
	store *Store
	sup   Supervisor

	mu        sync.RWMutex
	client    Client
	bootstrap func(context.Context) (Client, error) // self-hosted: builds the real client; nil for eager modes

	// appLister supplies the apps for the tailnet DNS projection (ADR-0004 §9).
	// nil (default) means project nothing. main backs it with the apps store.
	appLister func() []AppDNS

	// ready flips once bringUp completes (client swapped in, user ensured).
	// Read by main to kick a reconcile the moment the mesh can take one,
	// rather than on a timer.
	ready atomic.Bool

	// startMu guards the start fact StartState reads: started is set where
	// ready is, refusal is the latest bring-up attempt's *StartRefused
	// sentence, and changed is closed and replaced on every bring-up outcome
	// (geekdojo/geekdojo-brain#1037).
	startMu sync.Mutex
	started bool
	refusal string
	changed chan struct{}

	// expiryMu makes recording, expiring and clearing one person's owed
	// expiry a single act, so the reconcile can't clear a row a revocation
	// running beside it still needs (geekdojo/geekdojo-brain#1036).
	expiryMu sync.Mutex

	// heldEnrolKey, when set, is handed each node enrolment key enrollDispatch
	// mints, before the send. Unset in production; it is how a test observes
	// that the key is destroyed once the step returns, which nothing outside
	// the step can otherwise see.
	heldEnrolKey func(secret.Value)
}

func NewService(cfg Config, store *Store, client Client, sup Supervisor) *Service {
	if cfg.ReconcileInterval == 0 {
		cfg.ReconcileInterval = 5 * time.Minute
	}
	if cfg.DefaultUser == "" {
		cfg.DefaultUser = "rasputin-operator"
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Service{cfg: cfg, store: store, client: client, sup: sup, changed: make(chan struct{})}
}

// StartState is the bring-up's fact for the self-update commit: whether the
// mesh started (container up, admin key minted against the running server,
// the default user ensured over REST), the data gate's sentence when the
// latest attempt was held back, and a channel closed at the next bring-up
// outcome.
func (s *Service) StartState() (started bool, refusal string, changed <-chan struct{}) {
	s.startMu.Lock()
	defer s.startMu.Unlock()
	return s.started, s.refusal, s.changed
}

// noteAttempt records one bring-up attempt's outcome and wakes every
// StartState waiter.
func (s *Service) noteAttempt(started bool, err error) {
	var refused *StartRefused
	s.startMu.Lock()
	defer s.startMu.Unlock()
	switch {
	case started:
		s.started, s.refusal = true, ""
	case errors.As(err, &refused):
		s.refusal = refused.Sentence
	default:
		s.refusal = ""
	}
	close(s.changed)
	s.changed = make(chan struct{})
}

// Ready reports whether bring-up has completed: the real client is in place
// and the default user exists, so a mesh.reconcile submitted now will run
// against Headscale rather than fail on ErrMeshNotReady.
func (s *Service) Ready() bool { return s.ready.Load() }

// SetBootstrap installs a deferred client builder, used by self-hosted mesh
// where the real client can't be constructed until the supervised Headscale
// container is up and an admin key is minted. The Service starts serving with
// the placeholder client passed to NewService and swaps in the result of
// bootstrap once Start's background bring-up succeeds.
func (s *Service) SetBootstrap(fn func(context.Context) (Client, error)) { s.bootstrap = fn }

func (s *Service) Config() Config { return s.cfg }
func (s *Service) Store() *Store  { return s.store }

func (s *Service) Client() Client {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.client
}

func (s *Service) setClient(c Client) {
	s.mu.Lock()
	s.client = c
	s.mu.Unlock()
}

// Start brings the mesh up in the BACKGROUND and returns immediately. This is
// deliberate: bringing up self-hosted Headscale pulls + runs a container and
// mints a key — slow, network-dependent, and failable. It must never block
// the api's HTTP server from answering /healthz, nor take the whole control
// plane down if Headscale can't start (a degraded mesh is recoverable; a dead
// api is not). The bring-up retries with backoff until it succeeds or the
// context is cancelled; until then Client() returns the placeholder, whose
// ops report ErrMeshNotReady.
func (s *Service) Start(ctx context.Context) error {
	go s.bringUp(ctx)
	return nil
}

func (s *Service) bringUp(ctx context.Context) {
	if s.bootstrap != nil {
		// Self-hosted: the bootstrap closure starts the supervisor, mints the
		// admin key, and builds the real client. Swap it in on success.
		if !s.retry(ctx, "headscale bring-up", func() error {
			c, err := s.bootstrap(ctx)
			if err != nil {
				s.noteAttempt(false, err)
				return err
			}
			s.setClient(c)
			return nil
		}) {
			return
		}
	} else if !s.retry(ctx, "supervisor start", func() error {
		err := s.sup.Start(ctx)
		if err != nil {
			s.noteAttempt(false, err)
		}
		return err
	}) {
		return
	}
	if !s.retry(ctx, "ensure user", func() error { return s.Client().EnsureUser(ctx, s.cfg.DefaultUser) }) {
		return
	}
	log.Printf("mesh: ready (backend=%s, user=%s)", s.Client().Backend(), s.cfg.DefaultUser)
	s.ready.Store(true)
	s.noteAttempt(true, nil)
	// Seed the tailnet app-name projection once Headscale is up; the
	// mesh.reconcile tick keeps it fresh thereafter (ADR-0004 §9). Best-effort —
	// a failure here must not fail bring-up.
	if err := s.ReconcileAppDNS(ctx); err != nil {
		log.Printf("mesh: initial app-DNS reconcile failed: %v (will retry on the reconcile tick)", err)
	}
}

// retry runs fn until it succeeds (returns true) or ctx is cancelled (returns
// false), backing off 2s→30s. Each failure is logged — a node sitting in
// mock/degraded mesh shouldn't be silent.
func (s *Service) retry(ctx context.Context, what string, fn func() error) bool {
	backoff := 2 * time.Second
	for {
		if err := fn(); err == nil {
			return true
		} else {
			log.Printf("mesh: %s not ready yet: %v (retrying in %s)", what, err, backoff)
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(backoff):
		}
		if backoff < 30*time.Second {
			if backoff *= 2; backoff > 30*time.Second {
				backoff = 30 * time.Second
			}
		}
	}
}

func (s *Service) Stop() {
	_ = s.sup.Stop(context.Background())
}
