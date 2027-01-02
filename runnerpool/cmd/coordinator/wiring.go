package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"

	"github.com/actions/scaleset"

	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/runnerpool/internal/demand"
	"github.com/geekdojo/rasputin-control-plane/runnerpool/internal/ghclient"
	"github.com/geekdojo/rasputin-control-plane/runnerpool/internal/poolrelay"
	"github.com/geekdojo/rasputin-control-plane/runnerpool/internal/poolscope"
)

const (
	// relayTimeout bounds each call on the app relay socket.
	relayTimeout = 30 * time.Second
	// githubTimeout bounds each GitHub request; a message poll raises it to
	// scaleset's own poll window.
	githubTimeout = 5 * time.Minute
	// sessionOwner is the owner name of every message session.
	sessionOwner = "rasputin-runner-pool"
)

// deps are the composition root's choices, which tests replace.
type deps struct {
	// open builds the relay-backed parts, or says why setup is required.
	open    func(log *slog.Logger, bi *debug.BuildInfo) (parts, string)
	clock   demand.Clock
	backoff demand.Backoff
}

// productionDeps are the shipped choices: the relay mounted at
// proto.AppRelayMountPath, github.com and the real clock.
func productionDeps() deps {
	return deps{
		open: func(log *slog.Logger, bi *debug.BuildInfo) (parts, string) {
			return openRelay(log, bi, proto.AppRelayMountPath, &url.URL{Scheme: "https", Host: "github.com"})
		},
		clock:   demand.SystemClock{},
		backoff: demand.DefaultBackoff(),
	}
}

// connector is the one Connect the coordinator makes; *poolscope.Reconciler
// is the shipped one.
type connector interface {
	Connect(ctx context.Context) (*poolscope.Connection, error)
}

// parts are what the relay gives the coordinator: the Connect, each set's
// session factory, and the api's pool operations.
type parts struct {
	connector connector
	sessions  func(set poolscope.OwnedSet) demand.SessionFactory
	pool      demand.Pool
}

// openRelay builds the relay client, the token source, ledger and pool over it,
// one scale set client per ConfigURL on that one source, and the
// reconciler. A missing relay CA or socket is the reason setup is required.
func openRelay(log *slog.Logger, bi *debug.BuildInfo, dir string, github *url.URL) (parts, string) {
	ca, sock := path.Join(dir, proto.AppRelayCAName), path.Join(dir, proto.AppRelaySocketName)
	if _, err := os.Stat(ca); err != nil {
		return parts{}, "no app relay CA at " + ca + ", so no runner can register (the runner pool app has no GitHub App binding yet)"
	}
	if _, err := os.Stat(sock); err != nil {
		return parts{}, "no app relay socket at " + sock + ", so no runner can register (the runner pool app has no GitHub App binding yet)"
	}
	rc, err := ghclient.NewRelayClient(sock, ca, relayTimeout)
	if err != nil {
		return parts{}, "the app relay CA at " + ca + " holds no usable certificate"
	}
	src, err := ghclient.NewRelayTokenSource(rc)
	if err != nil {
		return parts{}, "the app relay token source could not be built"
	}
	ledger, err := poolscope.NewRelayLedger(rc)
	if err != nil {
		return parts{}, "the app relay ledger could not be built"
	}
	pool, err := poolrelay.New(rc)
	if err != nil {
		return parts{}, "the app relay pool could not be built"
	}
	rec := &installRecorder{next: src}
	cache := newClientCache(rec, &http.Client{Timeout: githubTimeout}, ghclient.SystemInfo(bi), ghclient.NewClient)
	r, err := poolscope.NewReconciler(poolscope.Deps{Source: rec, Clients: cache.forTarget, Ledger: ledger, GitHubURL: github, Log: log})
	if err != nil {
		return parts{}, "the scale set reconciler could not be built"
	}
	return parts{connector: r, sessions: cache.sessions, pool: pool}, ""
}

// installRecorder is the relay token source, remembering the installation
// each token is for: Connect's first token names the installation the scale
// set clients are built for.
type installRecorder struct {
	next ghclient.TokenSource
	id   atomic.Int64
}

func (r *installRecorder) Token(ctx context.Context) (ghclient.InstallationToken, error) {
	t, err := r.next.Token(ctx)
	if err == nil {
		r.id.Store(t.InstallationID)
	}
	return t, err
}

// newClientFunc is ghclient.NewClient's shape.
type newClientFunc func(cfg ghclient.ClientConfig, source ghclient.TokenSource, base *http.Client, opts ...scaleset.HTTPOption) (*scaleset.Client, error)

// clientCache is one *scaleset.Client per ConfigURL, every one on the one
// token source.
type clientCache struct {
	source    *installRecorder
	base      *http.Client
	info      scaleset.SystemInfo
	newClient newClientFunc

	mu sync.Mutex
	m  map[string]*scaleset.Client
}

func newClientCache(source *installRecorder, base *http.Client, info scaleset.SystemInfo, nc newClientFunc) *clientCache {
	return &clientCache{source: source, base: base, info: info, newClient: nc, m: map[string]*scaleset.Client{}}
}

// get is configURL's client, built once.
func (c *clientCache) get(configURL string) (*scaleset.Client, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if cl := c.m[configURL]; cl != nil {
		return cl, nil
	}
	id := c.source.id.Load()
	if id <= 0 {
		return nil, errors.New("coordinator: no installation is known yet for the scale set client")
	}
	cl, err := c.newClient(ghclient.ClientConfig{GitHubConfigURL: configURL, InstallationID: id, SystemInfo: c.info}, c.source, c.base)
	if err != nil {
		return nil, err
	}
	c.m[configURL] = cl
	return cl, nil
}

// forTarget is poolscope's ClientFactory over the cache.
func (c *clientCache) forTarget(t proto.ScaleSetTarget) (poolscope.ScaleSetAPI, error) {
	cl, err := c.get(t.ConfigURL)
	if err != nil {
		return nil, err
	}
	return cl, nil
}

// sessions is set's session factory: a message session on its ConfigURL's
// client.
func (c *clientCache) sessions(set poolscope.OwnedSet) demand.SessionFactory {
	return func(ctx context.Context) (demand.Session, error) {
		cl, err := c.get(set.ConfigURL)
		if err != nil {
			return nil, err
		}
		s, err := cl.MessageSessionClient(ctx, set.ScaleSetID, sessionOwner)
		if err != nil {
			return nil, err
		}
		return s, nil
	}
}

// serve is the coordinator after its policy loads: open the relay, Connect,
// then one scheduler and one listener per set until ctx ends. It returns
// the exit code.
func serve(ctx context.Context, log *slog.Logger, bi *debug.BuildInfo, d deps) int {
	p, reason := d.open(log, bi)
	if reason != "" {
		setupRequired(ctx, log, reason)
		return stop(ctx, log)
	}
	b := d.backoff
	var conn *poolscope.Connection
	for {
		var err error
		if conn, err = p.connector.Connect(ctx); err == nil {
			break
		}
		if ctx.Err() != nil {
			return stop(ctx, log)
		}
		if code, ok := refused(err); ok {
			setupRequired(ctx, log, "the api refused the runner pool's connection", slog.String("code", code))
			demand.RestartRequired(ctx, log, "connect_refused")
			return stop(ctx, log)
		}
		log.LogAttrs(ctx, slog.LevelWarn, "the connection to the scale sets failed; retrying", append([]slog.Attr{
			slog.String("component", "coordinator"), slog.String("event", "coordinator.connect_failed"),
			slog.String("set_key", ""), slog.String("set_kind", "")}, connectCause(err)...)...)
		if !b.Wait(ctx, d.clock) {
			return stop(ctx, log)
		}
	}
	sched, err := demand.NewScheduler(demand.Deps{Pool: p.pool, Admitter: conn, Sets: conn.Sets, Clock: d.clock, Backoff: d.backoff, Log: log})
	if err != nil {
		setupRequired(ctx, log, "the demand scheduler could not be built: "+err.Error())
		return stop(ctx, log)
	}
	var wg sync.WaitGroup
	for _, set := range conn.Sets {
		l, err := demand.NewSetListener(demand.ListenerDeps{Set: set, Sessions: p.sessions(set), Scheduler: sched,
			Clock: d.clock, Backoff: d.backoff, Log: log})
		if err != nil {
			setupRequired(ctx, log, "the listener for "+set.Key+" could not be built: "+err.Error())
			continue
		}
		wg.Go(func() { l.Run(ctx) })
	}
	wg.Go(func() { sched.Run(ctx) })
	wg.Wait()
	return stop(ctx, log)
}

// setupRequired is the one "setup required" line.
func setupRequired(ctx context.Context, log *slog.Logger, reason string, attrs ...slog.Attr) {
	log.LogAttrs(ctx, slog.LevelWarn, "setup required: "+reason, append([]slog.Attr{slog.String("component", "coordinator"),
		slog.String("event", "coordinator.setup_required"), slog.String("set_key", ""), slog.String("set_kind", "")}, attrs...)...)
}

// stop waits for ctx, logs that the coordinator is stopping, and returns 0.
// It calls no Retire: workers stay to finish their jobs.
func stop(ctx context.Context, log *slog.Logger) int {
	<-ctx.Done()
	log.Info("coordinator stopping")
	return 0
}

// connectCause is a failed Connect's cause for its log record: the relay's
// status, code and correlation id for a relay refusal, otherwise the error's
// kind. The error's text is never logged: scaleset's carries request URLs.
func connectCause(err error) []slog.Attr {
	out := []slog.Attr{slog.String("error_kind", demand.ErrorKind(err))}
	if errors.Is(err, poolscope.ErrGroupLookup) {
		out = append(out, slog.String("stage", "runner_group_lookup"))
	}
	var re *ghclient.RelayError
	if errors.As(err, &re) {
		out = append(out, slog.Int("status", re.Status), slog.String("code", re.Code), slog.String("correlation_id", re.CorrelationID))
	}
	return out
}

// refused is whether Connect's err is the api's or GitHub's refusal, which a
// retry cannot change, and the relay's code when there is one. A relay 5xx
// is a transport failure, and so is a failed runner group lookup
// (poolscope.ErrGroupLookup: transport, a 5xx or a 429 at the Actions
// service), which gave no verdict on the scope.
func refused(err error) (string, bool) {
	var re *ghclient.RelayError
	if errors.As(err, &re) {
		return re.Code, re.Status < 500
	}
	var se *proto.ScopeInvalidError
	switch {
	case errors.Is(err, poolscope.ErrGroupLookup):
		return "", false
	case errors.As(err, &se):
		return se.Reason, true
	case errors.Is(err, poolscope.ErrNameCollision), errors.Is(err, poolscope.ErrOwnedSetChanged),
		errors.Is(err, poolscope.ErrScopeMismatch), errors.Is(err, poolscope.ErrScopeChanged):
		return "", true
	}
	return "", false
}
