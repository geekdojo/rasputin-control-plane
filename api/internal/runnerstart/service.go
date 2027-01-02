// Package runnerstart starts one disposable runner on one compute node
// (geekdojo/geekdojo-brain#1219, Option B): the api mints the runner's
// single-use registration itself and delivers it, once, to the agent that
// admitted the worker.
//
// For one admitted worker Start checks the request, issues the App's
// installation token, checks the target scale set is one of the scope's
// own, claims the attempt in the ledger, mints a registration on that set
// through the Actions service, checks it names that runner and is
// ephemeral, records the runner, and sends it to the node on
// runner.worker.start. The claim comes before the mint and is never
// released: every refusal after it spends the attempt, so a repeated
// attempt never mints twice. From the mint on, a failure removes the runner
// it minted.
//
// The registration and every token stay in memory only. Nothing here logs
// them, puts them in an error or a Result, or writes them to the database.
// runnerstart writes no job, step, event or audit row. Nothing calls Start
// yet: geekdojo/geekdojo-brain#1228 wires the caller.
package runnerstart

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/api/internal/ghapp"
	"github.com/geekdojo/rasputin-control-plane/api/internal/inventory"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/secret"
	"github.com/nats-io/nats.go"
)

// Tokens issues an App's installation token (*ghapp.Service).
type Tokens interface {
	Issue(ctx context.Context, app *apps.App) (ghapp.Issued, error)
}

// Apps reads an App (*apps.Store).
type Apps interface {
	Get(ctx context.Context, id string) (*apps.App, error)
}

// Requester is the bus request (*nats.Conn).
type Requester interface {
	RequestWithContext(ctx context.Context, subj string, data []byte) (*nats.Msg, error)
}

// SilenceExplainer says why a node did not answer.
type SilenceExplainer interface {
	ExplainNoResponder(ctx context.Context, subject string) inventory.NoResponder
}

// RegistrationLedger is the attempt ledger (*Ledger).
type RegistrationLedger interface {
	ClaimAttempt(ctx context.Context, attemptID, poolID string) error
	SetRunner(ctx context.Context, attemptID string, runnerID int64) error
}

// Deps are Start's collaborators; every one is required.
type Deps struct {
	Tokens Tokens
	Apps   Apps
	// GitHub is the client the GitHub and Actions-service requests use: its
	// transport and timeout. New takes its own copy, which follows no
	// redirect, so a token set on one request never reaches another URL
	// (F-1219-23); the caller's client is left as it was.
	GitHub *http.Client
	// GitHubBase is GitHub's web base, https://github.com in production.
	GitHubBase *url.URL
	Bus        Requester
	Explain    SilenceExplainer
	Ledger     RegistrationLedger
	Now        func() time.Time
	// Sleep waits d, or until ctx ends, and then returns ctx's error:
	// the wait between admin-connection attempts. SleepContext in
	// production.
	Sleep func(ctx context.Context, d time.Duration) error
	Log   *slog.Logger
}

// SleepContext is Deps.Sleep on the real clock.
func SleepContext(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Service is Start.
type Service struct {
	d  Deps
	gh *actions
}

// New builds the Service.
func New(d Deps) (*Service, error) {
	if d.Tokens == nil || d.Apps == nil || d.GitHub == nil || d.GitHubBase == nil || d.Bus == nil || d.Explain == nil ||
		d.Ledger == nil || d.Now == nil || d.Sleep == nil || d.Log == nil {
		return nil, errors.New("runnerstart: New: every dependency is required")
	}
	return &Service{d: d, gh: &actions{doer: noFollow(d.GitHub)}}, nil
}

// Request is one start. AppID, PoolID, NodeID and Admission come only from
// the api's reservation record; AttemptID is the reservation's attempt.
// TargetKey may come from the coordinator and is checked against the
// scope's targets. Nothing else comes from the coordinator.
type Request struct {
	AppID     string
	PoolID    string
	NodeID    string
	Admission proto.RunnerWorkerAdmitCmd
	AttemptID string
	TargetKey string
}

// Result is what a start did. It never holds the registration. RunnerID is
// set from the mint on, so a caller can retry the removal after
// cleanup_failed.
type Result struct {
	TargetKey  string
	ScaleSetID int64
	RunnerID   int64
	RunnerName string
	Ack        proto.RunnerWorkerStartAck
}

// Code is a refusal's reason.
type Code string

// The refusals.
const (
	CodeMalformed         Code = "malformed"
	CodeOtherScope        Code = "other_scope"
	CodeDuplicate         Code = "duplicate"
	CodeUnbound           Code = "unbound"
	CodeGitHubUnavailable Code = "github_unavailable"
	CodeNotEphemeral      Code = "not_ephemeral"
	CodeAgentUnavailable  Code = "agent_unavailable"
	CodeNodeRefused       Code = "node_refused"
	CodeCleanupFailed     Code = "cleanup_failed"
	// The api's own states and failures, each apart from GitHub's
	// (F-1219-21).
	CodeNotGranted          Code = "not_granted"
	CodeScopeRefused        Code = "scope_refused"
	CodeAppUnreadable       Code = "app_unreadable"
	CodeBindingUnreadable   Code = "binding_unreadable"
	CodeBindingMismatch     Code = "binding_mismatch"
	CodeDatabaseUnavailable Code = "database_unavailable"
	CodeNotRecorded         Code = "runner_not_recorded"
	CodeEncodeFailed        Code = "encode_failed"
	// Teardown's (geekdojo/geekdojo-brain#1220).
	CodeConflict          Code = "conflict"
	CodeCleanupUnresolved Code = "cleanup_unresolved"
	CodeUnsupported       Code = "unsupported"
)

// sentences is each code's fixed sentence. None holds a value from GitHub.
var sentences = map[Code]string{
	CodeMalformed:           "The start request is malformed.",
	CodeOtherScope:          "The runner scale set is not one of this pool's.",
	CodeDuplicate:           "This attempt has already been started.",
	CodeUnbound:             "The pool's runner scale set was not found on GitHub.",
	CodeGitHubUnavailable:   "GitHub could not register the runner.",
	CodeNotEphemeral:        "GitHub registered a runner that is not single-use.",
	CodeAgentUnavailable:    "The node's agent did not answer the start.",
	CodeNodeRefused:         "The node refused the start.",
	CodeCleanupFailed:       "The runner GitHub registered could not be removed.",
	CodeNotGranted:          "The pool's app is not granted GitHub tokens, or its GitHub App binding is missing or suspended.",
	CodeScopeRefused:        "GitHub reports a runner scope that this pool's policy refuses.",
	CodeAppUnreadable:       "The pool's app record could not be read.",
	CodeBindingUnreadable:   "The api could not read the pool's stored GitHub App binding.",
	CodeBindingMismatch:     "The GitHub App on GitHub no longer matches the pool's binding: its permissions changed, or it was reinstalled. Fix it on GitHub, or bind the App again.",
	CodeDatabaseUnavailable: "The api's database could not record the attempt.",
	CodeNotRecorded:         "GitHub registered the runner, but the api could not record it.",
	CodeEncodeFailed:        "The api could not encode the start command.",
	CodeConflict:            "GitHub still counts a job on this runner, so its worker was left running; it is removed after the job ends.",
	CodeCleanupUnresolved:   proto.RunnerWorkerCleanupUnresolvedMessage,
	CodeUnsupported:         "The node's agent is too old to remove runner workers; update the node.",
}

// errorCodes are the refusals logged at ERROR: a failure of GitHub, the
// bus, the node or the api itself. Every other code is a policy state or a
// refused request, logged at WARN.
var errorCodes = map[Code]bool{
	CodeGitHubUnavailable: true, CodeAgentUnavailable: true, CodeNodeRefused: true, CodeCleanupFailed: true,
	CodeAppUnreadable: true, CodeBindingUnreadable: true, CodeDatabaseUnavailable: true,
	CodeNotRecorded: true, CodeEncodeFailed: true, CodeCleanupUnresolved: true, CodeUnsupported: true,
}

// issueRefusal is the code for an Issue failure: a policy state, the App on
// GitHub no longer matching the binding (F-1219-21), GitHub's own failure,
// or the api's failure to read the stored binding.
func issueRefusal(err error) Code {
	var ge *ghapp.GitHubError
	switch {
	case errors.Is(err, ghapp.ErrNotGranted), errors.Is(err, ghapp.ErrNotBound), errors.Is(err, ghapp.ErrSuspended):
		return CodeNotGranted
	case errors.Is(err, ghapp.ErrScopeRefused):
		return CodeScopeRefused
	case errors.As(err, new(*ghapp.PermissionsError)), errors.Is(err, ghapp.ErrBindingMismatch):
		return CodeBindingMismatch
	case errors.Is(err, ghapp.ErrNoApp):
		return CodeAppUnreadable
	case errors.As(err, &ge), errors.Is(err, ghapp.ErrRefused), errors.Is(err, ghapp.ErrUnavailable):
		return CodeGitHubUnavailable
	}
	return CodeBindingUnreadable
}

// spentSentence ends every refusal after the claim.
const spentSentence = " This attempt is spent; admit again with a new attempt."

// Refusal is a refused start: its code and a fixed sentence. Cause is the
// internal detail for the log; it never holds a token or the registration.
type Refusal struct {
	Code    Code
	Message string
	// Spent is whether the attempt was claimed before the refusal.
	Spent bool
	Cause error
	// CorrelationID is the node's, for a CodeCleanupUnresolved: the ID to
	// find in the node's agent log.
	CorrelationID string
}

func (r *Refusal) Error() string { return "runnerstart: " + string(r.Code) + ": " + r.Message }

func (r *Refusal) Unwrap() error { return r.Cause }

func refusal(code Code, spent bool, cause error) *Refusal {
	m := sentences[code]
	if spent || code == CodeDuplicate {
		m += spentSentence
	}
	return &Refusal{Code: code, Message: m, Spent: spent || code == CodeDuplicate, Cause: cause}
}

// startBound bounds a whole start: the GitHub calls and the delivery.
const startBound = proto.RunnerWorkerStartWork + time.Minute

// cleanupBound bounds the removal of a minted runner, on its own context so
// a start that ran out of time still removes it.
const cleanupBound = 30 * time.Second

// run is one start's state, for its log records.
type run struct {
	s      *Service
	req    Request
	attrs  []slog.Attr
	admin  *url.URL
	tok    secret.Value // the admin token, destroyed at the end
	minted int64
}

func (r *run) with(a ...slog.Attr) { r.attrs = append(r.attrs, a...) }

func (r *run) log(ctx context.Context, level slog.Level, msg string, a ...slog.Attr) {
	r.s.d.Log.LogAttrs(ctx, level, msg, append(append([]slog.Attr{slog.String("component", "runnerstart")}, r.attrs...), a...)...)
}

// Start starts the runner for req. A refusal is a *Refusal; Result carries
// what was done up to it.
func (s *Service) Start(ctx context.Context, req Request) (Result, error) {
	ctx, cancel := context.WithTimeout(ctx, startBound)
	defer cancel()
	r := &run{s: s, req: req, attrs: []slog.Attr{
		slog.String("app_id", req.AppID), slog.String("pool_id", req.PoolID), slog.String("attempt_id", req.AttemptID),
		slog.String("node_id", req.NodeID), slog.String("correlation_id", req.Admission.CorrelationID), slog.String("target_key", req.TargetKey),
	}}
	defer func() { r.tok.Destroy() }() // r.tok is set mid-start
	res := Result{TargetKey: req.TargetKey}
	err := r.start(ctx, &res)
	if err == nil {
		r.log(ctx, slog.LevelInfo, "runner started", slog.String("event", "runnerstart.started"))
		return res, nil
	}
	var ref *Refusal
	if !errors.As(err, &ref) {
		ref = refusal(CodeGitHubUnavailable, false, err)
		err = ref
	}
	if r.minted != 0 {
		if cerr := r.cleanup(); cerr != nil {
			r.log(ctx, slog.LevelError, "runner start failed and its runner could not be removed", slog.String("event", "runnerstart.cleanup_failed"),
				slog.String("reason", string(ref.Code)), slog.String("err", ref.Error()), slog.Any("cause", causeText(ref.Cause)), slog.String("cleanup_err", cerr.Error()))
			return res, refusal(CodeCleanupFailed, true, errors.Join(ref, cerr))
		}
	}
	level := slog.LevelWarn
	if errorCodes[ref.Code] {
		level = slog.LevelError
	}
	r.log(ctx, level, "runner start refused", slog.String("event", "runnerstart.refused"), slog.String("reason", string(ref.Code)),
		slog.Bool("spent", ref.Spent), slog.Any("cause", causeText(ref.Cause)))
	return res, err
}

func causeText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// cleanup removes the runner the start minted.
func (r *run) cleanup() error {
	ctx, cancel := context.WithTimeout(context.Background(), cleanupBound)
	defer cancel()
	if err := r.s.gh.removeRunner(ctx, r.admin, r.tok, r.minted); err != nil {
		return err
	}
	r.log(ctx, slog.LevelInfo, "minted runner removed", slog.String("event", "runnerstart.runner_removed"))
	return nil
}

// runnerName is the runner's name: rrp- and the attempt, lower case.
func runnerName(attemptID string) string { return "rrp-" + strings.ToLower(attemptID) }

func (r *run) start(ctx context.Context, res *Result) error {
	req := r.req
	// 1. Shape.
	a := req.Admission
	if req.AppID == "" || req.PoolID == "" || req.NodeID == "" || req.AttemptID == "" || req.TargetKey == "" ||
		a.NodeID != req.NodeID || a.Scope.PoolID != req.PoolID || a.Scope.AttemptID != req.AttemptID {
		return refusal(CodeMalformed, false, errors.New("the request and its admission disagree, or a field is empty"))
	}
	if err := a.Validate(); err != nil {
		return refusal(CodeMalformed, false, fmt.Errorf("admission: %w", err))
	}

	// 2. Issue, 3. target.
	inst, target, err := r.s.issueTarget(ctx, req.AppID, req.TargetKey)
	if err != nil {
		return err
	}
	defer inst.Destroy()
	r.with(slog.String("set_kind", target.Kind))

	// 4. Claim, before anything is minted; never released.
	if err := r.s.d.Ledger.ClaimAttempt(ctx, req.AttemptID, req.PoolID); err != nil {
		if errors.Is(err, ErrDuplicate) {
			return refusal(CodeDuplicate, true, err)
		}
		return refusal(CodeDatabaseUnavailable, false, fmt.Errorf("claim the attempt: %w", err))
	}

	// 5. Registration token, 6. admin connection.
	admin, tok, err := r.open(ctx, target.ConfigURL, inst)
	if err != nil {
		return r.githubFailure(err)
	}
	r.admin, r.tok = admin, tok

	// 7. Scale set lookup.
	sets, err := r.s.gh.scaleSets(ctx, admin, tok, target.RunnerGroupID, target.Name)
	if err != nil {
		return r.githubFailure(err)
	}
	if len(sets) != 1 || sets[0].ID <= 0 || sets[0].Name != target.Name || sets[0].RunnerGroupID != target.RunnerGroupID {
		return refusal(CodeUnbound, true, fmt.Errorf("%d scale sets answered for the target's group and name", len(sets)))
	}
	set := sets[0].ID
	res.ScaleSetID = set
	r.with(slog.Int64("scale_set_id", set))

	// 8. Mint.
	name := runnerName(req.AttemptID)
	m, err := r.s.gh.generateJIT(ctx, admin, tok, set, name)
	if err != nil {
		return r.githubFailure(err)
	}
	jit := m.JIT
	if m.RunnerID > 0 {
		r.minted = m.RunnerID
		res.RunnerID = m.RunnerID
		r.with(slog.Int64("runner_id", m.RunnerID))
	}
	if m.RunnerID <= 0 || m.RunnerName != name || m.ScaleSetID != set {
		return refusal(CodeGitHubUnavailable, true, errors.New("the registration names another runner or scale set"))
	}
	res.RunnerName = m.RunnerName
	settings, err := decodeRunner(jit)
	if err != nil {
		return refusal(CodeGitHubUnavailable, true, err)
	}
	if int64(settings.AgentID) != m.RunnerID {
		return refusal(CodeGitHubUnavailable, true, errors.New("the registration's .runner names another runner"))
	}
	// 9. Ephemeral.
	if !settings.Ephemeral {
		return refusal(CodeNotEphemeral, true, errors.New("the registration's .runner is not ephemeral"))
	}
	// 10. Record.
	if err := r.s.d.Ledger.SetRunner(ctx, req.AttemptID, m.RunnerID); err != nil {
		return refusal(CodeNotRecorded, true, fmt.Errorf("record the runner: %w", err))
	}
	// 11. Deliver.
	ack, err := r.deliver(ctx, jit)
	res.Ack = ack
	return err
}

// issueTarget issues appID's installation token and finds targetKey among
// its scope's targets. The caller destroys the token. A refusal is a
// *Refusal, never spent: nothing has been claimed or minted yet.
func (s *Service) issueTarget(ctx context.Context, appID, targetKey string) (secret.Value, *proto.ScaleSetTarget, error) {
	app, err := s.d.Apps.Get(ctx, appID)
	if err != nil {
		return secret.Value{}, nil, refusal(CodeAppUnreadable, false, fmt.Errorf("read the app: %w", err))
	}
	issued, err := s.d.Tokens.Issue(ctx, app)
	if err != nil {
		return secret.Value{}, nil, refusal(issueRefusal(err), false, fmt.Errorf("issue the installation token: %w", err))
	}
	inst, err := installationToken(issued.Reply)
	issued.Reply.Destroy()
	if err != nil {
		return secret.Value{}, nil, refusal(CodeGitHubUnavailable, false, err)
	}
	targets, err := issued.Scope.Targets(s.d.GitHubBase)
	if err != nil {
		inst.Destroy()
		return secret.Value{}, nil, refusal(CodeOtherScope, false, fmt.Errorf("the scope's targets: %w", err))
	}
	for i := range targets {
		if targets[i].Key == targetKey {
			return inst, &targets[i], nil
		}
	}
	inst.Destroy()
	return secret.Value{}, nil, refusal(CodeOtherScope, false, errors.New("the target key is not one of the scope's"))
}

// open is the registration token and the admin connection for configURL:
// the Actions service's URL and its admin token, which the caller
// destroys. Its error is the GitHub call's own.
func (r *run) open(ctx context.Context, configURL string, inst secret.Value) (*url.URL, secret.Value, error) {
	reg, err := r.s.gh.registrationToken(ctx, r.s.d.GitHubBase, configURL, inst)
	if err != nil {
		return nil, secret.Value{}, err
	}
	defer reg.Destroy()
	return r.adminConnection(ctx, configURL, reg)
}

// The admin connection's retry of a refused fresh registration token: the
// scale set client's default policy (github.com/actions/scaleset v0.5.0,
// http_client.go DefaultRetryMax, DefaultRetryWaitMin and
// DefaultRetryWaitMax), which its client.go:1015-1018 applies to 401 and 403
// on this call alone, because "a freshly minted registration token is not
// always usable immediately". GitHub gives no fact to wait on: nothing says
// when the token becomes usable.
const (
	adminRetries = 4
	adminWaitMin = time.Second
	adminWaitMax = 30 * time.Second
)

// adminConnection opens the admin connection with reg, retrying only a 401
// or 403, at most adminRetries times, with waits from adminWaitMin doubling
// to adminWaitMax. The start's own deadline bounds it: a wait the context
// ends returns the last refusal.
//
// The loop ranges over a fixed count, with no counter to step, so the
// number of attempts is bounded by its shape: a counting loop's stepping
// operator inverted (attempt++ to attempt--, as mutation testing does) never
// reaches its bound, and against a fake that answers at once it spins until
// the start's deadline, holding every call it records.
func (r *run) adminConnection(ctx context.Context, configURL string, reg secret.Value) (*url.URL, secret.Value, error) {
	wait := adminWaitMin
	var (
		admin *url.URL
		tok   secret.Value
		err   error
	)
	for attempt := range adminRetries + 1 {
		admin, tok, err = r.s.gh.adminConnection(ctx, r.s.d.GitHubBase, configURL, reg)
		var le *LookupError
		if err == nil || attempt == adminRetries || !errors.As(err, &le) ||
			(le.Status != http.StatusUnauthorized && le.Status != http.StatusForbidden) {
			return admin, tok, err
		}
		r.log(ctx, slog.LevelInfo, "the admin connection refused a fresh registration token; retrying",
			slog.String("event", "runnerstart.admin_retry"), slog.Int("status", le.Status), slog.Int("attempt", attempt+1),
			slog.Duration("wait", wait))
		if r.s.d.Sleep(ctx, wait) != nil {
			return nil, secret.Value{}, err
		}
		wait = min(wait*2, adminWaitMax)
	}
	return admin, tok, err
}

// githubFailure is a failed GitHub or Actions-service call after the claim,
// logged with its status and request ID.
func (r *run) githubFailure(err error) error {
	var le *LookupError
	if errors.As(err, &le) {
		r.with(slog.Int("status", le.Status), slog.String("request_id", le.RequestID))
	}
	return refusal(CodeGitHubUnavailable, true, err)
}

// installationToken is the token in an issuance's reply.
func installationToken(reply secret.Value) (secret.Value, error) {
	b := reply.Reveal()
	var w struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(b, &w); err != nil || w.Token == "" {
		return secret.Value{}, errors.New("the installation token reply holds no token")
	}
	return newSecret([]byte(w.Token)), nil
}

// runnerSettings is what Start reads of a registration's .runner.
//
// GitHub writes every value of a JIT registration's .runner as a JSON
// string ("AgentId": "29"), and the runner reads the file with Newtonsoft,
// which converts a string to the declared ulong or bool (actions/runner
// src/Runner.Common/ConfigurationStore.cs:21,39 and :288;
// src/Runner.Sdk/Util/StringUtil.cs:35-38; Newtonsoft JsonReader.cs:744,
// bool.TryParse). So each field takes either the string or the native
// form, and anything else is refused as malformed (F-1219-32).
type runnerSettings struct {
	AgentID   dotnetInt  `json:"AgentId"`
	Ephemeral dotnetBool `json:"Ephemeral"`
}

// errDotnetValue is a .runner value in neither the string nor the native form.
var errDotnetValue = errors.New("a .runner value is neither a string nor a native JSON value")

// dotnetInt is a .runner integer: a JSON number, or a string of decimal
// digits only.
type dotnetInt int64

func (v *dotnetInt) UnmarshalJSON(b []byte) error {
	var n int64
	if len(b) > 0 && b[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err != nil || strings.Trim(s, "0123456789") != "" {
			return errDotnetValue
		}
		p, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return errDotnetValue
		}
		n = p
	} else if err := json.Unmarshal(b, &n); err != nil {
		return errDotnetValue
	}
	*v = dotnetInt(n)
	return nil
}

// dotnetBool is a .runner boolean: JSON true or false, or the string "true"
// or "false" in any case (.NET writes "True"; bool.TryParse ignores case).
// No other text is a boolean.
type dotnetBool bool

func (v *dotnetBool) UnmarshalJSON(b []byte) error {
	var t bool
	if len(b) > 0 && b[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return errDotnetValue
		}
		switch {
		case strings.EqualFold(s, "true"):
			t = true
		case strings.EqualFold(s, "false"):
		default:
			return errDotnetValue
		}
	} else if err := json.Unmarshal(b, &t); err != nil {
		return errDotnetValue
	}
	*v = dotnetBool(t)
	return nil
}

// errRegistration is every malformed registration: one fixed sentence that
// holds nothing of it.
var errRegistration = errors.New("the registration is not a runner configuration")

// decodeRunner reads the registration's .runner: a base64 JSON map whose
// .runner entry is base64 JSON.
func decodeRunner(jit proto.RunnerJIT) (runnerSettings, error) {
	if err := jit.Validate(); err != nil {
		return runnerSettings{}, errRegistration
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(jit.Reveal())
	if err != nil {
		return runnerSettings{}, errRegistration
	}
	defer clear(raw)
	var files map[string]string
	if err := json.Unmarshal(raw, &files); err != nil {
		return runnerSettings{}, errRegistration
	}
	enc, ok := files[".runner"]
	if !ok {
		return runnerSettings{}, errRegistration
	}
	rb, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		return runnerSettings{}, errRegistration
	}
	defer clear(rb)
	var st runnerSettings
	if err := json.Unmarshal(rb, &st); err != nil {
		return runnerSettings{}, errRegistration
	}
	return st, nil
}

// deliver sends the registration to the node, once.
func (r *run) deliver(ctx context.Context, jit proto.RunnerJIT) (proto.RunnerWorkerStartAck, error) {
	body, err := json.Marshal(proto.RunnerWorkerStartCmd{Version: 1, Admission: r.req.Admission, EncodedJITConfig: jit})
	if err != nil {
		return proto.RunnerWorkerStartAck{}, refusal(CodeEncodeFailed, true, errors.New("the start command could not be encoded"))
	}
	data, err := r.s.request(ctx, proto.RunnerWorkerStartSubject(r.req.NodeID), body)
	clear(body)
	if err != nil {
		var sn *silentNode
		if errors.As(err, &sn) {
			ref := refusal(CodeAgentUnavailable, true, err)
			ref.Message = sn.nr.String() + spentSentence
			return proto.RunnerWorkerStartAck{}, ref
		}
		return proto.RunnerWorkerStartAck{}, refusal(CodeAgentUnavailable, true, err)
	}
	var ack proto.RunnerWorkerStartAck
	if err := json.Unmarshal(data, &ack); err != nil {
		return proto.RunnerWorkerStartAck{}, refusal(CodeNodeRefused, true, errors.New("the node's answer is not a start ack"))
	}
	if !ack.OK {
		return ack, refusal(CodeNodeRefused, true, fmt.Errorf("the node refused: %s", ack.Refusal))
	}
	return ack, nil
}

// silentNode is a request no agent answered, with inventory's reading of
// why.
type silentNode struct {
	nr  inventory.NoResponder
	err error
}

func (e *silentNode) Error() string { return "no responder: " + e.nr.String() }

func (e *silentNode) Unwrap() error { return e.err }

// request sends body on subject and returns the answer's data. A node that
// does not answer is a *silentNode; any other bus failure is returned with
// context.
func (s *Service) request(ctx context.Context, subject string, body []byte) ([]byte, error) {
	msg, err := s.d.Bus.RequestWithContext(ctx, subject, body)
	if err != nil {
		if errors.Is(err, nats.ErrNoResponders) {
			return nil, &silentNode{nr: s.d.Explain.ExplainNoResponder(ctx, subject), err: err}
		}
		return nil, fmt.Errorf("the request on %s: %w", subject, err)
	}
	return msg.Data, nil
}
