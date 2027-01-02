package runnerstart

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// newSecret is secret.New; a test replaces it to see every token Start holds
// destroyed.
var newSecret = secret.New

// HTTPDoer sends one request (*http.Client).
type HTTPDoer interface {
	Do(req *http.Request) (*http.Response, error)
}

// errRedirect is a redirect GitHub or the Actions service answered. None is
// followed (New's client refuses them all): a request carries a token in
// its Authorization header, which Go's client keeps on a same-host
// redirect, an https-to-http one included.
var errRedirect = errors.New("the answer is a redirect, which is never followed")

// refuseRedirect is the client's CheckRedirect: every redirect ends the call
// with the redirect's own answer, which call reports as a *LookupError.
func refuseRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// noFollow is a copy of c that follows no redirect. Its transport and
// timeout are c's own.
func noFollow(c *http.Client) *http.Client {
	out := *c
	out.CheckRedirect = refuseRedirect
	return &out
}

// maxResponseBytes bounds how much of one answer is read.
const maxResponseBytes = 1 << 20

// actionsAPIVersion is the Actions service version the scale set client
// speaks (github.com/actions/scaleset v0.5.0, client.go).
const actionsAPIVersion = "6.0-preview"

// LookupError is a GitHub or Actions-service call that failed: which call,
// the status (0 when none arrived) and GitHub's request ID. It never holds
// an answer's body.
type LookupError struct {
	Op        string
	Status    int
	RequestID string
	// Err is the transport or decode cause, when there is one.
	Err error
}

func (e *LookupError) Error() string {
	var b strings.Builder
	b.WriteString("runnerstart: github ")
	b.WriteString(e.Op)
	if e.Status != 0 {
		b.WriteString(": status ")
		b.WriteString(strconv.Itoa(e.Status))
	}
	if e.RequestID != "" {
		b.WriteString(" (request ")
		b.WriteString(e.RequestID)
		b.WriteString(")")
	}
	if e.Err != nil {
		b.WriteString(": ")
		b.WriteString(e.Err.Error())
	}
	return b.String()
}

func (e *LookupError) Unwrap() error { return e.Err }

// The calls, as LookupError.Op names them.
const (
	opRegistrationToken = "registration_token"
	opAdminConnection   = "admin_connection"
	opScaleSet          = "scale_set"
	opGenerateJIT       = "generate_jit"
	opRemoveRunner      = "remove_runner"
)

// actions is the five calls Start makes. It makes no decision.
type actions struct {
	doer HTTPDoer
}

// apiBase is GitHub's REST host for the web base: api.github.com for
// github.com, else <base>/api/v3, as the scale set client derives it
// (github.com/actions/scaleset v0.5.0, config.go).
func apiBase(web *url.URL) *url.URL {
	switch strings.ToLower(web.Hostname()) {
	case "github.com", "www.github.com":
		return &url.URL{Scheme: "https", Host: "api.github.com"}
	}
	u := *web
	u.Path = strings.TrimRight(u.Path, "/") + "/api/v3"
	u.RawQuery, u.Fragment = "", ""
	return &u
}

// registrationTokenPath is the registration-token path for a target's
// config URL, as unescaped segments: orgs/<login>/... for base/<login>,
// repos/<owner>/<repo>/... for base/<owner>/<repo>.
func registrationTokenPath(web *url.URL, configURL string) ([]string, error) {
	cu, err := url.Parse(configURL)
	if err != nil {
		return nil, fmt.Errorf("parse the config URL: %w", err)
	}
	rel := strings.TrimPrefix(cu.Path, strings.TrimRight(web.Path, "/"))
	parts := strings.Split(strings.Trim(rel, "/"), "/")
	tail := []string{"actions", "runners", "registration-token"}
	switch {
	case len(parts) == 1 && parts[0] != "":
		return append([]string{"orgs", parts[0]}, tail...), nil
	case len(parts) == 2 && parts[0] != "" && parts[1] != "":
		return append([]string{"repos", parts[0], parts[1]}, tail...), nil
	}
	return nil, errors.New("the config URL names neither an organization nor a repository")
}

// joinSegments is u with each segment appended as exactly one path
// segment: escaped, so it cannot add a "/", "?" or "#" of its own, and
// refused when empty, "." or "..", which JoinPath would clean into another
// path.
func joinSegments(u *url.URL, segs ...string) (*url.URL, error) {
	if u.Path == "" {
		root := *u
		root.Path, root.RawPath = "/", ""
		u = &root
	}
	for _, s := range segs {
		if s == "" || s == "." || s == ".." {
			return nil, errors.New("a URL path segment is empty or a dot segment")
		}
		u = u.JoinPath(url.PathEscape(s))
	}
	return u, nil
}

// The Authorization schemes: a GitHub or Actions-service token, and a
// registration token on the admin-connection call.
const (
	schemeBearer     = "Bearer"
	schemeRemoteAuth = "RemoteAuth"
)

// call sends one request authorized as "<scheme> <tok>" and returns the
// body of an answer whose status is one of want. A body is read up to
// maxResponseBytes; any other status is a *LookupError with no body.
func (a *actions) call(ctx context.Context, op, method string, u *url.URL, scheme string, tok secret.Value, in []byte, want ...int) ([]byte, int, error) {
	return a.do(ctx, op, method, u, scheme, tok, in, false, want...)
}

// refusedBodyBound bounds the body of an unwanted answer that do keeps: a
// GitHub error body is a few hundred bytes (the 2027-01-01 capture's is
// 416), so a longer one is not one to read.
const refusedBodyBound = 4 << 10

// do is call. With keepRefused, an answer whose status is not one of want
// also hands back its body, up to refusedBodyBound bytes (one more when it
// is longer), beside the *LookupError, for the one caller that reads it
// (removeRunner). The caller clears it, and never logs it or puts it in an
// error.
func (a *actions) do(ctx context.Context, op, method string, u *url.URL, scheme string, tok secret.Value, in []byte, keepRefused bool, want ...int) ([]byte, int, error) {
	var rd io.Reader
	if in != nil {
		rd = bytes.NewReader(in)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), rd)
	if err != nil {
		return nil, 0, &LookupError{Op: op, Err: errors.New("the request could not be built")}
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", scheme+" "+string(tok.Reveal()))
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := a.doer.Do(req)
	if err != nil {
		return nil, 0, &LookupError{Op: op, Err: transportCause(err)}
	}
	defer resp.Body.Close()
	le := &LookupError{Op: op, Status: resp.StatusCode, RequestID: resp.Header.Get("X-GitHub-Request-Id")}
	if !slices.Contains(want, resp.StatusCode) {
		var kept []byte
		if keepRefused {
			kept, _ = io.ReadAll(io.LimitReader(resp.Body, refusedBodyBound+1)) // a short read is a body that is not busy
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseBytes))
		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			le.Err = errRedirect
		}
		return kept, resp.StatusCode, le
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		le.Err = transportCause(err)
		return nil, resp.StatusCode, le
	}
	if len(body) > maxResponseBytes {
		clear(body)
		le.Err = fmt.Errorf("the answer is larger than %d bytes", maxResponseBytes)
		return nil, resp.StatusCode, le
	}
	return body, resp.StatusCode, nil
}

// transportCause keeps a transport error's kind and drops its text where it
// could carry the request URL.
func transportCause(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return fmt.Errorf("%s: %w", ue.Op, ue.Err)
	}
	return err
}

// registrationToken is POST <api>/{orgs/<login>|repos/<owner>/<repo>}/
// actions/runners/registration-token as the installation. The caller
// destroys the token.
func (a *actions) registrationToken(ctx context.Context, web *url.URL, configURL string, installation secret.Value) (secret.Value, error) {
	path, err := registrationTokenPath(web, configURL)
	if err != nil {
		return secret.Value{}, &LookupError{Op: opRegistrationToken, Err: err}
	}
	u, err := joinSegments(apiBase(web), path...)
	if err != nil {
		return secret.Value{}, &LookupError{Op: opRegistrationToken, Err: err}
	}
	body, status, err := a.call(ctx, opRegistrationToken, http.MethodPost, u, schemeBearer, installation, nil, http.StatusCreated)
	if err != nil {
		return secret.Value{}, err
	}
	defer clear(body)
	var w struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(body, &w); err != nil || w.Token == "" {
		return secret.Value{}, &LookupError{Op: opRegistrationToken, Status: status, Err: errors.New("the answer is not a registration token")}
	}
	return newSecret([]byte(w.Token)), nil
}

// adminConnection is POST <api>/actions/runner-registration for configURL
// with the registration token: the Actions service's URL (https only) and
// its admin token, which the caller destroys.
func (a *actions) adminConnection(ctx context.Context, web *url.URL, configURL string, reg secret.Value) (*url.URL, secret.Value, error) {
	in, err := json.Marshal(struct {
		URL         string `json:"url"`
		RunnerEvent string `json:"runner_event"`
	}{configURL, "register"})
	if err != nil {
		return nil, secret.Value{}, &LookupError{Op: opAdminConnection, Err: errors.New("the request could not be encoded")}
	}
	u, err := joinSegments(apiBase(web), "actions", "runner-registration")
	if err != nil {
		return nil, secret.Value{}, &LookupError{Op: opAdminConnection, Err: err}
	}
	body, status, err := a.call(ctx, opAdminConnection, http.MethodPost, u, schemeRemoteAuth, reg, in, http.StatusOK, http.StatusCreated)
	if err != nil {
		return nil, secret.Value{}, err
	}
	defer clear(body)
	var w struct {
		URL   string `json:"url"`
		Token string `json:"token"`
	}
	bad := func(why string) (*url.URL, secret.Value, error) {
		return nil, secret.Value{}, &LookupError{Op: opAdminConnection, Status: status, Err: errors.New(why)}
	}
	if err := json.Unmarshal(body, &w); err != nil || w.URL == "" || w.Token == "" {
		return bad("the answer is not an admin connection")
	}
	au, err := url.Parse(w.URL)
	if err != nil || au.Scheme != "https" || au.Host == "" || au.User != nil {
		return bad("the Actions service URL is not an https URL")
	}
	au.RawQuery, au.Fragment = "", ""
	return au, newSecret([]byte(w.Token)), nil
}

// actionsURL is <admin>/<path>?api-version=...&query. Every path segment is
// a literal or a formatted ID, so joinSegments never refuses one; an error
// is still returned rather than dropped.
func actionsURL(admin *url.URL, query url.Values, path ...string) (*url.URL, error) {
	u, err := joinSegments(admin, path...)
	if err != nil {
		return nil, err
	}
	q := url.Values{}
	for k, v := range query {
		q[k] = v
	}
	q.Set("api-version", actionsAPIVersion)
	u.RawQuery = q.Encode()
	return u, nil
}

// scaleSet is a scale set as the lookup lists it.
type scaleSet struct {
	ID            int64  `json:"id"`
	Name          string `json:"name"`
	RunnerGroupID int64  `json:"runnerGroupId"`
}

// scaleSets is GET runnerscalesets?runnerGroupId=&name=: every set the
// Actions service lists for that group and name.
func (a *actions) scaleSets(ctx context.Context, admin *url.URL, tok secret.Value, groupID int64, name string) ([]scaleSet, error) {
	u, err := actionsURL(admin, url.Values{"runnerGroupId": {strconv.FormatInt(groupID, 10)}, "name": {name}}, "_apis", "runtime", "runnerscalesets")
	if err != nil {
		return nil, &LookupError{Op: opScaleSet, Err: err}
	}
	body, status, err := a.call(ctx, opScaleSet, http.MethodGet, u, schemeBearer, tok, nil, http.StatusOK)
	if err != nil {
		return nil, err
	}
	var w struct {
		Count *int       `json:"count"`
		Value []scaleSet `json:"value"`
	}
	if err := json.Unmarshal(body, &w); err != nil || w.Count == nil || *w.Count != len(w.Value) {
		return nil, &LookupError{Op: opScaleSet, Status: status, Err: errors.New("the answer is not a scale set listing")}
	}
	return w.Value, nil
}

// minted is generatejitconfig's answer. JIT is the registration; the caller
// never logs it.
type minted struct {
	RunnerID   int64
	RunnerName string
	ScaleSetID int64
	JIT        proto.RunnerJIT
}

// generateJIT is POST runnerscalesets/<set>/generatejitconfig for one
// runner named name in the _work folder.
func (a *actions) generateJIT(ctx context.Context, admin *url.URL, tok secret.Value, setID int64, name string) (minted, error) {
	in, err := json.Marshal(struct {
		Name       string `json:"name"`
		WorkFolder string `json:"workFolder"`
	}{name, "_work"})
	if err != nil {
		return minted{}, &LookupError{Op: opGenerateJIT, Err: errors.New("the request could not be encoded")}
	}
	u, err := actionsURL(admin, nil, "_apis", "runtime", "runnerscalesets", strconv.FormatInt(setID, 10), "generatejitconfig")
	if err != nil {
		return minted{}, &LookupError{Op: opGenerateJIT, Err: err}
	}
	body, status, err := a.call(ctx, opGenerateJIT, http.MethodPost, u, schemeBearer, tok, in, http.StatusOK)
	if err != nil {
		return minted{}, err
	}
	defer clear(body)
	var w struct {
		Runner *struct {
			ID               int64  `json:"id"`
			Name             string `json:"name"`
			RunnerScaleSetID int64  `json:"runnerScaleSetId"`
		} `json:"runner"`
		EncodedJITConfig string `json:"encodedJITConfig"`
	}
	if err := json.Unmarshal(body, &w); err != nil || w.Runner == nil {
		return minted{}, &LookupError{Op: opGenerateJIT, Status: status, Err: errors.New("the answer is not a runner registration")}
	}
	return minted{RunnerID: w.Runner.ID, RunnerName: w.Runner.Name, ScaleSetID: w.Runner.RunnerScaleSetID, JIT: proto.RunnerJIT(w.EncodedJITConfig)}, nil
}

// ErrRunnerBusy is a removal GitHub refused because it still counts a job
// on the runner: the 2027-01-01 capture's 400 with typeKey
// TaskAgentJobStillRunningException, for a busy runner and for one that died
// mid-job until GitHub fails the job. It is a *LookupError's Err.
var ErrRunnerBusy = errors.New("GitHub still counts a job on the runner")

// removeRunner is DELETE _apis/distributedtask/pools/0/agents/<id>. 204 and
// 404 (already gone) both count as removed; a 204 never proves which runner
// went, so the caller passes only the id it recorded at mint. An answer
// that says the runner still runs a job, whatever its status, is a
// *LookupError whose Err is ErrRunnerBusy; every other answer is a plain
// *LookupError. No body text is kept.
func (a *actions) removeRunner(ctx context.Context, admin *url.URL, tok secret.Value, runnerID int64) error {
	u, err := actionsURL(admin, nil, "_apis", "distributedtask", "pools", "0", "agents", strconv.FormatInt(runnerID, 10))
	if err != nil {
		return &LookupError{Op: opRemoveRunner, Err: err}
	}
	body, _, err := a.do(ctx, opRemoveRunner, http.MethodDelete, u, schemeBearer, tok, nil, true, http.StatusNoContent, http.StatusNotFound)
	defer clear(body)
	var le *LookupError
	if errors.As(err, &le) && le.Status != 0 && le.Err == nil && stillRunning(body) {
		le.Err = ErrRunnerBusy
	}
	return err
}

// stillRunning reports whether a refused DELETE's body is GitHub's "still
// running a job": typeKey TaskAgentJobStillRunningException, or a typeName
// naming JobStillRunningException. A body over refusedBodyBound, or one
// that is not that JSON, is not.
func stillRunning(body []byte) bool {
	if len(body) == 0 || len(body) > refusedBodyBound {
		return false
	}
	var w struct {
		TypeKey  string `json:"typeKey"`
		TypeName string `json:"typeName"`
	}
	if json.Unmarshal(body, &w) != nil {
		return false
	}
	return w.TypeKey == "TaskAgentJobStillRunningException" || strings.Contains(w.TypeName, "JobStillRunningException")
}
