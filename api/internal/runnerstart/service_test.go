package runnerstart

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/ghapp"
	"github.com/geekdojo/rasputin-control-plane/api/internal/inventory"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/nats-io/nats.go"
)

// A start that passes every check, on each kind of target (TC-1219-25), and
// what it delivers (TC-1219-30).
func TestStartDelivers(t *testing.T) {
	for _, c := range []struct {
		name, key string
		scope     proto.GitHubScope
		set       int64
		group     string
		setName   string
		regPath   string
	}{
		{"organization private", "group:11", orgScope(), 501, "11", "N", "/orgs/acme/actions/runners/registration-token"},
		{"organization public", "group:12", orgScope(), 502, "12", "N-public", "/orgs/acme/actions/runners/registration-token"},
		{"repository", "repo:102", repoScope(), 503, "1", "N", "/repos/acme/r2/actions/runners/registration-token"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t, c.scope)
			res, err := r.start(testRequest(c.key))
			if err != nil {
				t.Fatalf("Start: %v\n%s", err, r.rec.Text())
			}
			want := Result{TargetKey: c.key, ScaleSetID: c.set, RunnerID: 9001, RunnerName: "rrp-" + strings.ToLower(tAttempt), Ack: proto.RunnerWorkerStartAck{OK: true}}
			if !reflect.DeepEqual(res, want) {
				t.Errorf("Result %+v, want %+v", res, want)
			}
			ops := r.gh.ops()
			wantOps := []string{
				"POST api.github.com" + c.regPath,
				"POST api.github.com/actions/runner-registration",
				"GET pipelines.example.test/tenant1/_apis/runtime/runnerscalesets",
				"POST pipelines.example.test/tenant1/_apis/runtime/runnerscalesets/" + itoa(c.set) + "/generatejitconfig",
			}
			if !slices.Equal(ops, wantOps) {
				t.Fatalf("calls %v\nwant %v", ops, wantOps)
			}
			calls := r.gh.snapshot()
			lookup, _ := url.Parse(calls[2].url)
			if q := lookup.Query(); q.Get("runnerGroupId") != c.group || q.Get("name") != c.setName || q.Get("api-version") != actionsAPIVersion {
				t.Errorf("lookup query %v", q)
			}
			var cfg struct {
				URL         string `json:"url"`
				RunnerEvent string `json:"runner_event"`
			}
			if err := json.Unmarshal([]byte(calls[1].body), &cfg); err != nil || !strings.HasPrefix(cfg.URL, "https://github.com/acme") || cfg.RunnerEvent != "register" {
				t.Errorf("admin connection body %s", calls[1].body)
			}
			if calls[0].auth != "Bearer inst-"+tMarker || calls[1].auth != "RemoteAuth reg-"+tMarker || calls[3].auth != "Bearer admin-"+tMarker {
				t.Errorf("authorization headers %q %q %q", calls[0].auth, calls[1].auth, calls[3].auth)
			}
			// TC-1219-26: the mint's body is exactly the name and the work folder.
			if calls[3].body != `{"name":"rrp-`+strings.ToLower(tAttempt)+`","workFolder":"_work"}` {
				t.Errorf("mint body %s", calls[3].body)
			}
			// TC-1219-30: one request, on the node's start subject, carrying
			// the admission and GitHub's registration; the buffer is zeroed.
			if !slices.Equal(r.bus.subj, []string{proto.RunnerWorkerStartSubject(tNode)}) {
				t.Fatalf("bus subjects %v", r.bus.subj)
			}
			var got proto.RunnerWorkerStartCmd
			if err := json.Unmarshal(r.bus.copy[0], &got); err != nil {
				t.Fatal(err)
			}
			if got.Version != 1 || !reflect.DeepEqual(got.Admission, testAdmission()) || got.Validate() != nil {
				t.Errorf("delivered %+v", got)
			}
			if st, err := decodeRunner(got.EncodedJITConfig); err != nil || int64(st.AgentID) != 9001 || !st.Ephemeral {
				t.Errorf("delivered registration .runner %+v, %v", st, err)
			}
			for _, b := range r.bus.data[0] {
				if b != 0 {
					t.Fatal("the payload buffer was not zeroed after the send")
				}
			}
			if id, ok := r.runnerRow(tAttempt); !ok || id != 9001 {
				t.Errorf("ledger row %d %v", id, ok)
			}
			r.allDestroyed()
			r.noMarker(res.RunnerName)
		})
	}
}

func itoa(n int64) string { b, _ := json.Marshal(n); return string(b) }

// TC-1219-25: a key that is not one of the scope's is other_scope with
// nothing claimed and nothing asked of GitHub but the issuance.
func TestStartOtherScope(t *testing.T) {
	for _, key := range []string{"group:99", "repo:101x", "", "group:", "repo:102 "} {
		r := newRig(t, orgScope())
		_, err := r.start(testRequest(key))
		if key == "" {
			wantCode(t, err, CodeMalformed)
		} else {
			wantCode(t, err, CodeOtherScope)
		}
		if n := len(r.gh.snapshot()); n != 0 || len(r.bus.subj) != 0 {
			t.Errorf("%q: %d GitHub calls, %d publishes", key, n, len(r.bus.subj))
		}
		if _, ok := r.runnerRow(tAttempt); ok {
			t.Errorf("%q: the attempt was claimed", key)
		}
		if key != "" && r.tokens.calls != 1 {
			t.Errorf("%q: Issue called %d times", key, r.tokens.calls)
		}
		r.allDestroyed()
	}
}

// TC-1219-26: scale-set resolution and the generatejitconfig contract.
func TestStartScaleSetAndMint(t *testing.T) {
	name := "rrp-" + strings.ToLower(tAttempt)
	rows := []struct {
		name    string
		mod     func(f *fakeGitHub)
		want    Code
		removed bool
	}{
		{"no set", func(f *fakeGitHub) { delete(f.sets, "11/N") }, CodeUnbound, false},
		{"two sets", func(f *fakeGitHub) {
			f.sets["11/N"] = append(f.sets["11/N"], scaleSet{ID: 504, Name: "N", RunnerGroupID: 11})
		}, CodeUnbound, false},
		{"a set of another name", func(f *fakeGitHub) { f.sets["11/N"] = []scaleSet{{ID: 501, Name: "M", RunnerGroupID: 11}} }, CodeUnbound, false},
		{"another set id", func(f *fakeGitHub) {
			f.minted = func(id int64, n string, set int64) string {
				return mintAnswer(id, n, set+1, jitFor(ghRunner(id, "rrp", "True")))
			}
		}, CodeGitHubUnavailable, true},
		{"another name", func(f *fakeGitHub) {
			f.minted = func(id int64, n string, set int64) string {
				return mintAnswer(id, "rrp-other", set, jitFor(ghRunner(id, "rrp", "True")))
			}
		}, CodeGitHubUnavailable, true},
		{"runner id 0", func(f *fakeGitHub) {
			f.minted = func(_ int64, n string, set int64) string {
				return mintAnswer(0, n, set, jitFor(ghRunner(0, "rrp", "True")))
			}
		}, CodeGitHubUnavailable, false},
		{"registration token 500", func(f *fakeGitHub) { f.override[opRegistrationToken] = answer{500, ""} }, CodeGitHubUnavailable, false},
		{"admin connection 401", func(f *fakeGitHub) { f.override[opAdminConnection] = answer{401, ""} }, CodeGitHubUnavailable, false},
		{"admin connection over http", func(f *fakeGitHub) {
			f.override[opAdminConnection] = answer{201, `{"url":"http://pipelines.example.test/t","token":"x"}`}
		}, CodeGitHubUnavailable, false},
		{"lookup 503", func(f *fakeGitHub) { f.override[opScaleSet] = answer{503, ""} }, CodeGitHubUnavailable, false},
		{"lookup undecodable", func(f *fakeGitHub) { f.override[opScaleSet] = answer{200, "{"} }, CodeGitHubUnavailable, false},
		{"mint 500", func(f *fakeGitHub) { f.override[opGenerateJIT] = answer{500, ""} }, CodeGitHubUnavailable, false},
		{"mint undecodable", func(f *fakeGitHub) { f.override[opGenerateJIT] = answer{200, "not json"} }, CodeGitHubUnavailable, false},
		{"registration token undecodable", func(f *fakeGitHub) { f.override[opRegistrationToken] = answer{201, "[]"} }, CodeGitHubUnavailable, false},
	}
	for _, c := range rows {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t, orgScope())
			c.mod(r.gh)
			res, err := r.start(testRequest("group:11"))
			ref := wantCode(t, err, c.want)
			if !strings.Contains(ref.Message, "attempt is spent") {
				t.Errorf("sentence %q", ref.Message)
			}
			if n := r.gh.count(opRemoveRunner); (n == 1) != c.removed || n > 1 {
				t.Errorf("%d removals, want removed=%v: %v", n, c.removed, r.gh.ops())
			}
			if c.want == CodeUnbound && r.gh.count(opGenerateJIT) != 0 {
				t.Error("an unbound target minted")
			}
			if len(r.bus.subj) != 0 {
				t.Error("a refused start published")
			}
			if id, ok := r.runnerRow(tAttempt); !ok || id != 0 {
				t.Errorf("ledger row %d %v, want claimed with no runner", id, ok)
			}
			if c.removed && res.RunnerID != 9001 {
				t.Errorf("Result.RunnerID %d", res.RunnerID)
			}
			r.allDestroyed()
			r.noMarker(err.Error())
		})
	}
	_ = name
}

func mintAnswer(id int64, name string, set int64, jit string) string {
	b, _ := json.Marshal(map[string]any{"runner": map[string]any{"id": id, "name": name, "runnerScaleSetId": set}, "encodedJITConfig": jit})
	return string(b)
}

// TC-1219-24: the minted registration's decode.
func TestStartRegistrationDecode(t *testing.T) {
	notJSONRunner := func() string {
		m, _ := json.Marshal(map[string]string{".runner": "bm90IGpzb24=", ".credentials": "e30="})
		return b64(m)
	}
	rows := []struct {
		name string
		jit  func(id int64) string
		want Code
	}{
		{"not base64", func(int64) string { return "!!" + tMarker }, CodeGitHubUnavailable},
		{"base64, not a map", func(int64) string { return b64([]byte(`["` + tMarker + `"]`)) }, CodeGitHubUnavailable},
		{"no .runner", func(int64) string {
			m, _ := json.Marshal(map[string]string{".credentials": b64([]byte(tMarker))})
			return b64(m)
		}, CodeGitHubUnavailable},
		{".runner not JSON", func(int64) string { return notJSONRunner() }, CodeGitHubUnavailable},
		{"another AgentId", func(id int64) string { return jitFor(ghRunner(id+1, "rrp", "True")) }, CodeGitHubUnavailable},
		{"empty", func(int64) string { return "" }, CodeGitHubUnavailable},
		{"over 64 KiB", func(int64) string { return b64([]byte(strings.Repeat("A", proto.RunnerJITMaxLen))) }, CodeGitHubUnavailable},
		{"a newline", func(id int64) string { return jitFor(ghRunner(id, "rrp", "True")) + "\n" }, CodeGitHubUnavailable},
		{"not ephemeral", func(id int64) string {
			return jitFor(ghRunner(id, "rrp", "False"))
		}, CodeNotEphemeral},
	}
	for _, c := range rows {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t, orgScope())
			r.gh.jit = func(id int64, _ string) string { return c.jit(id) }
			res, err := r.start(testRequest("group:11"))
			ref := wantCode(t, err, c.want)
			if c.want == CodeGitHubUnavailable && ref.Message != sentences[CodeGitHubUnavailable]+spentSentence {
				t.Errorf("sentence %q", ref.Message)
			}
			if r.gh.count(opRemoveRunner) != 1 || res.RunnerID != 9001 {
				t.Errorf("the minted runner was not removed: %v", r.gh.ops())
			}
			if len(r.bus.subj) != 0 {
				t.Error("published")
			}
			if id, _ := r.runnerRow(tAttempt); id != 0 {
				t.Errorf("the ledger recorded runner %d", id)
			}
			r.noMarker(err.Error(), ref.Message)
			r.allDestroyed()
		})
	}
}

// TC-1219-24, F-1219-32: the .runner forms. GitHub writes each value as a
// string; the runner (Newtonsoft) also reads the native number and bool, so
// Start accepts both forms and refuses every other value, failing closed.
func TestStartRunnerForms(t *testing.T) {
	with := func(k string, v any) func(id int64) string {
		return func(id int64) string {
			m := ghRunner(id, "rrp", "True")
			if v == nil {
				delete(m, k)
			} else {
				m[k] = v
			}
			return jitFor(m)
		}
	}
	native := func(id int64) string { return jitFor(map[string]any{"AgentId": id, "Ephemeral": true}) }
	rows := []struct {
		name string
		jit  func(id int64) string
		want Code // "" is a delivered start
	}{
		{"GitHub's string form, True", with("Ephemeral", "True"), ""},
		{"GitHub's string form, true", with("Ephemeral", "true"), ""},
		{"the native number and bool", native, ""},
		{"the string False", with("Ephemeral", "False"), CodeNotEphemeral},
		{"the native false", with("Ephemeral", false), CodeNotEphemeral},
		{"no Ephemeral", with("Ephemeral", nil), CodeNotEphemeral},
		{"Ephemeral 1", with("Ephemeral", "1"), CodeGitHubUnavailable},
		{"Ephemeral yes", with("Ephemeral", "yes"), CodeGitHubUnavailable},
		{"Ephemeral padded", with("Ephemeral", " True"), CodeGitHubUnavailable},
		{"Ephemeral a number", with("Ephemeral", 1), CodeGitHubUnavailable},
		{"no AgentId", with("AgentId", nil), CodeGitHubUnavailable},
		{"AgentId another", with("AgentId", "9002"), CodeGitHubUnavailable},
		{"AgentId empty", with("AgentId", ""), CodeGitHubUnavailable},
		{"AgentId signed", with("AgentId", "+9001"), CodeGitHubUnavailable},
		{"AgentId padded", with("AgentId", " 9001"), CodeGitHubUnavailable},
		{"AgentId a fraction", with("AgentId", "9001.0"), CodeGitHubUnavailable},
		{"AgentId over int64", with("AgentId", "99999999999999999999"), CodeGitHubUnavailable},
		{"AgentId a native fraction", with("AgentId", 9001.5), CodeGitHubUnavailable},
		{"AgentId a bool", with("AgentId", true), CodeGitHubUnavailable},
	}
	for _, c := range rows {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t, orgScope())
			r.gh.jit = func(id int64, _ string) string { return c.jit(id) }
			res, err := r.start(testRequest("group:11"))
			if c.want == "" {
				if err != nil || res.RunnerID != 9001 || len(r.bus.subj) != 1 || r.gh.count(opRemoveRunner) != 0 {
					t.Fatalf("not delivered: %v, %+v, removals %d", err, res, r.gh.count(opRemoveRunner))
				}
				return
			}
			wantCode(t, err, c.want)
			if r.gh.count(opRemoveRunner) != 1 || len(r.bus.subj) != 0 {
				t.Errorf("the minted runner was not removed, or a start was sent: %v", r.gh.ops())
			}
		})
	}
}

func b64(b []byte) string { return base64Std(b) }

// TC-1219-28: an issuance failure asks GitHub nothing; a GitHub 500 with
// the marker in its body leaves it in no error or log. Each cause has its
// own code and fixed sentence, and a policy state is WARN, not ERROR
// (F-1219-21).
func TestStartTokens(t *testing.T) {
	for _, c := range []struct {
		err   error
		code  Code
		level slog.Level
	}{
		{ghapp.ErrNotGranted, CodeNotGranted, slog.LevelWarn},
		{ghapp.ErrNotBound, CodeNotGranted, slog.LevelWarn},
		{ghapp.ErrSuspended, CodeNotGranted, slog.LevelWarn},
		{&ghapp.ScopeError{}, CodeScopeRefused, slog.LevelWarn},
		{ghapp.ErrScopeRefused, CodeScopeRefused, slog.LevelWarn},
		{ghapp.ErrNoApp, CodeAppUnreadable, slog.LevelError},
		{ghapp.ErrUnavailable, CodeGitHubUnavailable, slog.LevelError},
		{&ghapp.GitHubError{Op: "create_token", Status: 500, Kind: ghapp.ErrUnavailable}, CodeGitHubUnavailable, slog.LevelError},
		{&ghapp.PermissionsError{Required: map[string]string{"administration": "write"}, Differing: map[string]string{"administration": "read"}}, CodeBindingMismatch, slog.LevelWarn},
		{errors.Join(errors.New("issue"), ghapp.ErrBindingMismatch), CodeBindingMismatch, slog.LevelWarn},
		{ghapp.ErrStoredInvalid, CodeBindingUnreadable, slog.LevelError},
		{errors.New("secrets: the store is sealed"), CodeBindingUnreadable, slog.LevelError},
	} {
		r := newRig(t, orgScope())
		r.tokens.err = c.err
		_, err := r.start(testRequest("group:11"))
		ref := wantCode(t, err, c.code)
		if ref.Message != sentences[c.code] || ref.Spent {
			t.Errorf("%v: sentence %q, spent %v", c.err, ref.Message, ref.Spent)
		}
		if lv := r.level("runnerstart.refused"); lv != c.level {
			t.Errorf("%v: logged at %v, want %v", c.err, lv, c.level)
		}
		if len(r.gh.snapshot()) != 0 || len(r.bus.subj) != 0 {
			t.Errorf("%v: GitHub calls %v, publishes %d", c.err, r.gh.ops(), len(r.bus.subj))
		}
		if _, ok := r.runnerRow(tAttempt); ok {
			t.Errorf("%v: claimed", c.err)
		}
	}
	// The app record unreadable is its own cause too, before Issue.
	r0 := newRig(t, orgScope())
	r0.svc.d.Apps = fakeApps{err: errors.New("apps: database is locked")}
	_, err0 := r0.start(testRequest("group:11"))
	wantCode(t, err0, CodeAppUnreadable)
	if r0.tokens.calls != 0 || r0.level("runnerstart.refused") != slog.LevelError {
		t.Errorf("app unreadable: Issue calls %d", r0.tokens.calls)
	}
	r := newRig(t, orgScope())
	r.gh.override[opRegistrationToken] = answer{500, `{"message":"` + tMarker + `"}`}
	_, err := r.start(testRequest("group:11"))
	var le *LookupError
	if !errors.As(err, &le) || le.Op != opRegistrationToken || le.Status != 500 || le.RequestID != "REQ-500" {
		t.Fatalf("err %v, want a LookupError", err)
	}
	r.noMarker(err.Error())
	if !strings.Contains(r.rec.Text(), "REQ-500") {
		t.Errorf("the log lacks the request id: %s", r.rec.Text())
	}
	r.allDestroyed()
}

// TC-1219-29: the claim comes first and is never released.
func TestStartDuplicate(t *testing.T) {
	r := newRig(t, orgScope())
	r.gh.override[opAdminConnection] = answer{502, ""}
	_, err := r.start(testRequest("group:11"))
	wantCode(t, err, CodeGitHubUnavailable)
	delete(r.gh.override, opAdminConnection)
	before := len(r.gh.snapshot())
	_, err = r.start(testRequest("group:11"))
	ref := wantCode(t, err, CodeDuplicate)
	if !strings.Contains(ref.Message, "attempt is spent; admit again with a new attempt") {
		t.Errorf("sentence %q", ref.Message)
	}
	if len(r.gh.snapshot()) != before || r.gh.count(opGenerateJIT) != 0 {
		t.Errorf("a duplicate reached GitHub: %v", r.gh.ops())
	}
	// A new Service and Ledger over the same database.
	l2, err := OpenLedger(context.Background(), r.dbPath, func() time.Time { return tNow })
	if err != nil {
		t.Fatal(err)
	}
	defer l2.Close()
	if err := l2.ClaimAttempt(context.Background(), tAttempt, "another-pool"); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("a new Ledger's claim = %v", err)
	}
	if r.level("runnerstart.refused") != slog.LevelWarn {
		t.Error("a duplicate is not WARN")
	}
}

// TC-1219-29: every refusal after the claim says the attempt is spent.
// F-1219-21: no two codes share a sentence, so none describes another
// failure.
func TestRefusalSentences(t *testing.T) {
	seen := map[string]Code{}
	for code, m := range sentences {
		if other, dup := seen[m]; dup {
			t.Errorf("%s and %s share the sentence %q", code, other, m)
		}
		seen[m] = code
	}
	for code := range sentences {
		after := refusal(code, true, nil)
		if !strings.HasSuffix(after.Message, spentSentence) || !after.Spent {
			t.Errorf("%s after the claim: %q", code, after.Message)
		}
	}
	for _, code := range []Code{CodeMalformed, CodeOtherScope} {
		if before := refusal(code, false, nil); strings.Contains(before.Message, "spent") {
			t.Errorf("%s before the claim says spent", code)
		}
	}
	if d := refusal(CodeDuplicate, false, nil); !d.Spent || !strings.HasSuffix(d.Message, spentSentence) {
		t.Errorf("duplicate %q", d.Message)
	}
}

// TC-1219-30: the node's refusal, no responder and a timeout each remove
// the runner; a node mismatch is malformed before Issue.
func TestStartDeliveryFailures(t *testing.T) {
	old := &proto.Node{ID: tNode, AgentVersion: "2026.12.2-dev.254", LastSeen: time.Now()}
	rows := []struct {
		name string
		mod  func(r *rig)
		want Code
	}{
		{"node refuses", func(r *rig) {
			r.bus.ack = proto.RunnerWorkerStartAck{Refusal: proto.RunnerWorkerAlreadyStarted, Message: "x"}
		}, CodeNodeRefused},
		{"undecodable ack", func(r *rig) { r.bus.raw = []byte("{") }, CodeNodeRefused},
		{"no responders", func(r *rig) {
			r.bus.err = nats.ErrNoResponders
			r.svc.d.Explain = fakeExplain{node: old}
		}, CodeAgentUnavailable},
		{"timeout", func(r *rig) { r.bus.err = context.DeadlineExceeded }, CodeAgentUnavailable},
	}
	for _, c := range rows {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t, orgScope())
			c.mod(r)
			_, err := r.start(testRequest("group:11"))
			ref := wantCode(t, err, c.want)
			if r.gh.count(opRemoveRunner) != 1 {
				t.Errorf("the runner was not removed: %v", r.gh.ops())
			}
			if len(r.bus.subj) != 1 {
				t.Errorf("%d publishes", len(r.bus.subj))
			}
			if c.name == "no responders" {
				want := inventory.ExplainNoResponder(old, proto.RunnerWorkerStartSubject(tNode)).String() + spentSentence
				if ref.Message != want {
					t.Errorf("sentence %q, want %q", ref.Message, want)
				}
			}
			if c.name == "node refuses" && !strings.Contains(r.rec.Text(), string(proto.RunnerWorkerAlreadyStarted)) {
				t.Errorf("the agent's code is not logged: %s", r.rec.Text())
			}
			if r.level("runnerstart.refused") != slog.LevelError {
				t.Error("a bus failure is not ERROR")
			}
			r.noMarker(err.Error())
			r.allDestroyed()
		})
	}
	r := newRig(t, orgScope())
	req := testRequest("group:11")
	req.Admission.NodeID = "c-2"
	_, err := r.start(req)
	wantCode(t, err, CodeMalformed)
	if r.tokens.calls != 0 {
		t.Error("Issue ran for a malformed request")
	}
	for name, mod := range map[string]func(*Request){
		"pool":              func(q *Request) { q.Admission.Scope.PoolID = "other" },
		"attempt":           func(q *Request) { q.Admission.Scope.AttemptID = "other" },
		"invalid admission": func(q *Request) { q.Admission.Reach.EgressMode = "" },
		"no app":            func(q *Request) { q.AppID = "" },
	} {
		q := testRequest("group:11")
		mod(&q)
		if _, err := r.start(q); err == nil || err.(*Refusal).Code != CodeMalformed {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TC-1219-49: removal from the mint on, and cleanup_failed.
func TestStartCleanup(t *testing.T) {
	for _, st := range []int{204, 404} {
		r := newRig(t, orgScope())
		r.bus.err = context.DeadlineExceeded
		if st == 404 {
			r.gh.override[opRemoveRunner] = answer{404, ""}
		}
		_, err := r.start(testRequest("group:11"))
		wantCode(t, err, CodeAgentUnavailable)
		calls := r.gh.snapshot()
		last := calls[len(calls)-1]
		if last.method != "DELETE" || !strings.HasSuffix(strings.SplitN(last.url, "?", 2)[0], "/_apis/distributedtask/pools/0/agents/9001") {
			t.Errorf("%d: last call %+v", st, last)
		}
	}
	r := newRig(t, orgScope())
	r.bus.err = context.DeadlineExceeded
	r.gh.override[opRemoveRunner] = answer{500, ""}
	res, err := r.start(testRequest("group:11"))
	ref := wantCode(t, err, CodeCleanupFailed)
	if res.RunnerID != 9001 || !strings.HasSuffix(ref.Message, spentSentence) {
		t.Errorf("Result %+v, sentence %q", res, ref.Message)
	}
	recs := r.rec.Matching(slog.LevelError, "could not be removed")
	if len(recs) != 1 {
		t.Fatalf("records %s", r.rec.Text())
	}
	a := attrs(recs[0])
	if a["runner_id"] != "9001" || a["reason"] != string(CodeAgentUnavailable) || !strings.Contains(a["cleanup_err"], "500") {
		t.Errorf("cleanup record %v", a)
	}
	r.allDestroyed()

	// Before the mint, nothing is removed.
	r = newRig(t, orgScope())
	r.gh.override[opScaleSet] = answer{500, ""}
	if _, err := r.start(testRequest("group:11")); err == nil || r.gh.count(opRemoveRunner) != 0 {
		t.Errorf("a pre-mint failure: %v, %v", err, r.gh.ops())
	}
}

// TC-1219-31: log levels and fields; Result holds no registration.
func TestStartLogFields(t *testing.T) {
	r := newRig(t, orgScope())
	if _, err := r.start(testRequest("group:12")); err != nil {
		t.Fatal(err)
	}
	var started map[string]string
	for _, rec := range r.rec.Records() {
		if a := attrs(rec); a["event"] == "runnerstart.started" {
			started = a
		}
	}
	for k, v := range map[string]string{"app_id": tApp, "pool_id": tPool, "attempt_id": tAttempt, "node_id": tNode, "correlation_id": "corr-1",
		"target_key": "group:12", "set_kind": proto.GitHubGroupPublic, "scale_set_id": "502", "runner_id": "9001"} {
		if started[k] != v {
			t.Errorf("started record %s = %q, want %q", k, started[k], v)
		}
	}
	r.noMarker()

	r = newRig(t, orgScope())
	r.gh.override[opGenerateJIT] = answer{500, ""}
	_, _ = r.start(testRequest("group:11"))
	for _, rec := range r.rec.Records() {
		if a := attrs(rec); a["event"] == "runnerstart.refused" {
			if rec.Level != slog.LevelError || a["status"] != "500" || a["request_id"] != "REQ-500" || a["scale_set_id"] != "501" {
				t.Errorf("GitHub failure record %v at %v", a, rec.Level)
			}
		}
	}
	for _, code := range []struct {
		mod  func(*rig)
		want slog.Level
	}{
		{func(r *rig) { delete(r.gh.sets, "11/N") }, slog.LevelWarn},
		{func(r *rig) {
			r.gh.jit = func(id int64, _ string) string { return jitFor(ghRunner(id, "rrp", "False")) }
		}, slog.LevelWarn},
	} {
		r := newRig(t, orgScope())
		code.mod(r)
		_, _ = r.start(testRequest("group:11"))
		if lv := r.level("runnerstart.refused"); lv != code.want {
			t.Errorf("level %v, want %v", lv, code.want)
		}
	}
	ty := reflect.TypeOf(Result{})
	for i := 0; i < ty.NumField(); i++ {
		f := ty.Field(i)
		if f.Type == reflect.TypeOf(proto.RunnerJIT("")) || strings.Contains(strings.ToLower(f.Name), "jit") {
			t.Errorf("Result.%s can hold the registration", f.Name)
		}
	}
	// No other table: no job, step, event or audit row can exist.
	rows, err := r.ledger.db.Query(`SELECT name FROM sqlite_master WHERE type = 'table'`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var tables []string
	for rows.Next() {
		var n string
		_ = rows.Scan(&n)
		tables = append(tables, n)
	}
	if !slices.Equal(tables, []string{"runner_registrations"}) {
		t.Errorf("tables %v", tables)
	}
}

// TC-1219-32: every dependency is required; config URLs are on the web
// base, REST calls on the API host.
func TestNewAndHosts(t *testing.T) {
	r := newRig(t, orgScope())
	full := r.svc.d
	for i := 0; i < reflect.TypeOf(full).NumField(); i++ {
		d := full
		reflect.ValueOf(&d).Elem().Field(i).SetZero()
		if _, err := New(d); err == nil {
			t.Errorf("New took a nil %s", reflect.TypeOf(full).Field(i).Name)
		}
	}
	if _, err := r.start(testRequest("group:11")); err != nil {
		t.Fatal(err)
	}
	calls := r.gh.snapshot()
	for _, c := range calls[:2] {
		if u, _ := url.Parse(c.url); u.Host != "api.github.com" {
			t.Errorf("REST call on %s", u.Host)
		}
	}
	if !strings.Contains(calls[1].body, `"url":"https://github.com/acme"`) {
		t.Errorf("config URL %s", calls[1].body)
	}
	ghes, _ := url.Parse("https://ghes.example.test/")
	if got := apiBase(ghes).String(); got != "https://ghes.example.test/api/v3" {
		t.Errorf("GHES API base %s", got)
	}
	if got := apiBase(&url.URL{Scheme: "https", Host: "www.github.com"}).String(); got != "https://api.github.com" {
		t.Errorf("www API base %s", got)
	}
	if _, err := registrationTokenPath(tBase, "https://github.com/a/b/c"); err == nil {
		t.Error("a three-segment config URL")
	}
}

// TC-1219-05: an agent older than the start verb's floor is named as such.
func TestExplainOldAgent(t *testing.T) {
	n := inventory.ExplainNoResponder(&proto.Node{ID: tNode, AgentVersion: "2026.12.2-dev.254", LastSeen: time.Now()}, proto.RunnerWorkerStartSubject(tNode))
	if n.Kind != inventory.SilenceOldAgent || !strings.Contains(n.String(), "predates "+proto.RunnerWorkerStartVerb) {
		t.Fatalf("%v: %s", n.Kind, n.String())
	}
}
