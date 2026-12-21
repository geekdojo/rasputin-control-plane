package api

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/nats-io/nats.go"
)

// A custom app's web port declared HTTPS (geekdojo/geekdojo-brain#1153):
// "webTls" on POST /api/apps and beside "composeYaml" on
// PUT /api/apps/{id}/compose, stored in web_tls and carried to the leaf.

const putComposeRoute = "PUT /api/apps/{id}/compose"

// withWebTLS appends a raw "webTls" value to a JSON object body.
func withWebTLS(body, raw string) string {
	return body[:len(body)-1] + `,"webTls":` + raw + "}"
}

// refusalCause is the cause attribute on the one refusal record for body.
func refusalCause(t *testing.T, f *apiFixture, body []byte) string {
	t.Helper()
	ce := decodeCoded(t, body)
	recs := f.logs.withAttr("correlation_id", ce.CorrelationID)
	if len(recs) != 1 {
		t.Fatalf("records for %s = %v, want one", ce.CorrelationID, recs)
	}
	cause := ""
	recs[0].Attrs(func(a slog.Attr) bool {
		if a.Key == "cause" {
			cause = a.Value.String()
		}
		return true
	})
	return cause
}

// deployLeaf runs POST /api/apps/{id}/deploy to success and returns its leaf.
func (f *webPortFixture) deployLeaf(t *testing.T, id string) proto.AppLeafCmd {
	t.Helper()
	d := f.do(t, http.MethodPost, "/api/apps/"+id+"/deploy", "", f.cookie)
	if d.Code != http.StatusAccepted {
		t.Fatalf("deploy: %d %s", d.Code, d.Body.String())
	}
	if j := f.runJob(t, d.Body.String()); j.Status != jobs.StatusSucceeded {
		t.Fatalf("deploy %s: %s", j.Status, j.Error)
	}
	return f.leaf(t)
}

// setStoredWebTLS sets a seeded custom app's web_tls, as an earlier edit would.
func (f *webPortFixture) setStoredWebTLS(t *testing.T, id string, v bool) {
	t.Helper()
	a := f.row(t, id)
	if err := f.appsStore.SetCustomWebPort(f.ctx, id, a.ComposeSHA256, 0, &v, a.UpdatedAt); err != nil {
		t.Fatal(err)
	}
}

func composeWithTLS(compose, raw string) string {
	return `{"composeYaml":` + jsonString(compose) + `,"webTls":` + raw + `}`
}

// TC-1153-01: create with webPort and webTls stores both, and the first
// deploy's leaf dials the port over TLS.
func TestCreateApp_WebTLS(t *testing.T) {
	f := newWebPortFixture(t)
	w := f.do(t, http.MethodPost, "/api/apps", withWebTLS(createBody("ae2", "8443"), "true"), f.cookie)
	if w.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", w.Code, w.Body.String())
	}
	keys := keysOf(t, w.Body.String())
	if string(keys["webTls"]) != "true" || string(keys["publishedPort"]) != "8443" {
		t.Errorf("create body webTls=%s publishedPort=%s, want true and 8443", keys["webTls"], keys["publishedPort"])
	}
	id := decodeBody[apps.App](t, w.Body.String()).ID
	if row := f.row(t, id); !row.WebTLS || row.PublishedPort != 8443 {
		t.Errorf("row webTls=%v port=%d, want true and 8443", row.WebTLS, row.PublishedPort)
	}
	if cmd := f.deployLeaf(t, id); !cmd.UpstreamTLS || cmd.UpstreamPort != 8443 {
		t.Errorf("deploy leaf = %+v, want UpstreamTLS on 8443", cmd)
	}
}

// TC-1153-02: webTls true without a web port is refused and no app exists.
func TestCreateApp_WebTLSWithoutPort(t *testing.T) {
	f := newWebPortFixture(t)
	w := f.do(t, http.MethodPost, "/api/apps", withWebTLS(createBody("ae2", ""), "true"), f.cookie)
	assertWebPortRefusal(t, f.apiFixture, w, w.Body.Bytes(), codeWebTLSWithoutPort, msgWebTLSWithoutPort, "POST /api/apps")
	if c := refusalCause(t, f.apiFixture, w.Body.Bytes()); c != "port_absent" {
		t.Errorf("cause = %q, want port_absent", c)
	}
	if all, _ := f.appsStore.List(f.ctx); len(all) != 0 {
		t.Errorf("%d apps exist after the refusal", len(all))
	}
}

// TC-1153-03: a webTls that is not true, false or null is refused on create
// and beside composeYaml on PUT, with no row and no job.
func TestWebTLS_TypeErrorsRefused(t *testing.T) {
	f := newWebPortFixture(t)
	f.seedCustom(t, webPortAppID, customOld, 8080)
	for _, v := range []string{`"yes"`, `1`, `{}`} {
		w := f.do(t, http.MethodPost, "/api/apps", withWebTLS(createBody("refused", "8080"), v), f.cookie)
		assertWebPortRefusal(t, f.apiFixture, w, w.Body.Bytes(), codeWebTLSInvalid, msgWebTLSInvalid, "POST /api/apps")
		if c := refusalCause(t, f.apiFixture, w.Body.Bytes()); c != "type" {
			t.Errorf("create %s: cause = %q, want type", v, c)
		}
		w = f.do(t, http.MethodPut, "/api/apps/"+webPortAppID+"/compose", composeWithTLS(customNew, v), f.cookie)
		assertWebPortRefusal(t, f.apiFixture, w, w.Body.Bytes(), codeWebTLSInvalid, msgWebTLSInvalid, putComposeRoute, "app_id")
		if c := refusalCause(t, f.apiFixture, w.Body.Bytes()); c != "type" {
			t.Errorf("PUT %s: cause = %q, want type", v, c)
		}
	}
	all, _ := f.appsStore.List(f.ctx)
	if len(all) != 1 {
		t.Errorf("%d apps exist, want only the seeded one", len(all))
	}
	// assertWebPortRefusal holds each record to exactly its fixed
	// attributes, so nothing from the body was logged.
	assertNoComposeJob(t, f.apiFixture, f.deploys)
}

// TC-1153-04: an unset, false or null webTls creates an app as before, with
// or without a port, and its deploy leaf is plain HTTP.
func TestCreateApp_WebTLSUnsetChangesNothing(t *testing.T) {
	f := newWebPortFixture(t)
	n := 0
	for _, extra := range []string{"", "false", "null"} {
		for _, port := range []string{"", "8080"} {
			n++
			name := "app" + string(rune('a'+n))
			body := createBody(name, port)
			if extra != "" {
				body = withWebTLS(body, extra)
			}
			w := f.do(t, http.MethodPost, "/api/apps", body, f.cookie)
			if w.Code != http.StatusCreated {
				t.Fatalf("%s: want 201, got %d (%s)", body, w.Code, w.Body.String())
			}
			if v, has := keysOf(t, w.Body.String())["webTls"]; has {
				t.Errorf("%s: body carries webTls %s", body, v)
			}
			id := decodeBody[apps.App](t, w.Body.String()).ID
			if f.row(t, id).WebTLS {
				t.Errorf("%s: row web_tls set", body)
			}
			if port != "" {
				if cmd := f.deployLeaf(t, id); cmd.UpstreamTLS {
					t.Errorf("%s: deploy leaf dials TLS", body)
				}
			}
		}
	}
}

// TC-1153-05: webTls without composeYaml is told it goes beside composeYaml,
// before the exactly-one-of check.
func TestPutCompose_WebTLSWithoutCompose(t *testing.T) {
	f := newWebPortFixture(t)
	f.seedCustom(t, webPortAppID, customOld, 8080)
	for _, body := range []string{
		`{"webTls":true}`,
		`{"sha256":"` + apps.ComposeHash(customOld) + `","webTls":true}`,
		`{"source":"catalog","webTls":false}`,
	} {
		w := f.do(t, http.MethodPut, "/api/apps/"+webPortAppID+"/compose", body, f.cookie)
		assertWebPortRefusal(t, f.apiFixture, w, w.Body.Bytes(), codeWebTLSWithoutCompose, msgWebTLSWithoutCompose, putComposeRoute, "app_id")
		if c := refusalCause(t, f.apiFixture, w.Body.Bytes()); c != "compose_absent" {
			t.Errorf("%s: cause = %q, want compose_absent", body, c)
		}
	}
	assertNoComposeJob(t, f.apiFixture, f.deploys)
}

// TC-1153-06: the installed compose with a different webTls is a TLS-only
// app.edit, and false flips it back.
func TestPutCompose_TLSOnlyEdit(t *testing.T) {
	f := newWebPortFixture(t)
	f.seedCustom(t, webPortAppID, customOld, 8080)
	before := f.row(t, webPortAppID)
	j := f.put(t, webPortAppID, composeWithTLS(customOld, "true"), http.StatusAccepted)
	if j.Kind != "app.edit" {
		t.Errorf("job kind %s, want app.edit", j.Kind)
	}
	after := f.row(t, webPortAppID)
	if !after.WebTLS || after.ComposeSHA256 != before.ComposeSHA256 || after.PreviousWebTLS != before.PreviousWebTLS ||
		after.PreviousComposeYAML != before.PreviousComposeYAML || after.PreviousPublishedPort != before.PreviousPublishedPort {
		t.Errorf("after TLS-only edit: %+v, want web_tls set and the compose and previous record unchanged", after)
	}
	if cmd := f.leaf(t); !cmd.UpstreamTLS || cmd.UpstreamPort != 8080 {
		t.Errorf("edit leaf = %+v, want UpstreamTLS on 8080", cmd)
	}
	if got := f.stepResult(t, j.ID, "persist")["webTls"]; got != true {
		t.Errorf("persist result webTls = %v, want true", got)
	}

	f.put(t, webPortAppID, composeWithTLS(customOld, "false"), http.StatusAccepted)
	if f.row(t, webPortAppID).WebTLS {
		t.Error("webTls false did not flip it back")
	}
	if cmd := f.leaf(t); cmd.UpstreamTLS {
		t.Errorf("leaf after flipping back = %+v, want plain HTTP", cmd)
	}
}

// TC-1153-07: the installed compose with the stored webTls, or without one,
// is the 200 no-op.
func TestPutCompose_SameWebTLSIsANoOp(t *testing.T) {
	f := newWebPortFixture(t)
	f.seedCustom(t, webPortAppID, customOld, 8080)
	for _, stored := range []bool{false, true} {
		f.setStoredWebTLS(t, webPortAppID, stored)
		for _, body := range []string{composeWithTLS(customOld, map[bool]string{false: "false", true: "true"}[stored]), composeYAMLBody(t, customOld)} {
			w := f.do(t, http.MethodPut, "/api/apps/"+webPortAppID+"/compose", body, f.cookie)
			if w.Code != http.StatusOK {
				t.Errorf("stored %v, %s: want 200, got %d (%s)", stored, body, w.Code, w.Body.String())
			}
		}
	}
	assertNoComposeJob(t, f.apiFixture, f.deploys)
}

// TC-1153-08: webTls true with no port in effect is refused; with a stored
// port the same body is accepted.
func TestPutCompose_WebTLSNeedsAPortInEffect(t *testing.T) {
	f := newWebPortFixture(t)
	f.seedCustom(t, webPortAppID, customOld, 0)
	w := f.do(t, http.MethodPut, "/api/apps/"+webPortAppID+"/compose", composeWithTLS(customNew, "true"), f.cookie)
	assertWebPortRefusal(t, f.apiFixture, w, w.Body.Bytes(), codeWebTLSWithoutPort, msgWebTLSWithoutPort, putComposeRoute, "app_id")
	if c := refusalCause(t, f.apiFixture, w.Body.Bytes()); c != "port_absent" {
		t.Errorf("cause = %q, want port_absent", c)
	}
	assertNoComposeJob(t, f.apiFixture, f.deploys)

	const portedID = "01J9ZK3Q0M8X7Y6W5V4T3S2R1Q"
	now := f.row(t, webPortAppID).CreatedAt
	if err := f.appsStore.Create(f.ctx, &apps.App{
		ID: portedID, Name: "ported", ComposeYAML: customOld, TargetNode: "n1", PublishedPort: 8080, ExposeLAN: true,
		LastStatus: proto.AppStatusRunning, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	f.put(t, portedID, composeWithTLS(customNew, "true"), http.StatusAccepted)
	if !f.row(t, portedID).WebTLS {
		t.Error("an app with a stored port did not get web_tls")
	}
}

// TC-1153-09: a compose edit carries the flag, and a later edit without it
// keeps it.
func TestPutCompose_EditCarriesAndKeepsWebTLS(t *testing.T) {
	f := newWebPortFixture(t)
	f.seedCustom(t, webPortAppID, customOld, 8080)
	f.put(t, webPortAppID, composeWithTLS(customNew, "true"), http.StatusAccepted)
	if row := f.row(t, webPortAppID); !row.WebTLS || row.PreviousWebTLS {
		t.Errorf("after edit: web_tls=%v previous=%v, want true and false", row.WebTLS, row.PreviousWebTLS)
	}
	f.put(t, webPortAppID, composeYAMLBody(t, customOld), http.StatusAccepted)
	if row := f.row(t, webPortAppID); !row.WebTLS {
		t.Error("an edit without webTls dropped web_tls")
	}
}

// TC-1153-10: a revert restores the flag recorded with the compose it
// re-applies, and re-applying the newer compose restores it again.
func TestPutCompose_RevertTakesWebTLSWithTheCompose(t *testing.T) {
	f := newWebPortFixture(t)
	f.seedCustom(t, webPortAppID, customOld, 8080)
	f.put(t, webPortAppID, composeWithTLS(customNew, "true"), http.StatusAccepted)
	_ = f.leaf(t)

	f.put(t, webPortAppID, shaBody(customOld), http.StatusAccepted)
	if row := f.row(t, webPortAppID); row.WebTLS || !row.PreviousWebTLS {
		t.Errorf("after revert: web_tls=%v previous=%v, want false and true", row.WebTLS, row.PreviousWebTLS)
	}
	if cmd := f.leaf(t); cmd.UpstreamTLS {
		t.Errorf("revert leaf = %+v, want plain HTTP", cmd)
	}
	f.put(t, webPortAppID, shaBody(customNew), http.StatusAccepted)
	if row := f.row(t, webPortAppID); !row.WebTLS {
		t.Error("re-applying the HTTPS compose did not restore web_tls")
	}
	if cmd := f.leaf(t); !cmd.UpstreamTLS {
		t.Errorf("re-apply leaf = %+v, want UpstreamTLS", cmd)
	}
}

// TC-1153-24: a row as the previous release wrote a custom app, edited
// without webTls, deployed and then swept by apps.reconcile, stays plain and
// gets no re-assert.
func TestWebTLS_RowFromThePreviousRelease(t *testing.T) {
	f := newWebPortFixture(t)
	f.seedCustom(t, webPortAppID, customOld, 8080)
	f.put(t, webPortAppID, composeYAMLBody(t, customNew), http.StatusAccepted)
	if cmd := f.leaf(t); cmd.UpstreamTLS {
		t.Errorf("deploy leaf = %+v, want plain HTTP", cmd)
	}
	deployed := f.row(t, webPortAppID)
	if deployed.WebTLS {
		t.Fatal("an edit without webTls set web_tls")
	}

	status, err := f.nc.Subscribe(proto.AppStatusSubject("n1"), func(m *nats.Msg) {
		var cmd proto.AppStatusCmd
		_ = json.Unmarshal(m.Data, &cmd)
		ack, _ := json.Marshal(proto.AppStatusAck{AppID: cmd.AppID, Status: proto.AppStatusRunning})
		_ = m.Respond(ack)
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = status.Unsubscribe() })
	reconcile, err := apps.ReconcileWorkflow(f.appsStore, f.inv, f.nc, f.rotate, testPlatformValues(t), f.runner)
	if err != nil {
		t.Fatal(err)
	}
	f.runner.Register(reconcile)
	if _, err := f.runner.Submit(f.ctx, "apps.reconcile", struct{}{}, "test"); err != nil {
		t.Fatal(err)
	}
	waitForJobs(t, f.runner)
	js, _ := f.jobsStore.ListJobsByKind(f.ctx, "apps.reconcile", 1)
	if len(js) != 1 || js[0].Status != jobs.StatusSucceeded {
		t.Fatalf("reconcile jobs = %+v, want one succeeded", js)
	}
	select {
	case cmd := <-f.leaves:
		t.Errorf("reconcile delivered a leaf to a plain app: %+v", cmd)
	default:
	}
	if row := f.row(t, webPortAppID); row.WebTLS || row.LastDetail != deployed.LastDetail {
		t.Errorf("after reconcile: web_tls=%v detail=%q, want false and the deploy's %q", row.WebTLS, row.LastDetail, deployed.LastDetail)
	}
}
