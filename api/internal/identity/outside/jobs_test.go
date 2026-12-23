package outside

import (
	"encoding/json"
	"log/slog"
	"slices"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// addSecretServer checks and submits a confidential OIDC add, returning its
// job id and spec.
func addSecretServer(t *testing.T, r *rig, shape string) (string, JobSpec) {
	t.Helper()
	in := oidcInput(ClientSecret, goodSecret)
	in.Shape = shape
	pl, err := r.svc.CheckAdd(t.Context(), in)
	if err != nil {
		t.Fatal(err)
	}
	return r.submit(t, KindAdd, pl)
}

// TC-1032-10: the add job's stages in order; the spec holds no secret; a
// re-run after a failure at each stage ends with one client and one row; a
// lost held value and a refusing secret store fail with their sentences.
func TestAdd_TC1032_10(t *testing.T) {
	r := newRig(t)
	jobID, spec := addSecretServer(t, r, ShapeGroups)
	if b := r.runner.specs[0]; strings.Contains(string(b), goodSecret) {
		t.Fatalf("the job spec holds the secret: %s", b)
	}
	out, err := r.step(t, KindAdd, jobID, spec)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"secret.create:devices/outside-apps/ext-1", "vault.put:ext-1", "client.ensure", "groups.created:ext-1"}
	if got := r.c.take(); !slices.Equal(got, want) {
		t.Errorf("calls %v, want %v", got, want)
	}
	var res map[string]string
	_ = json.Unmarshal(out, &res)
	if res["id"] != "ext-1" || res["clientId"] != "ext-1" || len(res) != 2 {
		t.Errorf("result %s", out)
	}
	rows, _ := r.store.List(t.Context())
	if len(rows) != 1 || rows[0].State != StateReady || !rows[0].SecretSet || strings.Contains(rows[0].Spec, goodSecret) {
		t.Errorf("rows %+v", rows)
	}
	if r.secrets.m["devices/outside-apps/ext-1"] != goodSecret || r.vault.m["ext-1"] != goodSecret {
		t.Error("the secret or the vault entry is not the held value")
	}
	if got := r.clients.ensured["ext-1"]; got.Secret != "${vault.ext-1-oidc}" || got.Name != "Proxmox" || got.Binding != flows.AppClients {
		t.Errorf("rules %+v", got)
	}

	// A re-run after a failure at each stage finishes with one client and one row.
	for _, stage := range []string{"secret.create:devices/outside-apps/ext-", "vault.put:ext-", "client.ensure"} {
		r := newRig(t)
		jobID, spec := addSecretServer(t, r, ShapeRole)
		name := stage
		if strings.HasSuffix(stage, "ext-") {
			name = stage + "1"
		}
		r.c.fail[name] = errBoom
		if _, err := r.step(t, KindAdd, jobID, spec); err == nil {
			t.Fatalf("%s: the step passed", stage)
		}
		if strings.HasPrefix(stage, "secret") {
			if !has(r.c.list, "secret.create") || has(r.c.list, "client.ensure") {
				t.Errorf("%s: calls %v: EnsureAppClient after a refused secret", stage, r.c.list)
			}
		}
		if _, err := r.step(t, KindAdd, jobID, spec); err != nil {
			t.Fatalf("%s: the re-run: %v", stage, err)
		}
		rows, _ := r.store.List(t.Context())
		if len(rows) != 1 || rows[0].State != StateReady || len(r.clients.ensured) != 1 {
			t.Errorf("%s: rows %+v, clients %d", stage, rows, len(r.clients.ensured))
		}
	}

	// The secret store refusing: its sentence, and no client written.
	r = newRig(t)
	jobID, spec = addSecretServer(t, r, ShapeRole)
	r.c.fail["secret.create:devices/outside-apps/ext-1"] = errBoom
	if _, err := r.step(t, KindAdd, jobID, spec); err == nil || err.Error() != "Its client secret could not be stored, so nothing was added." {
		t.Errorf("err %v", err)
	}
	if has(r.c.list, "client.ensure") {
		t.Error("EnsureAppClient was called")
	}
	// The held value gone.
	r.held.Drop(jobID)
	if _, err := r.step(t, KindAdd, jobID, spec); err == nil || err.Error() != "The value for this change is no longer held. Start it again." {
		t.Errorf("err %v", err)
	}

	// A PKCE server and a SAML device write no secret; a role-shaped app makes no group sync due.
	r = newRig(t)
	for _, in := range []Input{oidcInput(ClientPublic, ""), samlInput(true)} {
		pl, err := r.svc.CheckAdd(t.Context(), in)
		if err != nil {
			t.Fatal(err)
		}
		jobID, spec := r.submit(t, KindAdd, pl)
		if _, err := r.step(t, KindAdd, jobID, spec); err != nil {
			t.Fatal(err)
		}
	}
	if got := r.c.take(); !slices.Equal(got, []string{"client.ensure", "client.ensure"}) {
		t.Errorf("calls %v", got)
	}
	if d := r.clients.ensured["https://fw.example/saml"]; d.Protocol != "saml" || d.Binding != flows.NetworkDevices {
		t.Errorf("device rules %+v", d)
	}
}

// TC-1032-11: the edit and remove jobs' stages in order, a remove of a row
// fault, re-runs after a partial failure, and an unknown id.
func TestEditRemove_TC1032_11(t *testing.T) {
	r := newRig(t)
	ctx := t.Context()
	pl, _ := r.svc.CheckAdd(ctx, oidcInput(ClientPublic, ""))
	jobID, spec := r.submit(t, KindAdd, pl)
	if _, err := r.step(t, KindAdd, jobID, spec); err != nil {
		t.Fatal(err)
	}
	r.c.take()
	editTo := func(in Input) []string {
		t.Helper()
		pl, err := r.svc.CheckEdit(ctx, "ext-1", in)
		if err != nil {
			t.Fatal(err)
		}
		jobID, spec := r.submit(t, KindEdit, pl)
		if _, err := r.step(t, KindEdit, jobID, spec); err != nil {
			t.Fatal(err)
		}
		return r.c.take()
	}
	renamed := oidcInput(ClientPublic, "")
	renamed.Spec.Name = "Proxmox VE"
	if got := editTo(renamed); !slices.Equal(got, []string{"client.ensure"}) {
		t.Errorf("no held secret: calls %v", got)
	}
	if got := editTo(oidcInput(ClientSecret, goodSecret)); !slices.Equal(got,
		[]string{"secret.create:devices/outside-apps/ext-1", "vault.put:ext-1", "client.ensure"}) {
		t.Errorf("PKCE to a secret: calls %v", got)
	}
	if row, _ := r.store.Get(ctx, 1); !row.SecretSet {
		t.Error("secret_set is not 1")
	}
	if got := editTo(oidcInput(ClientSecret, goodSecret+"x")); !slices.Equal(got,
		[]string{"secret.replace:devices/outside-apps/ext-1", "vault.put:ext-1", "client.ensure"}) {
		t.Errorf("a new secret: calls %v", got)
	}
	if got := editTo(oidcInput(ClientPublic, "")); !slices.Equal(got,
		[]string{"client.ensure", "vault.remove:ext-1", "secret.delete:devices/outside-apps/ext-1"}) {
		t.Errorf("secret to PKCE: calls %v", got)
	}
	if row, _ := r.store.Get(ctx, 1); row.SecretSet || r.clients.ensured["ext-1"].Secret != "" {
		t.Errorf("after PKCE: row %+v", row)
	}

	// Remove, with a re-run after each partial failure.
	for _, stage := range []string{"client.remove:ext-1", "groups.remove:ext-1", "vault.remove:ext-1", "secret.delete:devices/outside-apps/ext-1"} {
		r := newRig(t)
		pl, _ := r.svc.CheckAdd(ctx, oidcInput(ClientPublic, ""))
		jobID, spec := r.submit(t, KindAdd, pl)
		if _, err := r.step(t, KindAdd, jobID, spec); err != nil {
			t.Fatal(err)
		}
		r.c.take()
		rs, err := r.svc.CheckRemove(ctx, "ext-1")
		if err != nil {
			t.Fatal(err)
		}
		r.c.fail[stage] = errBoom
		if _, err := r.step(t, KindRemove, "job-r", rs); err == nil {
			t.Fatalf("%s: the step passed", stage)
		}
		if row, err := r.store.Get(ctx, 1); err != nil || row.State != StateRemoving {
			t.Errorf("%s: row %+v %v, want removing", stage, row, err)
		}
		r.c.take()
		if _, err := r.step(t, KindRemove, "job-r", rs); err != nil {
			t.Fatalf("%s: the re-run: %v", stage, err)
		}
		if got := r.c.take(); !slices.Equal(got, []string{"client.remove:ext-1", "groups.remove:ext-1", "vault.remove:ext-1",
			"secret.delete:devices/outside-apps/ext-1"}) {
			t.Errorf("%s: re-run calls %v", stage, got)
		}
		if _, err := r.store.Get(ctx, 1); err == nil {
			t.Errorf("%s: the row is still there", stage)
		}
	}

	// A row fault is removed by its seq and client id alone.
	r = newRig(t)
	bad := r.rawRow(t, "https://bad.example/saml", "proxy", ProtocolSAML, ShapeRole, StateReady, `{}`)
	rs, err := r.svc.CheckRemove(ctx, bad.ID())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.step(t, KindRemove, "job-r", rs); err != nil {
		t.Fatal(err)
	}
	if got := r.c.take(); !slices.Equal(got, []string{"client.remove:https://bad.example/saml", "groups.remove:https://bad.example/saml"}) {
		t.Errorf("row fault remove: calls %v", got)
	}
	if _, err := r.store.Get(ctx, bad.Seq); err == nil {
		t.Error("the row fault is still there")
	}
	if _, err := r.svc.CheckRemove(ctx, "ext-99"); err == nil {
		t.Error("an unknown id passed")
	}
}

// TC-1032-12 and the service half of TC-1032-39: R117 and R118 fail closed,
// per row.
func TestResolvers_TC1032_12(t *testing.T) {
	r := newRig(t)
	ctx := t.Context()
	ready := r.rawRow(t, "https://fw.example/saml", KindDevice, ProtocolSAML, ShapeRole, StateReady,
		`{"name":"Firebox","entityId":"https://fw.example/saml","acs":["https://fw.example/acs"],"addedLater":true}`)
	_ = ready
	r.rawRow(t, "https://adding.example/saml", KindDevice, ProtocolSAML, ShapeRole, StateAdding,
		`{"name":"A","entityId":"https://adding.example/saml","acs":["https://adding.example/acs"]}`)
	r.rawRow(t, "https://removing.example/saml", KindServer, ProtocolSAML, ShapeRole, StateRemoving,
		`{"name":"R","entityId":"https://removing.example/saml","acs":["https://removing.example/acs"]}`)
	srv, _ := r.store.Insert(ctx, Row{Name: "P", Kind: KindServer, Protocol: ProtocolOIDC, Shape: ShapeRole, State: StateReady, SecretSet: true,
		Spec: `{"name":"P","client":"secret","redirectUris":["https://p.example/cb"]}`, JobID: "j-srv"})
	faults := map[string]Row{
		"kind":       {ClientID: "https://k.example/saml", Kind: "proxy", Protocol: ProtocolSAML, Shape: ShapeRole, State: StateReady, Spec: `{"name":"k","entityId":"https://k.example/saml","acs":["https://k/a"]}`},
		"protocol":   {ClientID: "https://p.example/saml", Kind: KindServer, Protocol: "wsfed", Shape: ShapeRole, State: StateReady, Spec: `{}`},
		"shape":      {ClientID: "https://s.example/saml", Kind: KindServer, Protocol: ProtocolSAML, Shape: "claims", State: StateReady, Spec: `{}`},
		"state":      {ClientID: "https://t.example/saml", Kind: KindServer, Protocol: ProtocolSAML, Shape: ShapeRole, State: "paused", Spec: `{}`},
		"spec":       {ClientID: "https://u.example/saml", Kind: KindServer, Protocol: ProtocolSAML, Shape: ShapeRole, State: StateReady, Spec: `{`},
		"required":   {ClientID: "https://v.example/saml", Kind: KindServer, Protocol: ProtocolSAML, Shape: ShapeRole, State: StateReady, Spec: `{"name":"v","entityId":"https://v.example/saml"}`},
		"app-":       {ClientID: "app-01HX0000000000000000000000", Kind: KindServer, Protocol: ProtocolOIDC, Shape: ShapeRole, State: StateReady, Spec: `{"name":"x","client":"public","redirectUris":["https://x/cb"]}`},
		"console":    {ClientID: "rasputin-console", Kind: KindServer, Protocol: ProtocolOIDC, Shape: ShapeRole, State: StateReady, Spec: `{"name":"x","client":"public","redirectUris":["https://x/cb"]}`},
		"ext-":       {ClientID: "ext-", Kind: KindServer, Protocol: ProtocolOIDC, Shape: ShapeRole, State: StateReady, Spec: `{"name":"x","client":"public","redirectUris":["https://x/cb"]}`},
		"saml no :":  {ClientID: "fw", Kind: KindDevice, Protocol: ProtocolSAML, Shape: ShapeRole, State: StateReady, Spec: `{"name":"fw","entityId":"fw","acs":["https://fw/a"]}`},
		"saml app-X": {ClientID: "app-X", Kind: KindDevice, Protocol: ProtocolSAML, Shape: ShapeRole, State: StateReady, Spec: `{"name":"x","entityId":"app-X","acs":["https://fw/a"]}`},
	}
	for name, f := range faults {
		f.Name = name
		if _, err := r.store.Insert(ctx, f); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	b, err := r.svc.Bindings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]flows.Variant{"https://fw.example/saml": flows.NetworkDevices, "https://removing.example/saml": flows.AppClients, srv.ClientID: flows.AppClients}
	if len(b) != len(want) {
		t.Errorf("bindings %v, want %v", b, want)
	}
	for k, v := range want {
		if b[k] != v {
			t.Errorf("binding %s = %v, want %v", k, b[k], v)
		}
	}
	for id, found := range map[string]bool{"https://fw.example/saml": true, "https://adding.example/saml": false,
		"https://removing.example/saml": false, "https://none.example/saml": false} {
		if _, ok, err := r.svc.AppClient(ctx, id); ok != found || err != nil {
			t.Errorf("AppClient(%s) = %v, %v; want %v", id, ok, err, found)
		}
	}
	for name, f := range faults {
		if _, ok, err := r.svc.AppClient(ctx, f.ClientID); ok || err == nil {
			t.Errorf("row fault %s: AppClient = %v, %v; want an error", name, ok, err)
		}
	}
	errs := r.rec.Matching(slog.LevelError, "")
	if len(errs) == 0 || !strings.Contains(r.rec.Text(), "identity.outside.row_unreadable") || !strings.Contains(r.rec.Text(), "field=kind") ||
		!strings.Contains(r.rec.Text(), "client_id=https://k.example/saml") {
		t.Errorf("records:\n%s", r.rec.Text())
	}
	views, err := r.svc.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	unreadable := 0
	for _, v := range views {
		if v.Unreadable {
			unreadable++
			if v.ID == "" || v.ClientID == "" || v.Name == "" || v.Settings != nil {
				t.Errorf("an unreadable view %+v", v)
			}
		}
	}
	if unreadable != len(faults) {
		t.Errorf("%d unreadable views, want %d", unreadable, len(faults))
	}

	// SecretPaused follows the vault entry.
	if a, ok, _ := r.svc.AppClient(ctx, srv.ClientID); !ok || !a.SecretPaused {
		t.Errorf("before PutClient: %+v %v", a, ok)
	}
	_ = r.vault.PutClient(srv.ClientID, secret.New([]byte(goodSecret)))
	if a, _, _ := r.svc.AppClient(ctx, srv.ClientID); a.SecretPaused {
		t.Error("after PutClient the client is still paused")
	}

	// A store read error is an error from both resolvers.
	_ = r.store.Close()
	if m, err := r.svc.Bindings(ctx); err == nil || m != nil {
		t.Errorf("Bindings over a closed store = %v, %v", m, err)
	}
	if _, ok, err := r.svc.AppClient(ctx, "https://fw.example/saml"); ok || err == nil {
		t.Errorf("AppClient over a closed store = %v, %v", ok, err)
	}
}

// TC-1032-30 (the outside half): MaterializeAll writes each ready
// confidential client's entry from the secret store, skips a row fault and a
// PKCE client, and logs WARN with its code on a failure.
func TestMaterializeAll_TC1032_30(t *testing.T) {
	r := newRig(t)
	ctx := t.Context()
	for _, job := range []string{"j1", "j2"} {
		if _, err := r.store.Insert(ctx, Row{Name: "P", Kind: KindServer, Protocol: ProtocolOIDC, Shape: ShapeRole, State: StateReady,
			SecretSet: true, Spec: `{"name":"P","client":"secret","redirectUris":["https://p.example/cb"]}`, JobID: job}); err != nil {
			t.Fatal(err)
		}
	}
	r.store.Insert(ctx, Row{Name: "Q", Kind: KindServer, Protocol: ProtocolOIDC, Shape: ShapeRole, State: StateReady,
		Spec: `{"name":"Q","client":"public","redirectUris":["https://q.example/cb"]}`, JobID: "j3"})
	r.rawRow(t, "https://k.example/saml", "proxy", ProtocolSAML, ShapeRole, StateReady, `{}`)
	r.secrets.m["devices/outside-apps/ext-1"] = goodSecret
	r.svc.MaterializeAll(ctx)
	if r.vault.m["ext-1"] != goodSecret || r.vault.MaterializedClient("ext-2") || r.vault.MaterializedClient("ext-3") {
		t.Errorf("vault %v", r.vault.m)
	}
	warns := r.rec.Matching(slog.LevelWarn, "")
	if len(warns) != 1 || !strings.Contains(r.rec.Text(), "identity.outside.vault_materialize_failed") ||
		!strings.Contains(r.rec.Text(), "client_id=ext-2") || !strings.Contains(r.rec.Text(), "code=secret_read") {
		t.Errorf("records:\n%s", r.rec.Text())
	}
	if a, _, _ := r.svc.AppClient(ctx, "ext-2"); !a.SecretPaused {
		t.Error("the failed client is not paused")
	}
}

// TC-1032-18: no record carries an address, the secret or a body; step
// failures and successes log their events and fields.
func TestLogs_TC1032_18(t *testing.T) {
	r := newRig(t)
	jobID, spec := addSecretServer(t, r, ShapeRole)
	r.c.fail["client.ensure"] = errBoom
	_, _ = r.step(t, KindAdd, jobID, spec)
	if _, err := r.step(t, KindAdd, jobID, spec); err != nil {
		t.Fatal(err)
	}
	pl, _ := r.svc.CheckEdit(t.Context(), "ext-1", oidcInput(ClientSecret, goodSecret+"y"))
	jobID, spec = r.submit(t, KindEdit, pl)
	if _, err := r.step(t, KindEdit, jobID, spec); err != nil {
		t.Fatal(err)
	}
	rs, _ := r.svc.CheckRemove(t.Context(), "ext-1")
	if _, err := r.step(t, KindRemove, "job-r", rs); err != nil {
		t.Fatal(err)
	}
	text := r.rec.Text()
	for _, forbidden := range []string{goodSecret, "pve.example", "redirectUris", "{"} {
		if strings.Contains(text, forbidden) {
			t.Errorf("the records hold %q:\n%s", forbidden, text)
		}
	}
	for _, want := range []string{"event=identity.outside.step_failed", "stage=client", "err=boom",
		"event=identity.outside.added", "event=identity.outside.edited", "event=identity.outside.removed",
		"client_id=ext-1", "kind=server", "protocol=oidc", "job_id=" + jobID} {
		if !strings.Contains(text, want) {
			t.Errorf("no %q in:\n%s", want, text)
		}
	}
}
