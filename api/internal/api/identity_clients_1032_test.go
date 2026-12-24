package api

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/outside"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/signingkey"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/setup"
)

// fakeOutside is the outside apps' service: List answers views, the checks
// answer err or a payload, and Submit runs the real runner.
type fakeOutside struct {
	runner  *jobs.Runner
	views   []outside.View
	listErr error
	checkEr error
	modes   []setup.Mode
	domains []string
}

func (f *fakeOutside) CheckAdd(_ context.Context, in outside.Input) (*outside.Payload, error) {
	in.Secret.Destroy()
	if f.checkEr != nil {
		return nil, f.checkEr
	}
	return &outside.Payload{Spec: outside.JobSpec{Kind: in.Kind, Protocol: in.Protocol, Spec: in.Spec}}, nil
}

func (f *fakeOutside) CheckEdit(_ context.Context, id string, in outside.Input) (*outside.Payload, error) {
	in.Secret.Destroy()
	if f.checkEr != nil {
		return nil, f.checkEr
	}
	return &outside.Payload{Spec: outside.JobSpec{ID: id, Kind: in.Kind, Protocol: in.Protocol, Spec: in.Spec}}, nil
}

func (f *fakeOutside) CheckRemove(_ context.Context, id string) (outside.RemoveSpec, error) {
	if f.checkEr != nil {
		return outside.RemoveSpec{}, f.checkEr
	}
	return outside.RemoveSpec{ID: id}, nil
}

func (f *fakeOutside) Submit(ctx context.Context, by authz.Submitter, kind string, pl *outside.Payload) (*jobs.Job, error) {
	return f.runner.SubmitFor(ctx, by, kind, pl.Spec, nil)
}

func (f *fakeOutside) SubmitRemove(ctx context.Context, by authz.Submitter, spec outside.RemoveSpec) (*jobs.Job, error) {
	return f.runner.SubmitFor(ctx, by, outside.KindRemove, spec, nil)
}

func (f *fakeOutside) List(context.Context) ([]outside.View, error) { return f.views, f.listErr }

func (f *fakeOutside) Requirement(mode setup.Mode, domain string) string {
	f.modes, f.domains = append(f.modes, mode), append(f.domains, domain)
	// The real sentences, through a real Service's method set.
	return (&outside.Service{}).Requirement(mode, domain)
}

func (f *fakeOutside) Notes() []string { return (&outside.Service{}).Notes() }

type fakeReimports struct {
	list []signingkey.Device
	err  error
}

func (f fakeReimports) Reimport(context.Context) ([]signingkey.Device, error) { return f.list, f.err }

type fakeSigningCert struct {
	pem []byte
	err error
}

func (f fakeSigningCert) Certificate(context.Context) ([]byte, error) { return f.pem, f.err }

type fakeModes struct {
	mode string
	err  error
}

func (f fakeModes) Get(context.Context, string) (string, error) { return f.mode, f.err }

type fakeIssuer string

func (i fakeIssuer) Issuer() string { return string(i) }

type fakeCatalog struct {
	all []apps.SignInApp
	err error
}

func (f fakeCatalog) For(context.Context, string) ([]apps.SignInApp, error) { return f.all, f.err }
func (f fakeCatalog) All(context.Context) ([]apps.SignInApp, error)         { return f.all, f.err }

const testPEM = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"

// outsideRoutes are the six routes, each with a body it accepts.
var outsideRoutes = []struct{ method, path, body string }{
	{http.MethodGet, "/api/identity/clients", ""},
	{http.MethodGet, "/api/identity/signing-key/certificate", ""},
	{http.MethodPost, "/api/identity/clients", `{"kind":"server","protocol":"oidc","name":"P","client":"public","redirectUris":["https://p/cb"]}`},
	{http.MethodPatch, "/api/identity/clients/ext-1", `{"kind":"server","protocol":"oidc","name":"P","client":"public","redirectUris":["https://p/cb"]}`},
	{http.MethodDelete, "/api/identity/clients/ext-1", ""},
	{http.MethodPost, "/api/identity/signing-key/reimported", `{"clientId":"https://fw.example/saml"}`},
}

// wireOutside installs fakes for the four setters.
func wireOutside(f *apiFixture) (*fakeOutside, *fakeModes) {
	o := &fakeOutside{runner: f.runner, views: []outside.View{
		{ID: "ext-1", ClientID: "ext-1", Name: "Proxmox", Kind: "server", Protocol: "oidc", Shape: "role", State: "ready", SecretSet: true},
		{ID: "ext-2", ClientID: "https://bad.example/saml", Name: "raw", Unreadable: true},
	}}
	modes := &fakeModes{mode: string(setup.ModeLANPeer)}
	for _, k := range []string{outside.KindAdd, outside.KindEdit, outside.KindRemove, signingkey.AcknowledgeKind} {
		f.runner.Register(jobs.Workflow{Kind: k})
	}
	f.srv.SetOutsideApps(o)
	f.srv.SetReimport(fakeReimports{list: []signingkey.Device{{ClientID: "https://fw.example/saml", Name: "Firebox"}}})
	f.srv.SetSigningCert(fakeSigningCert{pem: []byte(testPEM)})
	f.srv.SetModeReader(modes)
	f.srv.SetAppSSOIssuer(fakeIssuer("https://app.ci.internal/realms/rasputin"))
	f.srv.SetSignInApps(fakeCatalog{all: []apps.SignInApp{{Name: "Immich"}}})
	return o, modes
}

// TC-1032-16 and the handler half of TC-1032-43: the routes unwired, the
// access, the GET body, the failures and the store-down answer.
func TestIdentityClients_TC1032_16(t *testing.T) {
	f := newAPIFixture(t)
	admin := f.authenticateAs(t, "sub-admin", "admin", "admin")

	// Unwired: each of the six routes, and the rotate route unchanged.
	for _, rt := range outsideRoutes {
		w := f.do(t, rt.method, rt.path, rt.body, admin)
		if e := coded(t, w); w.Code != http.StatusServiceUnavailable || e.Code != "identity_not_ready" ||
			e.Error != "The sign-in service isn't ready, so outside apps and devices can't be read or changed. Try again." {
			t.Errorf("unwired %s %s: %d %+v", rt.method, rt.path, w.Code, e)
		}
	}
	if got := f.logs.withAttr("cause", "unwired"); len(got) < len(outsideRoutes) {
		t.Errorf("%d unwired refusals logged with cause unwired, want %d", len(got), len(outsideRoutes))
	}
	if w := f.do(t, http.MethodPost, "/api/identity/signing-key/rotate", `{}`, admin); w.Code != http.StatusServiceUnavailable ||
		coded(t, w).Error != msgSigningKeyNotReady {
		t.Errorf("the rotate route unwired: %d %s", w.Code, w.Body.String())
	}

	o, modes := wireOutside(f)
	// Access: the administrator passes; viewer and operator are refused 403.
	for _, role := range []string{"viewer", "operator"} {
		c := f.authenticateAs(t, "sub-"+role, role, role)
		for _, rt := range outsideRoutes {
			if w := f.do(t, rt.method, rt.path, rt.body, c); w.Code != http.StatusForbidden {
				t.Errorf("%s %s %s: %d, want 403", role, rt.method, rt.path, w.Code)
			}
		}
	}

	// The body.
	w := f.do(t, http.MethodGet, "/api/identity/clients", "", admin)
	if w.Code != http.StatusOK {
		t.Fatalf("GET: %d %s", w.Code, w.Body.String())
	}
	var raw map[string]json.RawMessage
	_ = json.Unmarshal(w.Body.Bytes(), &raw)
	for _, k := range []string{"addresses", "certificate", "signingCertificate", "requirement", "notes", "catalog", "outside", "reimport"} {
		if _, ok := raw[k]; !ok {
			t.Errorf("the body has no %q", k)
		}
	}
	var b identityClientsBody
	_ = json.Unmarshal(w.Body.Bytes(), &b)
	const iss = "https://app.ci.internal/realms/rasputin"
	if b.Addresses != (outsideAddresses{iss, iss + "/.well-known/openid-configuration", iss + "/protocol/saml/descriptor", iss + "/protocol/saml"}) {
		t.Errorf("addresses %+v", b.Addresses)
	}
	if b.Certificate != "/mesh-ca.pem" || b.SigningCertificate != "/api/identity/signing-key/certificate" {
		t.Errorf("certificates %q %q", b.Certificate, b.SigningCertificate)
	}
	if !strings.Contains(b.Requirement, "ci.internal names") || modes.mode != "lan_peer" || o.domains[0] != "ci.internal" {
		t.Errorf("requirement %q, domains %v", b.Requirement, o.domains)
	}
	if len(b.Notes) != 1 || b.Notes[0] != "Unraid can't use Rasputin sign-in yet: it has no lasting way to trust this system's certificate." {
		t.Errorf("notes %v", b.Notes)
	}
	if len(b.Catalog) != 1 || len(b.Reimport) != 1 || b.Reimport[0].ClientID != "https://fw.example/saml" {
		t.Errorf("catalog %v reimport %v", b.Catalog, b.Reimport)
	}
	var outs []map[string]any
	_ = json.Unmarshal(raw["outside"], &outs)
	for _, v := range outs {
		if _, ok := v["secretSet"].(bool); !ok {
			t.Errorf("an outside entry has no secretSet bool: %v", v)
		}
		if _, ok := v["secret"]; ok {
			t.Errorf("an outside entry has a secret: %v", v)
		}
	}
	if len(outs) != 2 || outs[1]["unreadable"] != true {
		t.Errorf("outside %v", outs)
	}

	// The requirement for each mode carries no vendor name.
	for mode, want := range map[string]string{
		"router":      "Outside servers must trust this system's certificate: install it on the server.",
		"lan_peer":    "Outside servers must trust this system's certificate, and reach the sign-in address: add one router setting that sends ci.internal names to this system, or join the server to the private network.",
		"sub_segment": "Outside servers on the protected segment must trust this system's certificate. A server on your main network can't reach Rasputin sign-in yet.",
		"":            "This system's network mode isn't set, so what an outside server needs can't be stated yet.",
	} {
		modes.mode = mode
		var mb identityClientsBody
		_ = json.Unmarshal(f.do(t, http.MethodGet, "/api/identity/clients", "", admin).Body.Bytes(), &mb)
		if mb.Requirement != want {
			t.Errorf("mode %q: %q", mode, mb.Requirement)
		}
		for _, vendor := range []string{"Proxmox", "Unraid", "OPNsense", "pfSense", "UniFi"} {
			if strings.Contains(mb.Requirement, vendor) {
				t.Errorf("mode %q names %s", mode, vendor)
			}
		}
	}

	// Failures: a mode, store or keeper read error is 503.
	const unread = "The sign-in settings could not be read. Try again."
	for name, set := range map[string]func(bool){
		"mode":   func(on bool) { modes.err = map[bool]error{true: errors.New("x")}[on] },
		"store":  func(on bool) { o.listErr = map[bool]error{true: errors.New("x")}[on] },
		"keeper": func(on bool) { f.srv.SetReimport(fakeReimports{err: map[bool]error{true: errors.New("x")}[on]}) },
	} {
		set(true)
		w := f.do(t, http.MethodGet, "/api/identity/clients", "", admin)
		if e := coded(t, w); w.Code != http.StatusServiceUnavailable || e.Error != unread {
			t.Errorf("%s failing: %d %+v", name, w.Code, e)
		}
		set(false)
	}

	// The certificate: a PEM attachment; 409 and no PEM while not recorded.
	w = f.do(t, http.MethodGet, "/api/identity/signing-key/certificate", "", admin)
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/x-pem-file" ||
		!strings.HasPrefix(w.Header().Get("Content-Disposition"), "attachment") || w.Body.String() != testPEM {
		t.Errorf("certificate: %d %v %q", w.Code, w.Header(), w.Body.String())
	}
	f.srv.SetSigningCert(fakeSigningCert{err: signingkey.ErrKeyNotRecorded})
	w = f.do(t, http.MethodGet, "/api/identity/signing-key/certificate", "", admin)
	if e := coded(t, w); w.Code != http.StatusConflict || strings.Contains(w.Body.String(), "BEGIN") ||
		e.Error != "The signing key isn't the one Rasputin recorded, so its certificate isn't offered. See the signing-key alert." {
		t.Errorf("not recorded: %d %s", w.Code, w.Body.String())
	}

	// The writes answer 202 {"job"} with the kind.
	for _, rt := range outsideRoutes[2:] {
		w := f.do(t, rt.method, rt.path, rt.body, admin)
		var acc struct {
			Job string `json:"job"`
		}
		if w.Code != http.StatusAccepted || json.Unmarshal(w.Body.Bytes(), &acc) != nil || acc.Job == "" {
			t.Errorf("%s %s: %d %s", rt.method, rt.path, w.Code, w.Body.String())
		}
	}

	// A refusal carries its sentence and field; an unknown id is 404; the
	// secret store down is 503 with its sentence.
	o.checkEr = &outside.Refusal{Code: outside.CodeInvalidAddress, Field: outside.FieldRedirect, Sentence: "A return address can't have a # part."}
	w = f.do(t, http.MethodPost, "/api/identity/clients", outsideRoutes[2].body, admin)
	var ref map[string]string
	_ = json.Unmarshal(w.Body.Bytes(), &ref)
	if w.Code != http.StatusBadRequest || ref["error"] != "A return address can't have a # part." || ref["field"] != "redirectUris" ||
		ref["code"] != "invalid_client_address" {
		t.Errorf("a refusal: %d %v", w.Code, ref)
	}
	o.checkEr = &outside.Refusal{Code: outside.CodeNotFound, Sentence: "x"}
	if w := f.do(t, http.MethodDelete, "/api/identity/clients/ext-9", "", admin); w.Code != http.StatusNotFound {
		t.Errorf("an unknown id: %d", w.Code)
	}
	o.checkEr = outside.ErrStoreUnavailable
	w = f.do(t, http.MethodPost, "/api/identity/clients", outsideRoutes[2].body, admin)
	if e := coded(t, w); w.Code != http.StatusServiceUnavailable ||
		e.Error != "Saving a client secret needs the cluster's secret store, which isn't available. Use PKCE, or try again once it is." {
		t.Errorf("store down: %d %+v", w.Code, e)
	}
	o.checkEr = nil

	// A bad body is 400 and its record holds no part of it.
	const sec = "do-not-log-this-secret-0123"
	for _, body := range []string{`{"kind":"server","protocol":"oidc","name":"P","secret":"` + sec + `","extra":1}`, `{"secret":"` + sec + `"}`, `[`} {
		w := f.do(t, http.MethodPost, "/api/identity/clients", body, admin)
		if e := coded(t, w); w.Code != http.StatusBadRequest || e.Code != "invalid_request" || strings.Contains(w.Body.String(), sec) {
			t.Errorf("body %q: %d %s", body, w.Code, w.Body.String())
		}
	}
	f.logs.mu.Lock()
	for _, r := range f.logs.recs {
		if strings.Contains(r.Message, sec) {
			t.Error("a record holds the secret")
		}
		r.Attrs(func(a slog.Attr) bool {
			if strings.Contains(a.Value.String(), sec) {
				t.Errorf("record %q holds the secret in %s", r.Message, a.Key)
			}
			return true
		})
	}
	f.logs.mu.Unlock()
}
