package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/radius"
)

// fakeRegistry is the device registry as the routes see them: it records
// what each check was given, refuses with err, submits a job id, and hands
// out files from a real Downloads.
type fakeRegistry struct {
	dl      *radius.Downloads
	mu      sync.Mutex
	err     error
	checks  int
	submits []string // kind
	id      string
	in      radius.DeviceInput
	secret  string
}

func (f *fakeRegistry) check(id string, in radius.DeviceInput) (*radius.DevicePayload, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.checks++
	f.id, f.in, f.secret = id, in, string(in.Secret.Reveal())
	if f.err != nil {
		return nil, f.err
	}
	return &radius.DevicePayload{}, nil
}

func (f *fakeRegistry) CheckAdd(_ context.Context, _ auth.Principal, in radius.DeviceInput) (*radius.DevicePayload, error) {
	return f.check("", in)
}

func (f *fakeRegistry) CheckEdit(_ context.Context, _ auth.Principal, id string, in radius.DeviceInput) (*radius.DevicePayload, error) {
	return f.check(id, in)
}

func (f *fakeRegistry) Submit(_ context.Context, _ auth.Principal, kind string, _ *radius.DevicePayload) (*jobs.Job, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.submits = append(f.submits, kind)
	return &jobs.Job{ID: "job-1045"}, nil
}

func (f *fakeRegistry) TakeDownload(jobID, sub string, session auth.SessionRef) (radius.DeviceFile, bool) {
	if f.dl == nil {
		return radius.DeviceFile{}, false
	}
	return f.dl.Take(jobID, sub, session)
}

const (
	regSecretNeedle = "fixture-shared-one-SENTINEL"
	regImportNeedle = "import-SENTINEL-1045"
)

var regDeviceBody = `{"name":"core switch","address":"192.168.1.5","uses":{"gear":true,"access":false},` +
	`"transport":"udp","profile":{"gear-read":[{"name":"Filter-Id","value":"readers"}]},"disconnectPort":0,` +
	`"secret":"` + regSecretNeedle + `","importPassword":"` + regImportNeedle + `"}`

// TC-1045-03, -05, -08, -20, -36 (the handlers' halves): both routes.
func TestRadiusDeviceRoutes_TC1045_20(t *testing.T) {
	f := newAPIFixture(t)
	reg := &fakeRegistry{}
	f.srv.SetRadiusDevices(reg)
	admin := f.authenticateAs(t, "sub-admin", "admin", "admin")
	viewer := f.authenticateAs(t, "sub-viewer", "viewer", "viewer")
	routes := []struct{ path, kind string }{
		{"/api/radius/devices", radius.KindDeviceAdd},
		{"/api/radius/devices/0123456789abcdef", radius.KindDeviceEdit},
	}
	noNeedle := func(t *testing.T, body string) {
		t.Helper()
		for _, n := range []string{regSecretNeedle, regImportNeedle} {
			if strings.Contains(body, n) {
				t.Errorf("a response body carries %s: %s", n, body)
			}
		}
	}
	for _, rt := range routes {
		t.Run(rt.kind, func(t *testing.T) {
			reg.err, reg.checks, reg.submits = nil, 0, nil

			w := postJSON(f, rt.path, regDeviceBody, viewer)
			if w.Code != http.StatusForbidden || reg.checks != 0 {
				t.Errorf("a caller without iam: %d, %d checks; want 403 and none", w.Code, reg.checks)
			}
			noNeedle(t, w.Body.String())

			for _, bad := range []string{`{"name":`, `{"name":"x","address":"192.168.1.5","uses":{},"transport":"udp","extra":1}`,
				`{"name":"x","address":"192.168.1.5","transport":"udp"}`} {
				w := postJSON(f, rt.path, bad, admin)
				if e := coded(t, w); w.Code != http.StatusBadRequest || e.Code != codeInvalidRequest || e.Error != msgRadiusDeviceBody {
					t.Errorf("body %s: %d %+v", bad, w.Code, e)
				}
			}
			if reg.checks != 0 {
				t.Errorf("a malformed body reached the check %d times", reg.checks)
			}

			for _, sentence := range []string{
				"A shared secret must be at least 16 characters.",
				"That shared secret is too common. Choose another.",
				"Enter the device's IPv4 address, or a range of up to 256 addresses written like 192.168.1.0/24.",
				"Another RADIUS device already uses this address.",
				"The Disconnect port must be a number from 1 to 65535, or off.",
				"That isn't a reply attribute a device profile can set.",
				"An import password must be at least 8 characters.",
				"Enable RADIUS before adding a RadSec device: its certificate comes from RADIUS's certificate authority, which enabling RADIUS creates.",
			} {
				reg.err = &radius.Refused{Code: radius.CodeInvalid, Sentence: sentence}
				w := postJSON(f, rt.path, regDeviceBody, admin)
				if e := coded(t, w); w.Code != http.StatusBadRequest || e.Error != sentence || e.Code != radius.CodeInvalid {
					t.Errorf("refusal %q: %d %+v", sentence, w.Code, e)
				}
				noNeedle(t, w.Body.String())
			}

			reg.err = fmt.Errorf("wrap: %w", radius.ErrDenyListUnreadable)
			w = postJSON(f, rt.path, regDeviceBody, admin)
			if e := coded(t, w); w.Code != http.StatusServiceUnavailable || e.Error != msgRadiusSecretCheckDown {
				t.Errorf("the deny list down: %d %+v", w.Code, e)
			}
			reg.err = fmt.Errorf("%w: %w", radius.ErrCheckUnavailable, errors.New("disk I/O error"))
			w = postJSON(f, rt.path, regDeviceBody, admin)
			if e := coded(t, w); w.Code != http.StatusServiceUnavailable || strings.Contains(e.Error, "disk") {
				t.Errorf("a check that could not finish: %d %+v", w.Code, e)
			}
			if len(reg.submits) != 0 {
				t.Errorf("a refused request submitted %v", reg.submits)
			}

			reg.err = nil
			w = postJSON(f, rt.path, regDeviceBody, admin)
			if w.Code != http.StatusAccepted || strings.TrimSpace(w.Body.String()) != `{"job":"job-1045"}` {
				t.Errorf("a valid request: %d %s", w.Code, w.Body.String())
			}
			if len(reg.submits) != 1 || reg.submits[0] != rt.kind || reg.secret != regSecretNeedle ||
				reg.in.Name != "core switch" || reg.in.Address != "192.168.1.5" || !reg.in.Uses.Gear ||
				reg.in.DisconnectPort == nil || *reg.in.DisconnectPort != 0 || reg.in.Profile["gear-read"][0].Value != "readers" {
				t.Errorf("the check got %+v (secret carried %v), submits %v", reg.in, reg.secret == regSecretNeedle, reg.submits)
			}
			noNeedle(t, w.Body.String())
		})
	}

	reg.err = &radius.Refused{Code: radius.CodeDeviceNotFound, Sentence: "There's no RADIUS device with this id."}
	w := postJSON(f, "/api/radius/devices/00000000000000ff", regDeviceBody, admin)
	if e := coded(t, w); w.Code != http.StatusNotFound || e.Error != "There's no RADIUS device with this id." || reg.id != "00000000000000ff" {
		t.Errorf("an unknown id on edit: %d %+v (id %q)", w.Code, e, reg.id)
	}

	unwired := newAPIFixture(t)
	c := unwired.authenticateAs(t, "sub-admin", "admin", "admin")
	if w := postJSON(unwired, "/api/radius/devices", regDeviceBody, c); w.Code != http.StatusServiceUnavailable {
		t.Errorf("unwired: %d, want 503", w.Code)
	}
}

// TC-1045-21 (the handler's half): the gear file is fetched once, by the
// administrator who added the device, from that session; anyone else, any
// other session and a second fetch get 404; a caller without iam, 403. The
// fetch is gate-recorded, with Cache-Control: no-store.
func TestRadiusDeviceCertificate_TC1045_21(t *testing.T) {
	f := newAPIFixture(t)
	reg := &fakeRegistry{dl: radius.NewDownloads()}
	f.srv.SetRadiusDevices(reg)
	admin := f.authenticateAs(t, "sub-admin", "admin", "admin")
	other := f.authenticateAs(t, "sub-admin2", "admin2", "admin")
	viewer := f.authenticateAs(t, "sub-viewer", "viewer", "viewer")
	v, err := f.sessions.Create(f.ctx, auth.Principal{Sub: "sub-admin", Name: "admin", Roles: []string{"admin"}, Session: auth.SessionRef{SID: "sid-admin-2"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(v.Destroy)
	admin2 := &http.Cookie{Name: auth.SessionCookieName, Value: string(v.Reveal())}
	const job, name = "job-radsec", "rasputin-radsec-0f1e2d3c4b5a6978.p12"
	reg.dl.Put(job, "sub-admin", sessionOf(t, f, admin), radius.DeviceFile{FileName: name, ContentType: radius.ContentTypePKCS12, Body: []byte("GEAR-FILE")})
	path := "/api/radius/devices/" + job + "/certificate"
	if w := postJSON(f, path, ``, viewer); w.Code != http.StatusForbidden {
		t.Errorf("a caller without iam: %d, want 403", w.Code)
	}
	for what, c := range map[string]*http.Cookie{"another administrator": other, "the admin's other session": admin2} {
		if w := postJSON(f, path, ``, c); w.Code != http.StatusNotFound || coded(t, w).Error != msgRadiusGearNotFound {
			t.Errorf("%s: %d", what, w.Code)
		}
	}
	w := postJSON(f, path, ``, admin)
	h := w.Header()
	if w.Code != http.StatusOK || w.Body.String() != "GEAR-FILE" || h.Get("Cache-Control") != "no-store" ||
		h.Get("Content-Type") != radius.ContentTypePKCS12 || h.Get("Content-Disposition") != "attachment; filename="+name ||
		h.Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("the owner's fetch: %d %q %v", w.Code, w.Body.String(), h)
	}
	if w := postJSON(f, path, ``, admin); w.Code != http.StatusNotFound {
		t.Errorf("a second fetch: %d", w.Code)
	}
	rs := f.auditRows(t, "action = ? AND actor = ? AND outcome IN ('started', 'succeeded')",
		"POST /api/radius/devices/{jobId}/certificate", "sub-admin")
	var started, succeeded int
	for _, r := range rs {
		if r.Outcome == "started" {
			started++
		} else {
			succeeded++
		}
	}
	// The owner's two fetches and the other session's one; one answered.
	if started != 3 || succeeded != 1 {
		t.Errorf("gate records: %d started, %d succeeded; want 3 and 1", started, succeeded)
	}
	unwired := newAPIFixture(t)
	c := unwired.authenticateAs(t, "sub-admin", "admin", "admin")
	if w := postJSON(unwired, path, ``, c); w.Code != http.StatusServiceUnavailable {
		t.Errorf("unwired: %d, want 503", w.Code)
	}
}
