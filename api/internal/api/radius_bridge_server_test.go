package api

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

// The identitytest seam refuses a missing collaborator.
func TestNewRadiusBridgeServer_RequiresEachCollaborator(t *testing.T) {
	log := slog.New(slog.DiscardHandler)
	ids := sequentialIDs()
	bridge := realDecider(t)
	for _, tc := range []struct {
		name   string
		bridge RadiusBridge
		log    *slog.Logger
		ids    func() string
	}{
		{"no bridge", nil, log, ids},
		{"no logger", bridge, nil, ids},
		{"no correlation ids", bridge, log, nil},
	} {
		if s, err := NewRadiusBridgeServer(tc.bridge, tc.log, tc.ids); err == nil || s != nil {
			t.Errorf("%s: NewRadiusBridgeServer = %v, %v; want an error", tc.name, s, err)
		}
	}
	if _, err := NewRadiusBridgeServer(bridge, log, ids); err != nil {
		t.Fatalf("every collaborator given: %v", err)
	}
}

// RadiusBridgeHandler serves the three RADIUS routes the node listener
// serves and no other, and fails closed without the admission gate.
func TestRadiusBridgeHandler_ServesOnlyTheRadiusRoutes(t *testing.T) {
	s, err := NewRadiusBridgeServer(realDecider(t), slog.New(slog.DiscardHandler), sequentialIDs())
	if err != nil {
		t.Fatal(err)
	}
	mux := newRouteMux()
	s.radiusRoutes(mux)
	want := []string{radiusPasswordPattern, radiusCertificatePattern, radiusAccountingPattern}
	if got := mux.Patterns(); !slices.Equal(got, want) {
		t.Errorf("radiusRoutes = %v, want %v", got, want)
	}
	node := (&Server{}).obsIngestRoutes().Patterns()
	for _, p := range want {
		if !slices.Contains(node, p) {
			t.Errorf("the node listener does not serve %s", p)
		}
	}
	h := s.RadiusBridgeHandler()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/radius/v1/accounting", strings.NewReader("device=gear-1")))
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), codeNodeAdmissionUnconfigured) {
		t.Errorf("without the admission gate: %d %s, want 503 %s", rec.Code, rec.Body, codeNodeAdmissionUnconfigured)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/obs/ingest", strings.NewReader("x")))
	if rec.Code != http.StatusNotFound {
		t.Errorf("an obs route answered %d, want 404: the handler serves the RADIUS routes only", rec.Code)
	}
}
