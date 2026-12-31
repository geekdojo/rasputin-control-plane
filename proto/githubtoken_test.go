package proto

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
	"time"
)

// geekdojo/geekdojo-brain#1223: the token reply's wire form is the one the
// coordinator decodes, and its log value leaves the token out.
func TestGitHubToken_WireAndRedaction(t *testing.T) {
	at := time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC)
	g := GitHubToken{Token: "ghs_needle-1223", ExpiresAt: at, InstallationID: 42, Generation: 3}
	b, err := json.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"token":"ghs_needle-1223","expiresAt":"2026-12-31T10:00:00Z","installationId":42,"generation":3}`; string(b) != want {
		t.Errorf("wire = %s, want %s", b, want)
	}
	if AppGitHubTokenOp != "github.token" {
		t.Errorf("op = %q", AppGitHubTokenOp)
	}
	var buf bytes.Buffer
	slog.New(slog.NewTextHandler(&buf, nil)).Info("reply", "token", g)
	if strings.Contains(buf.String(), "needle") || !strings.Contains(buf.String(), "installationId=42") {
		t.Errorf("log = %q: want the installation and no token", buf.String())
	}
}
