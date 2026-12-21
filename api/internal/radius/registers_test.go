package radius

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// registerRows reads a .github register's data rows as column maps.
func registerRows(t *testing.T, name string) []map[string]string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", ".github", name))
	if err != nil {
		t.Fatal(err)
	}
	var header []string
	var rows []map[string]string
	for _, line := range strings.Split(string(b), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		cols := strings.Split(line, "\t")
		if header == nil {
			header = cols
			continue
		}
		row := map[string]string{}
		for i, h := range header {
			if i < len(cols) {
				row[h] = cols[i]
			}
		}
		rows = append(rows, row)
	}
	return rows
}

// TC-1042-23: the rows this package relies on are in their registers. The
// timer and image gates already fail when their rows go (they discover the
// symbols); the server-auth row and the four capability rows are found by
// nothing else, so deleting one fails here.
func TestRegisterRows(t *testing.T) {
	found := false
	for _, r := range registerRows(t, "auth-register.tsv") {
		if r["anchor"] == "go:api/internal/radius/leaf.go#ServerLeafSpec" && r["kind"] == "canonical" {
			found = true
		}
	}
	if !found {
		t.Error("auth-register.tsv has no canonical row anchored to radius.ServerLeafSpec")
	}
	const pin = "json-image:api/internal/mesh/mesh-images.json#freeradius"
	for _, prefix := range []string{"FR-MSGAUTH:", "FR-UNKNOWN:", "D-UDP-SRC:", "D-MOUNT-MISSING:"} {
		n := 0
		for _, r := range registerRows(t, "third-party-capabilities.tsv") {
			if strings.HasPrefix(r["capability"], prefix) && r["pin"] == pin {
				n++
			}
		}
		if n != 1 {
			t.Errorf("third-party-capabilities.tsv has %d %s rows pinned %s, want 1", n, prefix, pin)
		}
	}
	for file, want := range map[string][]string{
		"timer-audit.tsv":   {"api/internal/radius/render.go#eapStateLifetime", "api/internal/tlsca/ca.go#networkAccessCALifetime"},
		"image-sources.tsv": {"api/cmd/rasputin-api/radius_wiring.go#defaultRadiusImage"},
	} {
		have := map[string]bool{}
		for _, r := range registerRows(t, file) {
			have[r["path"]+"#"+r["symbol"]] = true
		}
		for _, w := range want {
			if !have[w] {
				t.Errorf("%s has no row for %s", file, w)
			}
		}
	}
}
