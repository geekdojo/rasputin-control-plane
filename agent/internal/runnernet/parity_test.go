package runnernet

import (
	"encoding/json"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/logkit/logkittest"
)

// parityTable is proto/testdata/runnerreach/entries.json, the one table the
// api and the node both read (geekdojo/geekdojo-brain#1228).
type parityTable struct {
	LAN  string `json:"lan"`
	Rows []struct {
		List   string `json:"list"`
		Mode   string `json:"mode"`
		Entry  string `json:"entry"`
		Accept bool   `json:"accept"`
	} `json:"rows"`
}

func readParityTable(t *testing.T) parityTable {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "proto", "testdata", "runnerreach", "entries.json"))
	if err != nil {
		t.Fatalf("read the parity table: %v", err)
	}
	var tab parityTable
	if err := json.Unmarshal(raw, &tab); err != nil {
		t.Fatalf("parse the parity table: %v", err)
	}
	if len(tab.Rows) == 0 {
		t.Fatal("the parity table has no rows")
	}
	return tab
}

// TC-1228-17(f): the node half of the parity test. ParsePolicy over the test
// LAN gives every row of the shared table its listed verdict, so the node
// accepts exactly what the api's SetReach accepts.
func TestParsePolicy_ParityTable_TC1228_17(t *testing.T) {
	tab := readParityTable(t)
	lan := netip.MustParsePrefix(tab.LAN)
	for _, row := range tab.Rows {
		spec := Spec{EgressMode: ModeGitHub}
		switch row.List {
		case "home":
			spec.Home, spec.HomeEntries = true, []string{row.Entry}
		case "mesh":
			spec.Mesh, spec.MeshEntries = true, []string{row.Entry}
		case "egress":
			spec.EgressMode, spec.EgressEntries = row.Mode, []string{row.Entry}
		case "mode":
			spec.EgressMode = row.Entry
		default:
			t.Fatalf("row %+v names no list", row)
		}
		_, err := ParsePolicy(&spec, lan)
		if got := err == nil; got != row.Accept {
			t.Errorf("%s %q (mode %q): accepted %v, want %v (%v)", row.List, row.Entry, row.Mode, got, row.Accept, err)
		}
	}
}

// TC-1228-33(c)(d)(e): the parsers live in proto alone, and the node still
// refuses on its own: a Home entry outside its LAN, Home with no LAN, and a
// Mesh entry outside the mesh range. A refused entry's log record carries the
// redacted text, never the entry.
func TestParsePolicy_NodeStillRefuses_TC1228_33(t *testing.T) {
	for _, f := range []string{"policy.go", "errors.go", "service.go", "squid.go", "rules.go", "inventory.go"} {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, def := range []string{"func parseSwitch(", "func parseIPv4Prefix(", "func hostName(", "func allDigits("} {
			if strings.Contains(string(src), def) {
				t.Errorf("%s still defines %s", f, def)
			}
		}
	}

	lan := netip.MustParsePrefix("192.168.1.0/24")
	_, err := ParsePolicy(&Spec{Home: true, HomeEntries: []string{"10.0.0.0/8"}, EgressMode: ModeGitHub}, lan)
	if ReasonOf(err) != ReasonInvalidPolicy || !strings.Contains(err.Error(), "outside the LAN range 192.168.1.0/24") {
		t.Errorf("Home outside the LAN = %v", err)
	}
	if _, err := ParsePolicy(&Spec{Home: true, EgressMode: ModeGitHub}, netip.Prefix{}); ReasonOf(err) != ReasonNoLAN {
		t.Errorf("Home with no LAN = %v", err)
	}
	if _, err := ParsePolicy(&Spec{Mesh: true, MeshEntries: []string{"100.128.0.0/24"}, EgressMode: ModeGitHub}, lan); ReasonOf(err) != ReasonInvalidPolicy ||
		!strings.Contains(err.Error(), "outside the mesh range 100.64.0.0/10") {
		t.Errorf("Mesh outside the range = %v", err)
	}

	r := newRig(t, nil)
	const marker = "10.99.88.0/24"
	if _, err := r.prepare("5", Spec{Home: true, HomeEntries: []string{"192.168.1.0/24", marker}, EgressMode: ModeGitHub}); ReasonOf(err) != ReasonInvalidPolicy {
		t.Fatalf("Prepare = %v", err)
	}
	recs := r.rec.Matching(slog.LevelError, "")
	found := false
	for _, rec := range recs {
		if e, _ := logkittest.Attr(rec, "err"); e == "home entry 2 was refused" {
			found = true
		}
	}
	if !found {
		t.Errorf("no ERROR record carries the redacted text")
	}
	if strings.Contains(r.rec.Text(), marker) {
		t.Errorf("a log record holds the entry: %s", r.rec.Text())
	}
}
