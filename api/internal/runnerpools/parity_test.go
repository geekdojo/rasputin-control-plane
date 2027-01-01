package runnerpools

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/proto"
)

// TC-1228-17(f): the api half of the parity test. ValidateReach, what
// SetReach runs, gives every row of proto/testdata/runnerreach/entries.json
// its listed verdict, the same table the node's ParsePolicy is run over
// (agent/internal/runnernet/parity_test.go), so each side accepts exactly
// what the other accepts.
func TestValidateReach_ParityTable_TC1228_17(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "proto", "testdata", "runnerreach", "entries.json"))
	if err != nil {
		t.Fatal(err)
	}
	var tab struct {
		Rows []struct {
			List, Mode, Entry string
			Accept            bool
		}
	}
	if err := json.Unmarshal(raw, &tab); err != nil || len(tab.Rows) == 0 {
		t.Fatalf("the parity table: %v, %d rows", err, len(tab.Rows))
	}
	for _, row := range tab.Rows {
		r := DefaultReach()
		switch row.List {
		case "home":
			r.Home, r.HomeEntries = true, []string{row.Entry}
		case "mesh":
			r.Mesh, r.MeshEntries = true, []string{row.Entry}
		case "egress":
			r.EgressMode, r.EgressEntries = row.Mode, []string{row.Entry}
		case "mode":
			r.EgressMode = row.Entry
		default:
			t.Fatalf("row %+v names no list", row)
		}
		err := ValidateReach(r)
		if (err == nil) != row.Accept {
			t.Errorf("TC-1228-17(f) %s %q (mode %q): err %v, want accept=%v", row.List, row.Entry, row.Mode, err, row.Accept)
		}
		if err != nil && row.List != "mode" {
			if _, ok := err.(*proto.RunnerEntryError); !ok {
				t.Errorf("TC-1228-17(f) %s %q: %T, want a *proto.RunnerEntryError", row.List, row.Entry, err)
			}
		}
	}
}
