package radius

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// TC-1043-06: the FR-REST-XLAT golden. Every attribute is op :=, never
// expanded and never JSON, with a literal value, and only the reply and
// outer session-state lists appear.
func TestEncodeAnswer_Golden_TC1043_06(t *testing.T) {
	decisions := map[string]Decision{
		"gear-custom": {Answer: Answer{Outcome: OutcomeAccept, List: ListReply, Attrs: []Attr{
			{Name: "Reply-Message", Value: "%{User-Password}"}, {Name: "Filter-Id", Value: "a"}, {Name: "Filter-Id", Value: "b"},
			{Name: "Session-Timeout", Value: "604800"},
		}}},
		"inner": {Answer: Answer{Outcome: OutcomeAccept, List: ListOuterSessionState, Attrs: []Attr{
			{Name: "Session-Timeout", Value: "604800"}, {Name: "Termination-Action", Value: "RADIUS-Request"},
		}}},
	}
	for name, d := range decisions {
		t.Run(name, func(t *testing.T) {
			got := EncodeAnswer(d)
			var pretty bytes.Buffer
			if err := json.Indent(&pretty, got, "", "  "); err != nil {
				t.Fatal(err)
			}
			pretty.WriteByte('\n')
			golden := filepath.Join("testdata", "rlmrest", name+".golden.json")
			if *update {
				if err := os.MkdirAll(filepath.Dir(golden), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(golden, pretty.Bytes(), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(golden)
			if err != nil {
				t.Fatalf("%v (run with -update to create)", err)
			}
			if !bytes.Equal(want, pretty.Bytes()) {
				t.Errorf("answer differs from %s:\n%s", golden, pretty.Bytes())
			}
			var body map[string]map[string]any
			if err := json.Unmarshal(got, &body); err != nil {
				t.Fatal(err)
			}
			for k, v := range body {
				if v["op"] != ":=" || v["do_xlat"] != false || v["is_json"] != false {
					t.Errorf("%s = %v, want op :=, do_xlat and is_json false", k, v)
				}
				if !bytes.HasPrefix([]byte(k), []byte(d.List+":")) {
					t.Errorf("%s is not in %s", k, d.List)
				}
			}
			if name == "gear-custom" && body["reply:Reply-Message"]["value"] != "%{User-Password}" {
				t.Errorf("the custom value is not literal: %v", body["reply:Reply-Message"])
			}
		})
	}
	if EncodeAnswer(refuse(reasonWrongPassword, "")) != nil {
		t.Error("a refusal has a body")
	}
}
