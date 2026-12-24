package converge

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
)

// TC-1032-07: the body carries the rules' protocol (openid-connect when
// none is set) and their name only when set; a read-back with another name
// is named in the diff.
func TestAppClientBody_TC1032_07_ProtocolAndName(t *testing.T) {
	saml := flows.RenderSAMLClient(flows.SAMLClient{EntityID: "https://fw.example/saml", Name: "Firebox", ACS: []string{"https://fw.example/acs"}, Device: true})
	b := appClientBody(saml, nil, "flow-1")
	if b["protocol"] != "saml" || b["name"] != "Firebox" {
		t.Errorf("saml body protocol %v name %v", b["protocol"], b["name"])
	}
	plain := flows.RenderAppClient(flows.AppClient{ClientID: "app-x", AppID: "x", Kind: flows.KindPublic})
	b = appClientBody(plain, map[string]json.RawMessage{"name": json.RawMessage(`"kept"`)}, "flow-1")
	if b["protocol"] != "openid-connect" {
		t.Errorf("oidc body protocol %v", b["protocol"])
	}
	if n, ok := b["name"].(json.RawMessage); !ok || string(n) != `"kept"` {
		t.Errorf("an unnamed rule overwrote the read name: %v", b["name"])
	}
	if _, ok := appClientBody(plain, nil, "flow-1")["name"]; ok {
		t.Error("an unnamed rule set a name")
	}

	rep := map[string]json.RawMessage{}
	for k, v := range appClientBody(saml, nil, "flow-1") {
		raw, _ := json.Marshal(v)
		rep[k] = raw
	}
	st := appClientState{rep: rep, defaults: []scopeRef{}, optional: []scopeRef{}}
	if fields := appClientDiff(saml, st, "flow-1"); slices.Contains(fields, "name") {
		t.Errorf("an equal name differs: %v", fields)
	}
	rep["name"] = json.RawMessage(`"Other"`)
	if fields := appClientDiff(saml, st, "flow-1"); !slices.Contains(fields, "name") {
		t.Errorf("a different name is not named: %v", fields)
	}
}
