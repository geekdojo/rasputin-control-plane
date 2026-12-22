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

// TC-1043-35: the bridge's register rows. The C07 exception is anchored to
// the password route and the radius-key exception to EnsureBridgeKey; the
// person-to-gear row names the waits; the wait has its own exception
// (F-1043-17), which the two wait timer rows cite; the capability rows are
// pinned to the image.
func TestRegisterRows_TC1043_35(t *testing.T) {
	byAnchor := map[string]map[string]string{}
	byID := map[string]map[string]string{}
	for _, r := range registerRows(t, "auth-register.tsv") {
		byAnchor[r["anchor"]] = r
		byID[r["id"]] = r
	}
	c07 := byAnchor["go:api/internal/api/radius_bridge.go#Server.handleRadiusPassword"]
	if c07 == nil || c07["kind"] != "exception" || c07["cell"] != byID["C07"]["cell"] {
		t.Errorf("C07 exception row = %v", c07)
	}
	key := byAnchor["go:api/internal/radius/bridgekey.go#EnsureBridgeKey"]
	if key == nil || key["kind"] != "exception" || key["revisit"] != "FreeRADIUS presents a key an agent generated." {
		t.Errorf("radius-key exception row = %v", key)
	}
	pap := byAnchor["go:api/internal/radius/decider.go#Decider.DecidePassword"]
	if pap == nil || pap["kind"] != "canonical" || pap["cell"] != "person to gear, authenticate, RADIUS PAP" {
		t.Fatalf("person-to-gear row = %v", pap)
	}
	for _, want := range []string{"After 5 consecutive failures", "waits 30 s, doubling to at most 1 h, before it is checked",
		"Bryce, 2026-12-21", "100 consecutive checked failures clear it"} {
		if !strings.Contains(pap["method"], want) {
			t.Errorf("the person-to-gear method lacks %q: %s", want, pap["method"])
		}
	}
	wait := byAnchor["go:api/internal/radius/decider.go#failureWaitMaxLifetime"]
	if wait == nil || wait["kind"] != "exception" || !strings.Contains(wait["constraint"], "2026-12-21") {
		t.Fatalf("growing-wait exception row = %v", wait)
	}
	timers := map[string]map[string]string{}
	for _, r := range registerRows(t, "timer-audit.tsv") {
		timers[r["path"]+"#"+r["symbol"]] = r
	}
	for sym, cite := range map[string]string{
		"radiusSessionLifetime":  "",
		"failureWaitMinLifetime": "auth-register.tsv#" + wait["id"],
		"failureWaitMaxLifetime": "auth-register.tsv#" + wait["id"],
	} {
		r := timers["api/internal/radius/decider.go#"+sym]
		if r == nil || r["class"] != "ttl" || r["fact"] != "none" || r["cite"] == "" || (cite != "" && r["cite"] != cite) {
			t.Errorf("timer row %s = %v, want ttl, none, cite %q", sym, r, cite)
		}
	}
	if !strings.Contains(timers["api/internal/radius/decider.go#radiusSessionLifetime"]["note"], "D22") {
		t.Error("the radiusSessionLifetime row does not cite D22")
	}
	const pin = "json-image:api/internal/mesh/mesh-images.json#freeradius"
	for _, prefix := range []string{"FR-REST-CODES:", "FR-REST-XLAT:", "FR-REST-CAINFO:", "FR-SESSION-STATE:", "D-HOSTGW:"} {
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
}

// TC-1045-32: the UDP device row is canonical in its reserved range, a
// decision citing PolicyException #1199, and anchored to the shared
// secret's check; the RadSec row is canonical in the same range, and the
// binding's capability row is pinned to the image and verified by CI-R12.
func TestRegisterRows_TC1045_32(t *testing.T) {
	var udp map[string]string
	for _, r := range registerRows(t, "auth-register.tsv") {
		if r["cell"] == "network device to RADIUS server, client auth, RADIUS over UDP" {
			if udp != nil {
				t.Fatal("two rows for the UDP device cell")
			}
			udp = r
		}
	}
	if udp == nil {
		t.Fatal("auth-register.tsv has no row for the UDP device cell")
	}
	if udp["id"] < "C100" || udp["id"] > "C104" || len(udp["id"]) != 4 || udp["kind"] != "canonical" || udp["status"] != "decision" ||
		udp["cite"] != "geekdojo/geekdojo-brain#1199" || udp["anchor"] != "go:api/internal/radius/registry.go#CheckSharedSecret" {
		t.Errorf("the UDP device row = %v", udp)
	}
	for _, want := range []string{"devices/radius/<id>", "16 to 128", "deny list", "Message-Authenticator", "PolicyException geekdojo/geekdojo-brain#1199"} {
		if !strings.Contains(udp["method"], want) {
			t.Errorf("the UDP device method lacks %q", want)
		}
	}
	// Part B: the RadSec row and the binding's capability row.
	var radsec map[string]string
	for _, r := range registerRows(t, "auth-register.tsv") {
		if r["cell"] == "network device to RADIUS server, client auth, RadSec" {
			radsec = r
		}
	}
	if radsec == nil || radsec["id"] < "C100" || radsec["id"] > "C104" || len(radsec["id"]) != 4 || radsec["kind"] != "canonical" ||
		radsec["anchor"] != "go:api/internal/radius/devicecert.go#GearLeafSpec" || !strings.Contains(radsec["method"], "nas.<id>") ||
		!strings.Contains(radsec["method"], "T355") {
		t.Errorf("the RadSec device row = %v", radsec)
	}
	n := 0
	for _, r := range registerRows(t, "third-party-capabilities.tsv") {
		if strings.HasPrefix(r["capability"], "FR-RADSEC-CN:") {
			n++
			if r["id"] < "T355" || r["id"] > "T359" || r["pin"] != "json-image:api/internal/mesh/mesh-images.json#freeradius" ||
				!strings.Contains(r["verified"], "CI-R12") {
				t.Errorf("the FR-RADSEC-CN row = %v", r)
			}
		}
	}
	if n != 1 {
		t.Errorf("%d FR-RADSEC-CN rows, want 1", n)
	}
}
