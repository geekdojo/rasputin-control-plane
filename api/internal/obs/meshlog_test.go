package obs

import (
	"regexp"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/mesh"
)

// meshNeedles are the identifiers the fixture lines carry, none of which may
// survive into a shipped line.
type meshNeedles struct {
	email, display, host string
}

func (n meshNeedles) all() []string { return []string{n.email, n.display, n.host} }

var testMeshNeedles = meshNeedles{email: "jane.roe@example.test", display: "Jane Q Roe", host: "janes-iphone"}

const (
	meshTimeUTC    = "2026-12-27T01:59:56Z"
	meshTimeOffset = "2026-12-27T01:59:56+01:00"
)

// meshLine is one line in Headscale's console shape, and what ships of it.
type meshLine struct {
	name, line, want string
}

// meshFieldLines are lines with fields, as Headscale 0.29.9's own log
// statements write them (TC-1052-29).
func meshFieldLines(n meshNeedles) []meshLine {
	joined := `node connected node.id=7 node.name=` + n.host + ` user.name=` + n.email + ` user.display="` + n.display + `"`
	return []meshLine{
		{"a: a join", meshTimeUTC + ` INF ` + joined,
			meshTimeUTC + ` INF node connected [fields withheld]`},
		{"a: a join, time with an offset", meshTimeOffset + ` INF ` + joined,
			meshTimeOffset + ` INF node connected [fields withheld]`},
		{"b: with a caller", meshTimeUTC + ` INF hscontrol/poll.go:293 > node has connected node.id=7 node.name=` + n.host + ` user.name=` + n.email,
			meshTimeUTC + ` INF hscontrol/poll.go:293 > node has connected [fields withheld]`},
		{"c: a new user", meshTimeUTC + ` INF user created user.name=` + n.email,
			meshTimeUTC + ` INF user created [fields withheld]`},
		{"d: a nested object", meshTimeUTC + ` INF node re-authenticating existing={"node.name":"` + n.host + `","user.name":"` + n.email + `"} incoming.hostname=` + n.host,
			meshTimeUTC + ` INF node re-authenticating [fields withheld]`},
		{"e: no message", meshTimeUTC + ` ERR error="constraint failed" rowsAffected=0 sql="SELECT * FROM users WHERE email = '` + n.email + `'"`,
			meshTimeUTC + ` ERR [fields withheld]`},
		{"f: a quoted value with spaces", meshTimeUTC + ` WRN user is not in an allowed group oidc_user="` + n.display + `"`,
			meshTimeUTC + ` WRN user is not in an allowed group [fields withheld]`},
		{"g: a request", meshTimeUTC + ` INF http request elapsed=1.2 method=GET path=/register/` + n.host + ` remote=192.0.2.7:5555`,
			meshTimeUTC + ` INF http request [fields withheld]`},
	}
}

// meshEdgeLines are shaped lines with no field, and one whose message holds
// a=b (TC-1052-30).
func meshEdgeLines(n meshNeedles) []meshLine {
	listening := meshTimeUTC + ` INF listening and serving HTTP on: 0.0.0.0:8080`
	return []meshLine{
		{"a: no field", listening, listening},
		{"b: a level alone", meshTimeUTC + ` INF`, meshTimeUTC + ` INF`},
		{"c: a message holding a=b", meshTimeUTC + ` ERR user msg: a=b rest user.name=` + n.email,
			meshTimeUTC + ` ERR user msg: [fields withheld]`},
	}
}

// meshUnshapedLines are lines that are not in the console shape (TC-1052-31).
func meshUnshapedLines(n meshNeedles) []string {
	return []string{
		`panic: runtime error: invalid memory address or nil pointer dereference user.name=` + n.email,
		`goroutine 1 [running]:`,
		"\t/go/src/hscontrol/poll.go:293 +0x1d4",
		"\x1b[90m" + meshTimeUTC + "\x1b[0m \x1b[32mINF\x1b[0m node connected \x1b[36muser.name=\x1b[0m" + n.email,
		``,
		`WARNING: the "ephemeral_node_inactivity_timeout" key is deprecated`,
		meshTimeUTC + ` ??? user.name=` + n.email,
		`2026/12/27 01:59:56 user.name=` + n.email,
		`{"level":"info","user.name":"` + n.email + `"}`,
	}
}

// withholdFields does to line what Alloy v1.4.2's stage.replace does with
// meshLineFields: each capture group of each match becomes the replacement.
func withholdFields(line string) string {
	var out strings.Builder
	end := 0
	for _, m := range regexp.MustCompile(meshLineFields).FindAllStringSubmatchIndex(line, -1) {
		for i := 2; i < len(m); i += 2 {
			out.WriteString(line[end:m[i]] + meshFieldsWithheld)
			end = m[i+1]
		}
	}
	return out.String() + line[end:]
}

// TC-1052-29, TC-1052-30, and the shaped half of TC-1052-31.
func TestMeshLines_ShipWithoutTheirFields(t *testing.T) {
	shape := regexp.MustCompile(meshLineShape)
	n := testMeshNeedles
	for _, l := range append(meshFieldLines(n), meshEdgeLines(n)...) {
		t.Run(l.name, func(t *testing.T) {
			if !shape.MatchString(l.line) {
				t.Fatalf("%q fails the shape check, so it would be dropped", l.line)
			}
			got := withholdFields(l.line)
			if got != l.want {
				t.Errorf("shipped %q, want %q", got, l.want)
			}
			for _, needle := range n.all() {
				if strings.Contains(got, needle) {
					t.Errorf("shipped %q, which holds %q", got, needle)
				}
			}
		})
	}
}

// TC-1052-31.
func TestMeshLines_UnshapedAreDropped(t *testing.T) {
	shape := regexp.MustCompile(meshLineShape)
	for _, line := range meshUnshapedLines(testMeshNeedles) {
		if shape.MatchString(line) {
			t.Errorf("%q passes the shape check, so it would ship", line)
		}
	}
}

func meshlogConfig(t *testing.T, loki bool) string {
	t.Helper()
	sup, err := NewDockerComposeSupervisor(DockerComposeSupervisorConfig{
		Log:           discardLog,
		StateDir:      t.TempDir(),
		EnableLoki:    &loki,
		IDSLogDir:     "/var/lib/rasputin/ids",
		StoreAuditLog: "/var/lib/rasputin/openbao-audit/audit.log",
	})
	if err != nil {
		t.Fatalf("constructor: %v", err)
	}
	return renderAlloy(t, sup)
}

// TC-1052-27.
func TestAlloyConfig_MeshLinesPassThroughTheProcessStage(t *testing.T) {
	cfg := meshlogConfig(t, true)

	src, _ := riverBlock(cfg, `loki.source.docker "containers"`)
	if v, _ := riverAttr(src, "forward_to"); v != "[loki.process.containers.receiver]" {
		t.Errorf("docker source forward_to = %q, want [loki.process.containers.receiver]", v)
	}
	if n := strings.Count(cfg, `loki.process "containers" {`); n != 1 {
		t.Fatalf(`%d loki.process "containers" blocks, want 1`, n)
	}
	for _, name := range []string{"containers", "ids_alerts", "store_audit"} {
		proc, _ := riverBlock(cfg, `loki.process "`+name+`"`)
		if v, _ := riverAttr(proc, "forward_to"); v != "[loki.write.local.receiver]" {
			t.Errorf("loki.process %s forward_to = %q, want [loki.write.local.receiver]", name, v)
		}
	}

	// The two stages, in order: the drop, then the replace.
	proc, _ := riverBlock(cfg, `loki.process "containers"`)
	if n := strings.Count(proc, "stage.match {"); n != 2 {
		t.Fatalf("%d stage.match blocks, want 2:\n%s", n, proc)
	}
	drop, _ := riverBlock(proc, "stage.match")
	_, afterDrop, _ := strings.Cut(proc, drop)
	keep, _ := riverBlock(afterDrop, "stage.match")
	replace, _ := riverBlock(keep, "stage.replace")

	container := `{container=\"` + meshContainerName + `\"}`
	for _, c := range []struct{ where, body, key, want string }{
		{"first match", drop, "selector", `"` + container + ` !~ \"` + meshLineShape + `\""`},
		{"first match", drop, "action", `"drop"`},
		{"first match", drop, "drop_counter_reason", `"mesh_line_unshaped"`},
		{"second match", keep, "selector", `"` + container + `"`},
		{"replace", replace, "expression", `"` + meshLineFields + `"`},
		{"replace", replace, "replace", `" [fields withheld]"`},
	} {
		if v, _ := riverAttr(c.body, c.key); v != c.want {
			t.Errorf("%s: %s = %s, want %s", c.where, c.key, v, c.want)
		}
	}
	if strings.Contains(drop, "stage.") {
		t.Errorf("the drop match holds a nested stage:\n%s", drop)
	}
	if n := strings.Count(keep, "stage."); n != 1 {
		t.Errorf("the second match holds %d stages, want the one stage.replace:\n%s", n, keep)
	}
}

// TC-1052-28.
func TestAlloyConfig_NoMeshStageWithoutLoki(t *testing.T) {
	cfg := meshlogConfig(t, false)
	for _, s := range []string{`loki.process "containers"`, "loki.process.containers"} {
		if strings.Contains(cfg, s) {
			t.Errorf("Loki is off, but the config holds %s", s)
		}
	}
}

// TC-1052-32.
func TestMeshLogConstants(t *testing.T) {
	for _, c := range []string{meshContainerName, meshLineShape, meshLineFields, meshFieldsWithheld} {
		if strings.ContainsAny(c, "\\\"") || strings.Contains(c, "{{") {
			t.Errorf("%s holds a backslash, a double quote or {{, which its place in the config does not escape", c)
		}
	}
	if meshContainerName != mesh.DefaultContainerName {
		t.Errorf("meshContainerName = %q, but mesh runs %q", meshContainerName, mesh.DefaultContainerName)
	}
}
