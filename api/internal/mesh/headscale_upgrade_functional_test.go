package mesh_test

// Headscale 0.29.9 on real images (geekdojo/geekdojo-brain#1037): the
// upgrade from the newest stable's own state, the put-back of a pre-update
// copy, the refusal with no copy, whether 0.28.0 opens 0.29.9's data, and
// 0.29.9 on the stable's configuration; and a changed configuration applied
// by one in-place restart (geekdojo/geekdojo-brain#369).
//
// They need the docker CLI and daemon, and root: the coordinator's
// container writes its data as root, its keys 0600, and the copier and the
// data gate read them as the api does on a control plane. Without one they
// skip, or fail under RASPUTIN_MESH_FUNCTIONAL=required, which CI's root
// step sets (.github/workflows/ci.yml). Proven on amd64, CI's runner.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/functest"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identitytest"
	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/mesh"
	"github.com/geekdojo/rasputin-control-plane/api/internal/mesh/meshstable"
	"github.com/geekdojo/rasputin-control-plane/api/internal/storage"
)

// meshSwitchEnv set to functest.Required turns every skip here into a
// failure.
const meshSwitchEnv = "RASPUTIN_MESH_FUNCTIONAL"

// ref028 is the newest stable's (v2026.12.0) Headscale pin.
const ref028 = meshstable.Ref028

// pinnedHeadscale is this release's Headscale pin, from mesh-images.json.
func pinnedHeadscale(t *testing.T) string {
	t.Helper()
	ref, ok := mesh.BakedImageRef("headscale")
	if !ok || mesh.ImageVersion(ref) != "0.29.9" {
		t.Fatalf("the pin is %q, want 0.29.9", ref)
	}
	return ref
}

// ansi matches a terminal colour code, stripped from container logs.
var ansi = regexp.MustCompile(`\x1b\[[0-9;]*m`)

// logStart matches the first line of a zerolog console entry.
var logStart = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T`)

// fnBoot is the gate's boot id in these tests.
const fnBoot = "2d0c7f3e-8a1b-4c5d-9e6f-0a1b2c3d4e5f"

// meshPreflight skips, or fails under the switch, without root, the docker
// CLI or a reachable daemon.
func meshPreflight(t *testing.T) {
	t.Helper()
	if uid := os.Geteuid(); uid != 0 {
		functest.SkipOrFail(t, meshSwitchEnv, "the Headscale upgrade tests need root to read the coordinator's root-owned data, and this is uid %d", uid)
		return
	}
	if _, err := exec.LookPath("docker"); err != nil {
		functest.SkipOrFail(t, meshSwitchEnv, "the Headscale upgrade tests need the docker CLI: %v", err)
		return
	}
	if out, err := exec.Command("docker", "info", "--format", "{{.ServerVersion}}").CombinedOutput(); err != nil {
		functest.SkipOrFail(t, meshSwitchEnv, "the docker daemon is unreachable: %v: %s", err, strings.TrimSpace(string(out)))
	}
}

// fnEnv is one coordinator's host state and container.
type fnEnv struct {
	t                    *testing.T
	ctx                  context.Context
	root, state, data    string
	marker, copy, aside  string
	record, name, listen string
	url                  string
	gate                 *storage.MeshDataGate
	log                  *slog.Logger
}

func newFnEnv(t *testing.T) *fnEnv {
	t.Helper()
	meshPreflight(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	t.Cleanup(cancel)
	root := t.TempDir()
	state := filepath.Join(root, "mesh", "headscale")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	var b [5]byte
	_, _ = rand.Read(b[:])
	e := &fnEnv{t: t, ctx: ctx, root: root, state: state, data: filepath.Join(state, "data"),
		marker: filepath.Join(state, "headscale-version"), copy: filepath.Join(root, "headscale-preupdate.tar"),
		aside: filepath.Join(root, "headscale-rolled-back.tar"), record: filepath.Join(root, "run", "rasputin-mesh-version", "outcome"),
		name: "rasputin-1037-" + hex.EncodeToString(b[:]), listen: "127.0.0.1:" + strconv.Itoa(port),
		log: slog.New(slog.NewTextHandler(newTestWriter(t), &slog.HandlerOptions{Level: slog.LevelDebug}))}
	e.url = "http://" + e.listen
	for _, d := range []string{filepath.Join(state, "config"), e.data} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	g, err := storage.NewMeshDataGate(storage.MeshDataGateDeps{DataDir: e.data, MarkerPath: e.marker, CopyPath: e.copy,
		AsidePath: e.aside, RecordPath: e.record, BootID: func() string { return fnBoot },
		Recorded: func(context.Context) error { return nil }, Log: e.log})
	if err != nil {
		t.Fatal(err)
	}
	e.gate = g
	t.Cleanup(func() {
		if t.Failed() {
			out, _ := exec.Command("docker", "logs", "--tail", "80", e.name).CombinedOutput()
			t.Logf("container %s log tail:\n%s", e.name, out)
		}
		_ = exec.Command("docker", "rm", "-f", e.name).Run()
	})
	return e
}

// testWriter logs through t until t's cleanup, then drops: TC-1037-18's
// bring-up goroutine can outlive its test by one cancelled attempt.
type testWriter struct {
	t    *testing.T
	mu   *sync.Mutex
	done *bool
}

func newTestWriter(t *testing.T) testWriter {
	w := testWriter{t: t, mu: &sync.Mutex{}, done: new(bool)}
	t.Cleanup(func() { w.mu.Lock(); *w.done = true; w.mu.Unlock() })
	return w
}

func (w testWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !*w.done {
		w.t.Log(strings.TrimRight(string(p), "\n"))
	}
	return len(p), nil
}

// docker runs the docker CLI and returns its trimmed combined output.
func (e *fnEnv) docker(args ...string) (string, error) {
	out, err := exec.CommandContext(e.ctx, "docker", args...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func (e *fnEnv) mustDocker(args ...string) string {
	e.t.Helper()
	out, err := e.docker(args...)
	if err != nil {
		e.t.Fatalf("docker %v: %v: %s", args, err, out)
	}
	return out
}

// hs runs the headscale CLI in the container.
func (e *fnEnv) hs(args ...string) string {
	e.t.Helper()
	return e.mustDocker(append([]string{"exec", e.name, "headscale"}, args...)...)
}

// supervisor is this release's supervisor pinned to image, HTTP mode; opts
// adjust its configuration (a server_url, for TC-369-21).
func (e *fnEnv) supervisor(image string, opts ...func(*mesh.DockerSupervisorConfig)) *mesh.DockerSupervisor {
	e.t.Helper()
	cfg := mesh.DockerSupervisorConfig{StateDir: e.state, ContainerName: e.name,
		Image: image, ListenAddr: e.listen, HealthTimeout: 90 * time.Second, PullTimeout: 5 * time.Minute,
		DataGate: e.gate, Log: e.log}
	for _, o := range opts {
		o(&cfg)
	}
	sup, err := mesh.NewDockerSupervisor(cfg)
	if err != nil {
		e.t.Fatal(err)
	}
	return sup
}

// stableConfig writes the config v2026.12.0 renders, at this test's URL.
func (e *fnEnv) stableConfig() {
	e.t.Helper()
	if err := os.WriteFile(filepath.Join(e.state, "config", "config.yaml"), meshstable.Config(e.url, false), 0o644); err != nil {
		e.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.state, "config", "extra_records.json"), []byte("[]\n"), 0o644); err != nil {
		e.t.Fatal(err)
	}
}

// stableRun is `docker run` with v2026.12.0's createAndStart arguments in
// HTTP mode: no label, and restart unless the test says otherwise.
func (e *fnEnv) stableRun(image string, restart bool) {
	e.t.Helper()
	e.mustDocker("pull", image)
	e.mustDocker(meshstable.RunArgs(e.name, e.listen, filepath.Join(e.state, "config"), e.data, "", image, restart)...)
}

// awaitHealth waits for /health to answer 200 pass.
func (e *fnEnv) awaitHealth() {
	e.t.Helper()
	deadline := time.Now().Add(90 * time.Second)
	var last string
	for time.Now().Before(deadline) {
		resp, err := http.Get(e.url + "/health")
		if err == nil {
			var body struct{ Status string }
			_ = json.NewDecoder(resp.Body).Decode(&body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK && body.Status == "pass" {
				return
			}
			last = fmt.Sprintf("HTTP %d %q", resp.StatusCode, body.Status)
		} else {
			last = err.Error()
		}
		time.Sleep(500 * time.Millisecond)
	}
	e.t.Fatalf("/health never answered pass (last: %s)", last)
}

// joinTagged joins the coordinator as a Rasputin node does, a real Tailscale
// client holding a single-use pre-auth key of user's that carries tag, and
// returns the address it was given. The client runs until the test ends.
func (e *fnEnv) joinTagged(hostname, user, tag string) string {
	e.t.Helper()
	var key struct {
		Key string `json:"key"`
	}
	if err := json.Unmarshal([]byte(e.hs("preauthkeys", "create", "-u", e.userID(user), "-e", "1h", "--tags", tag, "-o", "json")), &key); err != nil || key.Key == "" {
		e.t.Fatalf("mint a key tagged %s: %v", tag, err)
	}
	keys := filepath.Join(e.root, "client-keys")
	if err := os.MkdirAll(keys, 0o700); err != nil {
		e.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(keys, hostname), []byte(key.Key), 0o600); err != nil {
		e.t.Fatal(err)
	}
	client := e.name + "-" + hostname
	e.t.Cleanup(func() {
		if e.t.Failed() {
			out, _ := exec.Command("docker", "logs", "--tail", "40", client).CombinedOutput()
			e.t.Logf("client %s log tail:\n%s", client, out)
		}
		_ = exec.Command("docker", "rm", "-f", client).Run()
	})
	const sock = "--socket=/tmp/tailscaled.sock"
	e.mustDocker("run", "-d", "--name", client, "--network", "host", "-v", keys+":/keys:ro",
		"--entrypoint", "tailscaled", identitytest.TailscaleImage,
		"--tun=userspace-networking", "--statedir=/var/lib/tailscale", sock, "--port=0", "--no-logs-no-support")
	// The daemon's socket is there once it answers.
	deadline := time.Now().Add(30 * time.Second)
	for {
		if _, err := e.docker("exec", client, "tailscale", sock, "status", "--json"); err == nil {
			break
		} else if time.Now().After(deadline) {
			e.t.Fatalf("client %s never answered on its socket: %v", client, err)
		}
		time.Sleep(200 * time.Millisecond)
	}
	e.mustDocker("exec", client, "tailscale", sock, "up", "--login-server="+e.url,
		"--auth-key=file:/keys/"+hostname, "--hostname="+hostname, "--timeout=2m")
	return e.mustDocker("exec", client, "tailscale", sock, "ip", "-4")
}

// nodeID is the CLI's id for the node that joined as hostname.
func (e *fnEnv) nodeID(hostname string) string {
	e.t.Helper()
	var nodes []map[string]any
	if err := json.Unmarshal([]byte(e.hs("nodes", "list", "-o", "json")), &nodes); err != nil {
		e.t.Fatalf("nodes list: %v", err)
	}
	for _, n := range nodes {
		if n["name"] == hostname {
			return fmt.Sprint(n["id"])
		}
	}
	e.t.Fatalf("no node %q in %v", hostname, nodes)
	return ""
}

// nodesByHostname lists the nodes through the api's own client.
func (e *fnEnv) nodesByHostname(c *mesh.RealClient) map[string]mesh.HSNode {
	e.t.Helper()
	nodes, err := c.ListNodes(e.ctx)
	if err != nil {
		e.t.Fatalf("list nodes: %v", err)
	}
	out := make(map[string]mesh.HSNode, len(nodes))
	for _, n := range nodes {
		out[n.Hostname] = n
	}
	return out
}

// userID is the CLI's id for name.
func (e *fnEnv) userID(name string) string {
	e.t.Helper()
	var users []map[string]any
	if err := json.Unmarshal([]byte(e.hs("users", "list", "-o", "json")), &users); err != nil {
		e.t.Fatalf("users list: %v", err)
	}
	for _, u := range users {
		if u["name"] == name {
			return fmt.Sprint(u["id"])
		}
	}
	e.t.Fatalf("no user %q", name)
	return ""
}

// apiUsers lists the user names over the REST API with key.
func (e *fnEnv) apiUsers(key string) []string {
	e.t.Helper()
	req, _ := http.NewRequestWithContext(e.ctx, http.MethodGet, e.url+"/api/v1/user", nil)
	req.Header.Set("Authorization", "Bearer "+key)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		e.t.Fatalf("GET /api/v1/user: HTTP %d", resp.StatusCode)
	}
	var out struct {
		Users []struct {
			Name string `json:"name"`
		} `json:"users"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		e.t.Fatal(err)
	}
	var names []string
	for _, u := range out.Users {
		names = append(names, u.Name)
	}
	return names
}

// apiStatus is the REST API's status for GET /api/v1/node with key.
func (e *fnEnv) apiStatus(key string) int {
	e.t.Helper()
	req, _ := http.NewRequestWithContext(e.ctx, http.MethodGet, e.url+"/api/v1/node", nil)
	req.Header.Set("Authorization", "Bearer "+key)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

func (e *fnEnv) recordField(k string) string {
	e.t.Helper()
	b, err := os.ReadFile(e.record)
	if err != nil {
		e.t.Fatal(err)
	}
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, k+"="); ok {
			return v
		}
	}
	return ""
}

func (e *fnEnv) markerIs(want string) {
	e.t.Helper()
	b, err := os.ReadFile(e.marker)
	if err != nil || strings.TrimSpace(string(b)) != want {
		e.t.Errorf("marker %q (%v), want %q", b, err, want)
	}
}

// dataHash is the sha256 of every file under the data directory.
func (e *fnEnv) dataHash() map[string]string {
	e.t.Helper()
	return hashTree(e.t, e.data)
}

func hashTree(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		s := sha256.Sum256(b)
		out[rel] = hex.EncodeToString(s[:])
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func sameHash(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

func fileSum(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

// TC-1037-16: from the stable's own state, an unlabelled 0.28.0 container
// with no marker holding a user, a pre-auth key and two registered nodes, this
// release's supervisor re-creates the container on 0.29.9 with the label and
// the same mounts, the data migrates, and it serves.
//
// The two nodes are the two kinds a cluster holds. dev1 is a person's device,
// owned by its user. node1 joined as a Rasputin node does: a real Tailscale
// client with a single-use key tagged tag:rasputin-node. 0.29 treats a tagged
// node differently in its migrations (it clears the owner and the expiry), so
// node1 must come through with its id, name, address and tag, and its own
// client must come back online by itself.
func TestMeshUpgrade_TC1037_16_FromTheStablesState(t *testing.T) {
	e := newFnEnv(t)
	e.stableConfig()
	e.stableRun(ref028, true)
	e.awaitHealth()
	e.hs("users", "create", "alice")
	e.hs("preauthkeys", "create", "-u", e.userID("alice"), "-e", "1h", "--reusable")
	const regID = "abcdefghijklmnopqrstuvwx" // 24 characters, a registration id
	e.hs("debug", "create-node", "--user", "alice", "--name", "dev1", "--key", regID)
	e.hs("nodes", "register", "--user", "alice", "--key", regID)
	const nodeTag, nodeName = "tag:rasputin-node", "node1"
	nodeIP := e.joinTagged(nodeName, "alice", nodeTag)
	nodeID := e.nodeID(nodeName)
	if _, err := os.Stat(e.marker); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("the stable's state has a marker")
	}

	sup := e.supervisor(pinnedHeadscale(t))
	if err := sup.Start(e.ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	got := e.mustDocker("inspect", "--type", "container", "--format",
		`{{.Config.Image}}|{{index .Config.Labels "rasputin.spec"}}|{{range .Mounts}}{{.Source}}:{{.Destination}} {{end}}`, e.name)
	parts := strings.SplitN(got, "|", 3)
	if len(parts) != 3 || parts[0] != pinnedHeadscale(t) || len(parts[1]) != 64 {
		t.Fatalf("container image|label|mounts = %q, want the 0.29.9 ref and a spec label", got)
	}
	for _, m := range []string{filepath.Join(e.state, "config") + ":/etc/headscale", e.data + ":/var/lib/headscale"} {
		if !strings.Contains(parts[2], m) {
			t.Errorf("mounts %q lack %q", parts[2], m)
		}
	}
	key, err := sup.MintSessionAPIKey(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	c, err := mesh.NewRealClient(mesh.RealClientConfig{BaseURL: sup.ServerURL(), APIKey: key})
	if err != nil {
		t.Fatal(err)
	}
	if !contains(e.apiUsers(key), "alice") {
		t.Error("the user did not survive the migration")
	}
	keys, err := c.ListPreAuthKeys(e.ctx, "alice")
	if err != nil || len(keys) != 2 {
		t.Errorf("pre-auth keys %v, %v; want two", keys, err)
	}
	nodes := e.nodesByHostname(c)
	if len(nodes) != 2 {
		t.Fatalf("nodes %+v; want dev1 and %s", nodes, nodeName)
	}
	dev := nodes["dev1"]
	if dev.User != "alice" || len(dev.Tags) != 0 {
		t.Errorf("dev1 is owned by %q with tags %v, want alice and none", dev.User, dev.Tags)
	}
	checkNode := func(when string, n mesh.HSNode) {
		t.Helper()
		if n.ID != nodeID || n.GivenName != nodeName || n.IPv4 != nodeIP || !slices.Equal(n.Tags, []string{nodeTag}) || !n.Expiry.IsZero() {
			t.Errorf("%s, %s is %+v; want id %s, address %s, tag %s and no expiry", when, nodeName, n, nodeID, nodeIP, nodeTag)
		}
	}
	checkNode("after the migration", nodes[nodeName])
	if err := c.RenameNode(e.ctx, dev.ID, "dev1-renamed"); err != nil {
		t.Fatalf("rename: %v", err)
	}
	// The node's own client, untouched since it joined 0.28.0, reconnects.
	deadline := time.Now().Add(3 * time.Minute)
	for nodes = e.nodesByHostname(c); !nodes[nodeName].Online; nodes = e.nodesByHostname(c) {
		if time.Now().After(deadline) {
			t.Fatalf("%s never came back online on 0.29.9: %+v", nodeName, nodes[nodeName])
		}
		time.Sleep(500 * time.Millisecond)
	}
	checkNode("back online", nodes[nodeName])
	if len(nodes) != 2 || nodes["dev1"].GivenName != "dev1-renamed" {
		t.Errorf("after the rename: %+v", nodes)
	}
	// A second mint expires the first key by its prefix.
	if _, err := sup.MintSessionAPIKey(e.ctx); err != nil {
		t.Fatal(err)
	}
	if s := e.apiStatus(key); s != http.StatusUnauthorized {
		t.Errorf("the expired session key answers HTTP %d, want 401", s)
	}
	e.markerIs("0.29.9")
	if e.recordField("outcome") != "current" || !strings.Contains(e.recordField("reason"), "adopted") {
		t.Errorf("record outcome %q reason %q", e.recordField("outcome"), e.recordField("reason"))
	}
}

// noLock is an UpdateLock with no contention.
type noLock struct{}

func (noLock) AcquireForUpdate(context.Context, string) error { return nil }
func (noLock) Release(string)                                 {}

// TC-1037-17: a copy the mesh copier took while 0.28.0 ran is put back when
// a supervisor pinned to 0.28.0 starts on 0.29.9 data: 0.28.0 starts healthy,
// the first user is there and the second is not, the aside is 0600, the copy
// is byte-identical, and the record says restored.
func TestMeshUpgrade_TC1037_17_PutBack(t *testing.T) {
	e := newFnEnv(t)
	old := e.supervisor(ref028)
	if err := old.Start(e.ctx); err != nil {
		t.Fatalf("0.28.0 Start: %v", err)
	}
	e.hs("users", "create", "alice")
	copier, err := storage.NewMeshPreUpdateCopier(storage.MeshPreUpdateDeps{Source: old, Lock: noLock{}, DataDir: e.data,
		CopyPath: e.copy, AsidePath: e.aside, MarkerPath: e.marker, Free: storage.FreeBytes, Log: e.log})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := copier.CopyBeforeUpdate(&jobs.StepCtx{Ctx: e.ctx, JobID: "upd-1037", Log: func(l, m string) { t.Log(l + ": " + m) }}); err != nil {
		t.Fatalf("copy: %v", err)
	}
	if err := e.supervisor(pinnedHeadscale(t)).Start(e.ctx); err != nil {
		t.Fatalf("0.29.9 Start: %v", err)
	}
	e.markerIs("0.29.9")
	e.hs("users", "create", "bob")
	copyBefore := fileSum(t, e.copy)

	back := e.supervisor(ref028)
	if err := back.Start(e.ctx); err != nil {
		t.Fatalf("0.28.0 Start after the fallback: %v", err)
	}
	if ok, err := back.Healthy(e.ctx); !ok || err != nil {
		t.Fatalf("0.28.0 not healthy on /health: %v %v", ok, err)
	}
	if img := e.mustDocker("inspect", "--type", "container", "--format", "{{.Config.Image}}", e.name); img != ref028 {
		t.Errorf("running image %q, want 0.28.0", img)
	}
	key, err := back.MintSessionAPIKey(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	users := e.apiUsers(key)
	if !contains(users, "alice") || contains(users, "bob") {
		t.Errorf("users %v, want alice and not bob", users)
	}
	info, err := os.Stat(e.aside)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("aside %v, %v; want 0600", info, err)
	}
	if fileSum(t, e.copy) != copyBefore {
		t.Error("the copy changed")
	}
	e.markerIs("0.28.0")
	if o := e.recordField("outcome"); o != "restored" {
		t.Errorf("record outcome %q, want restored", o)
	}
}

// TC-1037-18: on 0.29.9 data with no copy, a supervisor pinned to 0.28.0
// refuses: no container starts, the data is byte-identical, the record says
// refused, and the start fact holds the refusal sentence.
func TestMeshUpgrade_TC1037_18_RefusedWithNoCopy(t *testing.T) {
	e := newFnEnv(t)
	if err := e.supervisor(pinnedHeadscale(t)).Start(e.ctx); err != nil {
		t.Fatalf("0.29.9 Start: %v", err)
	}
	e.hs("users", "create", "alice")
	e.mustDocker("stop", e.name)
	before := e.dataHash()

	svc := mesh.NewService(mesh.Config{}, nil, mesh.NewNotReadyClient("headscale"), e.supervisor(ref028))
	ctx, cancel := context.WithCancel(e.ctx)
	defer cancel()
	_, _, changed := svc.StartState()
	if err := svc.Start(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case <-changed:
	case <-e.ctx.Done():
		t.Fatal("the bring-up never reported an outcome")
	}
	cancel()
	started, refusal, _ := svc.StartState()
	if started || !strings.HasPrefix(refusal, "The private network's data was last used by a newer coordinator version (0.29.9) than this release's (0.28.0)") {
		t.Errorf("StartState = %v %q", started, refusal)
	}
	if running := e.mustDocker("inspect", "--type", "container", "--format", "{{.State.Running}}|{{.Config.Image}}", e.name); running != "false|"+pinnedHeadscale(t) {
		t.Errorf("container running|image = %q, want the stopped 0.29.9 container", running)
	}
	if !sameHash(before, e.dataHash()) {
		t.Error("the data changed")
	}
	if o, r := e.recordField("outcome"), e.recordField("reason"); o != "refused" || r != refusal {
		t.Errorf("record %q %q", o, r)
	}
	if _, err := os.Stat(e.aside); !errors.Is(err, fs.ErrNotExist) {
		t.Error("a refusal wrote an aside")
	}
}

// TC-1037-19: 0.28.0 run directly, with no gate, on data 0.29.9 migrated
// from 0.28.0 refuses to start: 0.28.0 validates its database schema on
// open (hscontrol/db/db.go:782 at v0.28.0) and 0.29.9's adds the
// database_versions table. The capability row records this answer.
func TestMeshUpgrade_TC1037_19_028OnPinnedData(t *testing.T) {
	e := newFnEnv(t)
	if err := e.supervisor(ref028).Start(e.ctx); err != nil {
		t.Fatalf("0.28.0 Start: %v", err)
	}
	e.hs("users", "create", "alice")
	if err := e.supervisor(pinnedHeadscale(t)).Start(e.ctx); err != nil {
		t.Fatalf("0.29.9 Start: %v", err)
	}
	e.mustDocker("rm", "-f", e.name)
	e.stableConfig()
	e.stableRun(ref028, false)
	deadline := time.Now().Add(90 * time.Second)
	state := ""
	for time.Now().Before(deadline) {
		state = e.mustDocker("inspect", "--type", "container", "--format", "{{.State.Running}}|{{.State.ExitCode}}", e.name)
		if strings.HasPrefix(state, "false|") {
			break
		}
		time.Sleep(time.Second)
	}
	logs, _ := e.docker("logs", e.name)
	t.Logf("0.28.0 on 0.29.9 data: state %s, log:\n%s", state, logs)
	if state == "false|0" || !strings.HasPrefix(state, "false|") {
		t.Fatalf("0.28.0 on 0.29.9 data: running|exit = %q, want an exit with an error", state)
	}
	if !strings.Contains(logs, "validating schema") {
		t.Errorf("0.28.0's refusal does not name the schema check")
	}
}

// TC-1037-20: 0.29.9 started on the configuration v2026.12.0 renders answers
// /health with pass, logs only the deprecation warning, and serves the API.
func TestMeshUpgrade_TC1037_20_StableConfigOnPin(t *testing.T) {
	e := newFnEnv(t)
	e.stableConfig()
	e.stableRun(pinnedHeadscale(t), true)
	e.awaitHealth()
	sup := e.supervisor(pinnedHeadscale(t))
	key, err := sup.MintSessionAPIKey(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if s := e.apiStatus(key); s != http.StatusOK {
		t.Errorf("GET /api/v1/node: HTTP %d", s)
	}
	logs, _ := e.docker("logs", e.name)
	logs = ansi.ReplaceAllString(logs, "")
	// One entry per timestamped line: the deprecation warning is logged as
	// "WRN" and a newline, then its text (hscontrol/types/config.go at
	// v0.29.9, deprecator.Log).
	var entries []string
	for _, l := range strings.Split(logs, "\n") {
		if logStart.MatchString(l) || len(entries) == 0 {
			entries = append(entries, l)
		} else {
			entries[len(entries)-1] += "\n" + l
		}
	}
	deprecation := false
	for _, en := range entries {
		head, _, _ := strings.Cut(en, "\n")
		switch {
		case strings.Contains(head, " ERR ") || strings.Contains(head, " FTL "):
			t.Errorf("an error entry: %s", en)
		case strings.Contains(head, " WRN "):
			if strings.Contains(en, `"ephemeral_node_inactivity_timeout" configuration key is deprecated`) {
				deprecation = true
			} else {
				t.Errorf("a warning other than the deprecation: %s", en)
			}
		}
	}
	if !deprecation {
		t.Errorf("no deprecation warning for ephemeral_node_inactivity_timeout:\n%s", logs)
	}
}

// serverURL sets a supervisor's server_url.
func serverURL(u string) func(*mesh.DockerSupervisorConfig) {
	return func(c *mesh.DockerSupervisorConfig) { c.ServerURL = u }
}

// idStarted is the container's ID and the time its process last started.
func (e *fnEnv) idStarted() (id, started string) {
	e.t.Helper()
	id, started, _ = strings.Cut(e.mustDocker("inspect", "--type", "container", "--format", "{{.Id}}|{{.State.StartedAt}}", e.name), "|")
	return id, started
}

// windows is the body Headscale serves at /windows, which renders its
// server_url (hscontrol/platform_config.go:22 at v0.29.9).
func (e *fnEnv) windows() string {
	e.t.Helper()
	resp, err := http.Get(e.url + "/windows")
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusOK {
		e.t.Fatalf("GET /windows: HTTP %d, %v", resp.StatusCode, err)
	}
	return string(b)
}

// TC-369-21: a changed configuration reaches the real Headscale 0.29.9 by
// one restart of the same container, with its data intact; an unchanged one
// restarts nothing.
func TestMeshUpgrade_ConfigChangeRestartsInPlace(t *testing.T) {
	e := newFnEnv(t)
	urlA := e.url
	urlB := "http://localhost:" + strings.TrimPrefix(e.listen, "127.0.0.1:")
	if err := e.supervisor(pinnedHeadscale(t), serverURL(urlA)).Start(e.ctx); err != nil {
		t.Fatalf("Start with %s: %v", urlA, err)
	}
	e.hs("users", "create", "alice")
	if w := e.windows(); !strings.Contains(w, urlA) {
		t.Fatalf("/windows does not name %s before the change", urlA)
	}
	idA, startedA := e.idStarted()

	b := e.supervisor(pinnedHeadscale(t), serverURL(urlB))
	if err := b.Start(e.ctx); err != nil {
		t.Fatalf("Start with %s: %v", urlB, err)
	}
	idB, startedB := e.idStarted()
	if idB != idA {
		t.Errorf("the container was re-created: %s, then %s", idA, idB)
	}
	if startedB == startedA {
		t.Errorf("the container was not restarted: started at %s both times", startedA)
	}
	if w := e.windows(); !strings.Contains(w, urlB) || strings.Contains(w, urlA) {
		t.Errorf("/windows after the change names %s: %v, %s: %v; want only the new one",
			urlB, strings.Contains(w, urlB), urlA, strings.Contains(w, urlA))
	}
	e.userID("alice")

	if err := b.Start(e.ctx); err != nil {
		t.Fatalf("the second Start with %s: %v", urlB, err)
	}
	if id, started := e.idStarted(); id != idA || started != startedB {
		t.Errorf("an unchanged configuration restarted or re-created the container: %s %s, then %s %s", idB, startedB, id, started)
	}
}
