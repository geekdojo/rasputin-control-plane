package docker

import (
	"context"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"unicode"

	"github.com/geekdojo/rasputin-control-plane/agent/internal/atrest"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/proto/tlstest"
	"github.com/geekdojo/rasputin-control-plane/tileschema"
)

// The unit half of geekdojo/geekdojo-brain#1026 on the agent: the platform
// verb's check and env merge, the CA label override, and the platform record
// StartApp reads. Compose is a fake here; platformenv_functional_test.go runs
// the real one.

// platformTestEnv is a valid platform set for envAppID with pem as its CA.
func platformTestEnv(pem []byte) proto.AppPlatformEnv {
	return proto.AppPlatformEnv{
		tileschema.PlatformIssuerKey:       "https://signin.c1.internal/realms/rasputin",
		tileschema.PlatformDiscoveryURLKey: "https://signin.c1.internal/realms/rasputin/.well-known/openid-configuration",
		tileschema.PlatformClientIDKey:     "app-" + envAppID,
		tileschema.PlatformAppURLKey:       "https://vault.c1.internal",
		tileschema.PlatformSSOEnabledKey:   "true",
		tileschema.PlatformLocalLoginKey:   "false",
		tileschema.PlatformCAPEMKey:        string(pem),
	}
}

func merged(a proto.AppSecretEnv, b proto.AppPlatformEnv) proto.AppSecretEnv {
	out := proto.AppSecretEnv{}
	maps.Copy(out, a)
	maps.Copy(out, b)
	return out
}

func registeredRecording(t *testing.T) (*recordingBackend, func(subj string, cmd proto.AppDeployCmd) proto.AppDeployAck) {
	t.Helper()
	nc := startNATS(t)
	b := newRecordingBackend(t, false)
	subs, err := RegisterHandlers(nc, "node-1", b, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, s := range subs {
			_ = s.Unsubscribe()
		}
	})
	return b, func(subj string, cmd proto.AppDeployCmd) proto.AppDeployAck {
		var ack proto.AppDeployAck
		request(t, nc, subj, cmd, &ack)
		return ack
	}
}

// TC-1026-08: a bad issuer on the platform verb is refused with the
// validator's sentence, and Deploy is never called.
func TestPlatformVerb_RefusesBadIssuer(t *testing.T) {
	b, send := registeredRecording(t)
	env := platformTestEnv(tlstest.NewCA(t, "cp").PEM)
	env[tileschema.PlatformIssuerKey] = "http://signin.c1.internal/realms/rasputin"
	ack := send(proto.AppDeployPlatformSubject("node-1"), proto.AppDeployCmd{AppID: envAppID, PlatformEnv: env})
	if ack.OK || ack.Status != proto.AppStatusFailed {
		t.Fatalf("ack %+v; want a failed refusal", ack)
	}
	d := ack.Detail
	if !strings.Contains(d, tileschema.PlatformIssuerKey) || d == "" || !unicode.IsUpper([]rune(d)[0]) || !strings.HasSuffix(d, ".") {
		t.Errorf("detail %q is not a sentence naming %s", d, tileschema.PlatformIssuerKey)
	}
	if want := env.Validate().Error(); d != want {
		t.Errorf("detail %q, want the validator's sentence %q", d, want)
	}
	if n, _ := b.state(); n != 0 {
		t.Fatalf("Deploy ran %d time(s) for a refused command", n)
	}
}

// TC-1026-09: the platform verb with no values, absent or empty, is refused.
func TestPlatformVerb_RefusesNoValues(t *testing.T) {
	b, send := registeredRecording(t)
	for name, env := range map[string]proto.AppPlatformEnv{"absent": nil, "empty": {}} {
		ack := send(proto.AppDeployPlatformSubject("node-1"), proto.AppDeployCmd{AppID: envAppID, PlatformEnv: env})
		if ack.OK || ack.Status != proto.AppStatusFailed {
			t.Errorf("%s: ack %+v; want a refusal", name, ack)
		}
	}
	if n, _ := b.state(); n != 0 {
		t.Fatalf("Deploy ran %d time(s)", n)
	}
}

// TC-1026-10: Deploy receives the union of the secret and platform values,
// and a bad secret key is still refused first.
func TestPlatformVerb_MergesValues(t *testing.T) {
	b, send := registeredRecording(t)
	penv := platformTestEnv(tlstest.NewCA(t, "cp").PEM)
	secrets := proto.AppSecretEnv{"RASPUTIN_SECRET_A": "va"}
	ack := send(proto.AppDeployPlatformSubject("node-1"), proto.AppDeployCmd{AppID: envAppID, SecretEnv: secrets, PlatformEnv: penv})
	n, got := b.state()
	if !ack.OK || n != 1 {
		t.Fatalf("ack %+v after %d deploy(s)", ack, n)
	}
	if want := merged(secrets, penv); !maps.Equal(got, want) {
		t.Errorf("Deploy env has keys %v, want %v", slices.Sorted(maps.Keys(got)), slices.Sorted(maps.Keys(want)))
	}
	ack = send(proto.AppDeployPlatformSubject("node-1"), proto.AppDeployCmd{AppID: envAppID, SecretEnv: proto.AppSecretEnv{"PATH": "x"}, PlatformEnv: penv})
	if ack.OK {
		t.Fatalf("a bad secret key on the platform verb was accepted: %+v", ack)
	}
	if n, _ := b.state(); n != 1 {
		t.Fatalf("Deploy ran for a bad secret key (%d calls)", n)
	}
}

// platformCompose mounts the CA config into web; db mounts nothing.
const platformCompose = "services:\n  web:\n    image: busybox:1.36.1\n    configs:\n      - source: rasputin_ca\n        target: /etc/rasputin/ca.pem\n  db:\n    image: busybox:1.36.1\nconfigs:\n  rasputin_ca:\n    environment: RASPUTIN_PLATFORM_CA_PEM\n"

// platformModel is what `config --no-interpolate --format json` prints for it.
const platformModel = `{"name":"x","services":{"web":{"image":"busybox:1.36.1","configs":[{"source":"rasputin_ca","target":"/etc/rasputin/ca.pem"}]},"db":{"image":"busybox:1.36.1"}},"configs":{"rasputin_ca":{"environment":"RASPUTIN_PLATFORM_CA_PEM","name":"x_rasputin_ca"}}}`

// noCAModel is a model with no CA config.
const noCAModel = `{"name":"x","services":{"web":{"image":"busybox:1.36.1"}}}`

// platformCall is one docker CLI call: its full argv and its added env.
type platformCall struct {
	args []string
	env  []string
}

func (c platformCall) sub() []string {
	for i, a := range c.args {
		if a == "-p" && i+2 <= len(c.args) {
			return c.args[i+2:]
		}
	}
	return c.args
}

func (c platformCall) is(sub ...string) bool {
	s := c.sub()
	return len(s) >= len(sub) && slices.Equal(s[:len(sub)], sub)
}

func (c platformCall) files() []string {
	var out []string
	for i, a := range c.args {
		if a == "-f" && i+1 < len(c.args) {
			out = append(out, c.args[i+1])
		}
	}
	return out
}

// platformFake is a docker CLI that answers Deploy's and StartApp's calls.
type platformFake struct {
	mu    sync.Mutex
	model string
	calls []platformCall
}

func newPlatformBackend(t *testing.T) (*ComposeBackend, *platformFake) {
	t.Helper()
	f := &platformFake{model: platformModel}
	handle := func(env, args []string) ([]byte, error) {
		f.mu.Lock()
		f.calls = append(f.calls, platformCall{args: slices.Clone(args), env: env})
		model := f.model
		f.mu.Unlock()
		c := platformCall{args: args}
		switch {
		case c.is("config", "--no-interpolate"):
			return []byte(model), nil
		case c.is("config", "--hash"):
			return []byte("web " + envHashA + "\n"), nil
		case c.is("ps", "--format"):
			return []byte(`{"Name":"x-web-1","Service":"web","State":"running","ExitCode":0,"Labels":"com.docker.compose.config-hash=` + envHashA + `"}` + "\n"), nil
		}
		return nil, nil
	}
	c := &ComposeBackend{dir: t.TempDir()}
	c.exec = func(_ context.Context, args ...string) ([]byte, error) { return handle(nil, args) }
	c.execEnv = func(_ context.Context, env []string, args ...string) ([]byte, error) { return handle(env, args) }
	return c, f
}

func (f *platformFake) take() []platformCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := f.calls
	f.calls = nil
	return out
}

func readOverride(t *testing.T, c *ComposeBackend) platformOverrideDoc {
	t.Helper()
	b, err := os.ReadFile(c.platformOverridePath(envAppID))
	if err != nil {
		t.Fatalf("platform override: %v", err)
	}
	var doc platformOverrideDoc
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

// TC-1026-11: the label lands only on the service mounting the CA config,
// both `config --hash` and `up` read the override, and a new CA changes it.
func TestPlatformOverride_LabelsOnlyCAMounts(t *testing.T) {
	ctx := context.Background()
	c, f := newPlatformBackend(t)
	pem1 := tlstest.NewCA(t, "cp1").PEM
	if st, d, err := c.Deploy(ctx, envAppID, "vault", platformCompose, merged(nil, platformTestEnv(pem1)), ""); err != nil || st != proto.AppStatusRunning {
		t.Fatalf("Deploy = %s %q %v", st, d, err)
	}
	doc := readOverride(t, c)
	if len(doc.Services) != 1 || doc.Services["web"].Labels[platformCALabel] != proto.TrustFingerprint(pem1) {
		t.Fatalf("override %+v; want web alone labelled with the CA's fingerprint", doc)
	}
	var sawHash, sawUp bool
	for _, call := range f.take() {
		if call.is("config", "--hash") || call.is("up") {
			if !slices.Contains(call.files(), c.platformOverridePath(envAppID)) {
				t.Errorf("%v does not read the platform override", call.sub())
			}
			sawHash = sawHash || call.is("config", "--hash")
			sawUp = sawUp || call.is("up")
		}
	}
	if !sawHash || !sawUp {
		t.Fatalf("hash %v, up %v; want both calls", sawHash, sawUp)
	}
	pem2 := tlstest.NewCA(t, "cp2").PEM
	if _, _, err := c.Deploy(ctx, envAppID, "vault", platformCompose, merged(nil, platformTestEnv(pem2)), ""); err != nil {
		t.Fatal(err)
	}
	if got := readOverride(t, c).Services["web"].Labels[platformCALabel]; got != proto.TrustFingerprint(pem2) || got == proto.TrustFingerprint(pem1) {
		t.Fatalf("label after a new CA is %q; want the new fingerprint", got)
	}
}

// TC-1026-12: the override is removed by a deploy with no CA, and by one whose
// compose mounts no CA config; a relay override beside it is untouched.
func TestPlatformOverride_Removed(t *testing.T) {
	ctx := context.Background()
	pem := tlstest.NewCA(t, "cp").PEM
	for name, tc := range map[string]struct {
		model string
		env   proto.AppSecretEnv
	}{
		"no CA in env":         {platformModel, proto.AppSecretEnv{"RASPUTIN_SECRET_A": "v"}},
		"compose mounts no CA": {noCAModel, merged(nil, platformTestEnv(pem))},
	} {
		t.Run(name, func(t *testing.T) {
			c, f := newPlatformBackend(t)
			if err := atrest.EnsureSecretDir(c.appDir(envAppID)); err != nil {
				t.Fatal(err)
			}
			if err := atrest.WriteSecretFile(c.platformOverridePath(envAppID), []byte(`{"services":{}}`)); err != nil {
				t.Fatal(err)
			}
			relay := []byte(`{"services":{"web":{"volumes":[]}}}`)
			if err := atrest.WriteSecretFile(c.relayOverridePath(envAppID), relay); err != nil {
				t.Fatal(err)
			}
			f.model = tc.model
			// Deploy rewrites the relay override itself, so the platform half
			// of its write sequence runs alone here, to show it leaves the
			// relay override's bytes as they are.
			if err := platformWritesOnly(ctx, c, tc.env); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(c.platformOverridePath(envAppID)); !os.IsNotExist(err) {
				t.Errorf("platform override left behind: %v", err)
			}
			if b, err := os.ReadFile(c.relayOverridePath(envAppID)); err != nil || string(b) != string(relay) {
				t.Errorf("relay override changed: %q, %v", b, err)
			}
		})
	}
}

// platformWritesOnly runs the platform half of Deploy's write sequence over
// the fake's model.
func platformWritesOnly(ctx context.Context, c *ComposeBackend, env proto.AppSecretEnv) error {
	model, err := c.composeModel(ctx, envAppID, platformCompose)
	if err != nil {
		return err
	}
	return c.writePlatformFiles(envAppID, model, env)
}

// TC-1026-12, through Deploy itself: a deploy without platform values removes
// a leftover override.
func TestPlatformOverride_RemovedByPlainDeploy(t *testing.T) {
	ctx := context.Background()
	c, _ := newPlatformBackend(t)
	if _, _, err := c.Deploy(ctx, envAppID, "vault", platformCompose, merged(nil, platformTestEnv(tlstest.NewCA(t, "cp").PEM)), ""); err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.Deploy(ctx, envAppID, "vault", platformCompose, nil, ""); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{c.platformOverridePath(envAppID), c.platformRecordPath(envAppID)} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("%s left behind by a deploy without platform values: %v", filepath.Base(p), err)
		}
	}
}

// TC-1026-13: the platform record, and the start that reads it.
func TestPlatformRecord_StartApp(t *testing.T) {
	ctx := context.Background()
	penv := platformTestEnv(tlstest.NewCA(t, "cp").PEM)
	secret := canaryValue(t)

	t.Run("a: written without secrets, read by start", func(t *testing.T) {
		c, f := newPlatformBackend(t)
		if _, _, err := c.Deploy(ctx, envAppID, "vault", platformCompose, merged(proto.AppSecretEnv{"RASPUTIN_SECRET_A": secret}, penv), ""); err != nil {
			t.Fatal(err)
		}
		fi, err := os.Stat(c.platformRecordPath(envAppID))
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("record %v, %v; want mode 0600", fi, err)
		}
		b, _ := os.ReadFile(c.platformRecordPath(envAppID))
		var rec map[string]string
		if err := json.Unmarshal(b, &rec); err != nil {
			t.Fatal(err)
		}
		if !maps.Equal(rec, map[string]string(penv)) {
			t.Errorf("record keys %v, want exactly the seven platform values", slices.Sorted(maps.Keys(rec)))
		}
		if strings.Contains(string(b), proto.SecretEnvPrefix) || strings.Contains(string(b), secret) {
			t.Error("the record holds a secret key or value")
		}
		f.take()
		if err := c.StartApp(ctx, envAppID); err != nil {
			t.Fatal(err)
		}
		calls := f.take()
		if len(calls) != 1 || !calls[0].is("start") {
			t.Fatalf("calls %+v; want one start", calls)
		}
		if want := envEntries(proto.AppSecretEnv(penv)); !slices.Equal(calls[0].env, want) {
			t.Errorf("start env has %d entries, want the %d platform values", len(calls[0].env), len(want))
		}
		if !slices.Contains(calls[0].files(), c.platformOverridePath(envAppID)) {
			t.Error("start does not read the platform override")
		}
	})

	t.Run("b: no record, start as before", func(t *testing.T) {
		c, f := newPlatformBackend(t)
		f.model = noCAModel
		if _, _, err := c.Deploy(ctx, envAppID, "plain", "services: {web: {image: busybox:1.36.1}}\n", nil, ""); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(c.platformRecordPath(envAppID)); !os.IsNotExist(err) {
			t.Fatalf("an app without platform values has a record: %v", err)
		}
		f.take()
		if err := c.StartApp(ctx, envAppID); err != nil {
			t.Fatal(err)
		}
		if calls := f.take(); len(calls) != 1 || calls[0].env != nil {
			t.Fatalf("start calls %+v; want one with no added env", calls)
		}
	})

	t.Run("c: a deploy without values removes the record", func(t *testing.T) {
		c, f := newPlatformBackend(t)
		if _, _, err := c.Deploy(ctx, envAppID, "vault", platformCompose, merged(nil, penv), ""); err != nil {
			t.Fatal(err)
		}
		if _, _, err := c.Deploy(ctx, envAppID, "vault", platformCompose, nil, ""); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(c.platformRecordPath(envAppID)); !os.IsNotExist(err) {
			t.Fatalf("record left behind: %v", err)
		}
		f.take()
		if err := c.StartApp(ctx, envAppID); err != nil {
			t.Fatal(err)
		}
		if calls := f.take(); len(calls) != 1 || calls[0].env != nil {
			t.Fatalf("start calls %+v; want no added env", calls)
		}
	})

	t.Run("d: an unreadable record fails start before it runs", func(t *testing.T) {
		for name, plant := range map[string]func(path string) error{
			"malformed JSON":    func(p string) error { return atrest.WriteSecretFile(p, []byte("{not json")) },
			"a directory there": func(p string) error { return os.Mkdir(p, 0o700) },
		} {
			c, f := newPlatformBackend(t)
			if err := atrest.EnsureSecretDir(c.appDir(envAppID)); err != nil {
				t.Fatal(err)
			}
			if err := plant(c.platformRecordPath(envAppID)); err != nil {
				t.Fatal(err)
			}
			err := c.StartApp(ctx, envAppID)
			if err == nil || !strings.Contains(err.Error(), "read the app's platform values") {
				t.Errorf("%s: StartApp = %v; want an error naming the app's platform values", name, err)
			}
			if calls := f.take(); len(calls) != 0 {
				t.Errorf("%s: %d docker call(s) ran", name, len(calls))
			}
		}
	})
}
