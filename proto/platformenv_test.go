package proto

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
	"unicode"

	"github.com/geekdojo/rasputin-control-plane/proto/tlstest"
	"github.com/geekdojo/rasputin-control-plane/tileschema"
)

const platformTestAppID = "01JABCDEFGHJKMNPQRSTVWXYZ0"

// validPlatformEnv is a set that passes Validate, with pem as its CA.
func validPlatformEnv(pem []byte) AppPlatformEnv {
	return AppPlatformEnv{
		tileschema.PlatformIssuerKey:       "https://signin.c1.internal/realms/rasputin",
		tileschema.PlatformDiscoveryURLKey: "https://signin.c1.internal/realms/rasputin/.well-known/openid-configuration",
		tileschema.PlatformClientIDKey:     "app-" + platformTestAppID,
		tileschema.PlatformAppURLKey:       "https://vault.c1.internal",
		tileschema.PlatformSSOEnabledKey:   "true",
		tileschema.PlatformLocalLoginKey:   "false",
		tileschema.PlatformCAPEMKey:        string(pem),
	}
}

func with(e AppPlatformEnv, k, v string) AppPlatformEnv {
	out := AppPlatformEnv{}
	for kk, vv := range e {
		out[kk] = vv
	}
	out[k] = v
	return out
}

// assertPlatformRefusal fails unless err is one sentence (capital first
// letter, a full stop at the end) that names each of names and quotes none
// of env's URL or PEM values.
func assertPlatformRefusal(t *testing.T, label string, err error, env AppPlatformEnv, names ...string) {
	t.Helper()
	if err == nil {
		t.Errorf("%s: accepted", label)
		return
	}
	msg := err.Error()
	if r := []rune(msg); !unicode.IsUpper(r[0]) || !strings.HasSuffix(msg, ".") || strings.Count(msg, ". ") > 0 {
		t.Errorf("%s: %q is not one sentence with a capital and a full stop", label, msg)
	}
	for _, n := range names {
		if !strings.Contains(msg, n) {
			t.Errorf("%s: %q does not name %s", label, msg, n)
		}
	}
	for _, k := range []string{tileschema.PlatformIssuerKey, tileschema.PlatformDiscoveryURLKey, tileschema.PlatformAppURLKey} {
		if v := env[k]; len(v) > len("https://") && strings.Contains(msg, v) {
			t.Errorf("%s: %q quotes the %s value", label, msg, k)
		}
	}
	for _, line := range strings.Split(env[tileschema.PlatformCAPEMKey], "\n") {
		if len(line) >= 8 && !strings.HasPrefix(line, "-----") && strings.Contains(msg, line) {
			t.Errorf("%s: %q quotes the PEM", label, msg)
		}
	}
}

// TC-1026-01: all seven keys with valid values pass.
func TestPlatformEnvValidateAccepts(t *testing.T) {
	if err := validPlatformEnv(tlstest.NewCA(t, "cp").PEM).Validate(); err != nil {
		t.Fatalf("refused: %v", err)
	}
}

// TC-1026-02: the key set is closed: a missing key and an extra one are each
// refused with a sentence naming it.
func TestPlatformEnvValidateClosedKeySet(t *testing.T) {
	good := validPlatformEnv(tlstest.NewCA(t, "cp").PEM)
	missing := with(good, "x", "")
	delete(missing, "x")
	delete(missing, tileschema.PlatformAppURLKey)
	assertPlatformRefusal(t, "missing APP_URL", missing.Validate(), good, tileschema.PlatformAppURLKey)
	assertPlatformRefusal(t, "extra PATH", with(good, "PATH", "/tmp").Validate(), good, "PATH")
	assertPlatformRefusal(t, "extra secret key", with(good, "RASPUTIN_SECRET_X", "v").Validate(), good, "RASPUTIN_SECRET_X")
	if err := with(good, "PATH", "/tmp/evil").Validate(); err != nil && strings.Contains(err.Error(), "/tmp/evil") {
		t.Errorf("the refusal quotes the extra key's value: %v", err)
	}
}

// TC-1026-03: each address key refuses http, a relative path, no host and
// user information.
func TestPlatformEnvValidateURLs(t *testing.T) {
	good := validPlatformEnv(tlstest.NewCA(t, "cp").PEM)
	for _, k := range []string{tileschema.PlatformIssuerKey, tileschema.PlatformDiscoveryURLKey, tileschema.PlatformAppURLKey} {
		for _, bad := range []string{"http://signin.c1.internal/x", "/realms/rasputin", "https://", "https:///path", "https://u:p@signin.c1.internal"} {
			env := with(good, k, bad)
			assertPlatformRefusal(t, k+"="+bad, env.Validate(), env, k)
			if err := env.Validate(); err != nil && strings.Contains(err.Error(), "u:p") {
				t.Errorf("%s: the refusal quotes the user information", k)
			}
		}
	}
}

// TC-1026-04: the client id is "app-" and an app id.
func TestPlatformEnvValidateClientID(t *testing.T) {
	good := validPlatformEnv(tlstest.NewCA(t, "cp").PEM)
	for _, bad := range []string{"vault", "app-", "app-not-a-ulid", "APP-" + platformTestAppID} {
		assertPlatformRefusal(t, bad, with(good, tileschema.PlatformClientIDKey, bad).Validate(), good, tileschema.PlatformClientIDKey)
	}
	if err := with(good, tileschema.PlatformClientIDKey, "app-"+platformTestAppID).Validate(); err != nil {
		t.Errorf("a valid client id refused: %v", err)
	}
}

// TC-1026-05: the sign-in pair is true/false and inverse.
func TestPlatformEnvValidateBooleans(t *testing.T) {
	good := validPlatformEnv(tlstest.NewCA(t, "cp").PEM)
	for _, tc := range []struct{ sso, local, names string }{
		{"yes", "false", tileschema.PlatformSSOEnabledKey},
		{"true", "true", tileschema.PlatformSSOEnabledKey + " and " + tileschema.PlatformLocalLoginKey},
		{"false", "false", tileschema.PlatformSSOEnabledKey + " and " + tileschema.PlatformLocalLoginKey},
		{"", "true", tileschema.PlatformSSOEnabledKey},
	} {
		env := with(with(good, tileschema.PlatformSSOEnabledKey, tc.sso), tileschema.PlatformLocalLoginKey, tc.local)
		assertPlatformRefusal(t, tc.sso+"/"+tc.local, env.Validate(), env, tc.names)
	}
	for _, ok := range [][2]string{{"true", "false"}, {"false", "true"}} {
		env := with(with(good, tileschema.PlatformSSOEnabledKey, ok[0]), tileschema.PlatformLocalLoginKey, ok[1])
		if err := env.Validate(); err != nil {
			t.Errorf("%s/%s refused: %v", ok[0], ok[1], err)
		}
	}
}

// TC-1026-06: the CA must be certificates only, and the refusal quotes none
// of the PEM.
func TestPlatformEnvValidateCAPEM(t *testing.T) {
	ca := tlstest.NewCA(t, "cp").PEM
	good := validPlatformEnv(ca)
	for name, bad := range map[string]string{
		"empty":                    "",
		"a private key":            string(tlstest.KeyOnlyPEM(t)),
		"cert then stray bytes":    string(ca) + "subject=/CN=cp\n",
		"an unparseable cert":      "-----BEGIN CERTIFICATE-----\nQUFBQUFBQUFBQUFB\n-----END CERTIFICATE-----\n",
		"a malformed cert block":   "-----BEGIN CERTIFICATE-----\nnot base64 at all\n",
		"key appended to the cert": string(ca) + string(tlstest.KeyOnlyPEM(t)),
	} {
		env := with(good, tileschema.PlatformCAPEMKey, bad)
		assertPlatformRefusal(t, name, env.Validate(), env, tileschema.PlatformCAPEMKey)
	}
}

// TC-1026-07: a command without platform values keeps its bytes, and slog
// shows only that a command carries them.
func TestPlatformEnvWireAndLog(t *testing.T) {
	b, err := json.Marshal(AppDeployCmd{AppID: "01APP", Name: "kuma", ComposeYAML: "services: {}\n", WorkBudgetSeconds: 300})
	if err != nil {
		t.Fatal(err)
	}
	const golden = `{"appId":"01APP","name":"kuma","composeYaml":"services: {}\n","workBudgetSeconds":300}`
	if string(b) != golden {
		t.Fatalf("a command without platform values encodes as\n%s\nwant\n%s", b, golden)
	}

	env := validPlatformEnv(tlstest.NewCA(t, "cp").PEM)
	var buf bytes.Buffer
	slog.New(slog.NewJSONHandler(&buf, nil)).Info("deploy", "cmd", AppDeployCmd{AppID: "01APP", PlatformEnv: env})
	out := buf.String()
	if !strings.Contains(out, `"platform":true`) {
		t.Errorf("log line does not say the command carries platform values: %s", out)
	}
	for _, leak := range []string{"BEGIN CERTIFICATE", "https://", env[tileschema.PlatformClientIDKey]} {
		if strings.Contains(out, leak) {
			t.Errorf("log line carries %q: %s", leak, out)
		}
	}
}
