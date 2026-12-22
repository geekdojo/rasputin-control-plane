package main

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
)

// setOrUnset sets key to value, or makes it absent when absent is true. It is
// restored after the test either way.
func setOrUnset(t *testing.T, key string, absent bool, value string) {
	t.Helper()
	t.Setenv(key, value)
	if absent {
		if err := os.Unsetenv(key); err != nil {
			t.Fatalf("unset %s: %v", key, err)
		}
	}
}

// blankShapes are the inputs every path resolver must treat as "not set".
var blankShapes = []struct {
	name   string
	absent bool
	value  string
}{
	{"absent", true, ""},
	{"empty", false, ""},
	{"blank", false, "   "},
}

// pathResolverCase runs the shared table for a trim-or-default path resolver:
// every blank shape gives def, never "", and a set value is trimmed and used.
func pathResolverCase(t *testing.T, env, def string, resolve func() string) {
	t.Helper()
	for _, b := range blankShapes {
		t.Run(b.name, func(t *testing.T) {
			setOrUnset(t, env, b.absent, b.value)
			got := resolve()
			if got != def {
				t.Errorf("%s %s: got %q, want %q", env, b.name, got, def)
			}
			if got == "" {
				t.Errorf("%s %s: resolved to an empty path", env, b.name)
			}
		})
	}
	for _, tc := range []struct{ name, value, want string }{
		{"padded", "  /x  ", "/x"},
		{"set", "/x", "/x"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(env, tc.value)
			if got := resolve(); got != tc.want {
				t.Errorf("%s=%q: got %q, want %q", env, tc.value, got, tc.want)
			}
		})
	}
}

// TC-591-12: fail-closed table test for trustDirFromEnv (security-resolvers R35).
func TestTrustDirFromEnv_FailsClosedOnEveryShapeOfInput(t *testing.T) {
	pathResolverCase(t, "RASPUTIN_TRUST_DIR", "/d/trust", func() string { return trustDirFromEnv("/d") })
}

// TC-591-13: fail-closed table test for cpAuthorizedKeysFromEnv
// (security-resolvers R36).
func TestCPAuthorizedKeysFromEnv_FailsClosedOnEveryShapeOfInput(t *testing.T) {
	pathResolverCase(t, "RASPUTIN_CP_AUTHORIZED_KEYS", "/var/lib/rasputin/dropbear/authorized_keys", cpAuthorizedKeysFromEnv)
}

// Fail-closed table test for rpIDFromEnv (security-resolvers R37). The resolver
// supplies the derived default for a blank value; a malformed value is refused
// by the real auth.NewService, one layer down.
func TestRPIDFromEnv_FailsClosedOnEveryShapeOfInput(t *testing.T) {
	const env = "RASPUTIN_RP_ID"

	// TC-591-14: absent or blank gives the derived default.
	for _, cluster := range []struct {
		name   string
		absent bool
		id     string
		want   string
	}{
		{"dev", true, "", "localhost"},
		{"appliance", false, "c1", "c1.local"},
	} {
		for _, b := range blankShapes {
			t.Run("TC-591-14 "+cluster.name+" "+b.name, func(t *testing.T) {
				setOrUnset(t, "RASPUTIN_CLUSTER_ID", cluster.absent, cluster.id)
				setOrUnset(t, env, b.absent, b.value)
				if got := rpIDFromEnv(); got != cluster.want {
					t.Errorf("%s %s with cluster %q: got %q, want %q", env, b.name, cluster.id, got, cluster.want)
				}
			})
		}
	}
	t.Run("TC-591-14 set", func(t *testing.T) {
		t.Setenv("RASPUTIN_CLUSTER_ID", "c1")
		t.Setenv(env, "x.local")
		if got := rpIDFromEnv(); got != "x.local" {
			t.Errorf("%s=x.local: got %q", env, got)
		}
	})

	// TC-591-15: a malformed RP ID reaches auth.NewService, which refuses it.
	for _, v := range []string{"https://x.local", "x.local:443", "x.local/", "192.168.1.1"} {
		t.Run("TC-591-15 malformed "+v, func(t *testing.T) {
			t.Setenv(env, v)
			svc, err := auth.NewService(nil, auth.Config{RPID: rpIDFromEnv(), RPOrigins: []string{"https://x.local"}}, discardRecorder{})
			if err == nil {
				t.Errorf("%s=%q: auth.NewService accepted it", env, v)
			}
			if svc != nil {
				t.Errorf("%s=%q: auth.NewService returned a service", env, v)
			}
		})
	}
	// The same call with a well-formed RP ID succeeds, so the refusals above
	// are the RP ID's and not the fixture's.
	t.Run("TC-591-15 well-formed control", func(t *testing.T) {
		t.Setenv(env, "x.local")
		if _, err := auth.NewService(nil, auth.Config{RPID: rpIDFromEnv(), RPOrigins: []string{"https://x.local"}}, discardRecorder{}); err != nil {
			t.Fatalf("well-formed RP ID refused: %v", err)
		}
	})
}

// Fail-closed table test for rpOriginsFromEnv (security-resolvers R38).
func TestRPOriginsFromEnv_FailsClosedOnEveryShapeOfInput(t *testing.T) {
	const env = "RASPUTIN_RP_ORIGINS"

	// TC-591-16: an input that yields no origin gives the derived origins,
	// never an empty list, so auth.NewService's localhost fallback is never
	// reached on an appliance.
	shapes := append(slices.Clone(blankShapes), []struct {
		name   string
		absent bool
		value  string
	}{{"comma", false, ","}, {"padded comma", false, " , "}}...)
	for _, cluster := range []struct {
		name   string
		absent bool
		id     string
		want   []string
	}{
		{"dev", true, "", []string{"http://localhost:3000", "http://localhost:8080"}},
		{"appliance", false, "c1", []string{"https://c1.local"}},
	} {
		for _, s := range shapes {
			t.Run("TC-591-16 "+cluster.name+" "+s.name, func(t *testing.T) {
				setOrUnset(t, "RASPUTIN_CLUSTER_ID", cluster.absent, cluster.id)
				setOrUnset(t, env, s.absent, s.value)
				got, refused := rpOriginsFromEnv()
				if !slices.Equal(got, cluster.want) {
					t.Errorf("%s %s with cluster %q: got %q, want %q", env, s.name, cluster.id, got, cluster.want)
				}
				if len(got) == 0 {
					t.Errorf("%s %s: resolved to no origins", env, s.name)
				}
				if len(refused) != 0 {
					t.Errorf("%s %s: refused %q with no door hosts", env, s.name, refused)
				}
			})
		}
	}
	t.Run("TC-591-16 set", func(t *testing.T) {
		t.Setenv("RASPUTIN_CLUSTER_ID", "c1")
		t.Setenv(env, "https://a.local,https://b.local")
		want := []string{"https://a.local", "https://b.local"}
		if got, _ := rpOriginsFromEnv(); !slices.Equal(got, want) {
			t.Errorf("%s set: got %q, want %q", env, got, want)
		}
	})

	// TC-591-17: a malformed origin reaches auth.NewService, which refuses it.
	// The case text pairs the origins with RPID "x", which go-webauthn refuses
	// by itself (not a domain), so every row also runs against the well-formed
	// RPID "x.local": there the refusal can only be the origin's.
	for _, v := range []string{"rasputin.local", "ftp://x", "https://x/path", "null"} {
		for _, rpID := range []string{"x", "x.local"} {
			t.Run("TC-591-17 malformed "+v+" rp-id "+rpID, func(t *testing.T) {
				t.Setenv(env, v)
				if _, err := auth.NewService(nil, auth.Config{RPID: rpID, RPOrigins: firstOf(rpOriginsFromEnv())}, discardRecorder{}); err == nil {
					t.Errorf("%s=%q with RPID %q: auth.NewService accepted it", env, v, rpID)
				}
			})
		}
	}
	// A well-formed origin with the well-formed RPID succeeds, so the
	// "x.local" refusals above are the origins' and not the fixture's.
	t.Run("TC-591-17 well-formed control", func(t *testing.T) {
		t.Setenv(env, "https://x.local")
		if _, err := auth.NewService(nil, auth.Config{RPID: "x.local", RPOrigins: firstOf(rpOriginsFromEnv())}, discardRecorder{}); err != nil {
			t.Fatalf("well-formed origin refused: %v", err)
		}
	})

	// TC-986-14: a door origin, in any case, port or scheme, alone or mixed
	// with the console's, is refused and the rest kept; an all-door list
	// gives the derived default; with the doors off nothing is refused; and
	// auth.NewService built from the kept list never allows a door origin.
	t.Run("TC-986-14 door origins", func(t *testing.T) {
		t.Setenv("RASPUTIN_CLUSTER_ID", "x")
		hosts := []string{"sso-x.local", "signin.x.internal"}
		doorOrigins := []string{"https://sso-x.local", "HTTPS://SSO-X.LOCAL:443", "https://sso-x.local:8443",
			"http://signin.x.internal", "https://signin.x.internal"}
		for _, o := range doorOrigins {
			t.Setenv(env, o)
			got, refused := rpOriginsFromEnv(hosts...)
			if !slices.Equal(refused, []string{o}) || !slices.Equal(got, []string{"https://x.local"}) {
				t.Errorf("%s=%q alone: kept %q refused %q; want the derived default kept and it refused", env, o, got, refused)
			}
			t.Setenv(env, "https://x.local,"+o+",https://other.local")
			got, refused = rpOriginsFromEnv(hosts...)
			if !slices.Equal(refused, []string{o}) || !slices.Equal(got, []string{"https://x.local", "https://other.local"}) {
				t.Errorf("%s mixed with %q: kept %q refused %q", env, o, got, refused)
			}
			svc, err := auth.NewService(nil, auth.Config{RPID: "x.local", RPOrigins: got}, discardRecorder{})
			if err != nil {
				t.Fatal(err)
			}
			if svc.Origins().Allows(o) {
				t.Errorf("the console allows the door origin %q", o)
			}
		}
		t.Setenv(env, strings.Join(doorOrigins, ","))
		got, refused := rpOriginsFromEnv(hosts...)
		if !slices.Equal(refused, doorOrigins) || !slices.Equal(got, []string{"https://x.local"}) {
			t.Errorf("all door origins: kept %q refused %q", got, refused)
		}
		got, refused = rpOriginsFromEnv()
		if len(refused) != 0 || !slices.Equal(got, doorOrigins) {
			t.Errorf("doors off: kept %q refused %q, want every origin kept", got, refused)
		}
	})
}

// firstOf is a two-value call's first value.
func firstOf[A, B any](a A, _ B) A { return a }

// TC-758-15: fail-closed table test for secretStoreBackendFromEnv
// (security-resolvers R40). Absent and empty are "not configured"; every
// other value comes back verbatim, so wireSecretStore sees a padded or
// wrongly cased selector as the wrong value it is.
func TestSecretStoreBackendFromEnv_FailsClosedOnEveryShapeOfInput(t *testing.T) {
	for _, tc := range []struct {
		name   string
		absent bool
		value  string
		want   string
	}{
		{"absent", true, "", ""},
		{"empty", false, "", ""},
		{"blank", false, " ", " "},
		{"padded", false, " openbao", " openbao"},
		{"case", false, "OpenBao", "OpenBao"},
		{"padded mock", false, "mock ", "mock "},
		{"unknown", false, "vault", "vault"},
		{"openbao", false, "openbao", "openbao"},
		{"mock", false, "mock", "mock"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setOrUnset(t, "RASPUTIN_SECRETSTORE_BACKEND", tc.absent, tc.value)
			if got := secretStoreBackendFromEnv(); got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

// TC-758-16: fail-closed table test for secretStoreAddrFromEnv
// (security-resolvers R41). Blank shapes give the default; a padded value is
// trimmed.
func TestSecretStoreAddrFromEnv_FailsClosedOnEveryShapeOfInput(t *testing.T) {
	const env = "RASPUTIN_SECRETSTORE_ADDR"
	for _, b := range blankShapes {
		t.Run(b.name, func(t *testing.T) {
			setOrUnset(t, env, b.absent, b.value)
			if got := secretStoreAddrFromEnv(); got != "https://127.0.0.1:8200" {
				t.Errorf("got %q, want the default", got)
			}
		})
	}
	for _, tc := range []struct{ name, value string }{
		{"padded", "  https://127.0.0.1:8300  "},
		{"set", "https://127.0.0.1:8300"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(env, tc.value)
			if got := secretStoreAddrFromEnv(); got != "https://127.0.0.1:8300" {
				t.Errorf("got %q, want https://127.0.0.1:8300", got)
			}
		})
	}
}

// TC-978-01, TC-978-02: fail-closed table test for identityBackendFromEnv
// (security-resolvers R44). The value is returned verbatim: absent and empty
// are "" (not configured), and every other shape reaches wireIdentity
// unchanged, where only exactly "keycloak" or "mock" is accepted
// (TestWireIdentity_Selection).
func TestIdentityBackendFromEnv_FailsClosedOnEveryShapeOfInput(t *testing.T) {
	for _, tc := range []struct {
		name   string
		absent bool
		value  string
		want   string
	}{
		{"absent", true, "", ""},
		{"empty", false, "", ""},
		{"blank", false, " ", " "},
		{"padded", false, " keycloak", " keycloak"},
		{"trailing", false, "keycloak ", "keycloak "},
		{"case", false, "Keycloak", "Keycloak"},
		{"upper", false, "KEYCLOAK", "KEYCLOAK"},
		{"unknown", false, "openbao", "openbao"},
		{"suffixed", false, "keycloakx", "keycloakx"},
		{"keycloak", false, "keycloak", "keycloak"},
		{"mock", false, "mock", "mock"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setOrUnset(t, "RASPUTIN_IDENTITY_BACKEND", tc.absent, tc.value)
			if got := identityBackendFromEnv(); got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

// TC-978-04: fail-closed table tests for identityAddrFromEnv and
// identityMgmtAddrFromEnv (security-resolvers R45, R46). Blank shapes give
// the default; a padded value is trimmed; whether a value is acceptable is
// wireIdentity's decision (TestWireIdentity_RefusedAddresses).
func TestIdentityAddrFromEnv_FailsClosedOnEveryShapeOfInput(t *testing.T) {
	for _, tc := range []struct {
		env, def string
		resolve  func() string
	}{
		{"RASPUTIN_IDENTITY_ADDR", "https://127.0.0.1:8543", identityAddrFromEnv},
		{"RASPUTIN_IDENTITY_MGMT_ADDR", "https://127.0.0.1:8544", identityMgmtAddrFromEnv},
	} {
		t.Run(tc.env, func(t *testing.T) {
			for _, b := range blankShapes {
				t.Run(b.name, func(t *testing.T) {
					setOrUnset(t, tc.env, b.absent, b.value)
					if got := tc.resolve(); got != tc.def {
						t.Errorf("got %q, want the default %q", got, tc.def)
					}
				})
			}
			for _, v := range []string{"  https://127.0.0.1:9443  ", "https://127.0.0.1:9443"} {
				t.Setenv(tc.env, v)
				if got := tc.resolve(); got != "https://127.0.0.1:9443" {
					t.Errorf("%q: got %q, want it trimmed", v, got)
				}
			}
		})
	}
}
