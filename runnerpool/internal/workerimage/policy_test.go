package workerimage

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func dg(c string) string { return "sha256:" + strings.Repeat(c, 64) }

var (
	d1 = dg("1") // current arm64
	d2 = dg("2") // current amd64
	d3 = dg("3") // revoked
	d4 = dg("4") // deprecated
	d5 = dg("5") // unknown
)

func mustParse(t *testing.T, doc string) *Policy {
	t.Helper()
	p, err := Parse(strings.NewReader(doc))
	if err != nil {
		t.Fatalf("Parse(%s): %v", doc, err)
	}
	return p
}

func fullPolicy(t *testing.T) *Policy {
	t.Helper()
	return mustParse(t, `{"current":{"arm64":"`+d1+`","amd64":"`+d2+`"},"retired":[`+
		`{"digest":"`+d3+`","status":"revoked","note":"leaked"},`+
		`{"digest":"`+d4+`","status":"deprecated"}]}`)
}

// TC-1222-01: the accepted forms parse, and the parsed fields match the input.
func TestParse_AcceptedForms(t *testing.T) {
	cases := []struct {
		name    string
		doc     string
		current map[string]string
		retired []Retired
	}{
		{"arm64 only", `{"current":{"arm64":"` + d1 + `"}}`,
			map[string]string{"arm64": d1}, nil},
		{"both arches", `{"current":{"arm64":"` + d1 + `","amd64":"` + d2 + `"},"retired":[]}`,
			map[string]string{"arm64": d1, "amd64": d2}, nil},
		{"retired both statuses", `{"current":{"arm64":"` + d1 + `"},"retired":[` +
			`{"digest":"` + d3 + `","status":"revoked","note":"leaked key"},` +
			`{"digest":"` + d4 + `","status":"deprecated"}]}`,
			map[string]string{"arm64": d1},
			[]Retired{{Digest: d3, Status: StatusRevoked, Note: "leaked key"}, {Digest: d4, Status: StatusDeprecated}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := mustParse(t, c.doc)
			for _, a := range Arches {
				if got := p.Current(a); got != c.current[a] {
					t.Errorf("Current(%s) = %q, want %q", a, got, c.current[a])
				}
			}
			if got := p.Retired(); !reflect.DeepEqual(got, c.retired) {
				t.Errorf("Retired() = %+v, want %+v", got, c.retired)
			}
		})
	}
}

// TC-1222-02: every refused input yields an error naming the offending
// field, and a nil Policy.
func TestParse_Refusals(t *testing.T) {
	cur := func(arch, d string) string { return `{"current":{"` + arch + `":"` + d + `"}}` }
	ret := func(entries string) string { return `{"current":{"arm64":"` + d1 + `"},"retired":[` + entries + `]}` }
	cases := []struct{ name, doc, want string }{
		{"empty input", ``, "empty"},
		{"non-JSON", `not json`, "invalid character"},
		{"trailing data", cur("arm64", d1) + ` {}`, "trailing data"},
		{"unknown top-level field", `{"current":{"arm64":"` + d1 + `"},"extra":1}`, `unknown field "extra"`},
		{"unknown nested field", ret(`{"digest":"` + d3 + `","status":"revoked","why":"x"}`), `unknown field "why"`},
		{"uppercase hex", cur("arm64", "sha256:"+strings.Repeat("A", 64)), "current.arm64"},
		{"63 hex", cur("arm64", "sha256:"+strings.Repeat("a", 63)), "current.arm64"},
		{"65 hex", cur("arm64", "sha256:"+strings.Repeat("a", 65)), "current.arm64"},
		{"no prefix", cur("arm64", strings.Repeat("a", 64)), "current.arm64"},
		{"sha512", cur("arm64", "sha512:"+strings.Repeat("a", 64)), "current.arm64"},
		{"retired digest malformed", ret(`{"digest":"sha256:abc","status":"revoked"}`), "retired[0].digest"},
		{"arch aarch64", cur("aarch64", d1), `arch "aarch64"`},
		{"arch x86_64", cur("x86_64", d1), `arch "x86_64"`},
		{"arch empty", cur("", d1), `arch ""`},
		{"current missing", `{"retired":[]}`, "current"},
		{"current empty", `{"current":{}}`, "current"},
		{"status empty", ret(`{"digest":"` + d3 + `","status":""}`), "retired[0].status"},
		{"status Revoked", ret(`{"digest":"` + d3 + `","status":"Revoked"}`), "retired[0].status"},
		{"status withdrawn", ret(`{"digest":"` + d3 + `","status":"withdrawn"}`), "retired[0].status"},
		{"duplicate retired", ret(`{"digest":"` + d3 + `","status":"revoked"},{"digest":"` + d3 + `","status":"deprecated"}`), "retired[1].digest"},
		{"current also retired", ret(`{"digest":"` + d1 + `","status":"deprecated"}`), "also current.arm64"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p, err := Parse(strings.NewReader(c.doc))
			if err == nil {
				t.Fatalf("Parse(%q) = nil error, want one naming %q", c.doc, c.want)
			}
			if p != nil {
				t.Errorf("Parse(%q) returned a Policy with its error", c.doc)
			}
			if !errors.Is(err, ErrInvalid) {
				t.Errorf("error %v does not wrap ErrInvalid", err)
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Errorf("error %q does not name %q", err, c.want)
			}
		})
	}
}

func wantRefusal(t *testing.T, err error, reason Reason, arch, digest string) {
	t.Helper()
	var r *Refusal
	if !errors.As(err, &r) {
		t.Fatalf("Admit(%q, %q) = %v, want a *Refusal", arch, digest, err)
	}
	if r.Reason != reason || r.Arch != arch || r.Digest != digest {
		t.Errorf("Refusal = %+v, want reason %s arch %q digest %q", r, reason, arch, digest)
	}
}

// TC-1222-03: the current digest for each arch is admitted.
func TestAdmit_Current(t *testing.T) {
	p := fullPolicy(t)
	if err := p.Admit("arm64", d1); err != nil {
		t.Errorf("Admit(arm64, D1) = %v, want nil", err)
	}
	if err := p.Admit("amd64", d2); err != nil {
		t.Errorf("Admit(amd64, D2) = %v, want nil", err)
	}
}

// TC-1222-04: a revoked digest is refused as revoked on either arch.
// TC-1222-05: a deprecated digest is refused as deprecated on either arch.
func TestAdmit_Retired(t *testing.T) {
	p := fullPolicy(t)
	for _, arch := range Arches {
		wantRefusal(t, p.Admit(arch, d3), ReasonRevoked, arch, d3)
		wantRefusal(t, p.Admit(arch, d4), ReasonDeprecated, arch, d4)
	}
}

// TC-1222-06: a well-formed digest that is neither current nor retired is
// unknown.
func TestAdmit_Unknown(t *testing.T) {
	p := fullPolicy(t)
	wantRefusal(t, p.Admit("arm64", d5), ReasonUnknown, "arm64", d5)
}

// TC-1222-07: malformed is checked first, even when the hex matches a retired
// entry.
func TestAdmit_MalformedFirst(t *testing.T) {
	p := fullPolicy(t)
	hex3 := strings.Repeat("3", 64)
	for _, d := range []string{
		"",
		hex3,
		"sha256:" + strings.ToUpper(strings.Repeat("a", 64)),
		"sha256:" + hex3[:63],
		"ghcr.io/geekdojo/rasputin-runner-pool-runner@" + d3,
	} {
		wantRefusal(t, p.Admit("arm64", d), ReasonMalformed, "arm64", d)
	}
}

// TC-1222-08: another arch's current digest is unknown, and a bad arch is
// never admitted.
func TestAdmit_CrossArchAndBadArch(t *testing.T) {
	p := fullPolicy(t)
	wantRefusal(t, p.Admit("arm64", d2), ReasonUnknown, "arm64", d2)
	for _, arch := range []string{"", "riscv64"} {
		err := p.Admit(arch, d1)
		if err == nil {
			t.Fatalf("Admit(%q, D1) admitted a bad arch", arch)
		}
		wantRefusal(t, err, ReasonUnknown, arch, d1)
	}
}

// TC-1222-09: the reason IDs are assigned and never change (ARCH-ID).
func TestReasonIDsPinned(t *testing.T) {
	want := map[Reason]string{
		ReasonMalformed:  "worker_image.malformed",
		ReasonRevoked:    "worker_image.revoked",
		ReasonDeprecated: "worker_image.deprecated",
		ReasonUnknown:    "worker_image.unknown",
	}
	for r, s := range want {
		if string(r) != s {
			t.Errorf("reason %q, want %q", r, s)
		}
	}
}

// TC-1222-10: Load's failure paths, and the one success.
func TestLoad(t *testing.T) {
	const name = "worker-images.json"
	valid := `{"current":{"arm64":"` + d1 + `"}}`
	setup := func(t *testing.T, f func(dir string)) fs.FS {
		dir := t.TempDir()
		f(dir)
		return os.DirFS(dir)
	}
	write := func(body string, mode os.FileMode) func(string) {
		return func(dir string) {
			p := filepath.Join(dir, name)
			if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(p, mode); err != nil {
				t.Fatal(err)
			}
		}
	}

	t.Run("missing", func(t *testing.T) {
		_, err := Load(setup(t, func(string) {}), name)
		if !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("Load = %v, want an error wrapping fs.ErrNotExist", err)
		}
	})
	t.Run("unreadable", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root reads a mode-000 file; the case cannot be built as root")
		}
		if _, err := Load(setup(t, write(valid, 0o000)), name); err == nil {
			t.Fatal("Load of a mode-000 file succeeded")
		}
	})
	t.Run("empty", func(t *testing.T) {
		if _, err := Load(setup(t, write("", 0o600)), name); !errors.Is(err, ErrInvalid) {
			t.Fatalf("Load of 0 bytes = %v, want ErrInvalid", err)
		}
	})
	t.Run("directory", func(t *testing.T) {
		fsys := setup(t, func(dir string) {
			if err := os.Mkdir(filepath.Join(dir, name), 0o700); err != nil {
				t.Fatal(err)
			}
		})
		if _, err := Load(fsys, name); err == nil {
			t.Fatal("Load of a directory succeeded")
		}
	})
	t.Run("invalid", func(t *testing.T) {
		if _, err := Load(setup(t, write(`{"current":{}}`, 0o600)), name); !errors.Is(err, ErrInvalid) {
			t.Fatalf("Load of an invalid document = %v, want ErrInvalid", err)
		}
	})
	t.Run("valid", func(t *testing.T) {
		p, err := Load(setup(t, write(valid, 0o600)), name)
		if err != nil || p.Current("arm64") != d1 {
			t.Fatalf("Load = %v, %v; want the policy", p, err)
		}
	})
}

func TestParseRetired(t *testing.T) {
	got, err := ParseRetired(strings.NewReader(`[{"digest":"` + d3 + `","status":"revoked"}]`))
	if err != nil || len(got) != 1 || got[0].Digest != d3 {
		t.Fatalf("ParseRetired = %+v, %v", got, err)
	}
	for _, doc := range []string{`null`, `{}`, `[{"digest":"x","status":"revoked"}]`, `[] []`} {
		if _, err := ParseRetired(strings.NewReader(doc)); !errors.Is(err, ErrInvalid) {
			t.Errorf("ParseRetired(%s) = %v, want ErrInvalid", doc, err)
		}
	}
}

func TestMarshalRoundTrip(t *testing.T) {
	p := fullPolicy(t)
	b, err := p.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	q := mustParse(t, string(b))
	if q.Current("arm64") != d1 || q.Current("amd64") != d2 || !reflect.DeepEqual(q.Retired(), p.Retired()) {
		t.Fatalf("round trip changed the policy: %s", b)
	}
	b, err = mustParse(t, `{"current":{"arm64":"`+d1+`"}}`).MarshalJSON()
	if err != nil || !strings.Contains(string(b), `"retired":[]`) {
		t.Fatalf("an empty retired list marshals as %s, %v; want []", b, err)
	}
}

func TestRefusalError(t *testing.T) {
	err := (&Refusal{Reason: ReasonUnknown, Digest: d5, Arch: "arm64"}).Error()
	if !strings.Contains(err, string(ReasonUnknown)) || !strings.Contains(err, d5) || !strings.Contains(err, "arm64") {
		t.Fatalf("Refusal.Error() = %q, want the reason, digest and arch", err)
	}
}
