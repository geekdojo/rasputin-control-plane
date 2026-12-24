package radius

import (
	"crypto/rand"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/pwpolicy"
	"github.com/geekdojo/rasputin-control-plane/api/internal/tlsca/tlscatest"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// refusedAs asserts err is a *Refused with code and sentence.
func refusedAs(t *testing.T, what string, err error, code, sentence string) {
	t.Helper()
	var r *Refused
	if !errors.As(err, &r) || r.Code != code || r.Sentence != sentence {
		t.Errorf("%s: %v, want %s %q", what, err, code, sentence)
	}
}

// TC-1044-01: only join with RADIUS on may be issued a certificate. Every
// other case is refused not_permitted with a sentence naming what is
// missing, and nothing is returned to hold.
func TestCertificateGrant_TC1044_01(t *testing.T) {
	r := newCredRig(t)
	for _, tc := range []struct {
		name    string
		grants  []Level
		enabled bool
		want    string // "" allowed
	}{
		{"none, on", nil, true, sentenceNoJoin},
		{"gear-read, on", []Level{LevelGearRead}, true, sentenceNoJoin},
		{"gear-admin, on", []Level{levelRetired}, true, sentenceNoJoin},
		{"join, on", []Level{LevelJoin}, true, ""},
		{"none, off", nil, false, sentenceRadiusOff},
		{"gear-read, off", []Level{LevelGearRead}, false, sentenceRadiusOff},
		{"gear-admin, off", []Level{levelRetired}, false, sentenceRadiusOff},
		{"join, off", []Level{LevelJoin}, false, sentenceRadiusOff},
	} {
		if got := MayIssueCertificate(tc.grants, tc.enabled); got != (tc.want == "") {
			t.Errorf("%s: MayIssueCertificate = %v", tc.name, got)
		}
		r.ids.setGrants(credAlice, tc.grants...)
		if err := r.store.SetEnabled(testCtx(t), tc.enabled); err != nil {
			t.Fatal(err)
		}
		pl, err := r.c.CheckIssue(testCtx(t), person(credAlice), IssueRequest{Platform: PlatformLinux, Name: "laptop",
			ImportPassword: secret.New([]byte("import-pw-1"))})
		if tc.want == "" {
			if err != nil || pl == nil {
				t.Errorf("%s: CheckIssue = %v", tc.name, err)
			}
			continue
		}
		refusedAs(t, tc.name, err, CodeNotPermitted, tc.want)
		if pl != nil {
			t.Errorf("%s: a refusal returned something to hold", tc.name)
		}
	}
	// Each sentence names what is missing.
	if !strings.Contains(sentenceNoJoin, "join grant") || !strings.Contains(sentenceRadiusOff, "RADIUS isn't enabled") {
		t.Errorf("sentences %q, %q", sentenceNoJoin, sentenceRadiusOff)
	}
}

// TC-1044-02: gear-read and join with password Wi-Fi on may hold a network
// password; the retired gear-admin alone may not (TC-1292-13); join with it off, and no grant, are refused
// not_permitted with a sentence, and nothing is returned to hold.
func TestPasswordGrant_TC1044_02(t *testing.T) {
	r := newCredRig(t)
	pw := "a-valid-network-password"
	for _, tc := range []struct {
		name   string
		grants []Level
		wifi   bool
		want   string
	}{
		{"gear-read", []Level{LevelGearRead}, false, ""},
		{"gear-admin", []Level{levelRetired}, false, sentenceNoGrantForPassword},
		{"gear-read and gear-admin", []Level{LevelGearRead, levelRetired}, false, ""},
		{"join, password Wi-Fi on", []Level{LevelJoin}, true, ""},
		{"join, password Wi-Fi off", []Level{LevelJoin}, false, sentencePasswordWiFiOff},
		{"none", nil, true, sentenceNoGrantForPassword},
	} {
		if got := MayHoldPassword(tc.grants, tc.wifi); got != (tc.want == "") {
			t.Errorf("%s: MayHoldPassword = %v", tc.name, got)
		}
		r.ids.setGrants(credAlice, tc.grants...)
		if err := r.store.SetPasswordWiFi(testCtx(t), tc.wifi); err != nil {
			t.Fatal(err)
		}
		pl, err := r.c.CheckPassword(testCtx(t), person(credAlice), secret.New([]byte(pw)))
		if tc.want == "" {
			if err != nil || pl == nil || pl.Sub != credAlice || string(pl.Password.Reveal()) != pw {
				t.Errorf("%s: CheckPassword = %+v, %v", tc.name, pl, err)
			}
			continue
		}
		refusedAs(t, tc.name, err, CodeNotPermitted, tc.want)
		if pl != nil {
			t.Errorf("%s: a refusal returned something to hold", tc.name)
		}
	}
}

// noDeny is a deny list that lists nothing.
type noDeny struct{}

func (noDeny) Check(secret.Value, string, string) (pwpolicy.Refusal, error) {
	return pwpolicy.Refusal{}, nil
}

// TC-1044-03: 14 ASCII characters are too short, 15 and 64 are accepted,
// 65 are too long, each with its exact sentence.
func TestNetworkPasswordLength_TC1044_03(t *testing.T) {
	for _, tc := range []struct {
		n    int
		want string
	}{
		{14, "A network password must be at least 15 characters."},
		{15, ""},
		{64, ""},
		{65, "This network password is too long for network gear. Use at most 64 characters, or fewer if it has accented letters or symbols."},
	} {
		got, err := CheckNetworkPassword(secret.New([]byte(strings.Repeat("a", tc.n))), noDeny{})
		if err != nil || got != tc.want {
			t.Errorf("%d characters: %q, %v, want %q", tc.n, got, err, tc.want)
		}
	}
}

// TC-1044-04: the 122-byte limit counts UTF-8 bytes; characters are code
// points.
func TestNetworkPasswordBytes_TC1044_04(t *testing.T) {
	const long = "This network password is too long for network gear. Use at most 64 characters, or fewer if it has accented letters or symbols."
	for _, tc := range []struct {
		pw    string
		bytes int
		want  string
	}{
		{strings.Repeat("é", 64), 128, long},
		{strings.Repeat("é", 62), 124, long},
		{strings.Repeat("é", 61), 122, ""},
		{strings.Repeat("\U0001F600", 15), 60, ""},
		{strings.Repeat("\U0001F600", 31), 124, long},
	} {
		if len(tc.pw) != tc.bytes {
			t.Fatalf("%q is %d bytes, want %d", tc.pw, len(tc.pw), tc.bytes)
		}
		got, err := CheckNetworkPassword(secret.New([]byte(tc.pw)), noDeny{})
		if err != nil || got != tc.want {
			t.Errorf("%d bytes: %q, %v, want %q", tc.bytes, got, err, tc.want)
		}
	}
}

// TC-1044-05: a listed password in another letter case is refused with the
// deny list's sentence; an unreadable list refuses the request with
// ErrDenyListUnreadable, one ERROR pwpolicy.list_unreadable record, and
// nothing to hold.
func TestNetworkPasswordDenyList_TC1044_05(t *testing.T) {
	r := newCredRig(t)
	r.ids.setGrants(credAlice, LevelGearRead)
	if len(credDenied) != 15 {
		t.Fatalf("the listed entry is %d bytes", len(credDenied))
	}
	pl, err := r.c.CheckPassword(testCtx(t), person(credAlice), secret.New([]byte(strings.ToUpper(credDenied))))
	refusedAs(t, "listed", err, CodePasswordRefused, "That password is too common. Choose another.")
	if pl != nil {
		t.Error("a listed password returned something to hold")
	}

	unreadable, err := pwpolicy.New(filepath.Join(t.TempDir(), "absent"), "passwordBlacklist("+flows.DenylistFile+")")
	if err != nil {
		t.Fatal(err)
	}
	log := &recLog{}
	c, err := NewCredentials(CredentialDeps{Accounts: r.ids, Users: r.ids, Lock: &sync.Mutex{}, State: r.store, Deny: unreadable,
		TrustDir: r.trustDir, CADeps: tlscatest.Deps(), ControlplaneCA: r.cp, ClusterID: credCID, Runner: r.runner, Fresh: r.fresh,
		Downloads: r.dl, SignOff: r.c.d.SignOff, Rand: rand.Reader, Now: time.Now, Log: log.logger()})
	if err != nil {
		t.Fatal(err)
	}
	pl, err = c.CheckPassword(testCtx(t), person(credAlice), secret.New([]byte("a-valid-network-password")))
	if !errors.Is(err, ErrDenyListUnreadable) || pl != nil {
		t.Errorf("unreadable list: %+v, %v", pl, err)
	}
	out := log.String()
	if n := strings.Count(out, "event=pwpolicy.list_unreadable"); n != 1 || strings.Count(out, "level=ERROR") != 1 {
		t.Errorf("%d list_unreadable records:\n%s", n, out)
	}
	if strings.Contains(out, "a-valid-network-password") {
		t.Error("the record holds the password")
	}
}
