package accounts

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/forbiddenwords"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// watchUsers is CodesWatchUsers over one set of facts.
type watchUsers struct {
	people []Listed
	admins []Account
	creds  map[string][]Credential
	// fail is "list", "admins" or an account id whose credentials read
	// fails.
	fail      string
	credCalls map[string]int
}

func (u *watchUsers) Directory(context.Context) ([]Listed, error) {
	if u.fail == "list" {
		return nil, errors.New("down")
	}
	return u.people, nil
}

func (u *watchUsers) Administrators(context.Context) ([]Account, error) {
	if u.fail == "admins" {
		return nil, errors.New("down")
	}
	return u.admins, nil
}

func (u *watchUsers) CredentialList(_ context.Context, sub string) ([]Credential, error) {
	u.credCalls[sub]++
	if u.fail == sub {
		return nil, errors.New("down")
	}
	return u.creds[sub], nil
}

// watchPerson is an enabled account with distinctive personal strings.
func watchPerson(id string, requireMFA bool) Listed {
	return Listed{ID: id, Person: Person{Username: id + "-signin", DisplayName: "Display " + id, Email: id + "@mail.example.invalid",
		Enabled: true, RequireMFA: requireMFA}}
}

func codesCreds(rem int) []Credential {
	return []Credential{{Type: "password"}, {Type: "otp"}, {Type: "recovery-authn-codes", CredentialData: codesData(rem, 12)}}
}

func newWatchUsers() *watchUsers {
	return &watchUsers{creds: map[string][]Credential{}, credCalls: map[string]int{}}
}

// add lists p, with rem codes left, and as an administrator when admin.
func (u *watchUsers) add(p Listed, rem int, admin bool) {
	u.people = append(u.people, p)
	u.creds[p.ID] = codesCreds(rem)
	if admin {
		u.admins = append(u.admins, Account{ID: p.ID, Username: p.Username, Enabled: p.Enabled})
	}
}

func watchAlerts(t *testing.T, u CodesWatchUsers, now time.Time) []proto.Alert {
	t.Helper()
	w, err := NewCodesWatch(u)
	if err != nil {
		t.Fatal(err)
	}
	return w.Alerts(t.Context(), now)
}

// TC-330-01: the one rule. True only with the setting on and a count at or
// under CodesLowAt.
func TestCodesLow_TC330_01_Rule(t *testing.T) {
	for _, c := range []struct {
		on    bool
		codes *Codes
		want  bool
	}{
		{true, &Codes{Remaining: 2, Total: 12}, true},
		{true, &Codes{Remaining: 1, Total: 12}, true},
		{true, &Codes{Remaining: 0, Total: 12}, true},
		{true, &Codes{Remaining: 3, Total: 12}, false},
		{false, &Codes{Remaining: 2, Total: 12}, false},
		{false, &Codes{Remaining: 0, Total: 12}, false},
		{true, nil, false},
	} {
		if got := CodesLow(c.on, c.codes); got != c.want {
			t.Errorf("CodesLow(%v, %+v) = %v, want %v", c.on, c.codes, got, c.want)
		}
	}
}

// TC-330-07: an opted-in administrator's alert: its fields, and no personal
// string anywhere in it.
func TestCodesWatch_TC330_07_AdminAlert(t *testing.T) {
	u := newWatchUsers()
	u.add(watchPerson("adm-low", true), 2, true)
	u.add(watchPerson("adm-ok", false), 12, true)
	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	got := watchAlerts(t, u, now)
	if len(got) != 1 {
		t.Fatalf("got %d alerts, want 1: %+v", len(got), got)
	}
	a := got[0]
	want := proto.Alert{ID: "accounts:codes-low:adm-low", Severity: proto.AlertWarn, Source: proto.AlertSourceSecurity,
		Title: "An administrator's recovery codes are running low.", Since: now, RelatedKind: "accounts", RelatedID: "adm-low"}
	if a != want {
		t.Errorf("alert = %+v, want %+v", a, want)
	}
	b, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"adm-low-signin", "Display adm-low", "adm-low@mail.example.invalid"} {
		if strings.Contains(string(b), p) {
			t.Errorf("the alert carries %q: %s", p, b)
		}
	}
}

// TC-330-08: "This is the last administrator." only while one enabled
// administrator holds the role.
func TestCodesWatch_TC330_08_LastAdministrator(t *testing.T) {
	const last = "An administrator's recovery codes are running low. This is the last administrator."
	one := newWatchUsers()
	one.add(watchPerson("solo", true), 2, true)
	if got := watchAlerts(t, one, time.Time{}); len(got) != 1 || got[0].Title != last {
		t.Errorf("one administrator: %+v", got)
	}
	two := newWatchUsers()
	two.add(watchPerson("a1", true), 2, true)
	two.add(watchPerson("a2", false), 12, true)
	if got := watchAlerts(t, two, time.Time{}); len(got) != 1 || strings.HasSuffix(got[0].Title, "This is the last administrator.") {
		t.Errorf("two administrators: %+v", got)
	}
	off := newWatchUsers()
	off.add(watchPerson("a1", true), 2, true)
	gone := watchPerson("a2", false)
	gone.Enabled = false
	off.add(gone, 12, true)
	if got := watchAlerts(t, off, time.Time{}); len(got) != 1 || got[0].Title != last {
		t.Errorf("one enabled administrator of two: %+v", got)
	}
}

// opted is TC-330-09's fixture: an administrator who is not opted in, and an
// opted-in operator, app administrator and household member, each with 2
// left. Roles other than the administrator's are not read by CodesWatch, so
// they differ by app level only.
func opted() *watchUsers {
	u := newWatchUsers()
	u.add(watchPerson("admin", false), 2, true)
	u.add(watchPerson("operator", true), 2, false)
	app := watchPerson("appadmin", true)
	app.AppRole = AppAdmin
	u.add(app, 2, false)
	u.add(watchPerson("household", true), 2, false)
	return u
}

// TC-330-09: every other opted-in account gets the account sentence.
func TestCodesWatch_TC330_09_OtherRoles(t *testing.T) {
	got := watchAlerts(t, opted(), time.Time{})
	var ids []string
	for _, a := range got {
		ids = append(ids, a.RelatedID)
		if a.Title != "An account's recovery codes are running low." || strings.Contains(a.Title, "administrator") {
			t.Errorf("%s: title %q", a.RelatedID, a.Title)
		}
		if a.ID != CodesLowAlertPrefix+a.RelatedID {
			t.Errorf("%s: id %q", a.RelatedID, a.ID)
		}
	}
	slices.Sort(ids)
	if !slices.Equal(ids, []string{"appadmin", "household", "operator"}) {
		t.Errorf("alerts for %v", ids)
	}
}

// TC-330-10: opted-out, disabled and not-low accounts raise nothing, and
// credentials are read only for the enabled opted-in accounts.
func TestCodesWatch_TC330_10_NoAlert(t *testing.T) {
	u := newWatchUsers()
	u.add(watchPerson("out-admin", false), 2, true)
	u.add(watchPerson("out-operator", false), 2, false)
	u.add(watchPerson("out-household", false), 2, false)
	dis := watchPerson("disabled", true)
	dis.Enabled = false
	u.add(dis, 2, false)
	u.add(watchPerson("plenty", true), 3, false)
	if got := watchAlerts(t, u, time.Time{}); len(got) != 0 {
		t.Errorf("got %+v, want none", got)
	}
	want := map[string]int{"plenty": 1}
	if len(u.credCalls) != len(want) || u.credCalls["plenty"] != 1 {
		t.Errorf("credentials read for %v, want only %v", u.credCalls, want)
	}
}

// TC-330-11: the alert clears on the first read after new codes are made,
// and a fresh watch over the same facts answers the same: nothing is stored.
func TestCodesWatch_TC330_11_ClearsOnRead(t *testing.T) {
	u := newWatchUsers()
	u.add(watchPerson("adm-low", true), 2, true)
	u.add(watchPerson("adm-ok", false), 12, true)
	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	w, err := NewCodesWatch(u)
	if err != nil {
		t.Fatal(err)
	}
	if got := w.Alerts(t.Context(), now); len(got) != 1 {
		t.Fatalf("before: %+v", got)
	}
	u.creds["adm-low"] = codesCreds(12)
	if got := w.Alerts(t.Context(), now); len(got) != 0 {
		t.Errorf("after new codes: %+v", got)
	}
	if got := watchAlerts(t, u, now); len(got) != 0 {
		t.Errorf("a fresh watch after new codes: %+v", got)
	}
	u.creds["adm-low"] = codesCreds(1)
	if got := watchAlerts(t, u, now); len(got) != 1 {
		t.Errorf("a fresh watch with 1 left: %+v", got)
	}
}

// TC-330-12: any failed read raises nothing, never a partial set; a codes
// credential whose data doesn't parse raises nothing for that account only;
// NewCodesWatch refuses no collaborator. CodesWatch takes no logger, so it
// writes no log.
func TestCodesWatch_TC330_12_Failures(t *testing.T) {
	if got := watchAlerts(t, opted(), time.Time{}); len(got) != 3 {
		t.Fatalf("the fixture raises %d alerts, want 3", len(got))
	}
	for _, fail := range []string{"list", "admins", "operator"} {
		u := opted()
		u.fail = fail
		if got := watchAlerts(t, u, time.Time{}); len(got) != 0 {
			t.Errorf("%s read fails: %+v, want none", fail, got)
		}
	}
	u := opted()
	u.creds["operator"] = []Credential{{Type: "recovery-authn-codes", CredentialData: "{not json"}}
	var ids []string
	for _, a := range watchAlerts(t, u, time.Time{}) {
		ids = append(ids, a.RelatedID)
	}
	slices.Sort(ids)
	if !slices.Equal(ids, []string{"appadmin", "household"}) {
		t.Errorf("with one account's codes unreadable: alerts for %v", ids)
	}
	if w, err := NewCodesWatch(nil); err == nil || w != nil {
		t.Error("NewCodesWatch accepted no users")
	}
}

// TC-330-13: no forbidden word in any title.
func TestCodesWatch_TC330_13_ForbiddenWords(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "ui", "forbidden-words.json"))
	if err != nil {
		t.Fatal(err)
	}
	l, err := forbiddenwords.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if len(l.Words) == 0 {
		t.Fatal("the forbidden-words list holds no word")
	}
	for _, title := range []string{codesLowAdminTitle, codesLowAccountTitle, codesLowAdminTitle + codesLowLastAdmin} {
		if hits := l.Hits(title); len(hits) > 0 {
			t.Errorf("%q: %v", title, hits)
		}
	}
	// The matcher does find a listed word, so a clean title is not a blind
	// scan.
	if hits := l.Hits("The " + l.Words[0] + " account"); len(hits) == 0 {
		t.Error("the matcher found nothing in a sentence holding a listed word")
	}
}
