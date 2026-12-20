package converge

import (
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"
)

// The signing-key Check inside converge (geekdojo/geekdojo-brain#1033).

// TC-1033-09: New refuses a nil SigningKey. RunJob calls Check exactly once,
// with the job id, while the realm lock is held, after the first reading and
// before the first write; a fallback-* provider present then is still
// present when Check runs.
func TestSigningKey_TC1033_09_ConvergeCallsTheCheck(t *testing.T) {
	r := newRig(t)
	deps := r.c.d
	deps.SigningKey = nil
	if _, err := New(deps); err == nil {
		t.Error("New accepted a nil SigningKey")
	}

	r.kc.keys = append(r.kc.keys, map[string]any{"id": "k-fb", "name": "fallback-RS256", "providerId": "rsa-generated"})
	r.inputs.InstallName = "Renamed Home" // a realm write is due
	sawFallback, lockedInside := false, false
	r.sk.onCheck = func() {
		lockedInside = !r.lock.TryLock()
		if !lockedInside {
			r.lock.Unlock()
		}
		r.kc.mu.Lock()
		sawFallback = slices.ContainsFunc(r.kc.keys, func(k map[string]any) bool { return k["name"] == "fallback-RS256" })
		r.kc.mu.Unlock()
	}
	if _, err := r.c.RunJob(t.Context(), "job-9"); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(r.sk.checks, []string{"job-9"}) {
		t.Errorf("checks %v, want one with job-9", r.sk.checks)
	}
	if !lockedInside {
		t.Error("Check ran without the realm lock held")
	}
	if !sawFallback {
		t.Error("the fallback provider was gone when Check ran")
	}
	check, firstWrite, lastObserve := -1, -1, -1
	for i, c := range r.kc.calls {
		switch {
		case c.method == "CHECK":
			check = i
		case c.method != http.MethodGet && firstWrite < 0:
			firstWrite = i
		case c.method == http.MethodGet && strings.HasPrefix(c.path, realmPath+"/components?type=") && check < 0:
			lastObserve = i
		}
	}
	if check < 0 || lastObserve < 0 || firstWrite < 0 || !(lastObserve < check && check < firstWrite) {
		t.Errorf("order: key read %d, check %d, first write %d; want read < check < write", lastObserve, check, firstWrite)
	}
	if slices.ContainsFunc(r.kc.keys, func(k map[string]any) bool { return k["name"] == "fallback-RS256" }) {
		t.Error("converge did not delete the fallback after the check")
	}
}

// TC-1033-10: a Check error fails the job with its sentence, writes nothing
// and stores no hash.
func TestSigningKey_TC1033_10_CheckErrorFailsClosed(t *testing.T) {
	r := newRig(t)
	r.inputs.InstallName = "Renamed Home"
	r.kc.keys = append(r.kc.keys, map[string]any{"id": "k-fb", "name": "fallback-RS256"})
	r.sk.err = errors.New("the keys could not be read")
	_, err := r.c.RunJob(t.Context(), "job-10")
	if err == nil || err.Error() != "The sign-in signing key could not be checked, so no setting was changed." {
		t.Fatalf("RunJob = %v, want the signing-key sentence", err)
	}
	if w := r.kc.writes(); len(w) != 0 {
		t.Errorf("writes %v, want none", w)
	}
	if h := r.settings.m[HashKey]; h != "" {
		t.Errorf("hash stored %q", h)
	}
	if len(r.rec.Matching(slog.LevelError, "signing key could not be checked")) != 1 {
		t.Errorf("records:\n%s", r.rec.Text())
	}
}

// TC-1033-11: the three remaining key providers with rasputin-signing and no
// rsa-generated converge; a missing aes-generated still refuses; converge
// never POSTs or PUTs a key component.
func TestSigningKey_TC1033_11_KeyProvidersWithoutRSAGenerated(t *testing.T) {
	if slices.Contains(KeyProviders, "rsa-generated") || len(KeyProviders) != 3 {
		t.Fatalf("KeyProviders = %v", KeyProviders)
	}
	r := newRig(t)
	r.kc.keys = append(r.kc.keys, map[string]any{"id": "k-ours", "name": "rasputin-signing", "providerId": "rsa"})
	if _, err := r.c.Run(t.Context()); err != nil {
		t.Fatalf("converge with rasputin-signing and no rsa-generated: %v", err)
	}
	for _, c := range r.kc.writes() {
		if strings.Contains(c.path, "/components") && c.method != http.MethodDelete {
			t.Errorf("converge wrote a key component: %s %s", c.method, c.path)
		}
	}
	r.kc.keys = slices.DeleteFunc(r.kc.keys, func(k map[string]any) bool { return k["name"] == "aes-generated" })
	if _, err := r.c.Run(t.Context()); !errors.Is(err, errKeyMissing) {
		t.Errorf("aes-generated missing: %v, want errKeyMissing", err)
	}
}
