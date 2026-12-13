package forbiddenwords

import (
	"os"
	"path/filepath"
	"testing"
)

func write(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "list.json")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// The rule: case-insensitive from a word start, a multi-word entry across
// any white space, and nothing in the middle of a word.
func TestHits(t *testing.T) {
	l, err := Load(write(t, `{"words":["realm","Touch ID"]}`))
	if err != nil {
		t.Fatal(err)
	}
	for text, want := range map[string]int{
		"the Realms list":      1,
		"use touch\n  id here": 1,
		"RASPUTIN_REALM":       0,
		"surrealm":             0,
		"realm and Touch ID":   2,
		"nothing to see":       0,
	} {
		if got := l.Hits(text); len(got) != want {
			t.Errorf("Hits(%q) = %v, want %d", text, got, want)
		}
	}
}

// A list that is missing, doesn't parse or holds no word is an error.
func TestLoadRefuses(t *testing.T) {
	for name, path := range map[string]string{
		"missing":  filepath.Join(t.TempDir(), "none.json"),
		"bad json": write(t, `{"words":`),
		"empty":    write(t, `{"words":[]}`),
	} {
		if _, err := Load(path); err == nil {
			t.Errorf("%s: Load accepted it", name)
		}
	}
}

// The repo's own list loads.
func TestLoadRepoList(t *testing.T) {
	l, err := Load(filepath.Join("..", "..", "..", "ui", "forbidden-words.json"))
	if err != nil || len(l.Words) == 0 {
		t.Fatalf("the repo list: %v, %d words", err, len(l.Words))
	}
}
