package forbiddenwords

import (
	"os"
	"path/filepath"
	"testing"
)

// The rule: case-insensitive from a word start, a multi-word entry across
// any white space, and nothing in the middle of a word.
func TestHits(t *testing.T) {
	l, err := Parse([]byte(`{"words":["realm","Touch ID"]}`))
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
func TestParseRefuses(t *testing.T) {
	for name, body := range map[string][]byte{
		"missing":  nil,
		"bad json": []byte(`{"words":`),
		"empty":    []byte(`{"words":[]}`),
	} {
		if _, err := Parse(body); err == nil {
			t.Errorf("%s: Parse accepted it", name)
		}
	}
}

// The repo's own list parses.
func TestParseRepoList(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "ui", "forbidden-words.json"))
	if err != nil {
		t.Fatalf("the repo list: %v", err)
	}
	l, err := Parse(b)
	if err != nil || len(l.Words) == 0 {
		t.Fatalf("the repo list: %v, %d words", err, len(l.Words))
	}
}
