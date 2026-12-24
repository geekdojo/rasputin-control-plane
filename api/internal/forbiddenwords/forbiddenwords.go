// Package forbiddenwords is the Go matcher for ui/forbidden-words.json, the
// words people never read on a Rasputin page (ui.md §4.4). Its rule is
// ui/lib/forbidden-words.ts's: case-insensitive from a word start (not after
// a letter, digit or _), a multi-word entry across any white space. It is the
// one Go copy, because Go tests read the list too (the sign-in theme walk,
// geekdojo/geekdojo-brain#988, and the api's own sentences,
// geekdojo/geekdojo-brain#330). The exemptions cover console source files
// and values the console's DOM test scan reads, neither of which a Go reader
// scans, so it applies none.
package forbiddenwords

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// List is the list's words and their patterns.
type List struct {
	Words []string `json:"words"`
	res   []*regexp.Regexp
}

// Parse reads the list from its bytes; the caller reads the file, so the
// package does no file I/O. A list that is missing (no bytes), doesn't parse
// or holds no word is an error.
func Parse(b []byte) (List, error) {
	if len(b) == 0 {
		return List{}, errors.New("forbiddenwords: the list is missing")
	}
	var l List
	if err := json.Unmarshal(b, &l); err != nil {
		return List{}, fmt.Errorf("forbiddenwords: the list does not parse: %w", err)
	}
	if len(l.Words) == 0 {
		return List{}, errors.New("forbiddenwords: the list holds no word")
	}
	for _, w := range l.Words {
		parts := strings.Fields(w)
		for i, p := range parts {
			parts[i] = regexp.QuoteMeta(p)
		}
		l.res = append(l.res, regexp.MustCompile(`(?i)(?:^|[^\pL\pN_])(`+strings.Join(parts, `\s+`)+`)`))
	}
	return l, nil
}

// Hits names each forbidden word in text, as written.
func (l List) Hits(text string) []string {
	var out []string
	for i, re := range l.res {
		for _, m := range re.FindAllStringSubmatch(text, -1) {
			out = append(out, fmt.Sprintf("%q (forbidden: %s)", m[1], l.Words[i]))
		}
	}
	return out
}
