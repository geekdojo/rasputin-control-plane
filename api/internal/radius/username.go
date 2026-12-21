package radius

import (
	"regexp"

	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/removednames"
)

// Username is a sign-in name in the one form accounts are compared in
// (removednames.Normal) that also passes the sign-in name rule
// (flows.UsernamePattern). The zero value is a name that did not parse: the
// decider refuses it as invalid_username, with the same 401 as every other
// refusal, so a malformed name tells the caller nothing a wrong one doesn't.
type Username string

var usernamePattern = regexp.MustCompile(flows.UsernamePattern)

// ParseUsername is raw in normal form, and whether that form is a valid
// sign-in name.
func ParseUsername(raw string) (Username, bool) {
	n := removednames.Normal(raw)
	if !usernamePattern.MatchString(n) {
		return "", false
	}
	return Username(n), true
}
