package proto

import (
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/geekdojo/rasputin-control-plane/tileschema"
)

// AppPlatformEnv is the typed map of platform values a deploy carries beside
// its compose (AppDeployCmd.PlatformEnv, geekdojo/geekdojo-brain#1026): the
// sign-in address, the app's own address, its client id, the sign-in switch
// pair and the cluster's CA, keyed by the names in tileschema.PlatformEnvKeys.
// None is secret. The api builds it and checks it before sending, and the
// agent checks it again before Compose runs.
type AppPlatformEnv map[string]string

// platformClientIDPrefix opens every app's OIDC client id: "app-" and the
// app's id.
const platformClientIDPrefix = "app-"

// Validate refuses a map whose key set is not exactly
// tileschema.PlatformEnvKeys, or any value that breaks its key's rule: an
// issuer, discovery or app address that is not an absolute https:// URL with
// a host and no user information; a client id that is not "app-" and an app
// id; a sign-in pair that is not "true"/"false" in inverse; a CA that is not a
// bundle of certificates. The refusal is one sentence naming the key, and it
// never quotes a value.
func (e AppPlatformEnv) Validate() error {
	want := tileschema.PlatformEnvKeys()
	var missing, extra []string
	for _, k := range want {
		if _, ok := e[k]; !ok {
			missing = append(missing, k)
		}
	}
	for k := range e {
		if !slices.Contains(want, k) {
			extra = append(extra, fmt.Sprintf("%q", k))
		}
	}
	slices.Sort(extra)
	switch {
	case len(missing) > 0:
		return &platformEnvRefusal{subject: "The platform values", problem: "have no " + strings.Join(missing, ", ")}
	case len(extra) > 0:
		return &platformEnvRefusal{subject: "The platform values", problem: "carry " + strings.Join(extra, ", ") + ", which " + isOrAre(len(extra)) + " not a platform value"}
	}
	for _, k := range []string{tileschema.PlatformIssuerKey, tileschema.PlatformDiscoveryURLKey, tileschema.PlatformAppURLKey} {
		if !validPlatformURL(e[k]) {
			return &platformEnvRefusal{subject: k, problem: "must be an absolute https:// address with a host and no user name or password"}
		}
	}
	id, ok := strings.CutPrefix(e[tileschema.PlatformClientIDKey], platformClientIDPrefix)
	if !ok || !ValidAppID(id) {
		return &platformEnvRefusal{subject: tileschema.PlatformClientIDKey, problem: "must be " + platformClientIDPrefix + " followed by the app's id"}
	}
	sso, local := e[tileschema.PlatformSSOEnabledKey], e[tileschema.PlatformLocalLoginKey]
	for _, k := range []string{tileschema.PlatformSSOEnabledKey, tileschema.PlatformLocalLoginKey} {
		if e[k] != "true" && e[k] != "false" {
			return &platformEnvRefusal{subject: k, problem: "must be true or false"}
		}
	}
	if sso == local {
		return &platformEnvRefusal{subject: tileschema.PlatformSSOEnabledKey + " and " + tileschema.PlatformLocalLoginKey, problem: "must be opposite, one true and the other false"}
	}
	if err := ValidateTrustBundle([]byte(e[tileschema.PlatformCAPEMKey])); err != nil {
		return &platformEnvRefusal{subject: tileschema.PlatformCAPEMKey, problem: "must hold only CA certificates, and it does not: " + err.Error()}
	}
	return nil
}

func isOrAre(n int) string {
	if n == 1 {
		return "is"
	}
	return "are"
}

// validPlatformURL reports whether s is an absolute https:// URL with a host
// and no user information.
func validPlatformURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.Hostname() != "" && u.User == nil && u.Opaque == ""
}

// platformEnvRefusal is Validate's refusal. A type rather than a format
// string so the sentence a person reads, with its capital and its full stop,
// is built in one place.
type platformEnvRefusal struct {
	subject, problem string
}

func (r *platformEnvRefusal) Error() string { return r.subject + " " + r.problem + "." }
