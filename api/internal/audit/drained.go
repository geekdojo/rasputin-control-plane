package audit

// The session-event classes (geekdojo/geekdojo-brain#323; AR §3, §4.3;
// lifecycle.md §5.4): the records the sign-in history drain writes, one per
// stored identity-service event, in vendor-neutral words. A user event's
// record is the person's own (the personal budget); an admin event is an
// identity-change, joined to the Job or route that made it when the api
// made it.
const (
	ClassSignIn          Class = "signin"
	ClassSignInFailed    Class = "signin-failed"
	ClassSignOut         Class = "signout"
	ClassAccountCreated  Class = "account-created"
	ClassMethodAdded     Class = "credential-added"
	ClassMethodRemoved   Class = "credential-removed"
	ClassPasswordChanged Class = "password-changed"
	// ClassMethodFailed is a sign-in method that could not be added or
	// changed (UPDATE_CREDENTIAL_ERROR): never credential-added or
	// password-changed (the #1191 hand-off).
	ClassMethodFailed   Class = "credential-failed"
	ClassAccountLocked  Class = "account-locked"
	ClassSessionEnded   Class = "session-ended"
	ClassIdentityChange Class = "identity-change"
)

// SessionClasses are the 11 session-event classes, in the order the activity
// view names them. The read routes' view=sessions reads these only.
var SessionClasses = []Class{
	ClassSignIn, ClassSignInFailed, ClassSignOut, ClassAccountCreated, ClassMethodAdded,
	ClassMethodRemoved, ClassPasswordChanged, ClassMethodFailed, ClassAccountLocked,
	ClassSessionEnded, ClassIdentityChange,
}

// CapabilityIdentityService is Record.Capability for an identity-change the
// api made under no person, or did not make at all: it goes to the actions
// budget (AR §9).
const CapabilityIdentityService = "identity-service"

// SignInDetail is a user event's detail: the vendor-neutral kind of sign-in
// method it names (profile's kinds), and the identity service's error code.
// Both are codes; neither is ever a name, an address or a secret.
type SignInDetail struct {
	CredentialType string `json:"credentialType,omitempty"`
	Error          string `json:"error,omitempty"`
}

// AdminDetail is an identity-change's detail: the resource path under the
// realm that the change touched. It holds ids only; the change's
// representation is never stored (AdminEventsDetailsEnabled is off).
type AdminDetail struct {
	Path string `json:"path,omitempty"`
}

func (SignInDetail) auditDetail() {}
func (AdminDetail) auditDetail()  {}

// sessionClassNames is SessionClasses as the store's filter takes them.
func sessionClassNames() []string {
	out := make([]string, 0, len(SessionClasses))
	for _, c := range SessionClasses {
		out = append(out, string(c))
	}
	return out
}
