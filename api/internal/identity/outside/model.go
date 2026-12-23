package outside

import (
	"encoding/json"
	"regexp"
	"strings"

	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
)

// The kinds, protocols, shapes and states a row may hold. A row holding any
// other value is a row fault: a newer release may write one this release
// does not know, and it never binds here.
const (
	KindServer = "server"
	KindDevice = "device"

	ProtocolOIDC = "oidc"
	ProtocolSAML = "saml"

	ShapeRole   = "role"
	ShapeGroups = "groups"

	StateAdding   = "adding"
	StateReady    = "ready"
	StateRemoving = "removing"

	// ClientPublic signs in with PKCE (S256) alone; ClientSecret with a
	// client secret its owner types or generates.
	ClientPublic = "public"
	ClientSecret = "secret"
)

// Spec is an outside app's settings, as its row persists them and its job
// carries them. It never holds a secret: whether one is set is the row's
// secret_set.
type Spec struct {
	Name string `json:"name"`
	// EntityID is a SAML client's entity ID, which is its client id.
	EntityID string `json:"entityId,omitempty"`
	// Client is an OIDC client's type: ClientPublic or ClientSecret.
	Client string `json:"client,omitempty"`
	// RedirectURIs are an OIDC client's exact return addresses;
	// PostLogoutURIs its exact sign-out addresses.
	RedirectURIs   []string `json:"redirectUris,omitempty"`
	PostLogoutURIs []string `json:"postLogoutRedirectUris,omitempty"`
	// ACS are a SAML client's exact assertion consumer addresses.
	ACS []string `json:"acs,omitempty"`
	// RoleAttribute is the SAML attribute the role is sent under; "" sends
	// none.
	RoleAttribute string `json:"roleAttribute,omitempty"`
	// Loopback and Scheme are the declarations an OIDC return address is
	// checked against: http on this computer's own address, and the app's
	// own custom scheme.
	Loopback bool   `json:"loopback,omitempty"`
	Scheme   string `json:"scheme,omitempty"`
}

// app is a row classify read as sound.
type app struct {
	row  Row
	spec Spec
}

// oidcClientID is an OIDC row's client id: ext-<n>.
var oidcClientID = regexp.MustCompile(`^ext-[1-9][0-9]{0,17}$`)

// classify reads row r. A row whose kind, protocol, shape or state is not
// one this release knows, whose spec does not decode or lacks a required
// field, or whose client id is not this release's form is a fault, named by
// the field. The spec is decoded leniently: a field a newer release added is
// ignored.
func classify(r Row) (app, string) {
	switch {
	case r.Kind != KindServer && r.Kind != KindDevice:
		return app{}, "kind"
	case r.Protocol != ProtocolOIDC && r.Protocol != ProtocolSAML:
		return app{}, "protocol"
	case r.Shape != ShapeRole && r.Shape != ShapeGroups:
		return app{}, "shape"
	case r.State != StateAdding && r.State != StateReady && r.State != StateRemoving:
		return app{}, "state"
	case r.Kind == KindDevice && r.Protocol != ProtocolSAML, r.Protocol == ProtocolSAML && r.Shape != ShapeRole:
		return app{}, "kind"
	}
	var s Spec
	if err := json.Unmarshal([]byte(r.Spec), &s); err != nil {
		return app{}, "spec"
	}
	switch r.Protocol {
	case ProtocolOIDC:
		if !oidcClientID.MatchString(r.ClientID) || r.ClientID != r.ID() {
			return app{}, "client_id"
		}
		if s.Name == "" || len(s.RedirectURIs) == 0 || (s.Client != ClientPublic && s.Client != ClientSecret) {
			return app{}, "spec"
		}
	case ProtocolSAML:
		if !strings.Contains(r.ClientID, ":") || s.EntityID != r.ClientID {
			return app{}, "client_id"
		}
		if s.Name == "" || len(s.ACS) == 0 {
			return app{}, "spec"
		}
	}
	return app{row: r, spec: s}, ""
}

// confidential reports whether the app signs in with a client secret.
func (a app) confidential() bool {
	return a.row.Protocol == ProtocolOIDC && a.spec.Client == ClientSecret
}

// rules is what the app's client renders to.
func (a app) rules() flows.AppClientRules {
	if a.row.Protocol == ProtocolSAML {
		return flows.RenderSAMLClient(flows.SAMLClient{EntityID: a.row.ClientID, Name: a.spec.Name, ACS: a.spec.ACS,
			RoleAttribute: a.spec.RoleAttribute, Device: a.row.Kind == KindDevice})
	}
	kind := flows.KindPublic
	if a.confidential() {
		kind = flows.KindOwnerSecret
	}
	r := flows.RenderAppClient(flows.AppClient{
		ClientID: a.row.ClientID, Kind: kind, RedirectURIs: a.spec.RedirectURIs, PostLogoutURIs: a.spec.PostLogoutURIs,
		Scopes: []string{"openid", "email", "profile"}, GroupsShape: a.row.Shape == ShapeGroups,
	})
	r.Name = a.spec.Name
	return r
}

// binding is the flow the app's client signs in by.
func (a app) binding() flows.Variant { return a.rules().Binding }
