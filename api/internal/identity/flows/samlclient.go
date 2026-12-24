package flows

// The outside SAML clients (geekdojo/geekdojo-brain#1032, Identity 7.8;
// app-sso.md §10): a server or a network device an administrator adds by its
// entity ID and its exact assertion consumer addresses. It renders to the
// same AppClientRules an app client does, so converge's one app-client path
// applies and reads it back.

import "slices"

// ProtocolSAML is an outside SAML client's protocol.
const ProtocolSAML = "saml"

// SAMLRoleMapperName is an outside SAML client's one attribute mapper.
const SAMLRoleMapperName = "rasputin role"

// SAMLClient is what the api knows about one outside SAML client.
type SAMLClient struct {
	// EntityID is the service provider's entity ID: the AuthnRequest's
	// Issuer, which Keycloak matches as the client's id.
	EntityID string
	// Name is the client's display name.
	Name string
	// ACS are the exact assertion consumer addresses; the first is the one
	// the response is posted to.
	ACS []string
	// RoleAttribute is the SAML attribute name the role is sent under; ""
	// sends none.
	RoleAttribute string
	// Device is a network device, which signs in on network grants
	// (NetworkDevices); otherwise a server, on the app role (AppClients).
	Device bool
}

// samlAbsent are the SAML attributes an outside client holds absent:
// single logout, the SOAP and artifact endpoints, the metadata descriptor and
// IdP-initiated sign-in.
var samlAbsent = []string{
	"saml_single_logout_service_url_post", "saml_single_logout_service_url_redirect",
	"saml_single_logout_service_url_soap", "saml_single_logout_service_url_artifact",
	"saml_artifact_resolution_service_url", "saml_artifact_binding_url",
	"saml_assertion_consumer_url_redirect", "saml_assertion_consumer_url_artifact",
	"saml.metadata.descriptor.url", "saml.use.metadata.descriptor.url",
	"saml_idp_initiated_sso_url_name", "saml_idp_initiated_sso_relay_state",
}

// RenderSAMLClient is the client s renders to: requests unsigned, responses
// and assertions signed RSA-SHA256, the name ID the sign-in name, POST only,
// and at most the one role attribute mapper (auth-register E100).
func RenderSAMLClient(s SAMLClient) AppClientRules {
	r := AppClientRules{
		ClientID:     s.EntityID,
		Protocol:     ProtocolSAML,
		Name:         s.Name,
		Switches:     appClientSwitches(false),
		RedirectURIs: sortedUnique(s.ACS),
		WebOrigins:   []string{},
		Attributes: map[string]string{
			"saml.server.signature":     "true",
			"saml.assertion.signature":  "true",
			"saml.signature.algorithm":  "RSA_SHA256",
			"saml.client.signature":     "false",
			"saml.encrypt":              "false",
			"saml.artifact.binding":     "false",
			"saml.force.post.binding":   "true",
			"saml_name_id_format":       "username",
			"saml_force_name_id_format": "true",
		},
		DefaultScopes:  []string{},
		OptionalScopes: []string{},
		Mappers:        []AppMapper{},
		Binding:        AppClients,
	}
	if len(s.ACS) > 0 {
		r.Attributes["saml_assertion_consumer_url_post"] = s.ACS[0]
	}
	for _, k := range samlAbsent {
		r.Attributes[k] = ""
	}
	attr := AppRoleAttribute
	if s.Device {
		r.Binding, attr = NetworkDevices, attrNetwork
	}
	if s.RoleAttribute != "" {
		// The config holds only keys with a value: the identity service drops
		// a key whose value is "" when it stores a mapper (measured against
		// the pinned 26.8.2, F-1032-21), so a "" key would never read back
		// equal and converge would refuse the client.
		r.Mappers = append(r.Mappers, AppMapper{
			Name: SAMLRoleMapperName, Protocol: ProtocolSAML, ProtocolMapper: "saml-user-attribute-mapper",
			Config: map[string]string{
				"user.attribute": attr, "attribute.name": s.RoleAttribute,
				"attribute.nameformat": "Basic", "aggregate.attrs": "false",
			},
		})
	}
	return r
}

// SAMLAbsentAttributes are the SAML attributes an outside client holds
// absent, in a fixed order.
func SAMLAbsentAttributes() []string { return slices.Clone(samlAbsent) }
