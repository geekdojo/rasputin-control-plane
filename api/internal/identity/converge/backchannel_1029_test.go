package converge

import (
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/flows"
)

// upgradeInputs are an api's converge inputs at v2026.12.0 with the doors on:
// the console's and the account's redirect URIs and back-channel URLs, and no
// app client.
func upgradeInputs() Inputs {
	return Inputs{
		InstallName: "Home",
		RedirectURIs: map[string][]string{
			"rasputin-console": {"https://ci.local/api/auth/callback"},
			"rasputin-account": {"https://signin.ci.internal/api/auth/callback"},
		},
		BackchannelLogoutURLs: map[string]string{
			"rasputin-console": "https://127.0.0.1/api/identity/backchannel/rasputin-console",
			"rasputin-account": "https://127.0.0.1/api/identity/backchannel/rasputin-account",
		},
	}
}

// upgradeHash is NewDesired(upgradeInputs()).Hash() as computed at the base
// SHA 510a7bda, before the back-channel rule moved to flows.
const upgradeHash = "c3dfb9d5655750279ff03e26c3e3512bc8ae25839fa975bf4918e4ad9d312c67"

// TC-1029-10 (the own clients' half) and TC-1029-35: converge holds no
// back-channel rule of its own; the own clients render through
// flows.BackchannelAttributes, and an upgrade from v2026.12.0 leaves their
// desired state byte-identical, so nothing is rewritten.
func TestBackchannel_TC1029_10_35_OwnClientsUnchanged(t *testing.T) {
	d := NewDesired(upgradeInputs())
	if got := d.Hash(); got != upgradeHash {
		t.Errorf("own clients' desired hash = %s, want the base SHA's %s", got, upgradeHash)
	}
	for c, u := range upgradeInputs().BackchannelLogoutURLs {
		if !equalMaps(d.ClientAttributes[c], flows.BackchannelAttributes(u)) {
			t.Errorf("%s attributes = %v, want flows.BackchannelAttributes(%q)", c, d.ClientAttributes[c], u)
		}
	}
	if AttrBackchannelURL != flows.AttrBackchannelURL || AttrBackchannelSession != flows.AttrBackchannelSession {
		t.Error("converge's attribute names differ from flows'")
	}
}
