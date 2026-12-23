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
// SHA 510a7bda, before the back-channel rule moved to flows (then
// c3dfb9d5…), less the retired administering flow and with the network
// gate admitting gear-read alone (geekdojo/geekdojo-brain#1032; Bryce,
// 2026-12-23: "gear-administrator no longer exists"): computed at 496f2170
// with Rules.Flows["rasputin-signin-administering"] deleted and the
// network-devices gate's pattern set to ^gear-read$, which are the only
// changes #1032 makes to this desired state.
const upgradeHash = "eb691a0b299b3f81147ca4a42b345dc42655b6384546e1e2640ce1f21a1366fd"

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
