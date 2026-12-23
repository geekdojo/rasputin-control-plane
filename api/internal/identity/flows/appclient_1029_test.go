package flows

import (
	"maps"
	"testing"
)

// TC-1029-10 (the flows half): an app client with a back-channel URL renders
// the URL and the session flag; one without renders exactly the URL held
// absent and no session flag, which is BackchannelAttributes(""), the rule
// the own clients use.
func TestRenderAppClient_TC1029_10_Backchannel(t *testing.T) {
	const u = "https://127.0.0.1/api/identity/backchannel/app-" + testAppID
	declaring := confidentialApp()
	declaring.BackchannelURL = u
	got := RenderAppClient(declaring).Attributes
	if got[AttrBackchannelURL] != u || got[AttrBackchannelSession] != "true" {
		t.Errorf("declaring: url %q session %q", got[AttrBackchannelURL], got[AttrBackchannelSession])
	}
	plain := RenderAppClient(confidentialApp()).Attributes
	if v, ok := plain[AttrBackchannelURL]; !ok || v != "" {
		t.Errorf("non-declaring: url %q present %v, want held absent", v, ok)
	}
	if _, ok := plain[AttrBackchannelSession]; ok {
		t.Error("non-declaring: the session flag is owned")
	}
	if !maps.Equal(BackchannelAttributes(""), map[string]string{AttrBackchannelURL: ""}) ||
		!maps.Equal(BackchannelAttributes(u), map[string]string{AttrBackchannelURL: u, AttrBackchannelSession: "true"}) {
		t.Error("BackchannelAttributes differs from the rule")
	}
	if RenderAppClient(declaring).Hash() == RenderAppClient(confidentialApp()).Hash() {
		t.Error("the back-channel URL does not change the client's hash")
	}
}
