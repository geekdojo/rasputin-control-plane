package identitytest_test

// RADIUS's CI gate (geekdojo/geekdojo-brain#1041,
// docs/testing-radius.md): the pinned FreeRADIUS server in its stock state,
// radclient from its image and eapol_test built from the pinned
// wpa_supplicant. It skips without RASPUTIN_IDENTITY_HOME, the image or
// eapol_test, and fails instead when RASPUTIN_IDENTITY_FUNCTIONAL=required,
// as CI's backend job sets it.

import (
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/identitytest"
)

// TestRadius_Rig is not pending: the real server, radclient and eapol_test
// work together, and the delivery control holds (TC-1041-14, TC-1041-15).
func TestRadius_Rig(t *testing.T) {
	rig := pkg.Radius(t)
	if rig == nil {
		return
	}
	if err := rig.ProveDelivery(t.Context()); err != nil {
		t.Fatalf("delivery control: %v", err)
	}

	reply, err := rig.RadclientLoopback(t.Context(), identitytest.RadiusRequest{
		Code: "auth", Secret: identitytest.StockLoopbackSecret,
		Attrs: []string{`User-Name = "identitytest-unknown-user"`, `User-Password = "identitytest-unknown-password"`},
	})
	if err != nil || reply != identitytest.AccessReject {
		t.Errorf("an unknown user from 127.0.0.1 with the stock secret = %v, %v; want Access-Reject", reply, err)
	}

	want := "eapol_test v" + identitytest.WPASupplicantRelease[strings.LastIndexByte(identitytest.WPASupplicantRelease, ':')+1:]
	got, err := rig.EapolVersion(t.Context())
	if err != nil || got != want {
		t.Errorf("eapol_test -v = %q, %v; want %q", got, err, want)
	}
	t.Logf("%s; loopback probe: Access-Reject", got)
}

// TestRadius_CIR runs CI-R1 to CI-R12 (TC-1041-16): the pending rows
// against the stock server, each failing for its written reason, and the
// written ones against the rendered server, which asks the real api bridge
// over the package's identity environment (geekdojo/geekdojo-brain#1043).
// The delivery control comes first, so every no-reply reason is the
// server's own refusal.
func TestRadius_CIR(t *testing.T) {
	rig := pkg.Radius(t)
	if rig == nil {
		return
	}
	if err := rig.ProveDelivery(t.Context()); err != nil {
		t.Fatalf("delivery control: %v", err)
	}
	env := pkg.Env(t)
	if env == nil {
		return
	}
	identitytest.RunCIRCases(t, rig, env)
}

// TestRadius_DeviceIDSent: every call the RADIUS server makes to the api
// names the device, with the server's buffers left in the state that used
// to empty it, and the old configuration loses it there every time
// (radius_deviceid_test.go).
func TestRadius_DeviceIDSent(t *testing.T) {
	rig := pkg.Radius(t)
	if rig == nil {
		return
	}
	identitytest.RunDeviceID(t, rig)
}
