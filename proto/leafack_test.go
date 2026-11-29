package proto

import (
	"encoding/json"
	"strings"
	"testing"
)

// TC-1153-18: AppLeafAck.UpstreamDetail is compatible with old builds both
// ways: absent when empty, empty from an old agent, ignored by an old api.
func TestAppLeafAck_UpstreamDetailWireCompat(t *testing.T) {
	b, err := json.Marshal(AppLeafAck{OK: true})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "upstreamDetail") {
		t.Errorf("empty UpstreamDetail marshals as %s, want no upstreamDetail key", b)
	}

	var fromOld AppLeafAck
	if err := json.Unmarshal([]byte(`{"ok":true}`), &fromOld); err != nil {
		t.Fatal(err)
	}
	if !fromOld.OK || fromOld.UpstreamDetail != "" {
		t.Errorf("old agent ack decodes to %+v, want OK with empty UpstreamDetail", fromOld)
	}

	// The previous release's AppLeafAck, field for field.
	type previousAppLeafAck struct {
		OK     bool   `json:"ok"`
		Detail string `json:"detail,omitempty"`
	}
	newAck, err := json.Marshal(AppLeafAck{OK: true, UpstreamDetail: "the reason"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(newAck), `"upstreamDetail":"the reason"`) {
		t.Errorf("new ack marshals as %s, want upstreamDetail carried", newAck)
	}
	var old previousAppLeafAck
	if err := json.Unmarshal(newAck, &old); err != nil {
		t.Fatalf("old api decoding a new ack: %v", err)
	}
	if !old.OK {
		t.Errorf("old api decoded %+v, want OK", old)
	}
}
