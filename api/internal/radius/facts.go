package radius

import (
	"context"
	"net/netip"

	"github.com/geekdojo/rasputin-control-plane/secret"
)

// Client is one registered device RADIUS answers: a NAS, an access point or
// a switch.
type Client struct {
	// Device is the device's id, uses and profile; its id names the client
	// section (its shortname), so every bridge call says which device asked.
	Device
	// Addr is the source address its requests come from.
	Addr netip.Addr `json:"addr"`
	// Secret is its shared secret. It is never part of the facts' JSON, so
	// it never reaches the label hash; a changed secret arrives with a new
	// DeviceGeneration.
	Secret secret.Value `json:"-"`
}

// DeviceSource is the registered devices: the seam Identity 9.4's registry
// (geekdojo/geekdojo-brain#1045) implements. gen moves on every change.
type DeviceSource interface {
	Devices(ctx context.Context) (gen int64, clients []Client, radsec bool, err error)
}

// NoDevices is the DeviceSource until the registry exists: no device is
// registered, so every request source is an unknown client and is dropped.
type NoDevices struct{}

// Devices returns no devices.
func (NoDevices) Devices(context.Context) (int64, []Client, bool, error) { return 0, nil, false, nil }

// DeviceInfo finds no device.
func (NoDevices) DeviceInfo(context.Context, string) (Device, error) {
	return Device{}, ErrDeviceNotFound
}

// Facts are everything a generation is built from. A change in any of them
// changes the label hash, and only a changed hash recreates the container.
// The Wi-Fi names are not a fact: the server never reads them.
type Facts struct {
	Enabled          bool         `json:"enabled"`
	PasswordWiFi     bool         `json:"passwordWifi"`
	LANIPs           []netip.Addr `json:"lanIps"`
	CAFingerprint    string       `json:"caFingerprint"`
	LeafFingerprint  string       `json:"leafFingerprint"`
	ImageID          string       `json:"imageId"`
	DeviceGeneration int64        `json:"deviceGeneration"`
	Devices          []Client     `json:"devices"`
	RadSec           bool         `json:"radsec"`
	// BridgeURL is where FreeRADIUS reaches the api's RADIUS routes,
	// BridgeKeySPKI the key it presents there, and
	// ControlplaneCAFingerprint the CA it verifies the api's leaf by.
	BridgeURL                 string `json:"bridgeUrl"`
	BridgeKeySPKI             string `json:"bridgeKeySpki"`
	ControlplaneCAFingerprint string `json:"controlplaneCaFingerprint"`
}
