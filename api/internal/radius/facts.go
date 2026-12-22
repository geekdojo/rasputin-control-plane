package radius

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"github.com/geekdojo/rasputin-control-plane/secret"
)

// Transport is how a registered device speaks RADIUS to the server.
type Transport string

// The transports (geekdojo/geekdojo-brain#1045).
const (
	// TransportUDP is RADIUS over UDP with the device's shared secret
	// (PolicyException geekdojo/geekdojo-brain#1199).
	TransportUDP Transport = "udp"
	// TransportRadSec is RADIUS over TLS (RFC 6614) on 2083/tcp, with the
	// device's gear certificate.
	TransportRadSec Transport = "radsec"
)

// Client is one registered device RADIUS answers: a NAS, an access point or
// a switch.
type Client struct {
	// Device is the device's id, uses and profile; its id names the client
	// section (its shortname), so every bridge call says which device asked.
	Device
	// Addr is the source address, or the range of up to 256 addresses, its
	// requests come from: a /24 to /32 IPv4 prefix.
	Addr netip.Prefix `json:"addr"`
	// Transport is udp or radsec; "" is udp.
	Transport Transport `json:"transport"`
	// Secret is its shared secret, UDP only. It is never part of the facts'
	// JSON, so it never reaches the label hash; a changed secret arrives
	// with a new DeviceGeneration.
	Secret secret.Value `json:"-"`
}

// IsRadSec reports whether c speaks RADIUS over TLS.
func (c Client) IsRadSec() bool { return c.Transport == TransportRadSec }

// ErrStoreUnavailable is a DeviceSource that could not read some devices'
// secrets because the secret store did not answer: sealed, uninitialised,
// unreachable, or a context end. Devices then returns every other device
// with an error wrapping it (F-1045-08), and the converger keeps a running
// generation rather than drop the devices it could not read.
var ErrStoreUnavailable = errors.New("radius: the secret store is unavailable, so some devices' shared secrets could not be read")

// DeviceSource is the registered devices: the seam Identity 9.4's registry
// (geekdojo/geekdojo-brain#1045) implements. gen moves on every change. A
// list returned with an error wrapping ErrStoreUnavailable is partial: every
// device whose secret could be read is in it.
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

// Seen records nothing: there is no device to have been heard from.
func (NoDevices) Seen(context.Context, string, time.Time) error { return nil }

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
