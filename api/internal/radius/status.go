package radius

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/geekdojo/rasputin-control-plane/proto"
)

// The RADIUS tab's read (geekdojo/geekdojo-brain#1047, Identity 9.6): what
// an administrator sees of RADIUS, computed on read from the stored state,
// the registered devices and RADIUS's own alert. It holds no device's
// shared secret: a row never has one (store.go), and nothing here reads the
// secret store.

// The states the RADIUS tab's status strip shows while RADIUS is enabled.
const (
	// StateRunning is a recorded converge and no not-running alert.
	StateRunning = "running"
	// StateNotRunning is RADIUS's not-running alert; its detail says why.
	StateNotRunning = "not_running"
	// StateStarting is no converge recorded since RADIUS was enabled.
	StateStarting = "starting"
)

// statusStore is the slice of Store the status reads.
type statusStore interface {
	Get(ctx context.Context) (State, error)
	ListDevices(ctx context.Context) (int64, []DeviceRow, error)
}

// StatusDeps are the status read's collaborators, from the composition
// root: the one store, RADIUS's own alert source (Converger.Alerts), the
// cluster id the server certificate is named from (empty on a dev run, as
// the converger takes it), and the clock the alerts are read at.
type StatusDeps struct {
	Store     statusStore
	Alerts    func(ctx context.Context, now time.Time) []proto.Alert
	ClusterID string
	Now       func() time.Time
}

// Status is the RADIUS tab's read.
type Status struct{ d StatusDeps }

// NewStatus checks d and returns the read.
func NewStatus(d StatusDeps) (*Status, error) {
	if d.Store == nil || d.Alerts == nil || d.Now == nil {
		return nil, errors.New("radius: NewStatus: a collaborator is missing")
	}
	return &Status{d: d}, nil
}

// DeviceUses is a device's uses as the read shows them.
type DeviceUses struct {
	Gear   bool `json:"gear"`
	Access bool `json:"access"`
}

// DeviceView is one registered device as an administrator sees it: never
// its shared secret, which no row holds.
type DeviceView struct {
	ID      string     `json:"id"`
	Name    string     `json:"name"`
	Address string     `json:"address"`
	Uses    DeviceUses `json:"uses"`
	// Transport is udp or radsec; a udp device always has its shared
	// secret set, since a device is saved only with one.
	Transport string `json:"transport"`
	// Profile is the device's custom attributes, by level, in the form the
	// edit route takes back.
	Profile        profileJSON `json:"profile"`
	DisconnectPort int         `json:"disconnectPort"`
	// Moved is a device that may still point at an address the control
	// plane no longer has.
	Moved bool `json:"moved"`
}

// AdminView is the RADIUS tab's read. State, Detail and DisableWarning are
// set only while RADIUS is enabled.
type AdminView struct {
	Enabled         bool         `json:"enabled"`
	State           string       `json:"state,omitempty"`
	Detail          string       `json:"detail,omitempty"`
	PasswordWiFi    bool         `json:"passwordWifi"`
	WiFiNames       []string     `json:"wifiNames"`
	CertificateName string       `json:"certificateName"`
	AuthPort        int          `json:"authPort"`
	AccountingPort  int          `json:"accountingPort"`
	DisableWarning  string       `json:"disableWarning,omitempty"`
	Devices         []DeviceView `json:"devices"`
}

// Admin reads RADIUS's state, its devices and its alert. A store that
// cannot be read is an error; the alert is read only while RADIUS is
// enabled, at the injected clock.
func (s *Status) Admin(ctx context.Context) (AdminView, error) {
	st, err := s.d.Store.Get(ctx)
	if err != nil {
		return AdminView{}, fmt.Errorf("radius: read the state: %w", err)
	}
	_, rows, err := s.d.Store.ListDevices(ctx)
	if err != nil {
		return AdminView{}, fmt.Errorf("radius: read the devices: %w", err)
	}
	v := AdminView{
		Enabled: st.Enabled, PasswordWiFi: st.PasswordWiFi, WiFiNames: slices.Clone(st.WiFiNames),
		CertificateName: proto.RadiusServerName(s.d.ClusterID), AuthPort: AuthPort, AccountingPort: AccountingPort,
		Devices: make([]DeviceView, 0, len(rows)),
	}
	if v.WiFiNames == nil {
		v.WiFiNames = []string{}
	}
	for _, r := range rows {
		v.Devices = append(v.Devices, deviceView(r))
	}
	if st.Enabled {
		v.State, v.Detail = s.state(ctx, st)
		v.DisableWarning = DisableWarning
	}
	return v, nil
}

// state is the strip's state and detail while RADIUS is enabled: starting
// before a converge is recorded, not running with the alert's detail while
// RADIUS's alert is raised, running otherwise.
func (s *Status) state(ctx context.Context, st State) (string, string) {
	if st.Outcome == "" {
		return StateStarting, ""
	}
	for _, a := range s.d.Alerts(ctx, s.d.Now()) {
		if a.ID == AlertNotRunning {
			return StateNotRunning, a.Detail
		}
	}
	return StateRunning, ""
}

// deviceView is r as an administrator sees it.
func deviceView(r DeviceRow) DeviceView {
	p := profileJSON{}
	for lvl, attrs := range r.Profile.Custom {
		for _, a := range attrs {
			p[lvl] = append(p[lvl], attrJSON(a))
		}
	}
	return DeviceView{
		ID: r.ID, Name: r.Name, Address: clientIPAddr(r.Address),
		Uses: DeviceUses{Gear: r.Uses.Gear, Access: r.Uses.Access}, Transport: string(r.Transport),
		Profile: p, DisconnectPort: r.DisconnectPort, Moved: r.Moved,
	}
}
