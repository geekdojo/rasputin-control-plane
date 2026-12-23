package identitytest

// CI-R10 (radius.md §14, geekdojo/geekdojo-brain#1046, Identity 9.5): a
// Disconnect-Request the product's Disconnector sends to a FreeRADIUS DAE
// responder is ACKed and recorded, and an unauthentic one is dropped and
// recorded unconfirmed.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/accounts"
	"github.com/geekdojo/rasputin-control-plane/api/internal/lanaddr"
	"github.com/geekdojo/rasputin-control-plane/api/internal/radius"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secrets"
)

// storeDisconnector is a Disconnector over store and accounts whose
// sessions go to no device: the identity cases that revoke a credential
// but record no session from accounting. Its secrets and LAN are refused
// and empty, so a case that did record a session would see it unreachable.
func storeDisconnector(store *radius.Store, accts *radius.KeycloakAccounts, rand io.Reader, log *slog.Logger) (*radius.Disconnector, error) {
	return radius.NewDisconnector(radius.DisconnectorDeps{
		State: store, Sessions: store, Devices: store, Accounts: accts, Secrets: refusedSecrets{},
		LAN: func() lanaddr.Snapshot { return lanaddr.Snapshot{} }, Now: time.Now, Rand: rand, Log: log,
		Reply: radius.DisconnectReplyTimeout,
	})
}

// refusedSecrets refuses every read.
type refusedSecrets struct{}

func (refusedSecrets) Read(context.Context, secrets.Actor, secrets.Ref) (secrets.Secret, error) {
	return secrets.Secret{}, errors.New("identitytest: no device secret is held here")
}

// The CI-R10 responder: the pinned FreeRADIUS image's own DAE listener
// (sites-available/coa, port 3799), at the probe address on the server's
// bridge, knowing the bridge's gateway, which is the address the runner
// sends from.
const (
	daeGateway     = "10.255.18.1"
	daeServerIP    = "10.255.18.2"
	daeOtherSecret = "identitytest-dae-other-1046"
	daeReady       = "Ready to process requests"
	daePollEvery   = 200 * time.Millisecond
)

// startResponder runs the DAE responder, knowing the gateway by secret, and
// returns its container id once it logs that it is ready.
func startResponder(ctx context.Context, s *RenderedServer, secret string) (string, error) {
	script := `ln -s ../sites-available/coa /etc/raddb/sites-enabled/coa && ` +
		`printf 'client controlplane {\n ipaddr = %s\n secret = %s\n}\n' "$1" "$2" >> /etc/raddb/clients.conf && ` +
		`exec /opt/sbin/radiusd -X`
	id, err := s.rig.docker.runDetached(ctx, "--name", s.rig.name+"-dae", "--label", s.rig.label, "--network", radius.NetworkName,
		"--ip", renderedProbeIP, "--entrypoint", "sh", FreeRADIUSImage, "-c", script, "sh", daeGateway, secret)
	if err != nil {
		return "", fmt.Errorf("start the DAE responder: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, radiusCallBound)
	defer cancel()
	for {
		if strings.Contains(s.rig.docker.logs(ctx, id, "50"), daeReady) {
			return id, nil
		}
		select {
		case <-ctx.Done():
			return id, fmt.Errorf("the DAE responder never logged %q: %s", daeReady, s.rig.docker.logs(context.Background(), id, "30"))
		case <-time.After(daePollEvery):
		}
	}
}

// fromResponder runs radclient inside the responder, so the request comes
// from the probe address, the registered device.
func fromResponder(ctx context.Context, s *RenderedServer, id string, req RadiusRequest) (RadiusReply, replyDump, error) {
	ctx, cancel := context.WithTimeout(ctx, radiusCallBound)
	defer cancel()
	out, err := s.rig.docker.exec(ctx, id, radclientArgs(daeServerIP, req)...)
	reply, cerr := classifyRadclient(out, err)
	if cerr != nil {
		return reply, replyDump{}, fmt.Errorf("%w: %s", cerr, out)
	}
	d, err := parseReply(string(out))
	return reply, d, err
}

// tc1046_28 is TC-1046-28 (CI-R10): a gear-read person signs in by PAP
// from a registered device, which accounts the session with the accept's
// Class; disabling them runs the product's network step, whose Disconnect
// the stock FreeRADIUS DAE responder ACKs, and the session is gone. With
// the responder's secret changed, the Disconnect is dropped: unreachable,
// the session marked and the warning raised.
func tc1046_28(ctx context.Context, b *bridgeRig, s *RenderedServer) error {
	rr, done, err := newRenderedRegistry(ctx, s)
	if err != nil {
		return err
	}
	var responder string
	defer func() {
		if responder != "" {
			_ = s.rig.docker.rm(context.Background(), responder)
		}
	}()
	err = func() error {
		if responder, err = startResponder(ctx, s, registrySecret); err != nil {
			return err
		}
		device, err := rr.add(ctx, renderedProbeIP+"/32", registrySecret)
		if err != nil {
			return err
		}
		const pw = "identitytest-dae-password-1046"
		f, err := b.account(ctx, "r10", fixtureSpec{grants: []radius.Level{radius.LevelGearRead}, password: pw})
		if err != nil {
			return err
		}
		start := func(session string) error {
			reply, d, err := fromResponder(ctx, s, responder, RadiusRequest{Code: "auth", Secret: registrySecret, Attrs: []string{
				`User-Name = "` + f.name + `"`, `User-Password = "` + pw + `"`}})
			if err != nil || reply != AccessAccept {
				return fmt.Errorf("PAP from the device: %v, %v (%s)", reply, err, d.key())
			}
			class := ""
			for _, a := range d.attrs {
				if v, ok := strings.CutPrefix(a, "Class = "); ok {
					class = v
				}
			}
			if class == "" {
				return fmt.Errorf("the accept carries no Class: %s", d.key())
			}
			if reply, d, err := fromResponder(ctx, s, responder, RadiusRequest{Code: "acct", Port: 1813, Secret: registrySecret, Attrs: []string{
				`User-Name = "` + f.name + `"`, "Acct-Status-Type = Start", `Acct-Session-Id = "` + session + `"`,
				`Calling-Station-Id = "02-00-00-00-10-46"`, "Class = " + class}}); err != nil || reply != AccountingResponse {
				return fmt.Errorf("the Accounting-Request Start: %v, %v (%s)", reply, err, d.key())
			}
			got, err := s.Store().SessionsFor(ctx, f.id)
			if err != nil {
				return err
			}
			for _, row := range got {
				if row.SessionID == session && row.Device == device && row.NASIP == renderedProbeIP && row.Level == radius.LevelGearRead {
					return nil
				}
			}
			return fmt.Errorf("the Start recorded %+v, want %s from %s on %s", got, session, renderedProbeIP, device)
		}
		if err := start("identitytest-dae-1"); err != nil {
			return err
		}

		// The product's network step, as the revoker runs it for a Disable.
		keycloak, err := radius.NewKeycloakAccounts(b.fixtures, baselineRealm, b.rig.cfg.Rand)
		if err != nil {
			return err
		}
		users, err := accounts.NewUsers(accounts.UsersDeps{Admin: b.fixtures, Realm: baselineRealm, ConsoleClient: baselineConsole})
		if err != nil {
			return err
		}
		dc, err := radius.NewDisconnector(radius.DisconnectorDeps{
			State: s.Store(), Sessions: s.Store(), Devices: s.Store(), Accounts: keycloak, Secrets: rr.svc,
			LAN: func() lanaddr.Snapshot {
				return lanaddr.Snapshot{Usable: []lanaddr.Addr{{IP: net.ParseIP(daeGateway).To4(), Link: "bridge", Index: 1, Bits: 29}}}
			},
			Now: time.Now, Rand: b.rig.cfg.Rand, Log: b.rig.log, Reply: radius.DisconnectReplyTimeout,
		})
		if err != nil {
			return err
		}
		hook, err := radius.NewNetworkHook(keycloak, users, &sync.Mutex{}, dc)
		if err != nil {
			return err
		}
		if err := b.update(ctx, f, func(rep, _ map[string]any) { rep["enabled"] = false }); err != nil {
			return err
		}
		target := "radius-device:" + device
		out, err := hook.Revoke(ctx, f.id, accounts.Disable)
		if err != nil || out.Outcome != "ended" || len(out.Targets) != 1 || out.Targets[0] != (accounts.TargetResult{Target: target, Result: accounts.Delivered}) {
			return fmt.Errorf("the Disable's network step: %+v, %v; want ended with %s delivered", out, err, target)
		}
		if got, err := s.Store().SessionsFor(ctx, f.id); err != nil || len(got) != 0 {
			return fmt.Errorf("after the ACK the sessions are %+v, %v; want none", got, err)
		}
		logs := s.rig.docker.logs(ctx, responder, "200")
		for _, want := range []string{"Received Disconnect-Request", "from " + daeGateway + ":", "Sent Disconnect-ACK"} {
			if !strings.Contains(logs, want) {
				return fmt.Errorf("the responder never logged %q: %s", want, logs)
			}
		}

		// The failure leg: the responder knows another secret.
		if err := s.rig.docker.rm(ctx, responder); err != nil {
			return err
		}
		if responder, err = startResponder(ctx, s, daeOtherSecret); err != nil {
			return err
		}
		if err := b.update(ctx, f, func(rep, _ map[string]any) { rep["enabled"] = true }); err != nil {
			return err
		}
		if err := start("identitytest-dae-2"); err != nil {
			return fmt.Errorf("the second session (the server still knows the device's own secret): %w", err)
		}
		if err := b.update(ctx, f, func(rep, _ map[string]any) { rep["enabled"] = false }); err != nil {
			return err
		}
		out, err = hook.Revoke(ctx, f.id, accounts.Disable)
		if err != nil || len(out.Targets) != 1 || out.Targets[0] != (accounts.TargetResult{Target: target, Result: accounts.Unreachable}) {
			return fmt.Errorf("the Disable with the secrets differing: %+v, %v; want %s unreachable", out, err, target)
		}
		got, err := s.Store().SessionsFor(ctx, f.id)
		if err != nil || len(got) != 1 || got[0].Unconfirmed.IsZero() {
			return fmt.Errorf("after the drop the sessions are %+v, %v; want one, marked", got, err)
		}
		alerts := dc.Alerts(ctx, time.Now())
		if len(alerts) != 1 || alerts[0].ID != "radius:disconnect-unconfirmed:"+device+":"+f.id {
			return fmt.Errorf("the warnings are %+v, want the unconfirmed sign-off", alerts)
		}
		if logs := s.rig.docker.logs(ctx, responder, "200"); !strings.Contains(logs, "invalid Message-Authenticator") {
			return fmt.Errorf("the responder did not drop the Disconnect for its Message-Authenticator: %s", logs)
		}
		return nil
	}()
	return errors.Join(err, done())
}
