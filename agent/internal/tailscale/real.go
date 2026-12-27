package tailscale

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// RealBackend shells out to the local tailscale CLI. tailscaled must
// already be running (systemd on Linux, the .app on macOS, the Tailscale
// service on Windows).
type RealBackend struct {
	binary string
	trust  TrustInstaller // the node's trust bundle, for a legacy enroll's bundle
	run    cmdRunner      // restart hook; injectable for tests
	log    *slog.Logger
}

// NewRealBackend resolves the tailscale binary path, installing a legacy
// enroll's bundle through trust. Returns an error if the binary is not found,
// or trust or log is nil.
func NewRealBackend(trust TrustInstaller, log *slog.Logger) (*RealBackend, error) {
	if trust == nil || log == nil {
		return nil, errors.New("tailscale: NewRealBackend needs a TrustInstaller and a logger")
	}
	bin, err := exec.LookPath("tailscale")
	if err != nil {
		return nil, fmt.Errorf("tailscale binary not on PATH: %w", err)
	}
	return &RealBackend{binary: bin, trust: trust, run: execRun, log: log}, nil
}

// execRun is the default cmdRunner — runs a binary and returns combined output.
func execRun(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

func (b *RealBackend) Name() string { return "tailscale" }

// TrustFingerprint is the fingerprint of the node's trust bundle — the one
// SSL_CERT_FILE points tailscaled at and the agent's own HTTPS clients read.
func (b *RealBackend) TrustFingerprint() string { return b.trust.Fingerprint() }

// ReloadTrust restarts tailscaled so it re-reads the trust bundle (Go caches
// its cert pool at process start), then waits for its socket so a following
// `tailscale up` does not race the restart.
func (b *RealBackend) ReloadTrust(ctx context.Context) error {
	if err := restartTailscaled(ctx, b.run); err != nil {
		return fmt.Errorf("tailscale: %w", err)
	}
	b.waitForDaemon(ctx)
	return nil
}

func (b *RealBackend) Enroll(ctx context.Context, in EnrollInput) (Status, error) {
	if in.LoginServer == "" || in.AuthKey == "" {
		return Status{}, errors.New("tailscale: login server and auth key are required")
	}
	started := time.Now()
	// An api that predates trust.install carries the bundle here, and only
	// here: trust it before tailscaled dials the self-hosted Headscale's
	// HTTPS leaf. Only restart tailscaled when the bundle actually changed;
	// later enrolls and post-reboot starts already have it on the persistent
	// file. ONE trust mechanism on both images: the bundle file, which the
	// tailscaled service is pointed at with SSL_CERT_FILE (a systemd drop-in
	// on rasputin-os, files/etc/init.d/rasputin-tailscale on the OpenWrt
	// firewall) — see restart.go (geekdojo/geekdojo-brain#542).
	if len(in.LegacyTrustBundlePEM) > 0 {
		changedFile, err := b.trust.Install(in.LegacyTrustBundlePEM)
		if err != nil {
			return Status{}, fmt.Errorf("tailscale: install trust bundle: %w", err)
		}
		if changedFile {
			b.log.InfoContext(ctx, "rasputin-agent: trust bundle installed from mesh.enroll; restarting tailscaled")
			if err := restartTailscaled(ctx, b.run); err != nil {
				if ctx.Err() != nil {
					return Status{}, fmt.Errorf("tailscale: restarting tailscaled had not finished when the enroll deadline expired, %s after the enroll began: %w",
						tidyDuration(time.Since(started)), err)
				}
				return Status{}, fmt.Errorf("tailscale: %w", err)
			}
			b.waitForDaemon(ctx)
		}
	}
	args := upArgs(in)
	// `tailscale up --auth-key` blocks until tailscaled reports Running —
	// i.e. until Headscale has answered the login — and says nothing while
	// it waits. When ctx expires first, CommandContext kills it (SIGKILL: the
	// default Cancel is Process.Kill) and Run returns the bare "signal:
	// killed" with an empty stderr, which is all e3bench-compute1 had to say
	// for itself on 2026-09-05 (geekdojo/geekdojo-brain#402). ctx.Err() is
	// the tell — the ExitError wins over the context error in Run's return
	// value — so it is checked explicitly and the kill is named for what it
	// is: which command, after how long, under what deadline, and what
	// tailscaled says now.
	cmd := exec.CommandContext(ctx, b.binary, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	// Once killed, do not sit on the stderr pipe waiting for EOF: the CLI
	// forks nothing, but a hung one is exactly the case being handled.
	cmd.WaitDelay = upWaitDelay
	upStarted := time.Now()
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return Status{}, b.enrollKilledByDeadline(ctx, in.LoginServer, started, upStarted)
		}
		return Status{}, fmt.Errorf("tailscale up: %w (stderr=%s)", err, redactAuthKey(stderr.String(), in.AuthKey))
	}
	return b.Status(ctx)
}

// upArgs is the `tailscale up` argument list for an enroll. Both settings are
// always written out: `tailscale up` defaults --accept-dns to true, and
// --reset restores every flag not given, so an omitted false would turn the
// setting on (geekdojo/geekdojo-brain#984).
//
// The pre-auth key rides on the command line (legacy under LOG-SECRETS):
// `tailscale up` takes it only as an argument or as a file: reference.
func upArgs(in EnrollInput) []string {
	args := []string{
		"up",
		"--login-server=" + in.LoginServer,
		"--auth-key=" + in.AuthKey,
		"--reset", // start from a clean state — matches the saga's intent
	}
	if in.Hostname != "" {
		args = append(args, "--hostname="+in.Hostname)
	}
	if len(in.AdvertiseRoutes) > 0 {
		args = append(args, "--advertise-routes="+strings.Join(in.AdvertiseRoutes, ","))
	}
	return append(args,
		"--accept-dns="+strconv.FormatBool(in.AcceptDNS),
		"--accept-routes="+strconv.FormatBool(in.AcceptRoutes),
	)
}

// upWaitDelay is how long Run may sit on `tailscale up`'s stderr pipe after
// the kill before giving up on it. Named, because it is the difference the
// deadline tests measure: when the kill lands on the process holding the
// pipes, Run returns at the deadline; when it does not — a child that
// outlived its shell — Run returns a whole upWaitDelay later. A test that
// tells those two apart has to know this value, so it reads it here rather
// than carrying a copy.
const upWaitDelay = 2 * time.Second

// enrollKilledByDeadline is the error for a `tailscale up` that the enroll
// deadline killed while it was still waiting on the login. It carries what
// an operator needs without the agent log: how long the CLI ran, the
// deadline that ended it, how much of that deadline the trust bundle install and
// tailscaled restart had already used, which Headscale it was waiting on,
// and what tailscaled reports now — on a fresh, short context, since the
// one that fired can run nothing.
func (b *RealBackend) enrollKilledByDeadline(ctx context.Context, loginServer string, started, upStarted time.Time) error {
	ran := tidyDuration(time.Since(upStarted))
	deadline := "the enroll deadline"
	if dl, ok := ctx.Deadline(); ok {
		deadline = fmt.Sprintf("the %s enroll deadline", tidyDuration(dl.Sub(started)))
	}
	prep := ""
	if spent := upStarted.Sub(started); spent >= time.Second {
		prep = fmt.Sprintf(" (%s of it had gone to installing the trust bundle and restarting tailscaled)", tidyDuration(spent))
	}
	probeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	state := "tailscaled's state could not be read afterwards"
	if s, err := b.statusJSON(probeCtx); err == nil && s.BackendState != "" {
		state = "tailscaled reports " + s.BackendState
	}
	if strings.HasPrefix(state, "tailscaled reports Running") {
		// The login landed as the CLI was being killed. Say so rather than
		// claim Headscale never answered; the retry finds the node enrolled.
		return fmt.Errorf("tailscale up killed after %s by %s while still running%s; headscale at %s answered the login only as the CLI was killed — %s, so a retry will find the node enrolled",
			ran, deadline, prep, loginServer, state)
	}
	return fmt.Errorf("tailscale up killed after %s by %s while still running%s; headscale at %s had not answered the login (%s)",
		ran, deadline, prep, loginServer, state)
}

// tidyDuration renders a duration the way a log reader counts: whole seconds
// once it is a second or more, else to the ten-millisecond.
func tidyDuration(d time.Duration) time.Duration {
	if d >= time.Second {
		return d.Round(time.Second)
	}
	return d.Round(10 * time.Millisecond)
}

// redactAuthKey keeps the pre-auth key out of anything the CLI echoed back.
// tailscale does not print its --auth-key today; this is the guard for the
// day it does, because the error travels into the job ledger and the log.
func redactAuthKey(s, key string) string {
	if key == "" {
		return s
	}
	return strings.ReplaceAll(s, key, "<auth key>")
}

// waitForDaemon polls `tailscale status` until the daemon's socket answers
// (or ~10s elapses) so the subsequent `tailscale up` doesn't race a
// just-restarted tailscaled. Best-effort: a slow daemon just means `up`
// retries the connection itself.
func (b *RealBackend) waitForDaemon(ctx context.Context) {
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := b.run(ctx, b.binary, "status", "--json"); err == nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(300 * time.Millisecond):
		}
	}
}

func (b *RealBackend) Leave(ctx context.Context) error {
	// `tailscale logout` removes the key; `tailscale down` brings the
	// interface down. We do both for a clean leave.
	if out, err := exec.CommandContext(ctx, b.binary, "logout").CombinedOutput(); err != nil {
		return fmt.Errorf("tailscale logout: %w (out=%s)", err, string(out))
	}
	if out, err := exec.CommandContext(ctx, b.binary, "down").CombinedOutput(); err != nil {
		return fmt.Errorf("tailscale down: %w (out=%s)", err, string(out))
	}
	return nil
}

// tsStatusJSON is the subset of `tailscale status --json` the agent needs.
// The CLI returns a much larger struct; we ignore the rest.
type tsStatusJSON struct {
	Self struct {
		ID            string   `json:"ID"`
		HostName      string   `json:"HostName"`
		TailscaleIPs  []string `json:"TailscaleIPs"`
		PrimaryRoutes []string `json:"PrimaryRoutes"`
		Online        bool     `json:"Online"`
	} `json:"Self"`
	Peer map[string]struct {
		Online bool `json:"Online"`
	} `json:"Peer"`
	BackendState string `json:"BackendState"` // "NeedsLogin", "Running", "Stopped", ...
}

// statusJSON runs `tailscale status --json` and decodes the subset above.
func (b *RealBackend) statusJSON(ctx context.Context) (tsStatusJSON, error) {
	out, err := exec.CommandContext(ctx, b.binary, "status", "--json").Output()
	if err != nil {
		return tsStatusJSON{}, fmt.Errorf("tailscale status: %w", err)
	}
	var s tsStatusJSON
	if err := json.Unmarshal(out, &s); err != nil {
		return tsStatusJSON{}, fmt.Errorf("decode status: %w", err)
	}
	return s, nil
}

func (b *RealBackend) Status(ctx context.Context) (Status, error) {
	s, err := b.statusJSON(ctx)
	if err != nil {
		return Status{}, err
	}
	enrolled := s.BackendState == "Running"
	ip := ""
	if len(s.Self.TailscaleIPs) > 0 {
		ip = s.Self.TailscaleIPs[0]
	}
	return Status{
		Enrolled:     enrolled,
		TailnetID:    s.Self.ID,
		TailnetIP:    ip,
		Hostname:     s.Self.HostName,
		Routes:       s.Self.PrimaryRoutes,
		PeerCount:    len(s.Peer),
		BackendState: s.BackendState,
	}, nil
}
