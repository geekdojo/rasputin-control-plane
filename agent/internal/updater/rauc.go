package updater

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/geekdojo/rasputin-control-plane/agent/internal/atrest"
	"github.com/geekdojo/rasputin-control-plane/agent/internal/system"
	"github.com/geekdojo/rasputin-control-plane/artifactsig"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// RAUCBackend shells out to the `rauc` CLI for real bundle install. Used
// on hardware where rauc is installed.
//
// The implementation is intentionally minimal in v0 — enough to dispatch
// `rauc install` and `rauc status` and parse the output. The dev test
// matrix covers the saga via MockBackend; this code path comes online
// when we have a Pi 5 + Buildroot image to test against.
type RAUCBackend struct {
	stateDir string
	// binary is the resolved path to the rauc CLI. Held as a field rather
	// than re-resolved via PATH on every exec — matches the tailscale
	// backend's pattern and lets tests point at a shim without touching
	// the process-wide PATH.
	binary string
	// rebooter is the agent's one reboot function. Wired from main.go via
	// SetRebooter; nil means this backend refuses to reboot.
	rebooter Rebooter
	// trust is the bundle download's only trust root: the node's controlplane CA
	// bundle, which signs the api's HTTPS leaf that serves /api/bundles/{sha}.
	// Called once per Download. Required by the constructor.
	trust TrustSource
	// procCmdline is read to determine the slot we are ACTUALLY running from.
	// Mirrors OpenWrtABBackend's field of the same name; overridable in tests.
	// See Precheck for why this outranks anything `rauc status` reports.
	procCmdline string
	// verifySigner checks that the bundle's own inline signer is authorized to
	// sign RELEASES, before `rauc install` is allowed to touch the inactive
	// slot. Mirrors OpenWrtABBackend.verifySig, and is overridden in tests for
	// the same reason: a test host has no baked publisher trust root.
	verifySigner func(bundlePath string) error
	// free reads the bundle store's free space before a download
	// (checkBundleSpace). Required by the constructor.
	free FreeSpace
	// logger is the agent's structured logger. Required by the constructor.
	logger *slog.Logger
}

// NewRAUCBackend constructs a RAUCBackend. Returns an error if the rauc
// CLI is not on PATH — callers should fall through to MockBackend then.
func NewRAUCBackend(stateDir string, trust TrustSource, free FreeSpace, logger *slog.Logger) (*RAUCBackend, error) {
	bin, err := exec.LookPath("rauc")
	if err != nil {
		return nil, fmt.Errorf("rauc not on PATH: %w", err)
	}
	return newRAUCBackend(stateDir, bin, trust, free, logger)
}

// newRAUCBackend is the lower-level constructor that takes an explicit
// rauc binary path. Used by NewRAUCBackend (after PATH lookup) and by
// tests that want to point at a shim without mutating the process env.
func newRAUCBackend(stateDir, binary string, trust TrustSource, free FreeSpace, logger *slog.Logger) (*RAUCBackend, error) {
	if binary == "" {
		return nil, errors.New("rauc backend: binary path required")
	}
	if trust == nil {
		return nil, fmt.Errorf("rauc backend: %w", errNoTrustSource)
	}
	if free == nil {
		return nil, fmt.Errorf("rauc backend: %w", errNoFreeSpace)
	}
	if logger == nil {
		return nil, errors.New("rauc backend: no logger wired")
	}
	if err := atrest.EnsureSecretDir(filepath.Join(stateDir, "bundles")); err != nil {
		return nil, err
	}
	return &RAUCBackend{
		stateDir:     stateDir,
		binary:       binary,
		trust:        trust,
		procCmdline:  "/proc/cmdline",
		verifySigner: defaultVerifyRAUCSigner,
		free:         free,
		logger:       logger,
	}, nil
}

// SetRebooter wires the agent's one reboot function.
func (r *RAUCBackend) SetRebooter(rb Rebooter) { r.rebooter = rb }

// httpClient returns the client used to pull a bundle. It trusts exactly
// the controlplane CA bundle trust returns; a trust failure (no bundle, an unusable
// one) is returned, never degraded to the system roots.
func (r *RAUCBackend) httpClient() (*http.Client, error) {
	return trustedClient(r.trust)
}

func (r *RAUCBackend) Name() string { return "rauc" }

func (r *RAUCBackend) Precheck(ctx context.Context) (*proto.UpdatePrecheckAck, error) {
	out, err := exec.CommandContext(ctx, r.binary, "status", "--output-format=shell").Output()
	if err != nil {
		return &proto.UpdatePrecheckAck{OK: false, Detail: err.Error()}, nil
	}
	parsed := parseRAUCStatus(string(out))

	// ⚠️ THE KERNEL OUTRANKS RAUC ON THIS ONE QUESTION. #88.
	//
	// Everywhere else this backend's job is to report what RAUC says, and a
	// comment further down warns against inventing answers at this layer —
	// that instinct is right and was earned. "Which slot am I on" is the single
	// exception, because RAUC's answer is about the bootloader's INTENT
	// (RAUC_BOOT_PRIMARY, read from grubenv on the n100 and autoboot.txt on the
	// Pi — both files written by the UPDATE, not by the boot). Intent and fact
	// agree except in one window: after an install and before its reboot, and
	// then PERMANENTLY on a node whose reboot never happened. That window is
	// exactly where verify operates.
	//
	// /proc/cmdline cannot go stale, because it is not stored anywhere: it is
	// the command line the running kernel was actually handed. Each slot's
	// cmdline statically roots that slot (grub.cfg's root=PARTLABEL on the
	// n100, cmdline.txt's rauc.slot on the Pi), so it states the running slot
	// by construction. bootedSlotFromCmdline already parses both forms and has
	// been the openwrt-ab backend's source since it was written — this makes
	// ActiveSlot mean the same thing on every backend, which is what every
	// caller already assumed.
	//
	// Bench-measured 2026-08-13: a diverged node reported ActiveSlot=A from
	// BOOT_PRIMARY while running B; its next update was recorded a false
	// `rolled_back`, and on the Pi that false verdict CAUSED a real rollback
	// (the trial was never committed, the next reboot reverted, and
	// rauc-reconcile then marked the healthy slot bad).
	active, inactive := parsed.activeSlot, parsed.inactiveSlot
	if cmdline, err := os.ReadFile(r.procCmdline); err == nil {
		if booted := bootedSlotFromCmdline(string(cmdline)); booted != proto.SlotUnknown {
			active, inactive = booted, otherSlot(booted)
		}
	}
	// If the cmdline carried no slot marker we keep RAUC's answer rather than
	// degrading to SlotUnknown. Unknown is NOT the safe default here: verify's
	// conjunct (b) compares ActiveSlot against the target, so an unknown slot
	// reads as a mismatch and produces the very false rollback this fixes.
	// Intent is wrong only inside the install→reboot window; unknown is wrong
	// always.

	ack := &proto.UpdatePrecheckAck{
		OK:             true,
		ActiveSlot:     active,
		InactiveSlot:   inactive,
		CurrentVersion: parsed.activeVersion,
		AvailableBytes: 0, // TODO: statfs the inactive slot's partition
		Backend:        "rauc",
	}
	return ack, nil
}

type raucStatus struct {
	activeSlot    proto.UpdateSlot
	inactiveSlot  proto.UpdateSlot
	activeVersion string
}

// parseRAUCShell reads `rauc status --output-format=shell` into key → value.
func parseRAUCShell(s string) map[string]string {
	kv := map[string]string{}
	for _, line := range strings.Split(s, "\n") {
		if i := strings.IndexByte(line, '='); i > 0 {
			kv[line[:i]] = strings.Trim(line[i+1:], "'")
		}
	}
	return kv
}

type raucSlot struct {
	name     string // rootfs.0 / rootfs.1, or "" when RAUC named none
	bootname string // A / B
	state    string // booted / active / inactive
	status   string // good / bad
}

// raucSlots lists the slots `rauc status --output-format=shell` describes,
// each NAMED the way RAUC names it.
//
// RAUC prints no per-slot name key. It prints the slot names once, in
// RAUC_SYSTEM_SLOTS, and numbers the per-slot keys by position in that same
// list: RAUC_SLOTS='1 2' and RAUC_SLOT_<key>_N describe the Nth name. Captured
// on both layouts (rauc 1.13 on the Pi, 2026-09-16; the n100, 2026-08-12):
//
//	RAUC_SYSTEM_SLOTS='rootfs.1 rootfs.0'
//	RAUC_SLOTS='1 2'
//	RAUC_SLOT_BOOTNAME_1='B'  RAUC_SLOT_DEVICE_1='/dev/disk/by-partlabel/rootfs-1'     (n100)
//	RAUC_SLOT_BOOTNAME_1='B'  RAUC_SLOT_DEVICE_1='/dev/disk/by-partuuid/52415350-06'   (Pi)
//
// ⚠️ Never name a slot from its device path. The n100's partlabel happens to
// spell the slot; the Pi's by-partuuid path does not, and a parser that read
// the device left every Pi slot unnamed, so the Pi controlplane never read as
// committed and bus TLS stayed in offer (geekdojo-brain#448, e12bench
// 2026-09-16). A slot RAUC does not name keeps name "", which no caller
// matches: unparseable stays not committed, never guessed.
func raucSlots(kv map[string]string) []raucSlot {
	names := strings.Fields(kv["RAUC_SYSTEM_SLOTS"])
	var slots []raucSlot
	for _, idx := range strings.Fields(kv["RAUC_SLOTS"]) {
		s := raucSlot{
			bootname: kv["RAUC_SLOT_BOOTNAME_"+idx],
			state:    kv["RAUC_SLOT_STATE_"+idx],
			status:   kv["RAUC_SLOT_BOOT_STATUS_"+idx],
		}
		if n, err := strconv.Atoi(idx); err == nil && n >= 1 && n <= len(names) {
			s.name = names[n-1]
		}
		slots = append(slots, s)
	}
	return slots
}

// parseRAUCStatus extracts the active/inactive slot from
// `rauc status --output-format=shell`. Real RAUC (the version on our image)
// names the bootloader's primary slot in RAUC_BOOT_PRIMARY and describes each
// slot with per-index fields numbered by position in RAUC_SYSTEM_SLOTS (see
// raucSlots):
//
//	RAUC_SYSTEM_COMPATIBLE='rasputin-n100'
//	RAUC_BOOT_PRIMARY='rootfs.0'
//	RAUC_SYSTEM_SLOTS='rootfs.1 rootfs.0'
//	RAUC_SLOTS='1 2'
//	RAUC_SLOT_STATE_1='inactive'
//	RAUC_SLOT_STATE_2='booted'
//
// We also still accept the older schema (RAUC_BOOT_SLOT +
// RAUC_SLOT_STATUS_N_BUNDLE_VERSION). The booted rootfs (rootfs.0 / rootfs.1)
// maps to our a/b model (.0→A, .1→B); the other slot is the install target.
//
// NOTE (2026-06-22): this parser previously recognized ONLY RAUC_BOOT_SLOT —
// which real RAUC never emits — so it always returned SlotUnknown and OS
// self-update failed at the install step ("agent reported no inactive slot").
// It had only been exercised against the mock + a fictional shell mock, never
// real `rauc status` output. Caught on the Mu bench deploying 2026.06.0-dev.31.
func parseRAUCStatus(s string) raucStatus {
	out := raucStatus{
		activeSlot:   proto.SlotUnknown,
		inactiveSlot: proto.SlotUnknown,
	}
	kv := parseRAUCShell(s)

	// Which rootfs slot does the BOOTLOADER consider primary? Prefer the
	// explicit boot key (RAUC_BOOT_PRIMARY, or legacy RAUC_BOOT_SLOT); else
	// fall back to the slot whose STATE is booted, by the name RAUC gives it
	// (raucSlots — never its device path, which on the Pi names nothing).
	//
	// ⚠️ This is the bootloader's primary slot, NOT necessarily the slot we are
	// running from, and an earlier version of this comment claimed otherwise.
	// `rauc install` ACTIVATES the target slot at install time, so between the
	// install and the reboot RAUC_BOOT_PRIMARY already names the target while
	// the kernel is still running the old one. Bench-confirmed on e3bench
	// 2026-08-12: a precheck taken in that window reported ActiveSlot=b on a
	// node booted from a.
	//
	// That window is exactly why verify cannot rest on the slot alone
	// (ADR-0005 Decision 2 conjunct (b), and the #83 regression): the
	// pre-reboot agent answers with the slot the update is TRYING to reach, so
	// a slot check passes before the thing it is verifying has happened. Note
	// the OpenWrt A/B backend differs — it reads /proc/cmdline, i.e. the truly
	// booted slot — so the same bug surfaces there as a false ROLLBACK rather
	// than a false commit. Do not "fix" one to match the other without
	// revisiting both callers.
	boot := kv["RAUC_BOOT_PRIMARY"]
	if boot == "" {
		boot = kv["RAUC_BOOT_SLOT"]
	}
	if boot == "" {
		for _, slot := range raucSlots(kv) {
			if slot.state == "booted" || slot.state == "active" {
				boot = slot.name
				break
			}
		}
	}

	switch {
	case strings.HasSuffix(boot, ".0"):
		out.activeSlot, out.inactiveSlot = proto.SlotA, proto.SlotB
	case strings.HasSuffix(boot, ".1"):
		out.activeSlot, out.inactiveSlot = proto.SlotB, proto.SlotA
	}

	// Active slot's installed version, when RAUC records it.
	//
	// ⚠️ On the Rasputin image it NEVER does. /etc/rauc/system.conf sets neither
	// data-directory nor statusfile, so RAUC falls back to per-slot status and
	// prints "System status information not supported!" — the real
	// `rauc status --output-format=shell` output contains no version key at all
	// (bench-confirmed on e3bench 2026-08-12). These lookups therefore always
	// miss, and activeVersion is always "".
	//
	// That is left as-is rather than papered over here: the parser's job is to
	// report what RAUC said, and inventing a version at this layer would be the
	// same mistake as the fictional shell mock that hid the 2026-06-22
	// RAUC_BOOT_SLOT bug. The precheck HANDLER supplies the real answer from
	// /etc/rasputin/image-version, which is the booted rootfs and therefore the
	// booted slot. Kept because a RAUC configured WITH a data directory does
	// emit these, and then a slot-aware version is better evidence than a file.
	switch out.activeSlot {
	case proto.SlotA:
		out.activeVersion = kv["RAUC_SLOT_STATUS_0_BUNDLE_VERSION"]
	case proto.SlotB:
		out.activeVersion = kv["RAUC_SLOT_STATUS_1_BUNDLE_VERSION"]
	}
	return out
}

// pruneBundles removes every staged bundle + stale partial download from the
// bundle store except keepID's .raucb. A bundle is only needed transiently
// (download → rauc install); the installed OS then lives on the A/B slot, not
// here, so old bundles are pure cache. Without pruning they accumulate (one
// ~137 MB .raucb per OTA) and fill a small data partition — which failed an OTA
// on the bench (the un-grown rpi persistent at 487 MB held 3 bundles → ENOSPC).
// Best-effort: failures are logged, never fatal to the update.
func (r *RAUCBackend) pruneBundles(keepID string) {
	dir := filepath.Join(r.stateDir, "bundles")
	ents, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	keep := keepID + ".raucb"
	for _, e := range ents {
		name := e.Name()
		if name == keep {
			continue
		}
		if strings.HasSuffix(name, ".raucb") || strings.HasPrefix(name, "download-") {
			if err := os.Remove(filepath.Join(dir, name)); err != nil {
				log.Printf("rasputin-agent: prune bundle %s: %v", name, err)
			}
		}
	}
}

// Download ignores sigURL, and that is not an oversight. A RAUC bundle carries
// its PKCS#7 signature INSIDE the .raucb, and rauc verifies it against the same
// baked root (board/rasputin/n100/rauc-system.conf pins [keyring] to
// /etc/rasputin/trust/root-ca.pem) before it will install anything. There is no
// detached .sig for a .raucb to fetch, so requiring one here would fail every
// Rasputin OS update to satisfy a check rauc already performs. The publisher
// gate exists on both surfaces; only the firewall had to grow its own, because
// only the firewall installs a bare squashfs by hand.
func (r *RAUCBackend) Download(ctx context.Context, bundleID, url, _, expectedSHA string, sizeBytes int64,
	progressFn func(int64, int64)) (string, string, error) {
	// Same HTTP fetch as the mock; rauc doesn't have a native HTTP
	// fetcher in our setup.
	// bundleID arrives on the bus; resolveBundlePath is what stops a `../` in
	// it from choosing where this download lands. See bundlepath.go.
	dest, err := resolveBundlePath(r.stateDir, bundleID, "", ".raucb")
	if err != nil {
		return "", "", fmt.Errorf("rauc download: %w", err)
	}
	// A .raucb carries its own signature, so this backend has no detached .sig
	// to demand — which makes the stated hash the only thing the agent can
	// measure the transfer against before handing it to rauc. It is required.
	if err := requireExpectedSHA(bundleID, expectedSHA); err != nil {
		return "", "", fmt.Errorf("rauc download: %w", err)
	}
	// Trust is resolved before anything is pruned or requested: a node that
	// trusts no controlplane CA refuses here, with the bundle path in the error.
	client, err := r.httpClient()
	if err != nil {
		return "", "", fmt.Errorf("rauc download: %w", err)
	}
	// Free the store before pulling: drop any prior bundles/partials so they
	// don't accumulate and fill a small data partition (see pruneBundles).
	r.pruneBundles(bundleID)
	// Room for the whole bundle plus the reserve, checked after the prune
	// freed what it could and before any request (geekdojo/geekdojo-brain#1008).
	if err := checkBundleSpace(ctx, r.logger, bundleID, filepath.Dir(dest), sizeBytes, r.free); err != nil {
		return "", "", err
	}
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return "", "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("http %d", resp.StatusCode)
	}
	tmp, err := os.CreateTemp(filepath.Dir(dest), "download-*.tmp")
	if err != nil {
		return "", "", err
	}
	defer os.Remove(tmp.Name())
	total := resp.ContentLength
	if total <= 0 {
		total = sizeBytes
	}
	h := sha256.New()
	mw := io.MultiWriter(tmp, h)
	written := int64(0)
	buf := make([]byte, 64*1024)
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			if _, werr := mw.Write(buf[:n]); werr != nil {
				tmp.Close()
				return "", "", werr
			}
			written += int64(n)
			if progressFn != nil {
				progressFn(written, total)
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			tmp.Close()
			return "", "", rerr
		}
	}
	if err := tmp.Close(); err != nil {
		return "", "", err
	}
	observed := hex.EncodeToString(h.Sum(nil))
	// Unconditional — see requireExpectedSHA.
	if observed != expectedSHA {
		return "", observed, fmt.Errorf("sha mismatch")
	}
	if err := os.Rename(tmp.Name(), dest); err != nil {
		return "", "", err
	}
	return dest, observed, nil
}

func (r *RAUCBackend) Install(ctx context.Context, bundleID, localPath string, targetSlot proto.UpdateSlot,
	progressFn func(string, int)) (string, error) {
	// Both bundleID and localPath arrive on the bus, and localPath becomes an
	// argv element of `rauc install` two lines down.
	localPath, err := resolveBundlePath(r.stateDir, bundleID, localPath, ".raucb")
	if err != nil {
		return "", fmt.Errorf("rauc install: %w", err)
	}
	if progressFn != nil {
		progressFn("verify", 5)
	}
	// Before anything is written to the inactive slot: is the bundle's signer
	// authorized to sign RELEASES?
	//
	// `rauc install` verifies the signature and, with [keyring]
	// check-purpose=codesign in the device config, that the signer carries the
	// generic codeSigning extended key usage. That is the most an OpenSSL X509
	// purpose can ask, and it cannot distinguish a release leaf from any other
	// code-signing leaf under the same intermediate. The Rasputin purpose OID
	// can, and this is where it is asked — the same authorization the firewall
	// rootfs path has applied since geekdojo/geekdojo-brain#154.
	//
	// The two are a conjunction. This runs first so an unauthorized signer
	// stops the update before a slot is touched; rauc then applies its own
	// verification to the same bytes.
	if r.verifySigner != nil {
		if err := r.verifySigner(localPath); err != nil {
			return "", fmt.Errorf("rauc install: bundle signer: %w", err)
		}
	}
	cmd := exec.CommandContext(ctx, r.binary, "install", localPath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("rauc install: %w: %s", err, out)
	}
	if progressFn != nil {
		progressFn("post-install", 100)
	}
	// `rauc info <bundle>` reports the version; parse it.
	infoOut, err := exec.CommandContext(ctx, r.binary, "info", "--output-format=shell", localPath).Output()
	if err != nil {
		return "", fmt.Errorf("rauc info: %w", err)
	}
	for _, line := range strings.Split(string(infoOut), "\n") {
		if strings.HasPrefix(line, "RAUC_MF_VERSION=") {
			return strings.Trim(strings.TrimPrefix(line, "RAUC_MF_VERSION="), "'"), nil
		}
	}
	return "", errors.New("could not parse RAUC_MF_VERSION from `rauc info`")
}

// trybootMarker is the OS-image file whose presence means this node boots via
// the Raspberry Pi firmware tryboot A/B mechanism (the selector partition's
// autoboot.txt; the n100/GRUB image has no such file). Package var so tests can
// point it elsewhere. Mirrors the OS-side gates
// (rasputin-rauc-reconcile.service / rasputin-mark-good.service).
var trybootMarker = "/run/rasputin-seed/autoboot.txt"

// rebootMode returns the mode of the post-install trial reboot. On a Pi
// (tryboot backend) the install armed [tryboot] boot_partition but NOT the
// firmware one-shot (no vcmailbox in-tree), so a PLAIN reboot would boot the
// still-committed slot and never trial the new one. A tryboot reboot arms the
// firmware one-shot so the next boot loads the candidate boot partition; on a
// healthy boot the saga's health-gated mark-good commits, and a failed trial
// reverts to the committed slot on the next (normal) boot. On the n100 (GRUB)
// a plain reboot is correct — `rauc install` already set grubenv.
//
// This decides the MODE only. What the mode means on the command line is the
// Rebooter's business (system.Rebooter), which is the one place a reboot is
// run from.
func rebootMode() system.RebootMode {
	if _, err := os.Stat(trybootMarker); err == nil {
		return system.RebootTryboot
	}
	return system.RebootPlain
}

func (r *RAUCBackend) Reboot(ctx context.Context, bundleID string, delaySeconds int) (int, error) {
	return requestReboot(r.rebooter, system.RebootRequest{
		Reason:       rebootReason("update.reboot", bundleID),
		Mode:         rebootMode(),
		DelaySeconds: delaySeconds,
	})
}

func (r *RAUCBackend) MarkGood(ctx context.Context, bundleID string) error {
	out, err := exec.CommandContext(ctx, r.binary, "status", "mark-good").CombinedOutput()
	if err != nil {
		return fmt.Errorf("rauc mark-good: %w: %s", err, out)
	}
	return nil
}

func (r *RAUCBackend) MarkBad(ctx context.Context, bundleID, reason string) error {
	out, err := exec.CommandContext(ctx, r.binary, "status", "mark-bad").CombinedOutput()
	if err != nil {
		return fmt.Errorf("rauc mark-bad: %w: %s", err, out)
	}
	// Reboot back to the previously-good slot. PLAIN, never tryboot: the
	// point is to leave the trial and boot the committed slot. Best-effort
	// per the Backend contract — the Rebooter has already logged a refusal.
	if _, err := requestReboot(r.rebooter, system.RebootRequest{
		Reason:       rebootReason("update.mark-bad", bundleID),
		Mode:         system.RebootPlain,
		DelaySeconds: 2,
	}); err != nil {
		log.Printf("rasputin-agent: rauc: slot marked bad, but the reboot back to the good slot was refused: %v", err)
	}
	return nil
}

// defaultVerifyRAUCSigner is the production signer check: the bundle's inline
// signer must chain to the image's baked publisher trust root AND carry the
// Rasputin release purpose.
//
// It FAILS CLOSED, which is the requirement and not an implementation detail:
// an unreadable trust root, an unparseable signature trailer and an
// unauthorized leaf all abort the install. There is no outcome that says
// "could not tell, proceeding" — a gate that can be degraded is one an
// attacker chooses to degrade.
func defaultVerifyRAUCSigner(bundlePath string) error {
	res, err := artifactsig.VerifyRAUCBundleSigner(bundlePath)
	if err != nil {
		return err
	}
	// Attribution, not just "ok", for the same reason the firewall path logs
	// it: an unattributed pass on a security gate is barely more useful than
	// no gate when reading a bench log. The leaf expiry is here because the
	// failure it eventually causes reads like tampering unless the operator
	// knows the signer simply aged out.
	log.Printf("rasputin-agent: rauc: bundle signer authorized for releases — %q (issued by %q, expires %s)",
		res.Signer, res.Issuer, res.NotAfter.UTC().Format(time.RFC3339))
	return nil
}
