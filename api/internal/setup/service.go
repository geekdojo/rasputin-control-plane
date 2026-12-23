package setup

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
)

// StepAdminAccount is the administrator account's step: the first account
// created is the administrator (geekdojo/geekdojo-brain#1023, ADR-0013).
const StepAdminAccount = "admin_account"

// Step is one cell on the wizard's progress board. Done is derived live;
// callers should not cache it across requests.
type Step struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Done     bool   `json:"done"`
	Required bool   `json:"required"`
	Detail   string `json:"detail,omitempty"`
}

// State is the wizard's full snapshot. Returned by GET /api/setup/state.
type State struct {
	Steps           []Step     `json:"steps"`
	Completed       bool       `json:"completed"`
	CompletedAt     *time.Time `json:"completedAt,omitempty"`
	InstallName     string     `json:"installName"`
	HasUsers        bool       `json:"hasUsers"`
	TrustConfigured bool       `json:"trustConfigured"`
	// Mode is the operator-chosen deployment topology ("" until picked).
	Mode Mode `json:"mode"`
	// FirewallCapable reports whether a firewall-capable node is registered,
	// i.e. whether the router / sub-segment modes are offerable. Lets the UI
	// pre-gate the choice (and show the "add a firewall node" upsell) instead
	// of surfacing a mode that would 412 on submit.
	FirewallCapable bool `json:"firewallCapable"`
	// ClusterHostname is "<cluster-id>.local" per ADR-0003 — the name every
	// node's seeded NATS URL dials and the host the flash one-liner curls.
	// EMPTY on a dev box (no RASPUTIN_CLUSTER_ID), where the UI keeps its
	// localhost/rasputin.local defaults.
	//
	// This exists because the UI was minting seeds against a hardcoded
	// "rasputin.local" long after ADR-0003 shipped: on a cluster named
	// anything else, every seed the Add-node wizard produced pointed at a
	// host that does not exist, and the node simply never joined. The api
	// always knew the right answer; it just had no way to say it.
	ClusterHostname string `json:"clusterHostname"`
	// ConsoleRootSet reports whether a console root password has been
	// chosen. Never the password, and never its hash.
	ConsoleRootSet bool `json:"consoleRootSet"`
	// ClusterID is the bare id ("home1"), the value seeds carry as
	// RASPUTIN_CLUSTER_ID. Exposed separately from ClusterHostname rather
	// than having the UI strip ".local": the two are wired from the same
	// env var, and re-deriving one from the other is the kind of implicit
	// coupling that produced the bug this field exists to fix.
	ClusterID string `json:"clusterId"`
	// InstallReportPending reports whether Nodes should offer the
	// first-install report prompt (geekdojo/geekdojo-brain#1209). Only the
	// boolean: this read is unauthenticated, so the choice and the source
	// are never served.
	InstallReportPending bool `json:"installReportPending"`
}

// Probes is the small set of cross-subsystem queries the service uses to
// derive step state. Keeping it an interface (rather than importing each
// subsystem's Store) means main wires concrete probes — no import cycles
// and the setup package stays narrow.
type Probes struct {
	// HasUsers reports whether first run is over: a first administrator
	// has been claimed or a pre-update operator exists. main wires it to
	// auth's FirstRun, the one first-run predicate (register row C03); an
	// error from it fails GetState rather than reading as "no users".
	HasUsers func(ctx context.Context) (bool, error)
	// TrustConfigured reports whether the api was loaded with a real
	// root CA cert. False means every OS update artifact is refused —
	// there is no unverified mode to fall back to.
	TrustConfigured func() bool
	// HasFirewallNode reports whether a firewall-role node is registered in
	// inventory. Drives the deployment-mode hardware gate — the router and
	// sub-segment modes are only offerable when this is true.
	HasFirewallNode func(ctx context.Context) (bool, error)
	// ConsoleRootSet reports whether the operator has chosen a console root
	// password (geekdojo/geekdojo-brain#587, decision #558). Nothing is
	// baked into an image, so until this is true root's console login is
	// locked on every node. Wired to
	// console.Store.CurrentHashID; nil (dev api without the store) leaves
	// the step undone rather than pretending it is satisfied.
	ConsoleRootSet func(ctx context.Context) (bool, error)
}

// Service is the wizard coordinator. Constructed in main with the probes
// wired against concrete subsystems.
type Service struct {
	store           *Store
	probes          Probes
	selfNodeID      string
	clusterHostname string
	clusterID       string
}

func NewService(store *Store, probes Probes, selfNodeID, clusterHostname, clusterID string) *Service {
	return &Service{
		store:           store,
		probes:          probes,
		selfNodeID:      selfNodeID,
		clusterHostname: clusterHostname,
		clusterID:       clusterID,
	}
}

// ClusterHostname is the name every node reaches this control plane at
// ("<cluster-id>.local", ADR-0003), "" on a dev box. It is the same value
// GetState reports; exposed on its own for the seed renderer, which must not
// depend on a display call.
func (s *Service) ClusterHostname() string { return s.clusterHostname }

// ClusterID is the cluster's name, "" when it was never set.
func (s *Service) ClusterID() string { return s.clusterID }

// Store exposes the settings store for subsystems that keep their own
// keys in the shared table (e.g. the BMC selection handlers).
func (s *Service) Store() *Store { return s.store }

// GetState computes the live wizard state. Cheap — three settings lookups
// plus four probe calls.
//
// GetState is for display. It is never an authorization input: a gate that
// depends on first run reads auth.Service.FirstRun directly. HasUsers is
// still fail-closed here, so a probe error is returned instead of showing a
// configured installation as fresh.
func (s *Service) GetState(ctx context.Context) (*State, error) {
	installName, err := s.store.Get(ctx, KeyInstallName)
	if err != nil {
		return nil, err
	}
	mode, err := s.store.Get(ctx, KeyMode)
	if err != nil {
		return nil, err
	}
	completedAt, _ := s.store.GetTime(ctx, KeyWizardCompletedAt)
	installReport, err := s.store.Get(ctx, KeyInstallReport)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", KeyInstallReport, err)
	}

	var hasUsers bool
	if s.probes.HasUsers != nil {
		if hasUsers, err = s.probes.HasUsers(ctx); err != nil {
			return nil, err
		}
	}
	trustConfigured := false
	if s.probes.TrustConfigured != nil {
		trustConfigured = s.probes.TrustConfigured()
	}
	firewallCapable := false
	if s.probes.HasFirewallNode != nil {
		firewallCapable, _ = s.probes.HasFirewallNode(ctx)
	}
	// Fail-closed like HasUsers: a probe error must not render an
	// installation with no console password as one that has set it.
	consoleRootSet := false
	if s.probes.ConsoleRootSet != nil {
		if consoleRootSet, err = s.probes.ConsoleRootSet(ctx); err != nil {
			return nil, err
		}
	}

	steps := []Step{
		// Done is HasUsers, first run being over (register row C03), so a
		// wizard completed before this step was renamed stays completed.
		{
			ID:       StepAdminAccount,
			Title:    "Administrator account",
			Done:     hasUsers,
			Required: true,
			Detail:   "The first account created is the administrator.",
		},
		{
			ID:       "install_name",
			Title:    "Name your Rasputin",
			Done:     strings.TrimSpace(installName) != "",
			Required: true,
			Detail:   "A short human label for this installation. Used in the UI header and (later) as the mesh hostname prefix.",
		},
		{
			ID:       "deployment_mode",
			Title:    "Choose a deployment mode",
			Done:     Mode(mode).Valid(),
			Required: true,
			Detail:   "How Rasputin fits into your network. This changes which features run — pick the one that matches how you plugged it in.",
		},
		{
			ID:       "console_root",
			Title:    "Set the console root password",
			Done:     consoleRootSet,
			Required: false,
			Detail:   "Root's console login is locked until you set a password here. Setting one gives you a way in at a node's physical console or serial-over-LAN when the mesh and LAN SSH are both unavailable. Saving it applies it to every node in the cluster, and you can change it later in Settings.",
		},
		{
			ID:       "trust",
			Title:    "Verify PKI trust",
			Done:     trustConfigured,
			Required: false,
			Detail:   "Confirms this system can verify that OS updates are authentic before installing them.",
		},
	}

	// Completed iff (a) all required steps are done AND (b) the operator
	// has explicitly clicked Finish (writes wizard_completed_at). The
	// second condition keeps "first hour" friendly — we don't quietly
	// flip the banner off just because required steps happened to all be
	// satisfied by env detection.
	allRequired := true
	for _, st := range steps {
		if st.Required && !st.Done {
			allRequired = false
			break
		}
	}
	completed := allRequired && completedAt != nil

	return &State{
		Steps:           steps,
		Completed:       completed,
		CompletedAt:     completedAt,
		InstallName:     installName,
		HasUsers:        hasUsers,
		TrustConfigured: trustConfigured,
		Mode:            Mode(mode),
		FirewallCapable: firewallCapable,
		ConsoleRootSet:  consoleRootSet,
		ClusterHostname: s.clusterHostname,
		ClusterID:       s.clusterID,

		InstallReportPending: installReport == installReportPending,
	}, nil
}

// SetMode persists the operator's deployment-mode choice. Rejects an
// unrecognised value (ErrInvalidMode), and enforces the hardware gate:
// router and sub-segment modes need a firewall-capable node (a Pi-only
// cluster can never firewall), so they return ErrModeNeedsFirewallNode when
// none is registered. LAN-peer is always allowed. The WAN-observation sanity
// check (router-vs-sub-segment) is a later, non-blocking reconcile — it does
// not gate this write.
func (s *Service) SetMode(ctx context.Context, mode string) error {
	m := Mode(mode)
	if !m.Valid() {
		return ErrInvalidMode
	}
	if m.RequiresFirewallNode() {
		capable := false
		if s.probes.HasFirewallNode != nil {
			ok, err := s.probes.HasFirewallNode(ctx)
			if err != nil {
				return err
			}
			capable = ok
		}
		if !capable {
			return ErrModeNeedsFirewallNode
		}
	}
	return s.store.Set(ctx, KeyMode, string(m))
}

// SetInstallName persists the operator-chosen label. Trims whitespace.
// Returns an error if the trimmed value is empty.
func (s *Service) SetInstallName(ctx context.Context, name string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return ErrInstallNameEmpty
	}
	return s.store.Set(ctx, KeyInstallName, name)
}

// MarkCompleted records the wizard-completed timestamp. Callers should
// guard against pre-completion state by checking GetState first; this
// method writes unconditionally.
//
// The first completion ever, the one that inserts the timestamp, also makes
// the cluster eligible for the first-install report prompt
// (geekdojo/geekdojo-brain#1209). A repeat Finish rewrites the timestamp and
// never re-arms the prompt, and a cluster already complete before the
// prompt existed never gets it. The completion is written first, so a crash
// between the two writes loses the prompt rather than offering it for a
// setup that did not complete.
func (s *Service) MarkCompleted(ctx context.Context) error {
	now := time.Now().UTC()
	first, err := s.store.InsertIfAbsent(ctx, KeyWizardCompletedAt, fmt.Sprintf("%d", ms(now)))
	if err != nil {
		return fmt.Errorf("write %s: %w", KeyWizardCompletedAt, err)
	}
	if !first {
		if err := s.store.SetTime(ctx, KeyWizardCompletedAt, now); err != nil {
			return fmt.Errorf("write %s: %w", KeyWizardCompletedAt, err)
		}
		return nil
	}
	if _, err := s.store.InsertIfAbsent(ctx, KeyInstallReport, installReportPending); err != nil {
		return fmt.Errorf("write %s: %w", KeyInstallReport, err)
	}
	return nil
}

// DecideInstallReport records an administrator's answer to the first-install
// report prompt, and reports whether this call recorded it. by must hold
// setup.install_report, or the call returns ErrInstallReportNotPermitted and
// writes nothing; the zero decision returns ErrInvalidInstallReport. The first decision wins: a cluster that is not pending
// (never eligible, or already decided) gets false and no write.
// opInstallReport is the operation DecideInstallReport needs.
var opInstallReport = authz.OperationNamed("setup.install_report")

func (s *Service) DecideInstallReport(ctx context.Context, by authz.Submitter, d InstallReportDecision) (bool, error) {
	if !by.Capabilities().HasOp(opInstallReport) {
		return false, ErrInstallReportNotPermitted
	}
	if d.choice == "" {
		// The zero decision, which only a caller that skipped
		// ParseInstallReportDecision holds.
		return false, ErrInvalidInstallReport
	}
	recorded, err := s.store.CompareAndSet(ctx, KeyInstallReport, installReportPending, d.stored())
	if err != nil {
		return false, fmt.Errorf("write %s: %w", KeyInstallReport, err)
	}
	return recorded, nil
}

// SelfNodeID returns the configured self-node id so handlers can pass it
// into the mesh enrollment job's spec.
func (s *Service) SelfNodeID() string { return s.selfNodeID }
