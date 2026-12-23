package radius

import (
	"context"
	"time"

	"github.com/geekdojo/rasputin-control-plane/proto"
)

// AlertNotRunning is the id of RADIUS's one alert.
const AlertNotRunning = "radius:not-running"

// alertTitle is the alert's text (Bryce, 2026-12-20: call it "RADIUS"
// everywhere).
const alertTitle = "RADIUS is enabled but not running."

// Alerts is RADIUS's crit alert, computed on read: while RADIUS is enabled
// and the last recorded converge failed or was refused, or it succeeded or
// kept the running generation and the container is now not running,
// missing or carries another label. Before the first recorded converge, and
// while RADIUS is disabled, there is none. A state that cannot be read
// raises it: nothing shows RADIUS is running. While a kept generation runs
// as recorded, it is one warning instead, saying why and how to apply the
// current settings.
func (c *Converger) Alerts(ctx context.Context, now time.Time) []proto.Alert {
	st, err := c.d.Store.Get(ctx)
	if err != nil {
		return []proto.Alert{notRunning(now, "The RADIUS state could not be read.")}
	}
	if !st.Enabled || st.Outcome == "" {
		return nil
	}
	if st.Outcome == OutcomeFailed || st.Outcome == OutcomeRefused {
		return []proto.Alert{notRunning(now, reasonDetail(st.Reason))}
	}
	// A kept generation is read as ok against the label it recorded: the
	// running container is checked as ever, and while it serves, the
	// administrator is told why it runs older settings (F-1045-14).
	if crit := c.runningAlert(ctx, now, st); crit != nil {
		return crit
	}
	if st.Outcome == OutcomeKept {
		return []proto.Alert{{ID: AlertGenerationKept, Severity: proto.AlertWarn, Source: proto.AlertSourceSecurity,
			Title: alertKeptTitle, Detail: reasonDetail(st.Reason), Since: now}}
	}
	return nil
}

// AlertGenerationKept is the warning while a kept generation serves.
const AlertGenerationKept = "radius:generation-kept"

// alertKeptTitle is the kept generation's warning.
const alertKeptTitle = "RADIUS is running with the settings it started with."

// runningAlert is the crit alert for a recorded ok or kept converge whose
// container is not running, is missing, or carries another label; nil when
// it runs as recorded.
func (c *Converger) runningAlert(ctx context.Context, now time.Time, st State) []proto.Alert {
	cur, err := c.d.Docker.Inspect(ctx)
	switch {
	case err != nil:
		return []proto.Alert{notRunning(now, "The RADIUS container could not be inspected.")}
	case !cur.Exists:
		return []proto.Alert{notRunning(now, "The RADIUS container is missing.")}
	case !cur.Running:
		return []proto.Alert{notRunning(now, "The RADIUS container is stopped.")}
	case cur.Label != st.Hash:
		return []proto.Alert{notRunning(now, "The RADIUS container running is not the one built from the current RADIUS settings. To replace it, "+reapply+".")}
	}
	return nil
}

// reapply is how an administrator re-runs the apply while RADIUS is enabled:
// the switch on SIGN-IN POLICY is the one control (geekdojo/geekdojo-brain#1047,
// F-1047-06), and turning it on again keeps the CA and the server
// certificate and applies the settings again.
const reapply = "turn Enable RADIUS off and on again in Accounts → SIGN-IN POLICY"

// retry is the sentence that tells an administrator how to try again.
const retry = " To try again, " + reapply + "."

// reasonDetails turns each reason the converger records into the alert's
// detail, in the administrator's terms (ERR-MESSAGE): the stored code is
// never shown.
var reasonDetails = map[string]string{
	reasonCAAbsent:       "RADIUS has no certificate authority on the control plane. To create it, " + reapply + ".",
	reasonNoLANIPv4:      "RADIUS can't start because the control plane has no IPv4 address on its LAN. RADIUS starts by itself once the control plane has one.",
	"ca":                 "RADIUS couldn't read its certificate authority on the control plane." + retry,
	"leaf":               "RADIUS couldn't issue its server certificate. Check that the control plane's clock is right, then " + reapply + ".",
	"image":              "RADIUS couldn't find its server image on the control plane or download it. Check that the control plane can reach the internet, then " + reapply + ".",
	"devices":            "RADIUS couldn't read the list of registered network devices." + retry,
	reasonBridge:         "RADIUS couldn't register its key with the control plane." + retry,
	reasonNoNodeListener: "RADIUS can't start because the control plane's node listener is off. Turn on HTTPS and the node listener, then " + reapply + ".",
	"args":               "RADIUS couldn't prepare its server with the control plane's LAN addresses." + retry,
	"inspect":            "RADIUS couldn't check its server container on the control plane." + retry,
	"render":             "RADIUS couldn't write its server configuration on the control plane." + retry,
	"network":            "RADIUS couldn't set up its container network on the control plane." + retry,
	"remove":             "RADIUS couldn't remove its old server container to start the new one." + retry,
	"run":                "RADIUS couldn't start its server container." + retry,
	"ready":              "RADIUS's server container started but did not report that it was ready." + retry,
	reasonStoreUnavailable: "RADIUS couldn't read the shared secrets from the secret store, so it is still running with the settings it started with. " +
		"To apply the current settings once the store is ready, " + reapply + ".",
}

// reasonUnknown is the detail for a reason this build doesn't know.
const reasonUnknown = "RADIUS couldn't apply its current settings." + retry

func reasonDetail(reason string) string {
	if d, ok := reasonDetails[reason]; ok {
		return d
	}
	return reasonUnknown
}

func notRunning(now time.Time, detail string) proto.Alert {
	return proto.Alert{ID: AlertNotRunning, Severity: proto.AlertCrit, Source: proto.AlertSourceSecurity,
		Title: alertTitle, Detail: detail, Since: now}
}

// AlertSource is one of RADIUS's alert sources: the converger's, the
// decider's.
type AlertSource func(ctx context.Context, now time.Time) []proto.Alert

// JoinAlerts is one source returning every source's alerts, in order.
func JoinAlerts(fns ...AlertSource) func(ctx context.Context, now time.Time) []proto.Alert {
	return func(ctx context.Context, now time.Time) []proto.Alert {
		var out []proto.Alert
		for _, fn := range fns {
			out = append(out, fn(ctx, now)...)
		}
		return out
	}
}
