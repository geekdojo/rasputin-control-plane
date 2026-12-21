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
// and the last recorded converge failed or was refused, or it succeeded and
// the container is now not running, missing or carries another label. Before
// the first recorded converge, and while RADIUS is disabled, there is none.
// A state that cannot be read raises it: nothing shows RADIUS is running.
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
	cur, err := c.d.Docker.Inspect(ctx)
	switch {
	case err != nil:
		return []proto.Alert{notRunning(now, "The RADIUS container could not be inspected.")}
	case !cur.Exists:
		return []proto.Alert{notRunning(now, "The RADIUS container is missing.")}
	case !cur.Running:
		return []proto.Alert{notRunning(now, "The RADIUS container is stopped.")}
	case cur.Label != st.Hash:
		return []proto.Alert{notRunning(now, "The RADIUS container running is not the one built from the current RADIUS settings. To replace it, enable RADIUS again.")}
	}
	return nil
}

// retry is how an administrator re-runs the apply: enable keeps the CA and
// the server certificate and applies the settings again.
const retry = " To try again, enable RADIUS again."

// reasonDetails turns each reason the converger records into the alert's
// detail, in the administrator's terms (ERR-MESSAGE): the stored code is
// never shown.
var reasonDetails = map[string]string{
	reasonCAAbsent:       "RADIUS has no certificate authority on the control plane. Enable RADIUS again to create it.",
	reasonNoLANIPv4:      "RADIUS can't start because the control plane has no IPv4 address on its LAN. RADIUS starts by itself once the control plane has one.",
	"ca":                 "RADIUS couldn't read its certificate authority on the control plane." + retry,
	"leaf":               "RADIUS couldn't issue its server certificate. Check that the control plane's clock is right, then enable RADIUS again.",
	"image":              "RADIUS couldn't find its server image on the control plane or download it. Check that the control plane can reach the internet, then enable RADIUS again.",
	"devices":            "RADIUS couldn't read the list of registered network devices." + retry,
	reasonBridge:         "RADIUS couldn't register its key with the control plane." + retry,
	reasonNoNodeListener: "RADIUS can't start because the control plane's node listener is off. Turn on HTTPS and the node listener, then enable RADIUS again.",
	"args":               "RADIUS couldn't prepare its server with the control plane's LAN addresses." + retry,
	"inspect":            "RADIUS couldn't check its server container on the control plane." + retry,
	"render":             "RADIUS couldn't write its server configuration on the control plane." + retry,
	"network":            "RADIUS couldn't set up its container network on the control plane." + retry,
	"remove":             "RADIUS couldn't remove its old server container to start the new one." + retry,
	"run":                "RADIUS couldn't start its server container." + retry,
	"ready":              "RADIUS's server container started but did not report that it was ready." + retry,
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
