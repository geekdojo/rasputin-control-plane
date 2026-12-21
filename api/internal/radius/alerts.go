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
	switch st.Outcome {
	case OutcomeFailed:
		return []proto.Alert{notRunning(now, "The last RADIUS converge failed ("+st.Reason+").")}
	case OutcomeRefused:
		return []proto.Alert{notRunning(now, "The last RADIUS converge was refused ("+st.Reason+").")}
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
		return []proto.Alert{notRunning(now, "The RADIUS container is not the one last converged.")}
	}
	return nil
}

func notRunning(now time.Time, detail string) proto.Alert {
	return proto.Alert{ID: AlertNotRunning, Severity: proto.AlertCrit, Source: proto.AlertSourceSecurity,
		Title: alertTitle, Detail: detail, Since: now}
}
