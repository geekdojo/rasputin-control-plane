package alerts

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"github.com/geekdojo/rasputin-control-plane/proto"
)

// The "console role put back" alert (geekdojo/geekdojo-brain#1286, Identity
// 11.2).
//
// A role was missing from the sign-in service's console client, so the
// console-role integrity check put it back. The sign-in service dropped the
// role from everyone and every group that held it when it went, so the
// operator has to give it back. It is an event, not a state: the put-back
// makes the role match again at once, so it is persisted, one row per role
// and put-back, and clears only when acknowledged or dismissed.

// consoleRoleRestoredAlertName is the alertname label.
const consoleRoleRestoredAlertName = "ConsoleRoleRestored"

// ConsoleRoleRestoredID is the persisted alert's id for one put-back's
// labels.
func ConsoleRoleRestoredID(fingerprint string) string {
	return "console-role-restored:" + fingerprint
}

// RaiseConsoleRoleRestored persists a warning security alert for the role
// roleID, named name, put back at at. Raising it again for the same role and
// time changes nothing the operator sees. It is a no-op with no store.
func (s *Service) RaiseConsoleRoleRestored(ctx context.Context, roleID, name string, at time.Time) error {
	if s.store == nil {
		return nil
	}
	labels := map[string]string{
		"alertname":  consoleRoleRestoredAlertName,
		"severity":   "warning",
		"source":     string(proto.AlertSourceSecurity),
		"roleId":     roleID,
		"restoredAt": strconv.FormatInt(at.UnixMilli(), 10),
	}
	fp := fingerprintFromLabels(labels)
	return s.raisePersisted(ctx, &PersistedAlert{
		ID:          ConsoleRoleRestoredID(fp),
		Fingerprint: fp,
		Status:      "firing",
		Severity:    proto.AlertWarn,
		Title:       fmt.Sprintf("The role %s was missing from the sign-in service and was put back.", name),
		Detail: fmt.Sprintf("The sign-in service removed it from everyone who held it when it went missing. "+
			"Give %s back to the people and groups who should have it.", name),
		Labels:      labels,
		Annotations: map[string]string{},
		StartsAt:    at,
	})
}
