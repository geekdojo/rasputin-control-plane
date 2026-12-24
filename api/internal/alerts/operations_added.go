package alerts

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
	"github.com/geekdojo/rasputin-control-plane/proto"
)

// The "a release adds operations" alert (geekdojo/geekdojo-brain#1289,
// Identity 11.5; capabilities.md §2.3).
//
// A release that adds operations a role may carry gives them to the
// built-in roles that have their tasks and to no custom role: a custom
// role carries only the operations an administrator chose. The alert lists
// each added operation, so an administrator can add it to the custom roles
// that should have it. It is a warning every alert reader sees: alerts have
// no information severity and no audience, and it holds only the public
// operation table's data, never a custom role or a person. It is persisted
// once per set of operations and clears only when acknowledged or
// dismissed.

// operationsAddedAlertName is the alertname label.
const operationsAddedAlertName = "OperationsAdded"

// OperationsAddedID is the persisted alert's id for one set's labels.
func OperationsAddedID(fingerprint string) string {
	return "operations-added:" + fingerprint
}

// RaiseOperationsAdded persists a warning alert that release adds the
// operations added, at at. Raising it again for the same operations
// changes nothing the operator sees. It is a no-op with no store, or with
// nothing added.
func (s *Service) RaiseOperationsAdded(ctx context.Context, release string, added []authz.OperationView, at time.Time) error {
	if s.store == nil || len(added) == 0 {
		return nil
	}
	nos := make([]string, 0, len(added))
	for _, o := range added {
		nos = append(nos, strconv.Itoa(int(o.No)))
	}
	labels := map[string]string{
		"alertname":  operationsAddedAlertName,
		"severity":   "warning",
		"source":     string(proto.AlertSourceSecurity),
		"operations": strings.Join(nos, ","),
	}
	fp := fingerprintFromLabels(labels)
	return s.raisePersisted(ctx, &PersistedAlert{
		ID:          OperationsAddedID(fp),
		Fingerprint: fp,
		Status:      "firing",
		Severity:    proto.AlertWarn,
		Title:       operationsAddedTitle(release, len(added)),
		Detail:      operationsAddedDetail(added),
		Labels:      labels,
		Annotations: map[string]string{},
		StartsAt:    at,
	})
}

// operationsAddedTitle is the alert's title, naming the release when the
// build carries one.
func operationsAddedTitle(release string, n int) string {
	who := "This release of Rasputin"
	if release != "" {
		who = "Rasputin " + release
	}
	if n == 1 {
		return who + " adds 1 operation that custom roles don't have."
	}
	return fmt.Sprintf("%s adds %d operations that custom roles don't have.", who, n)
}

// operationsAddedDetail is one sentence per operation, its number, name and
// what it allows, and the built-in roles that have it, read from the
// built-in role table, then what to do.
func operationsAddedDetail(added []authz.OperationView) string {
	builtin := authz.NewRoleTable(nil).Roles()
	var b strings.Builder
	for _, o := range added {
		var names []string
		for _, r := range builtin {
			if slices.ContainsFunc(r.Operations, func(ref authz.OperationRef) bool { return ref.No == o.No }) {
				names = append(names, r.Name)
			}
		}
		has := "No built-in role has it."
		if len(names) > 0 {
			has = "Built-in roles that have it: " + strings.Join(names, ", ") + "."
		}
		fmt.Fprintf(&b, "Operation %d, %s: %s. %s ", o.No, o.Name, o.Sentence, has)
	}
	b.WriteString("Custom roles don't get new operations. Add them to any role that should have them.")
	return b.String()
}
