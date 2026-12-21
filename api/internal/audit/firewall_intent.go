package audit

import (
	"bytes"
	"encoding/json"
	"sort"
)

// ClassFirewallIntent is a change to one firewall intent (AR §3, §4.2 (e)):
// a create, update, delete, or the disable another wan_config's enable
// caused. Its target kind is the class's own name.
const ClassFirewallIntent Class = "firewall-intent"

// MaxTargetKind and MaxTargetID are a target's bounds in bytes: the Recorder
// cuts a record's target to them, and the read routes hold a target filter
// to them (SEC-INPUT).
const (
	MaxTargetKind = maxTargetKind
	MaxTargetID   = maxTargetID
)

// IntentState is one firewall intent as its history shows it: its kind,
// name, whether it is enabled, and its spec with any secret already taken
// out by the caller (AR §7).
type IntentState struct {
	Kind    string          `json:"kind"`
	Name    string          `json:"name"`
	Enabled bool            `json:"enabled"`
	Spec    json.RawMessage `json:"spec,omitempty"`
}

// FirewallIntentDetail is a firewall-intent started record's detail: the
// intent before and after (nil for a create's before and a delete's after)
// and the names of what changed.
type FirewallIntentDetail struct {
	Before  *IntentState `json:"before,omitempty"`
	After   *IntentState `json:"after,omitempty"`
	Changed []string     `json:"changed,omitempty"`
}

func (FirewallIntentDetail) auditDetail() {}

// IntentChange is the detail of a change from before to after. Changed names
// kind, name and enabled when they differ, and spec.<key> for each top-level
// spec key whose compacted value differs, in that order, with alsoChanged
// appended (a secret's name, which the states never carry). A nil state is
// one with nothing set, so a create names what it set and a delete what it
// removed. A detail that would encode past the 1 KiB bound, or not encode,
// keeps Changed only (AR §7).
func IntentChange(before, after *IntentState, alsoChanged ...string) FirewallIntentDetail {
	d := FirewallIntentDetail{Before: before, After: after, Changed: changedFields(before, after)}
	d.Changed = append(d.Changed, alsoChanged...)
	if b, err := json.Marshal(d); err != nil || len(b) > maxDetail {
		return FirewallIntentDetail{Changed: d.Changed}
	}
	return d
}

// changedFields is the names of the fields that differ between a and b.
func changedFields(a, b *IntentState) []string {
	var zero IntentState
	if a == nil {
		a = &zero
	}
	if b == nil {
		b = &zero
	}
	var out []string
	if a.Kind != b.Kind {
		out = append(out, "kind")
	}
	if a.Name != b.Name {
		out = append(out, "name")
	}
	if a.Enabled != b.Enabled {
		out = append(out, "enabled")
	}
	return append(out, changedSpecKeys(a.Spec, b.Spec)...)
}

// changedSpecKeys is spec.<key> for each top-level key whose compacted value
// differs between a and b, sorted. A spec that is not a JSON object is
// compared whole, as "spec".
func changedSpecKeys(a, b json.RawMessage) []string {
	ma, okA := specObject(a)
	mb, okB := specObject(b)
	if !okA || !okB {
		if !bytes.Equal(compacted(a), compacted(b)) {
			return []string{"spec"}
		}
		return nil
	}
	var out []string
	for k, va := range ma {
		if vb, ok := mb[k]; !ok || !bytes.Equal(compacted(va), compacted(vb)) {
			out = append(out, "spec."+k)
		}
	}
	for k := range mb {
		if _, ok := ma[k]; !ok {
			out = append(out, "spec."+k)
		}
	}
	sort.Strings(out)
	return out
}

// specObject is spec's top-level keys; an absent spec is an empty object.
func specObject(spec json.RawMessage) (map[string]json.RawMessage, bool) {
	if len(bytes.TrimSpace(spec)) == 0 {
		return map[string]json.RawMessage{}, true
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(spec, &m); err != nil || m == nil {
		return nil, false
	}
	return m, true
}

// compacted is v without insignificant whitespace, or v itself when it is not
// JSON.
func compacted(v json.RawMessage) []byte {
	var buf bytes.Buffer
	if err := json.Compact(&buf, v); err != nil {
		return v
	}
	return buf.Bytes()
}
