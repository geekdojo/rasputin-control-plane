package proto

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
)

// The board check's rule (geekdojo/geekdojo-brain#1224, layer 2), written
// once. The runner image's job-started hook (runnerpool/cmd/jobgate) applies
// AdmitsEvent to every job before any step or action code runs; PoolRunsOn
// renders the same rule as the runs-on expression an owner's listed workflow
// routes its jobs with, and a drift test (runnerjob_test.go) fails if the two
// ever disagree.
//
// Private repositories get full use: every event, every ref (Bryce,
// 2026-12-31). Public repositories run only default-branch code: push and
// workflow_dispatch whose ref is refs/heads/<default branch>, and schedule,
// which GitHub runs on a branch (main-only, Bryce, 2026-12-31). Everything
// else, and anything unreadable, is refused.
var mainOnly = struct {
	// refEvents are admitted on the default branch only.
	refEvents []string
	// schedule is admitted on any refs/heads/ ref: GitHub runs it on the
	// default branch, and its payload may carry no repository to compare with.
	schedule string
}{refEvents: []string{"push", "workflow_dispatch"}, schedule: "schedule"}

// branchPrefix is the prefix of every branch ref.
const branchPrefix = "refs/heads/"

// EventFacts is what the board check reads of a job: GITHUB_EVENT_NAME and
// GITHUB_REF from the runner's github context allowlist, and the
// repository's visibility and default branch from the event payload GitHub
// wrote. RepositoryPrivate is nil when the payload carries no repository.
type EventFacts struct {
	EventName         string
	Ref               string
	DefaultBranch     string
	RepositoryPrivate *bool
}

// JobRefusalReason is the closed set of reasons the board check refuses a
// job for.
type JobRefusalReason string

const (
	// JobEventRefused is an event a public repository never runs on the pool.
	JobEventRefused JobRefusalReason = "event_refused"
	// JobEventRefNotDefault is a public push, dispatch or schedule outside the
	// default branch.
	JobEventRefNotDefault JobRefusalReason = "event_ref_not_default"
	// JobEventUnreadable is missing or malformed data: no event name, no ref,
	// no default branch where one is needed, or an event file that does not
	// read.
	JobEventUnreadable JobRefusalReason = "event_unreadable"
	// JobGateError is the check itself failing.
	JobGateError JobRefusalReason = "gate_error"
)

// knownReasons is the closed set, for ParseJobRefusal and FormatJobRefusal.
var knownReasons = map[JobRefusalReason]bool{JobEventRefused: true, JobEventRefNotDefault: true, JobEventUnreadable: true, JobGateError: true}

// JobRefusal is one refused job: the reason and the event name.
type JobRefusal struct {
	Reason JobRefusalReason
	Event  string
}

func (r *JobRefusal) Error() string {
	return "proto: the job was refused: " + string(r.Reason) + " (" + r.Event + ")"
}

// AdmitsEvent is the board check: nil when the job may run, otherwise a
// *JobRefusal. It never admits on missing data.
func AdmitsEvent(f EventFacts) error {
	refuse := func(r JobRefusalReason) error { return &JobRefusal{Reason: r, Event: f.EventName} }
	if f.EventName == "" || f.Ref == "" {
		return refuse(JobEventUnreadable)
	}
	if f.RepositoryPrivate != nil && *f.RepositoryPrivate {
		return nil
	}
	for _, e := range mainOnly.refEvents {
		if f.EventName != e {
			continue
		}
		if f.DefaultBranch == "" {
			return refuse(JobEventUnreadable)
		}
		if f.Ref != branchPrefix+f.DefaultBranch {
			return refuse(JobEventRefNotDefault)
		}
		return nil
	}
	if f.EventName == mainOnly.schedule {
		if !strings.HasPrefix(f.Ref, branchPrefix) {
			return refuse(JobEventRefNotDefault)
		}
		return nil
	}
	return refuse(JobEventRefused)
}

// hostedLabel is where PoolRunsOn sends every job the pool would refuse.
const hostedLabel = "ubuntu-latest"

// PoolRunsOn is the runs-on expression for a job in a public group's listed
// workflow: label on the runs AdmitsEvent admits for a public repository,
// ubuntu-latest otherwise. It is rendered from the same table as
// AdmitsEvent. GitHub's == and startsWith ignore case where AdmitsEvent does
// not, so on a ref that differs from the default branch only in case the
// expression routes to the pool and the board check refuses: the board
// check is the stricter, never the looser. A label ValidScaleSetName refuses
// renders as the hosted label alone, so nothing routes to the pool.
//
// CodeQL flags the return below as go/unsafe-quoting (json.Marshal output in
// a single-quoted string). It is a false positive, recorded with its
// reasoning in .github/codeql-register.tsv: the marshalled list and every
// other piece are constants with no quote, and label passed
// ValidScaleSetName, whose character class admits no quote. TRIP-WIRE: that
// verdict is void if the guard goes, the regex admits a quote, or refEvents
// stops being a constant.
func PoolRunsOn(label string) string {
	if !ValidScaleSetName(label) {
		return hostedLabel
	}
	events, _ := json.Marshal(mainOnly.refEvents) // a []string always marshals
	return "${{ ((contains(fromJSON('" + string(events) + "'), github.event_name) && github.ref == format('" + branchPrefix +
		"{0}', github.event.repository.default_branch)) || (github.event_name == '" + mainOnly.schedule +
		"' && startsWith(github.ref, '" + branchPrefix + "'))) && '" + label + "' || '" + hostedLabel + "' }}"
}

// jobRefusalPrefix starts every refusal line.
const jobRefusalPrefix = "rasputin-jobgate: refused "

// refusalRE is the strict shape of a refusal line.
var refusalRE = regexp.MustCompile(`^rasputin-jobgate: refused reason=([a-z_]{1,64}) event=([a-z_]{1,64})$`)

// eventRE is an event name the line may carry.
var eventRE = regexp.MustCompile(`^[a-z_]{1,64}$`)

// FormatJobRefusal is the one line the board check writes to the container
// log: "rasputin-jobgate: refused reason=<reason> event=<event>". It carries
// the closed reason and the event name only. A reason outside the closed set
// is written as gate_error, and an event name that is not 1 to 64 lowercase
// letters or underscores as unknown, so every line it writes parses.
func FormatJobRefusal(reason JobRefusalReason, event string) string {
	if !knownReasons[reason] {
		reason = JobGateError
	}
	if !eventRE.MatchString(event) {
		event = "unknown"
	}
	return jobRefusalPrefix + "reason=" + string(reason) + " event=" + event
}

// ParseJobRefusal reads one line FormatJobRefusal wrote. A trailing carriage
// return is ignored; anything else that is not exactly the shape, or names a
// reason outside the closed set, is not a refusal.
func ParseJobRefusal(line string) (JobRefusal, bool) {
	m := refusalRE.FindStringSubmatch(strings.TrimSuffix(line, "\r"))
	if m == nil || !knownReasons[JobRefusalReason(m[1])] {
		return JobRefusal{}, false
	}
	return JobRefusal{Reason: JobRefusalReason(m[1]), Event: m[2]}, true
}

// LastJobRefusal is the last line of a container log that parses as a
// refusal (F-1224-36): the runner prints "Killed" and "Exiting runner..."
// after it, so the literal last line is never the one. It is the one reader
// for #1220.
func LastJobRefusal(log []byte) (JobRefusal, bool) {
	lines := bytes.Split(log, []byte("\n"))
	for i := len(lines) - 1; i >= 0; i-- {
		if r, ok := ParseJobRefusal(string(lines[i])); ok {
			return r, true
		}
	}
	return JobRefusal{}, false
}
