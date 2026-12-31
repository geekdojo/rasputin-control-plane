package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"

	"github.com/geekdojo/rasputin-control-plane/proto"
)

// The environment the runner and the image give the hook.
const (
	envEventName = "GITHUB_EVENT_NAME"
	envRef       = "GITHUB_REF"
	envEventPath = "GITHUB_EVENT_PATH"
	// envGuard is set by the runner image alone.
	envGuard = "RASPUTIN_JOBGATE_CONTAINER"
)

// maxEventBytes bounds the event payload the hook reads.
const maxEventBytes = 8 << 20

// Exit codes.
const (
	exitAdmitted = 0
	exitRefused  = 1
)

// opener opens the event file.
type opener func(path string) (io.ReadCloser, error)

// run is the hook: getenv is the environment, open the file system, reasons
// the container log, kill the end of the container. A failed write to
// reasons is ignored: the kill still comes.
func run(getenv func(string) string, open opener, reasons io.Writer, kill func() error) int {
	event := getenv(envEventName)
	refuse := func(reason proto.JobRefusalReason) {
		_, _ = io.WriteString(reasons, proto.FormatJobRefusal(reason, event)+"\n")
	}
	if getenv(envGuard) != "1" {
		refuse(proto.JobGateError)
		return exitRefused
	}
	facts, err := readFacts(getenv, open)
	if err == nil {
		err = proto.AdmitsEvent(facts)
		if err == nil {
			return exitAdmitted
		}
	}
	var jr *proto.JobRefusal
	if errors.As(err, &jr) {
		refuse(jr.Reason)
	} else {
		refuse(proto.JobEventUnreadable)
	}
	_ = kill()
	return exitRefused
}

// errUnreadable is an event file the hook cannot trust.
var errUnreadable = errors.New("jobgate: the event payload is unreadable")

// readFacts is the job's event facts: the name and ref from the
// environment, and the repository's visibility and default branch from the
// payload. A payload with no repository (a schedule's may have none) gives a
// nil visibility and no branch; one whose visibility is not a boolean is
// unreadable.
func readFacts(getenv func(string) string, open opener) (proto.EventFacts, error) {
	f := proto.EventFacts{EventName: getenv(envEventName), Ref: getenv(envRef)}
	path := getenv(envEventPath)
	if path == "" {
		return f, errUnreadable
	}
	file, err := open(path)
	if err != nil {
		return f, errUnreadable
	}
	defer func() { _ = file.Close() }()
	b, err := io.ReadAll(io.LimitReader(file, maxEventBytes+1))
	if err != nil || len(b) > maxEventBytes {
		return f, errUnreadable
	}
	var p struct {
		Repository *struct {
			Private       json.RawMessage `json:"private"`
			DefaultBranch *string         `json:"default_branch"`
		} `json:"repository"`
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	if err := dec.Decode(&p); err != nil {
		return f, errUnreadable
	}
	if p.Repository == nil {
		return f, nil
	}
	switch string(p.Repository.Private) {
	case "true", "false":
		v := string(p.Repository.Private) == "true"
		f.RepositoryPrivate = &v
	case "", "null":
	default:
		return f, errUnreadable
	}
	if p.Repository.DefaultBranch != nil {
		f.DefaultBranch = *p.Repository.DefaultBranch
	}
	return f, nil
}
