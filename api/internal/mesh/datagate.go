package mesh

import (
	"context"
	"regexp"
	"strings"
)

// DataGate is the coordinator data's version check, run before every
// container start the supervisor performs (geekdojo/geekdojo-brain#1037,
// Identity 8.3): storage.MeshDataGate. slotVersion is the X.Y.Z of the image
// this release runs. A nil error lets the start go ahead, with the data as
// the gate left it (current, or a pre-update copy put back); a
// *StartRefused holds the container stopped.
type DataGate interface {
	BeforeStart(ctx context.Context, slotVersion string) error
}

// StartRefused is a container start the data gate held back: the data was
// written by a newer coordinator and no usable copy could be put back
// (refused), or a step of the check itself failed (failed). Sentence is for
// a person and names no vendor, tool or path; the cause is in the gate's own
// log record.
type StartRefused struct {
	Outcome  string
	Sentence string
}

func (e *StartRefused) Error() string { return e.Sentence }

// semverTag is a release tag in X.Y.Z form, nothing else.
var semverTag = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)

// ImageVersion is the X.Y.Z tag of a name:tag@sha256:... reference, or ""
// when its tag is not in that form. It is the slot version the data gate
// compares the data's marker with.
func ImageVersion(ref string) string {
	name, _, _ := strings.Cut(ref, "@")
	slash := strings.LastIndex(name, "/")
	colon := strings.LastIndex(name, ":")
	if colon < 0 || colon < slash {
		return ""
	}
	tag := name[colon+1:]
	if !semverTag.MatchString(tag) {
		return ""
	}
	return tag
}
