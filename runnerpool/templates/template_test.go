package templates

import (
	"os"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/proto"
)

// TC-1224-51: every runs-on in the listed-workflow template is
// proto.PoolRunsOn for the public set, the file has no workflow_call, and
// its header states the pin, the workflow_call ban and the private rule.
func TestListedWorkflow_TC1224_51(t *testing.T) {
	b, err := os.ReadFile("listed-workflow.yml")
	if err != nil {
		t.Fatal(err)
	}
	want := proto.PoolRunsOn("my-pool-public")
	var runsOn int
	for i, line := range strings.Split(string(b), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		if v, ok := strings.CutPrefix(trimmed, "runs-on:"); ok {
			runsOn++
			if got := strings.TrimSpace(v); got != want {
				t.Errorf("line %d: runs-on %q, want %q", i+1, got, want)
			}
		}
		if strings.Contains(trimmed, "workflow_call") {
			t.Errorf("line %d names workflow_call outside a comment", i+1)
		}
	}
	if runsOn == 0 {
		t.Error("the template has no runs-on")
	}
	for _, h := range []string{"refs/heads/<default branch>", "Never give a listed file a workflow_call trigger", "runs-on: <name>"} {
		if !strings.Contains(string(b), h) {
			t.Errorf("the header does not state %q", h)
		}
	}
}
