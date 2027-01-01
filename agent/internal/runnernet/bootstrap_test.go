package runnernet

// Tests for geekdojo/geekdojo-brain#1219: the proxy's scope labels, the
// switch network Prepare creates and Teardown removes, and Attachment.

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"reflect"
	"strings"
	"testing"
)

// TC-1219-06 (ii) to (iv): labels that are not scope labels are refused
// before any netfilter or engine call; (i) is in TestTC1218_10 and here.
func TestPrepareProxyLabels(t *testing.T) {
	for name, extra := range map[string]map[string]string{
		"outside the prefix": {"com.example.x": "1"},
		"the worker label":   {workerLabel: "1"},
		"a unit override":    {LabelUnit: "9"},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, nil)
			labels := map[string]string{}
			for k, v := range testScopeLabels {
				labels[k] = v
			}
			for k, v := range extra {
				labels[k] = v
			}
			_, err := r.s.Prepare(context.Background(), "7", &specAllOff, labels)
			if ReasonOf(err) != ReasonInvalidLabels {
				t.Fatalf("Prepare = %v, want invalid_labels", err)
			}
			if calls := r.log.all(); len(calls) != 0 {
				t.Fatalf("calls before the refusal: %v", calls)
			}
			for k, v := range extra {
				if !strings.Contains(err.Error(), k) || (v != "1" && strings.Contains(err.Error(), v)) {
					t.Errorf("the error %q does not name %s, or names its value", err, k)
				}
			}
		})
	}
	r := newRig(t, nil)
	r.mustPrepare("7", specHome)
	b, err := os.ReadFile(r.unitFile("7", "compose.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Services map[string]struct {
			Labels map[string]string `json:"labels"`
		} `json:"services"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{LabelUnit: "7"}
	for k, v := range testScopeLabels {
		want[k] = v
	}
	if got := doc.Services["proxy"].Labels; !reflect.DeepEqual(got, want) {
		t.Errorf("proxy labels %v, want %v", got, want)
	}
}

// TC-1219-08 (failure half): a failed CreateNetwork tears the unit down,
// refuses and returns no attachment. The order is in TestTC1218_09.
func TestPrepareSwitchNetworkFails(t *testing.T) {
	r := newRig(t, nil)
	r.eng.errCreateNet = errors.New("address pool exhausted")
	a, err := r.prepare("7", specHome)
	if ReasonOf(err) != ReasonProxy || !reflect.DeepEqual(a, Attachment{}) {
		t.Fatalf("Prepare = %+v, %v", a, err)
	}
	created, down := r.log.index("create network rrps7"), r.log.index("down rrp-7")
	if created < 0 || down < created {
		t.Fatalf("no teardown after the failed create: %v", r.log.all())
	}
	if r.log.index("remove network rrps7") < down {
		t.Errorf("the teardown did not remove the switch network: %v", r.log.all())
	}
	if _, err := r.s.Attachment("7"); ReasonOf(err) != ReasonUnknownUnit {
		t.Errorf("Attachment after the failure = %v", err)
	}
}

// TC-1219-09: Teardown removes the switch network before Leftovers; a
// failed remove or a leftover on rrps is residue and no rule is deleted.
func TestTeardownSwitchNetwork(t *testing.T) {
	r := newRig(t, nil)
	r.mustPrepare("7", specHome)
	mark := len(r.log.all())
	if err := r.s.Teardown(context.Background(), "7"); err != nil {
		t.Fatalf("Teardown: %v", err)
	}
	got := r.log.all()[mark:]
	if got[1] != "remove network rrps7" || got[2] != "leftovers 7" {
		t.Errorf("calls %v", got[:3])
	}
	for _, c := range []struct {
		name  string
		setup func(r *rig)
		names string
	}{
		{"remove fails", func(r *rig) { r.eng.errRemoveNet = errors.New("has active endpoints") }, "network rrps7 ("},
		{"rrps left over", func(r *rig) { r.eng.leftovers = []string{"network rrps7"} }, "network rrps7"},
		{"a container on rrps", func(r *rig) { r.eng.leftovers = []string{"container rrp-7-worker"} }, "container rrp-7-worker"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t, nil)
			r.mustPrepare("7", specHome)
			rules := r.nf.ruleCount()
			c.setup(r)
			err := r.s.Teardown(context.Background(), "7")
			if ReasonOf(err) != ReasonResidue || !strings.Contains(err.Error(), c.names) {
				t.Fatalf("Teardown = %v, want residue naming %s", err, c.names)
			}
			if n := r.log.count("delete ") + r.log.count("xchain ") + r.log.count("flush "); n != 0 || r.nf.ruleCount() != rules {
				t.Errorf("%d deletes; rules %d -> %d", n, rules, r.nf.ruleCount())
			}
		})
	}
}

// TC-1219-09: the engine's network commands, and an absent network.
func TestDockerEngineNetworks(t *testing.T) {
	rr := &recRunner{out: map[string]string{}, err: map[string]error{}}
	e, err := NewDockerEngine(rr.run, func(context.Context, string) (io.ReadCloser, error) { return nil, errors.New("unused") })
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := e.CreateNetwork(ctx, "rrps7", map[string]string{LabelUnit: "7"}); err != nil {
		t.Fatal(err)
	}
	if err := e.RemoveNetwork(ctx, "rrps7"); err != nil {
		t.Fatal(err)
	}
	want := [][]string{
		{"docker", "network", "create", "--driver", "bridge", "--ipv6=false", "--opt", "com.docker.network.bridge.name=rrps7",
			"--label", LabelUnit + "=7", "--", "rrps7"},
		{"docker", "network", "rm", "--", "rrps7"},
	}
	if !reflect.DeepEqual(rr.calls, want) {
		t.Errorf("calls %q", rr.calls)
	}
	for _, msg := range []string{"Error response from daemon: network rrps7 not found", "Error: No such network: rrps7"} {
		rr.err["docker network"] = &ExecError{Name: "docker", Code: 1, Stderr: msg}
		if err := e.RemoveNetwork(ctx, "rrps7"); err != nil {
			t.Errorf("absent network (%s): %v", msg, err)
		}
	}
	rr.err["docker network"] = &ExecError{Name: "docker", Code: 1, Stderr: "error while removing network: has active endpoints"}
	if err := e.RemoveNetwork(ctx, "rrps7"); err == nil {
		t.Error("an attached network was removed")
	}
	if err := e.CreateNetwork(ctx, "rrps7", nil); err == nil {
		t.Error("a create error was swallowed")
	}
}

// TC-1219-10: Attachment is read-only and answers only for a unit this
// Service prepared and has not torn down.
func TestAttachment(t *testing.T) {
	r := newRig(t, nil)
	if _, err := r.s.Attachment("7"); ReasonOf(err) != ReasonUnknownUnit {
		t.Fatalf("before Prepare: %v", err)
	}
	a := r.mustPrepare("7", specHome)
	mark := len(r.log.all())
	got, err := r.s.Attachment("7")
	if err != nil || !reflect.DeepEqual(got.Networks, a.Networks) || !reflect.DeepEqual(got.Env, a.Env) {
		t.Fatalf("Attachment = %+v, %v; Prepare returned %+v", got, err, a)
	}
	got.Env["HTTP_PROXY"] = "http://evil:1"
	got.Networks[0] = "bridge"
	if again, _ := r.s.Attachment("7"); !reflect.DeepEqual(again.Networks, a.Networks) || !reflect.DeepEqual(again.Env, a.Env) {
		t.Errorf("a caller's change reached the Service: %+v", again)
	}
	if calls := r.log.all()[mark:]; len(calls) != 0 {
		t.Errorf("Attachment ran commands: %v", calls)
	}
	fresh, err := New(r.opts)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fresh.Attachment("7"); ReasonOf(err) != ReasonUnknownUnit {
		t.Errorf("a new Service over the same run directory: %v", err)
	}
	if err := r.s.Teardown(context.Background(), "7"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.s.Attachment("7"); ReasonOf(err) != ReasonUnknownUnit {
		t.Errorf("after Teardown: %v", err)
	}
}

// ProxyMemoryBytes is the limit the compose sets.
func TestProxyMemoryBytes(t *testing.T) {
	if ProxyMemoryBytes != 96*1024*1024 || proxyMemLimit != "96m" {
		t.Fatalf("ProxyMemoryBytes %d, proxyMemLimit %s", ProxyMemoryBytes, proxyMemLimit)
	}
}
