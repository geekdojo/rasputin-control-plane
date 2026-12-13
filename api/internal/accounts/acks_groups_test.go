package accounts

import (
	"errors"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
)

// groupWith defines a group and makes subs its members, and returns its id.
func (c *changeHarness) groupWith(t *testing.T, name string, subs ...string) string {
	t.Helper()
	r := c.run(t, adminSubmitter, KindDefineGroup, GroupSpec{Name: name}, false, "")
	id, _ := r.out(StepChange)["groupId"].(string)
	if id == "" {
		t.Fatalf("define_group %s: %s %q", name, r.job.Status, r.job.Error)
	}
	c.kc.mu.Lock()
	for _, s := range subs {
		c.kc.defs.members[s] = append(c.kc.defs.members[s], id)
	}
	c.kc.mu.Unlock()
	return id
}

// TC-1021-10: deleting a group with members is confirmed by the server: the
// sentence counts its people (singular for one, F-1021-03) and the token is
// bound to who they are; its own token submits the Job; a change of
// membership asks again; an empty or missing group needs none; a members
// read that fails, a full page, or no reader is an error wrapping
// ErrIdentityUnavailable; a batch asks too; and delete_group is
// acknowledged, so POST /api/jobs refuses it.
func TestAcks_TC1021_10_DeleteGroup(t *testing.T) {
	h := newChangeHarness(t)
	two := h.groupWith(t, "Staff", target, adminA)
	one := h.groupWith(t, "Kids", target)
	empty := h.groupWith(t, "Empty")
	del := func(id string) RequestInput { return change(KindDeleteGroup, `{"groupId":"`+id+`"}`) }

	ans, err := h.requests.Request(t.Context(), adminSubmitter, "sid", del(two))
	if err != nil || ans.Confirm == nil || ans.Job != nil ||
		ans.Confirm.Sentence != "2 people are in this group. Deleting it takes them out of it." || len(ans.Confirm.Token) != 64 {
		t.Fatalf("two members: %+v, %v", ans, err)
	}
	ans1, err := h.requests.Request(t.Context(), adminSubmitter, "sid", del(one))
	if err != nil || ans1.Confirm == nil || ans1.Confirm.Sentence != "1 person is in this group. Deleting it takes them out of it." {
		t.Fatalf("one member: %+v, %v", ans1, err)
	}
	if n := h.jobCount(t); n != 3 {
		t.Fatalf("%d jobs after the unconfirmed deletes, want the three defines", n)
	}
	// The batch asks too.
	if b, err := h.requests.RequestAll(t.Context(), adminSubmitter, "sid", []RequestInput{del(two)}, ""); err != nil || b.Confirm == nil || len(b.Jobs) != 0 {
		t.Errorf("a batch: %+v, %v", b, err)
	}
	// A member leaves: the old token asks again, under a new one.
	h.kc.mu.Lock()
	h.kc.defs.members[adminA] = nil
	h.kc.mu.Unlock()
	in := del(two)
	in.StateToken = ans.Confirm.Token
	again, err := h.requests.Request(t.Context(), adminSubmitter, "sid", in)
	if err != nil || again.Confirm == nil || again.Confirm.Token == ans.Confirm.Token ||
		again.Confirm.Sentence != "1 person is in this group. Deleting it takes them out of it." {
		t.Fatalf("after a member left: %+v, %v", again, err)
	}
	in.StateToken = again.Confirm.Token
	ok, err := h.requests.Request(t.Context(), adminSubmitter, "sid", in)
	if err != nil || ok.Confirm != nil || ok.Job == nil {
		t.Fatalf("with the current token: %+v, %v", ok, err)
	}
	h.runner.Wait()
	if j := h.result(t, ok.Job.ID); j.job.Status != jobs.StatusSucceeded {
		t.Errorf("the confirmed delete: %s %q", j.job.Status, j.job.Error)
	}
	// An empty group, and one already gone, need none.
	for _, id := range []string{empty, "g-gone"} {
		if a, err := h.requests.Request(t.Context(), adminSubmitter, "sid", del(id)); err != nil || a.Confirm != nil || a.Job == nil {
			t.Errorf("group %s: %+v, %v", id, a, err)
		}
	}

	n := h.jobCount(t)
	h.kc.fail = func(method, path string) error {
		if strings.HasSuffix(strings.SplitN(path, "?", 2)[0], "/members") {
			return errors.New("identity down")
		}
		return nil
	}
	if a, err := h.requests.Request(t.Context(), adminSubmitter, "sid", del(one)); !errors.Is(err, ErrIdentityUnavailable) || a.Confirm != nil || a.Job != nil {
		t.Errorf("a failed members read: %+v, %v", a, err)
	}
	h.kc.fail = nil
	h.kc.mu.Lock()
	h.kc.defs.fullMembers = true
	h.kc.mu.Unlock()
	if _, err := h.requests.Request(t.Context(), adminSubmitter, "sid", del(one)); !errors.Is(err, ErrIdentityUnavailable) {
		t.Errorf("a full page of members: %v", err)
	}
	bare := acksWith(t, h.factsC, nil)
	if c, err := bare.Confirm(t.Context(), KindDeleteGroup, []byte(`{"groupId":"`+one+`"}`), ""); !errors.Is(err, ErrIdentityUnavailable) || c != nil {
		t.Errorf("no Groups reader: %+v, %v", c, err)
	}
	if h.jobCount(t) != n {
		t.Errorf("a failed read submitted a job")
	}
	if !Acknowledged(KindDeleteGroup) {
		t.Error("Acknowledged(accounts.delete_group) = false, so POST /api/jobs would take it")
	}
	if _, err := h.defUsers.GroupMembers(t.Context(), ""); err == nil {
		t.Error("GroupMembers took no group id")
	}
}
