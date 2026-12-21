package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"
)

// TC-323-29: every attempt of every step runs with its job's id on its
// context, so an Admin API write the step makes is joined to the Job
// (geekdojo/geekdojo-brain#323).
func TestRunner_TC323_29_StepContextCarriesTheJobID(t *testing.T) {
	nc := startNATS(t)
	store := newStore(t)
	r := NewRunner(store, nc)
	r.SetBackoff(func(int) time.Duration { return 0 })
	var (
		mu  sync.Mutex
		got []string // "<step> <ctx job id> <sc job id>"
	)
	note := func(sc *StepCtx, step string) {
		mu.Lock()
		defer mu.Unlock()
		got = append(got, step+" "+JobIDFromContext(sc.Ctx)+" "+sc.JobID)
	}
	tries := 0
	r.Register(Workflow{
		Kind: "test.jobctx",
		Steps: []WorkflowStep{
			{Name: "a", Timeout: time.Second, Do: func(sc *StepCtx) (json.RawMessage, error) {
				note(sc, "a")
				return nil, nil
			}},
			{Name: "b", Timeout: time.Second, Retries: 1, Do: func(sc *StepCtx) (json.RawMessage, error) {
				note(sc, "b")
				tries++
				if tries == 1 {
					return nil, errors.New("first try")
				}
				return nil, nil
			}},
		},
	})
	j, err := r.Submit(context.Background(), "test.jobctx", nil, "alice")
	if err != nil {
		t.Fatalf("Submit: %v", err)
	}
	waitForStatus(t, store, j.ID, StatusSucceeded, 5*time.Second)
	r.Wait()
	mu.Lock()
	defer mu.Unlock()
	want := []string{"a " + j.ID + " " + j.ID, "b " + j.ID + " " + j.ID, "b " + j.ID + " " + j.ID}
	if len(got) != len(want) {
		t.Fatalf("attempts %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("attempt %d = %q, want %q", i, got[i], want[i])
		}
	}
}
