package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/audit"
	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/events"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/history"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// order is one interleaved log of calls.
type order struct {
	mu    sync.Mutex
	calls []string
}

func (o *order) add(s string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.calls = append(o.calls, s)
}

func (o *order) all() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]string(nil), o.calls...)
}

type orderInner struct {
	o   *order
	err error
}

func (i orderInner) Admin(_ context.Context, _ secret.Value, method, path string, _, _ any) (idclient.Response, error) {
	i.o.add("inner " + method)
	return idclient.Response{Status: 204}, i.err
}

type orderSignal struct{ o *order }

func (s orderSignal) Begin() func() { s.o.add("signal begin"); return func() { s.o.add("signal end") } }
func (s orderSignal) MarkDirty()    { s.o.add("dirty") }

type ctxKey struct{}

type orderWrites struct{ o *order }

func (w orderWrites) Begin(ctx context.Context, path string) func(bool) {
	v, _ := ctx.Value(ctxKey{}).(string)
	w.o.add("writes begin " + path + " " + v)
	return func(ok bool) {
		if ok {
			w.o.add("writes end ok")
		} else {
			w.o.add("writes end failed")
		}
	}
}

// TC-323-20: a GET is not noted; a write is noted with its context and path
// before the inner call and ended before MarkDirty; a failed write ends with
// ok false and marks nothing; the inner answer and error come back unchanged;
// a nil writes keeps the existing behaviour.
func TestDirtyAdmin_TC323_20_NotesWrites(t *testing.T) {
	path := "/admin/realms/rasputin/users/X"
	ctx := context.WithValue(context.Background(), ctxKey{}, "the-ctx")
	refused := errors.New("refused")
	for _, c := range []struct {
		method string
		err    error
		want   []string
	}{
		{http.MethodGet, nil, []string{"inner GET"}},
		{http.MethodPut, nil, []string{"signal begin", "writes begin " + path + " the-ctx", "inner PUT", "signal end", "writes end ok", "dirty"}},
		{http.MethodPost, refused, []string{"signal begin", "writes begin " + path + " the-ctx", "inner POST", "signal end", "writes end failed"}},
	} {
		o := &order{}
		resp, err := dirtyAdmin{inner: orderInner{o: o, err: c.err}, dirty: orderSignal{o}, writes: orderWrites{o}}.
			Admin(ctx, secret.Value{}, c.method, path, nil, nil)
		if got := o.all(); !slices.Equal(got, c.want) {
			t.Errorf("%s: calls %v, want %v", c.method, got, c.want)
		}
		if resp.Status != 204 || !errors.Is(err, c.err) || (c.err == nil) != (err == nil) {
			t.Errorf("%s: answer %+v %v changed", c.method, resp, err)
		}
	}
	o := &order{}
	if _, err := (dirtyAdmin{inner: orderInner{o: o}, dirty: orderSignal{o}}).Admin(ctx, secret.Value{}, http.MethodPut, path, nil, nil); err != nil {
		t.Fatal(err)
	}
	if got, want := o.all(), []string{"signal begin", "inner PUT", "signal end", "dirty"}; !slices.Equal(got, want) {
		t.Errorf("nil writes: %v, want %v", got, want)
	}
}

// fakeDrain is the drain as the reader waits on it.
type fakeDrain struct {
	o      *order
	passes uint64
	waited []uint64
}

func (d *fakeDrain) Pass() uint64 { return d.passes }
func (d *fakeDrain) MarkDirty()   { d.o.add("dirty") }
func (d *fakeDrain) WaitPass(_ context.Context, n uint64) error {
	d.waited = append(d.waited, n)
	d.o.add("wait")
	return nil
}

type orderReader struct {
	o   *order
	err error
}

func (r orderReader) List(context.Context, audit.Reader, audit.Query) (audit.Page, error) {
	if r.o != nil {
		r.o.add("list")
	}
	return audit.Page{}, r.err
}

// TC-323-30: the wrapped List marks the drain dirty and waits for the pass
// that mark runs (F-323-18) before the inner read, and returns its error
// unchanged; a nil holder is the inner reader itself; a holder not yet bound
// reads with no panic.
func TestHistoryReader_TC323_30(t *testing.T) {
	o := &order{}
	down := errors.New("down")
	d := &fakeDrain{o: o, passes: 7}
	r := dirtyingReader{inner: orderReader{o: o, err: down}, drain: func() passWaiter { return d }}
	if _, err := r.List(context.Background(), audit.Reader{}, audit.Query{}); err != down {
		t.Errorf("List error %v, want the inner one", err)
	}
	if got, want := o.all(), []string{"dirty", "wait", "list"}; !slices.Equal(got, want) {
		t.Errorf("calls %v, want %v", got, want)
	}
	if !slices.Equal(d.waited, []uint64{8}) {
		t.Errorf("waited for %v, want pass 8", d.waited)
	}

	inner := orderReader{}
	if got := historyReader(inner, (*identityEvents)(nil)); got != inner {
		t.Errorf("historyReader(nil) = %#v, want the inner reader", got)
	}
	if _, err := historyReader(inner, (*identityEvents)(nil)).List(context.Background(), audit.Reader{}, audit.Query{}); err != nil {
		t.Error(err)
	}
	if _, err := historyReader(inner, &identityEvents{}).List(context.Background(), audit.Reader{}, audit.Query{}); err != nil {
		t.Errorf("an unbound holder: %v", err)
	}
}

// The real drain through the reader: the open's own pass has ended when the
// read runs (F-323-18).
func TestHistoryReader_WaitsForTheRealPass(t *testing.T) {
	sig := events.NewSignal(time.Now)
	d, err := events.New(events.Deps{Admin: emptyEvents{}, Marks: &memMarks{m: map[string]string{}}, Signal: sig,
		Realm: identityRealm, Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go d.Run(ctx)
	ev := &identityEvents{}
	ev.drainer.Store(d)
	before := d.Pass()
	if _, err := historyReader(orderReader{}, ev).List(ctx, audit.Reader{}, audit.Query{}); err != nil {
		t.Fatal(err)
	}
	if d.Pass() <= before {
		t.Errorf("the read returned before its pass ran: passes %d, then %d", before, d.Pass())
	}
}

// emptyEvents answers every events read with none.
type emptyEvents struct{}

func (emptyEvents) Admin(_ context.Context, _, _ string, _, out any) (idclient.Response, error) {
	if p, ok := out.(*[]map[string]any); ok {
		*p = nil
	}
	return idclient.Response{Status: 200}, nil
}

// historySink builds the sink over a recorder and a ring, and leaves it out
// (nil) with neither.
func TestHistorySink_Wiring(t *testing.T) {
	log := slog.New(slog.DiscardHandler)
	if s := historySink(t.Context(), recordNothing{}, history.NewWrites(nil, 1), log); s == nil {
		t.Error("no sink with a recorder and writes")
	}
	if s := historySink(t.Context(), nil, history.NewWrites(nil, 1), log); s != nil {
		t.Error("a sink with no recorder")
	}
	if s := historySink(t.Context(), recordNothing{}, nil, log); s != nil {
		t.Error("a sink with no writes")
	}
}

type recordNothing struct{}

func (recordNothing) Record(context.Context, audit.Record) error { return nil }
