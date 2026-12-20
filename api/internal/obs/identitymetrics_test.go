package obs

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// filter runs filterIdentityMetrics with the production limit.
func filter(t *testing.T, body string) ([]Series, int) {
	t.Helper()
	s, dropped, err := filterIdentityMetrics(strings.NewReader(body), identityMetricsLimit)
	if err != nil {
		t.Fatalf("filterIdentityMetrics: %v", err)
	}
	return s, dropped
}

func labelNames(s Series) []string {
	out := []string{}
	for _, l := range s.Labels {
		out = append(out, l.Name)
	}
	return out
}

// TC-1052-01: the client, provider and realm labels are dropped, and the
// series keeps exactly event and error.
func TestFilterIdentityMetrics_TC_1052_01_DropsClientAndProvider(t *testing.T) {
	got, _ := filter(t, `keycloak_user_events_total{event="login",error="",realm="rasputin",idp="google",client_id="console"} 3`+"\n")
	want := []Series{{Name: MetricIdentityUserEvents, Labels: []Label{{"event", "login"}, {"error", ""}}, Value: 3}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("series = %+v, want %+v", got, want)
	}
	if n := labelNames(got[0]); !reflect.DeepEqual(n, []string{"event", "error"}) {
		t.Errorf("label set = %v, want [event error]", n)
	}
}

// TC-1052-02: only the four allowlisted families come out.
func TestFilterIdentityMetrics_TC_1052_02_UnknownFamiliesDropped(t *testing.T) {
	body := `# HELP keycloak_user_events_total Keycloak user events
# TYPE keycloak_user_events_total counter
keycloak_user_events_total{event="login",error=""} 1
keycloak_credentials_password_hashing_validations_total{outcome="valid"} 1
jvm_memory_used_bytes{area="heap",id="eden"} 10
agroal_active_count{datasource="default"} 1
http_server_requests_seconds_count{uri="/realms/x"} 9
jvm_threads_live_threads 40
vendor_cache_hits_total{cache="users"} 3
keycloak_user_events_created{event="login"} 1.7e9
`
	got, _ := filter(t, body)
	names := map[string]bool{}
	for _, s := range got {
		names[s.Name] = true
	}
	want := map[string]bool{MetricIdentityUserEvents: true, MetricIdentityPasswordChecks: true, MetricIdentityHeapBytes: true, MetricIdentityDBConnections: true}
	if !reflect.DeepEqual(names, want) {
		t.Errorf("output names = %v, want exactly %v", names, want)
	}
}

// TC-1052-03: a kept label value that could carry an identifier drops its
// sample; valid ones and an empty error stay. The sink's one DEBUG record
// carries the count and no value.
func TestFilterIdentityMetrics_TC_1052_03_ValuePattern(t *testing.T) {
	long := strings.Repeat("a", 65)
	body := `keycloak_user_events_total{event="a@b.c",error=""} 1
keycloak_user_events_total{event="Bryce",error=""} 1
keycloak_user_events_total{event="has space",error=""} 1
keycloak_user_events_total{event="` + long + `",error=""} 1
keycloak_user_events_total{event="login",error=""} 2
keycloak_user_events_total{event="login",error="invalid_user_credentials"} 1
`
	got, dropped := filter(t, body)
	if dropped != 4 {
		t.Errorf("dropped = %d, want 4", dropped)
	}
	want := []Series{
		{Name: MetricIdentityUserEvents, Labels: []Label{{"event", "login"}, {"error", ""}}, Value: 2},
		{Name: MetricIdentityUserEvents, Labels: []Label{{"event", "login"}, {"error", "invalid_user_credentials"}}, Value: 1},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("series = %+v, want %+v", got, want)
	}

	// Through the sink: one DEBUG record with the count, no value.
	g := newIdentityRig(t, func(d *IdentityHealthDeps) { d.Metrics = &fakeMetrics{body: body} })
	g.trigger(t)
	recs := g.log.atOrAbove(-8)
	n := 0
	for _, r := range recs {
		if r.Message == "identity metrics samples dropped" {
			n++
			if attrsOf(r)["dropped"] != "4" {
				t.Errorf("dropped attr = %q, want 4", attrsOf(r)["dropped"])
			}
		}
		text := r.Message
		for k, v := range attrsOf(r) {
			text += " " + k + "=" + v
		}
		if strings.Contains(text, "a@b.c") || strings.Contains(text, "Bryce") {
			t.Errorf("a record carries a label value: %s", text)
		}
	}
	if n != 1 {
		t.Errorf("%d dropped records, want 1", n)
	}
}

// TC-1052-04: samples with the same output labels are summed across realms,
// and password checks keep only outcome.
func TestFilterIdentityMetrics_TC_1052_04_SumsAndPasswordChecks(t *testing.T) {
	body := `keycloak_user_events_total{event="login",error="",realm="master"} 2
keycloak_user_events_total{event="login",error="",realm="rasputin"} 5
keycloak_credentials_password_hashing_validations_total{algorithm="argon2",hashing_strength="Argon2id-1.3[m=7168,t=5,p=1]",outcome="valid",realm="rasputin"} 4
keycloak_credentials_password_hashing_validations_total{algorithm="argon2",hashing_strength="Argon2id-1.3[m=7168,t=5,p=1]",outcome="valid",realm="master"} 1
`
	got, _ := filter(t, body)
	want := []Series{
		{Name: MetricIdentityPasswordChecks, Labels: []Label{{"outcome", "valid"}}, Value: 5},
		{Name: MetricIdentityUserEvents, Labels: []Label{{"event", "login"}, {"error", ""}}, Value: 7},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("series = %+v, want %+v", got, want)
	}
}

// TC-1052-05: heap is summed over its pools per kind; a -1 max is skipped
// and nonheap is absent.
func TestFilterIdentityMetrics_TC_1052_05_Heap(t *testing.T) {
	body := `jvm_memory_used_bytes{area="heap",id="G1 Eden Space"} 100
jvm_memory_used_bytes{area="heap",id="G1 Old Gen"} 200
jvm_memory_used_bytes{area="heap",id="G1 Survivor Space"} 30
jvm_memory_committed_bytes{area="heap",id="G1 Eden Space"} 150
jvm_memory_committed_bytes{area="heap",id="G1 Old Gen"} 250
jvm_memory_committed_bytes{area="heap",id="G1 Survivor Space"} 50
jvm_memory_max_bytes{area="heap",id="G1 Eden Space"} -1.0
jvm_memory_max_bytes{area="heap",id="G1 Old Gen"} 1000
jvm_memory_max_bytes{area="heap",id="G1 Survivor Space"} -1.0
jvm_memory_used_bytes{area="nonheap",id="Metaspace"} 9999
jvm_memory_max_bytes{area="nonheap",id="Metaspace"} -1
`
	got, dropped := filter(t, body)
	want := []Series{
		{Name: MetricIdentityHeapBytes, Labels: []Label{{"kind", "committed"}}, Value: 450},
		{Name: MetricIdentityHeapBytes, Labels: []Label{{"kind", "max"}}, Value: 1000},
		{Name: MetricIdentityHeapBytes, Labels: []Label{{"kind", "used"}}, Value: 330},
	}
	if !reflect.DeepEqual(got, want) || dropped != 0 {
		t.Errorf("series = %+v (dropped %d), want %+v", got, dropped, want)
	}
}

// TC-1052-06: database connections by state, with no datasource label.
func TestFilterIdentityMetrics_TC_1052_06_DBConnections(t *testing.T) {
	body := `agroal_active_count{datasource="default"} 2
agroal_available_count 6
agroal_awaiting_count{datasource="default"} 0
`
	got, _ := filter(t, body)
	want := []Series{
		{Name: MetricIdentityDBConnections, Labels: []Label{{"state", "active"}}, Value: 2},
		{Name: MetricIdentityDBConnections, Labels: []Label{{"state", "idle"}}, Value: 6},
		{Name: MetricIdentityDBConnections, Labels: []Label{{"state", "waiting"}}, Value: 0},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("series = %+v, want %+v", got, want)
	}
}

// TC-1052-07: oversized, empty, malformed, escaped and timestamped input.
func TestFilterIdentityMetrics_TC_1052_07_Input(t *testing.T) {
	t.Run("a over the limit", func(t *testing.T) {
		body := strings.Repeat("agroal_active_count 1\n", 300_000) // 6.6 MB
		s, _, err := filterIdentityMetrics(strings.NewReader(body), identityMetricsLimit)
		if err == nil || s != nil {
			t.Errorf("oversized body = %v, %v; want an error and no series", s, err)
		}
	})
	t.Run("b empty", func(t *testing.T) {
		s, dropped, err := filterIdentityMetrics(strings.NewReader(""), identityMetricsLimit)
		if err != nil || len(s) != 0 || dropped != 0 {
			t.Errorf("empty body = %v, %d, %v; want nothing", s, dropped, err)
		}
	})
	t.Run("c malformed lines are dropped and parsing goes on", func(t *testing.T) {
		got, dropped := filter(t, `keycloak_user_events_total{event="login",error="" 3
agroal_active_count{datasource="default"} lots
agroal_available_count 6
`)
		want := []Series{{Name: MetricIdentityDBConnections, Labels: []Label{{"state", "idle"}}, Value: 6}}
		if !reflect.DeepEqual(got, want) || dropped != 2 {
			t.Errorf("series = %+v (dropped %d), want %+v and 2 dropped", got, dropped, want)
		}
	})
	t.Run("d escapes", func(t *testing.T) {
		got, dropped := filter(t, `agroal_active_count{datasource="a\"b\\c\nd"} 2
keycloak_user_events_total{event="log\"in",error=""} 1
keycloak_user_events_total{event="login",error="x\\y"} 1
keycloak_user_events_total{event="login",error="a\nb"} 1
`)
		want := []Series{{Name: MetricIdentityDBConnections, Labels: []Label{{"state", "active"}}, Value: 2}}
		if !reflect.DeepEqual(got, want) || dropped != 3 {
			t.Errorf("series = %+v (dropped %d), want %+v and 3 dropped", got, dropped, want)
		}
	})
	t.Run("e trailing timestamp", func(t *testing.T) {
		got, dropped := filter(t, "agroal_active_count{datasource=\"default\",} 4 1700000000000\n")
		want := []Series{{Name: MetricIdentityDBConnections, Labels: []Label{{"state", "active"}}, Value: 4}}
		if !reflect.DeepEqual(got, want) || dropped != 0 {
			t.Errorf("series = %+v (dropped %d), want %+v", got, dropped, want)
		}
	})
}

// TC-1052-16: the scraper against an httptest TLS server.
func TestIdentityScraper_TC_1052_16(t *testing.T) {
	var (
		mu       sync.Mutex
		paths    []string
		accepts  []string
		status   = http.StatusOK
		redirect = 0
	)
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirect++
	}))
	defer target.Close()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		accepts = append(accepts, r.Header.Get("Accept"))
		st := status
		mu.Unlock()
		if st == http.StatusFound {
			http.Redirect(w, r, target.URL+"/elsewhere", http.StatusFound)
			return
		}
		w.WriteHeader(st)
		_, _ = io.WriteString(w, "agroal_active_count 1\nSECRET-BODY\n")
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	s, err := NewIdentityScraper(srv.Client(), u)
	if err != nil {
		t.Fatal(err)
	}
	body, err := s.Fetch(context.Background())
	if err != nil {
		t.Fatalf("200: %v", err)
	}
	b, _ := io.ReadAll(body)
	_ = body.Close()
	if !strings.HasPrefix(string(b), "agroal_active_count 1") {
		t.Errorf("200 body = %q", b)
	}
	if paths[0] != "/metrics" || accepts[0] != "text/plain;version=0.0.4" {
		t.Errorf("request path %q accept %q", paths[0], accepts[0])
	}
	for _, st := range []int{http.StatusNotFound, http.StatusInternalServerError, http.StatusFound} {
		mu.Lock()
		status = st
		mu.Unlock()
		_, err := s.Fetch(context.Background())
		if err == nil || !strings.Contains(err.Error(), "HTTP "+strconv.Itoa(st)) || strings.Contains(err.Error(), "SECRET-BODY") {
			t.Errorf("status %d: err = %v, want one naming the status without the body", st, err)
		}
	}
	if redirect != 0 {
		t.Errorf("the redirect target saw %d requests, want 0", redirect)
	}

	srv.Close()
	if _, err := s.Fetch(context.Background()); err == nil {
		t.Error("a closed server: no error")
	}

	if _, err := NewIdentityScraper(nil, u); err == nil {
		t.Error("a nil client was accepted")
	}
	if _, err := NewIdentityScraper(srv.Client(), nil); err == nil {
		t.Error("a nil URL was accepted")
	}
}

// fakeMetrics serves body, or err, or blocks on block.
type fakeMetrics struct {
	mu    sync.Mutex
	body  string
	err   error
	block chan struct{}
	calls int
}

func (f *fakeMetrics) Fetch(context.Context) (io.ReadCloser, error) {
	if f.block != nil {
		<-f.block
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	return io.NopCloser(strings.NewReader(f.body)), nil
}

func (f *fakeMetrics) set(body string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.body, f.err = body, err
}

var errTransport = errors.New("dial tcp 127.0.0.1:8544: connect: connection refused")
