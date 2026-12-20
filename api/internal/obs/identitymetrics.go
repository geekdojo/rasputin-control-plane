package obs

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// identityMetricsLimit bounds how much of the identity service's /metrics
// body a sample reads. A body over it is an error, and no series come from it.
const identityMetricsLimit int64 = 4 << 20

// identityLabelValue is the pattern every kept label value must match, so no
// label can carry a user identifier, an address or free text
// (geekdojo/geekdojo-brain#1052; lifecycle.md §5.2).
var identityLabelValue = regexp.MustCompile(`^[a-z0-9_]{0,64}$`)

// identityRule is how one allowlisted source family becomes a series: its
// output name, the source labels it keeps (each written, "" when absent),
// the source labels a sample must carry with these values, and one constant
// label it adds.
type identityRule struct {
	out   string
	keep  []string
	match map[string]string
	set   *Label
	// skipNegative drops a negative value (Micrometer's -1 for "no limit").
	skipNegative bool
}

// identityRules is the allowlist: every other family is dropped unparsed.
var identityRules = map[string]identityRule{
	"keycloak_user_events_total":                              {out: MetricIdentityUserEvents, keep: []string{"event", "error"}},
	"keycloak_credentials_password_hashing_validations_total": {out: MetricIdentityPasswordChecks, keep: []string{"outcome"}},
	"jvm_memory_used_bytes":                                   {out: MetricIdentityHeapBytes, match: map[string]string{"area": "heap"}, set: &Label{Name: "kind", Value: "used"}},
	"jvm_memory_committed_bytes":                              {out: MetricIdentityHeapBytes, match: map[string]string{"area": "heap"}, set: &Label{Name: "kind", Value: "committed"}},
	"jvm_memory_max_bytes": {out: MetricIdentityHeapBytes, match: map[string]string{"area": "heap"}, set: &Label{Name: "kind", Value: "max"},
		skipNegative: true},
	"agroal_active_count":    {out: MetricIdentityDBConnections, set: &Label{Name: "state", Value: "active"}},
	"agroal_available_count": {out: MetricIdentityDBConnections, set: &Label{Name: "state", Value: "idle"}},
	"agroal_awaiting_count":  {out: MetricIdentityDBConnections, set: &Label{Name: "state", Value: "waiting"}},
}

// filterIdentityMetrics reads a Prometheus 0.0.4 text body and returns the
// allowlisted families as curated series, with samples that end up with the
// same labels summed, sorted by name and labels. dropped counts the
// allowlisted samples it could not use: a malformed line, or a kept label
// value that fails identityLabelValue. A body over limit is an error.
func filterIdentityMetrics(r io.Reader, limit int64) (series []Series, dropped int, err error) {
	body, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, 0, fmt.Errorf("obs: identity metrics: reading the body: %w", err)
	}
	if int64(len(body)) > limit {
		return nil, 0, fmt.Errorf("obs: identity metrics: the body is over %d bytes", limit)
	}
	sums := map[string]*Series{}
	for _, line := range bytes.Split(body, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		name := line
		if i := bytes.IndexAny(line, "{ \t"); i >= 0 {
			name = line[:i]
		}
		rule, ok := identityRules[string(name)]
		if !ok {
			continue
		}
		s, keep, ok := identitySample(rule, string(line[len(name):]))
		if !ok {
			dropped++
			continue
		}
		if !keep {
			continue
		}
		k := seriesKey(s)
		if cur, seen := sums[k]; seen {
			cur.Value += s.Value
			continue
		}
		sums[k] = &s
	}
	keys := make([]string, 0, len(sums))
	for k := range sums {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	series = make([]Series, 0, len(keys))
	for _, k := range keys {
		series = append(series, *sums[k])
	}
	return series, dropped, nil
}

// identitySample turns the rest of one allowlisted line (after the family
// name) into its curated series. ok is false for a line it cannot use, which
// the caller counts as dropped; keep is false for a well-formed sample the
// rule does not take (another area, or a skipped negative).
func identitySample(rule identityRule, rest string) (s Series, keep, ok bool) {
	labels := map[string]string{}
	if strings.HasPrefix(rest, "{") {
		var err error
		labels, rest, err = parseLabels(rest[1:])
		if err != nil {
			return Series{}, false, false
		}
	}
	f := strings.Fields(rest)
	if len(f) < 1 || len(f) > 2 {
		return Series{}, false, false
	}
	v, err := strconv.ParseFloat(f[0], 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
		return Series{}, false, false
	}
	if len(f) == 2 {
		if _, err := strconv.ParseInt(f[1], 10, 64); err != nil {
			return Series{}, false, false
		}
	}
	for k, want := range rule.match {
		if labels[k] != want {
			return Series{}, false, true
		}
	}
	if rule.skipNegative && v < 0 {
		return Series{}, false, true
	}
	out := Series{Name: rule.out, Value: v}
	for _, k := range rule.keep {
		val := labels[k]
		if !identityLabelValue.MatchString(val) {
			return Series{}, false, false
		}
		out.Labels = append(out.Labels, Label{Name: k, Value: val})
	}
	if rule.set != nil {
		out.Labels = append(out.Labels, *rule.set)
	}
	return out, true, true
}

// parseLabels parses a label set after its opening brace: name="value"
// pairs separated by commas, an optional trailing comma, then the closing
// brace. A value may hold the escapes \", \\ and \n. It returns the labels
// and what follows the brace.
func parseLabels(s string) (map[string]string, string, error) {
	labels := map[string]string{}
	for {
		s = strings.TrimLeft(s, " \t")
		if strings.HasPrefix(s, "}") {
			return labels, s[1:], nil
		}
		eq := strings.IndexByte(s, '=')
		if eq <= 0 {
			return nil, "", errors.New("a label has no name")
		}
		name := strings.TrimSpace(s[:eq])
		s = strings.TrimLeft(s[eq+1:], " \t")
		if !strings.HasPrefix(s, `"`) {
			return nil, "", errors.New("a label value is not quoted")
		}
		var b strings.Builder
		i := 1
		for ; i < len(s) && s[i] != '"'; i++ {
			if s[i] != '\\' {
				b.WriteByte(s[i])
				continue
			}
			i++
			if i == len(s) {
				return nil, "", errors.New("a label value ends in an escape")
			}
			switch s[i] {
			case '"', '\\':
				b.WriteByte(s[i])
			case 'n':
				b.WriteByte('\n')
			default:
				return nil, "", errors.New("a label value holds an unknown escape")
			}
		}
		if i == len(s) {
			return nil, "", errors.New("a label value is unterminated")
		}
		labels[name] = b.String()
		s = strings.TrimLeft(s[i+1:], " \t")
		switch {
		case strings.HasPrefix(s, ","):
			s = s[1:]
		case strings.HasPrefix(s, "}"):
		default:
			return nil, "", errors.New("the label set is unterminated")
		}
	}
}

// seriesKey is a series' name and labels as one comparable string.
func seriesKey(s Series) string {
	var b strings.Builder
	b.WriteString(s.Name)
	for _, l := range s.Labels {
		b.WriteByte(0)
		b.WriteString(l.Name)
		b.WriteByte(0)
		b.WriteString(l.Value)
	}
	return b.String()
}

// IdentityScraper reads the identity service's /metrics on its management
// listener, over the client it is given: the api's identity-CA client leaf
// through idclient.NewTransport, so the read is mutual TLS on loopback
// (register rows C26 and C27).
type IdentityScraper struct {
	client *http.Client
	url    string
}

// NewIdentityScraper reads <mgmt>/metrics through client. The scraper never
// follows a redirect: a 3xx is an error naming its status. It does no I/O.
func NewIdentityScraper(client *http.Client, mgmt *url.URL) (*IdentityScraper, error) {
	switch {
	case client == nil:
		return nil, errors.New("obs: identity metrics: the client is nil")
	case mgmt == nil:
		return nil, errors.New("obs: identity metrics: the management URL is nil")
	}
	c := *client
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &IdentityScraper{client: &c, url: mgmt.JoinPath("metrics").String()}, nil
}

// Fetch sends one GET <mgmt>/metrics asking for the 0.0.4 text format and
// returns the body, which the caller closes. A transport failure or any
// status but 200 is an error; the error never carries the body.
func (s *IdentityScraper) Fetch(ctx context.Context) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.url, nil)
	if err != nil {
		return nil, fmt.Errorf("obs: identity metrics: %w", err)
	}
	req.Header.Set("Accept", "text/plain;version=0.0.4")
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("obs: identity metrics: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, identityMetricsLimit))
		_ = resp.Body.Close()
		return nil, fmt.Errorf("obs: identity metrics: GET %s answered HTTP %d", s.url, resp.StatusCode)
	}
	return resp.Body, nil
}
