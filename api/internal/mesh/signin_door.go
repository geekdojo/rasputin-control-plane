package mesh

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
)

// IssuerProbe asks the home door whether the issuer's discovery document
// answers, as Headscale reads it when it builds its sign-in provider: one GET
// of <issuer>/.well-known/openid-configuration, needing a 200 whose issuer
// equals the configured one (go-oidc NewProvider). It is the fact the sign-in
// watch waits on before restarting Headscale (geekdojo/geekdojo-brain#1035).
//
// It trusts only the controlplane CA, verifies under the issuer's own name,
// sends no credential, uses no environment proxy, follows no redirect, and
// bounds each request by healthProbeBound.
type IssuerProbe struct {
	issuer string
	url    string
	client *http.Client
}

// discoveryPath is the discovery document's path under the issuer.
const discoveryPath = "/.well-known/openid-configuration"

// discoveryBodyLimit bounds the bytes read from a discovery answer.
const discoveryBodyLimit = 1 << 20

// NewIssuerProbe builds a probe of issuer that dials dialAddr, or the
// issuer's host as named when dialAddr is "", and trusts only the
// certificates in caPEM. It refuses an empty or unparseable issuer and a
// caPEM holding no certificate. It does no I/O.
func NewIssuerProbe(issuer, dialAddr string, caPEM []byte) (*IssuerProbe, error) {
	if issuer == "" {
		return nil, errors.New("mesh: issuer probe: the issuer is empty")
	}
	u, err := url.Parse(issuer)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return nil, fmt.Errorf("mesh: issuer probe: the issuer %q is not an https URL", issuer)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("mesh: issuer probe: the CA PEM holds no certificate")
	}
	host := u.Host
	if u.Port() == "" {
		host = net.JoinHostPort(u.Hostname(), "443")
	}
	target := dialAddr
	if target == "" {
		target = host
	}
	var d net.Dialer
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return d.DialContext(ctx, network, target)
		},
		TLSClientConfig:   &tls.Config{RootCAs: pool, ServerName: u.Hostname(), MinVersion: tls.VersionTLS12},
		DisableKeepAlives: true,
	}
	return &IssuerProbe{
		issuer: issuer,
		url:    strings.TrimSuffix(issuer, "/") + discoveryPath,
		client: &http.Client{
			Transport:     tr,
			Timeout:       healthProbeBound,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

// Answers is nil when the discovery document answers 200 with the configured
// issuer, and otherwise an error naming the URL and what came back.
func (p *IssuerProbe) Answers(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.url, nil)
	if err != nil {
		return fmt.Errorf("the home door: GET %s: %w", p.url, err)
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return fmt.Errorf("the home door: GET %s: %w", p.url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("the home door: GET %s answered %d", p.url, resp.StatusCode)
	}
	var doc struct {
		Issuer string `json:"issuer"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, discoveryBodyLimit)).Decode(&doc); err != nil {
		return fmt.Errorf("the home door: GET %s: the answer is not a discovery document: %w", p.url, err)
	}
	if doc.Issuer != p.issuer {
		return fmt.Errorf("the home door: GET %s: the document names issuer %q, want %q", p.url, doc.Issuer, p.issuer)
	}
	return nil
}
