package proxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"strconv"
	"time"
)

// UpstreamProbe reports why an app's declared HTTPS upstream on loopback port
// cannot be reached, or "" when it speaks TLS or the check cannot tell. It is a
// diagnostic for the app's status only: it never decides trust or routing.
type UpstreamProbe func(ctx context.Context, port int) string

// UpstreamPlainHTTPDetail is the reason an app's status carries when its web
// port, declared HTTPS (geekdojo/geekdojo-brain#1153), answers in plain HTTP.
const UpstreamPlainHTTPDetail = "The app's web port answered in plain HTTP, but the app is set to serve HTTPS on it, " +
	"so its HTTPS name is not served. Make the app serve HTTPS on that port, or turn off HTTPS for the web port."

// upstreamProbeWithin bounds the probe's one dial and handshake: the
// single-I/O timeout, never a wait for the app to come up.
const upstreamProbeWithin = 2 * time.Second

// ProbeUpstreamTLS opens a TLS handshake to 127.0.0.1:port and classifies how
// it ends. The root pool is empty on purpose (no SystemCertPool, FO05, and no
// InsecureSkipVerify, FO01): no certificate can verify, so a peer that speaks
// TLS ends the handshake with a CertificateVerificationError, while a peer
// that answers without TLS ends it with a RecordHeaderError. Nothing is sent
// past the ClientHello, so the app never receives a request.
//
// Refused, reset, EOF and timeout are inconclusive (the app may not be
// listening yet) and return "": the next delivery probes again.
func ProbeUpstreamTLS(ctx context.Context, port int) string {
	ctx, cancel := context.WithTimeout(ctx, upstreamProbeWithin)
	defer cancel()
	d := &tls.Dialer{Config: probeTLSConfig()}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err == nil {
		// Cannot happen with an empty pool, but a completed handshake means
		// the peer speaks TLS.
		_ = conn.Close()
		return ""
	}
	var rh tls.RecordHeaderError
	if errors.As(err, &rh) {
		return UpstreamPlainHTTPDetail
	}
	return ""
}

// probeTLSConfig is the probe's client config: an empty root pool, so no
// certificate verifies and nothing is trusted, and TLS 1.2 at least.
func probeTLSConfig() *tls.Config {
	return &tls.Config{
		RootCAs:    x509.NewCertPool(),
		MinVersion: tls.VersionTLS12,
	}
}
