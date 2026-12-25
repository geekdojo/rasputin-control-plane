package api

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
	"github.com/geekdojo/rasputin-control-plane/api/internal/httpstatus"
	"github.com/geekdojo/rasputin-control-plane/api/internal/obs"
)

// lateEnd is a relay's transport whose read for the request body's end, after
// the whole body was sent, happens only once answered is closed. That is the
// order a busy machine can produce by itself: the upstream answers, and the
// client has the status, before the transport's goroutine reads again.
type lateEnd struct {
	next     http.RoundTripper
	answered chan struct{} // closed once the client has the answer's headers
	ended    chan struct{} // closed once the read for the end returned
	err      error         // what that read returned; read it after ended
}

func (l *lateEnd) RoundTrip(r *http.Request) (*http.Response, error) {
	out := r.Clone(r.Context())
	out.Body = &lateEndBody{ReadCloser: r.Body, left: r.ContentLength, l: l}
	return l.next.RoundTrip(out)
}

type lateEndBody struct {
	io.ReadCloser
	left int64
	l    *lateEnd
}

func (b *lateEndBody) Read(p []byte) (int, error) {
	if b.left > 0 {
		n, err := b.ReadCloser.Read(p)
		b.left -= int64(n)
		if errors.Is(err, io.EOF) && b.left == 0 {
			err = nil // the end is the next read's to report
		}
		return n, err
	}
	<-b.l.answered
	n, err := b.ReadCloser.Read(p)
	b.l.err = err
	close(b.l.ended)
	return n, err
}

// The client gets the whole answer when the upstream answers before the
// relay has read the request body's end, on each relay that sends the
// client's body as it arrives.
func TestServeRelay_WholeAnswerWhenTheBodyEndIsReadLate(t *testing.T) {
	const form = "headscale_register_confirm=token"
	head, tail := "<!doctype html><title>gone</title>", strings.Repeat("x", 1<<20)

	// Each relay serves a front in front of upstream through tr, and returns
	// a client for it and the address to post to.
	relays := []struct {
		name  string
		front func(t *testing.T, upstream string, tr http.RoundTripper) (*http.Client, string, string)
	}{
		{"the coordinator's relay", func(t *testing.T, upstream string, tr http.RoundTripper) (*http.Client, string, string) {
			target, err := url.Parse(upstream)
			if err != nil {
				t.Fatal(err)
			}
			rig := newSitesRig(t, sitesOpts{mesh: func(log *slog.Logger) meshSite {
				m, err := NewMeshRelay(MeshRelayConfig{Upstream: target, Transport: tr, Log: log, IDs: func() string { return "mesh-1" }})
				if err != nil {
					t.Fatal(err)
				}
				return m
			}})
			ctr := &http.Transport{TLSClientConfig: rig.tlsConfig(sitesConsole)}
			t.Cleanup(ctr.CloseIdleConnections)
			return &http.Client{Transport: ctr}, "https://" + rig.srv.Listener.Addr().String() + "/register/confirm/x", sitesConsole
		}},
		{"the Grafana proxy", func(t *testing.T, upstream string, tr http.RoundTripper) (*http.Client, string, string) {
			sup := &fakeSupGrafana{healthy: true, vmURL: "http://x", grafanaURL: upstream, grafanaTransport: tr}
			sink, err := obs.NewVMSink(obs.VMSinkConfig{Supervisor: sup})
			if err != nil {
				t.Fatal(err)
			}
			srv := &Server{obs: obs.NewStatus(sup, sink, nil)}
			front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ctx := auth.WithPrincipal(r.Context(), auth.Principal{Sub: "sub-alice", Name: "alice", Roles: []string{"viewer"}})
				// The route gate's writer, as in production.
				srv.handleObservabilityProxy(httpstatus.Wrap(w), r.WithContext(ctx))
			}))
			t.Cleanup(front.Close)
			return front.Client(), front.URL + "/observability/api/ds/query", ""
		}},
	}
	for _, relay := range relays {
		t.Run(relay.name, func(t *testing.T) {
			late := &lateEnd{answered: make(chan struct{}), ended: make(chan struct{})}
			up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if b, err := io.ReadAll(r.Body); err != nil || string(b) != form {
					t.Errorf("the upstream read %q, %v; want the form", b, err)
				}
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.WriteHeader(http.StatusGone)
				_, _ = io.WriteString(w, head)
				_ = http.NewResponseController(w).Flush()
				// The rest of the page is still to come when the relay reads
				// the end of the request.
				select {
				case <-late.ended:
				case <-r.Context().Done():
				}
				_, _ = io.WriteString(w, tail)
			}))
			t.Cleanup(up.Close)
			late.next = up.Client().Transport
			client, target, host := relay.front(t, up.URL, late)

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, strings.NewReader(form))
			if err != nil {
				t.Fatal(err)
			}
			req.Host = host
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			resp, err := client.Do(req)
			close(late.answered)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			if err != nil || string(body) != head+tail {
				t.Errorf("the client read %d bytes of the page, %v; want all %d", len(body), err, len(head+tail))
			}
			if resp.StatusCode != http.StatusGone {
				t.Errorf("the client got %d, want 410", resp.StatusCode)
			}
			<-late.ended
			if !errors.Is(late.err, io.EOF) {
				t.Errorf("the relay's read for the end of the request body returned %v, want io.EOF", late.err)
			}
		})
	}
}
