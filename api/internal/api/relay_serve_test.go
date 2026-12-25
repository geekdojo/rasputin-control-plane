package api

import (
	"bufio"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"testing"
	"time"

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

// relayFront is one relay, served as production serves it, on a server that
// also answers /console: 200, or 500 when that request's context is already
// cancelled.
type relayFront struct {
	host, target string
	dial         func(t *testing.T) net.Conn
}

// liveConsole is the /console handler.
func liveConsole(w http.ResponseWriter, r *http.Request) {
	if err := r.Context().Err(); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	_, _ = io.WriteString(w, "console")
}

// liveBodyRelays are the relays that send the client's body as it arrives.
var liveBodyRelays = []struct {
	name  string
	front func(t *testing.T, upstream string, tr http.RoundTripper) relayFront
}{
	{"the coordinator's relay", func(t *testing.T, upstream string, tr http.RoundTripper) relayFront {
		target, err := url.Parse(upstream)
		if err != nil {
			t.Fatal(err)
		}
		rig := newSitesRig(t, sitesOpts{console: http.HandlerFunc(liveConsole), mesh: func(log *slog.Logger) meshSite {
			m, err := NewMeshRelay(MeshRelayConfig{Upstream: target, Transport: tr, Log: log, IDs: func() string { return "mesh-1" }})
			if err != nil {
				t.Fatal(err)
			}
			return m
		}})
		return relayFront{sitesConsole, "/register/confirm/x", func(t *testing.T) net.Conn {
			c, err := tls.Dial("tcp", rig.srv.Listener.Addr().String(), rig.tlsConfig(sitesConsole))
			if err != nil {
				t.Fatal(err)
			}
			return c
		}}
	}},
	{"the Grafana proxy", func(t *testing.T, upstream string, tr http.RoundTripper) relayFront {
		sup := &fakeSupGrafana{healthy: true, vmURL: "http://x", grafanaURL: upstream, grafanaTransport: tr}
		sink, err := obs.NewVMSink(obs.VMSinkConfig{Supervisor: sup})
		if err != nil {
			t.Fatal(err)
		}
		srv := &Server{obs: obs.NewStatus(sup, sink, nil)}
		front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/console" {
				liveConsole(w, r)
				return
			}
			ctx := auth.WithPrincipal(r.Context(), auth.Principal{Sub: "sub-alice", Name: "alice", Roles: []string{"viewer"}})
			// The route gate's writer, as in production.
			srv.handleObservabilityProxy(httpstatus.Wrap(w), r.WithContext(ctx))
		}))
		t.Cleanup(front.Close)
		return relayFront{"ci.local", "/observability/api/ds/query", func(t *testing.T) net.Conn {
			c, err := net.Dial("tcp", front.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			return c
		}}
	}},
}

// The client gets the whole answer when the upstream answers before the
// transport has read the request body's end.
func TestServeRelay_WholeAnswerWhenTheBodyEndIsReadLate(t *testing.T) {
	const form = "headscale_register_confirm=token"
	head, tail := "<!doctype html><title>gone</title>", strings.Repeat("x", 1<<20)
	for _, relay := range liveBodyRelays {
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
			front := relay.front(t, up.URL, late)
			conn := front.dial(t)
			defer conn.Close()
			_, _ = fmt.Fprintf(conn, "POST %s HTTP/1.1\r\nHost: %s\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\n\r\n%s",
				front.target, front.host, len(form), form)
			resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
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

// A client whose request the upstream answers before its body has all been
// sent can go on using its connection: the requests after it are served with
// a live context.
func TestServeRelay_ConnectionOutlivesAnEarlyAnswer(t *testing.T) {
	const size, first, limit = 8000, 5000, 4 << 10 // limit is Headscale's own on this form
	for _, relay := range liveBodyRelays {
		t.Run(relay.name, func(t *testing.T) {
			up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if _, err := io.Copy(io.Discard, http.MaxBytesReader(w, r.Body, limit)); err == nil {
					t.Error("the upstream read the whole body, want it refused at the limit")
				}
				http.Error(w, "too large", http.StatusBadRequest)
			}))
			t.Cleanup(up.Close)
			front := relay.front(t, up.URL, up.Client().Transport)
			conn := front.dial(t)
			defer conn.Close()
			br := bufio.NewReader(conn)
			_, _ = fmt.Fprintf(conn, "POST %s HTTP/1.1\r\nHost: %s\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\n\r\n%s",
				front.target, front.host, size, strings.Repeat("a", first))

			answered := make(chan error, 1)
			go func() {
				resp, err := http.ReadResponse(br, nil)
				if err == nil {
					_, err = io.Copy(io.Discard, resp.Body)
				}
				if err == nil && resp.StatusCode != http.StatusBadRequest {
					err = fmt.Errorf("the early answer is %d, want 400", resp.StatusCode)
				}
				answered <- err
			}()
			// The rest goes out once the client has the answer. A server that
			// holds the answer until it has the body never gives that fact, so
			// the wait is bounded: a correct relay passes whatever its length,
			// and it only has to be long enough for a wrong one to answer.
			var err error
			got := false
			select {
			case err = <-answered:
				got = true
			case <-time.After(300 * time.Millisecond):
			}
			_, _ = io.WriteString(conn, strings.Repeat("a", size-first))
			if !got {
				err = <-answered
			}
			if err != nil {
				t.Fatal(err)
			}
			for i := range 3 {
				_, _ = fmt.Fprintf(conn, "GET /console HTTP/1.1\r\nHost: %s\r\n\r\n", front.host)
				resp, err := http.ReadResponse(br, nil)
				if err != nil {
					t.Fatalf("request %d after the early answer: %v", i+1, err)
				}
				b, _ := io.ReadAll(resp.Body)
				if resp.StatusCode != http.StatusOK {
					t.Errorf("request %d after the early answer got %d %q, want 200", i+1, resp.StatusCode, b)
				}
			}
		})
	}
}

// Every other request reaches the upstream, and is answered, exactly as
// through the bare proxy.
func TestServeRelay_OtherRequestsUnchanged(t *testing.T) {
	const post = "POST / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n"
	for _, c := range []struct {
		name, request string
		want          string // what the upstream saw: length, encoding, body, read error
		continued     bool
		short         bool // the client hangs up before the body's end
	}{
		{"a body of known length", post + "Content-Length: 5\r\n\r\nhello", `5 [] "hello" <nil>`, false, false},
		{"a chunked body", post + "Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n", `-1 [chunked] "hello" <nil>`, false, false},
		{"a length of 0", post + "Content-Length: 0\r\n\r\n", `0 [] "" <nil>`, false, false},
		{"no body", "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", `0 [] "" <nil>`, false, false},
		{"Expect: 100-continue", post + "Expect: 100-continue\r\nContent-Length: 5\r\n\r\nhello", `5 [] "hello" <nil>`, true, false},
		{"a body shorter than its length", post + "Content-Length: 9\r\n\r\nhello", `9 [] "hello" unexpected EOF`, false, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			for name, serve := range map[string]func(*httputil.ReverseProxy, http.ResponseWriter, *http.Request){
				"bare":       func(p *httputil.ReverseProxy, w http.ResponseWriter, r *http.Request) { p.ServeHTTP(w, r) },
				"serveRelay": serveRelay,
			} {
				reached, saw := make(chan struct{}), make(chan string, 1)
				up := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
					close(reached)
					b, err := io.ReadAll(r.Body)
					saw <- fmt.Sprintf("%d %v %q %v", r.ContentLength, r.TransferEncoding, b, err)
				}))
				target, err := url.Parse(up.URL)
				if err != nil {
					t.Fatal(err)
				}
				p := httputil.NewSingleHostReverseProxy(target)
				p.Transport = up.Client().Transport
				p.ErrorHandler = func(w http.ResponseWriter, _ *http.Request, _ error) { w.WriteHeader(http.StatusBadGateway) }
				front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { serve(p, w, r) }))
				conn, err := net.Dial("tcp", front.Listener.Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				_, _ = io.WriteString(conn, c.request)
				if c.short {
					// Once the upstream has the request, and not before: a
					// client that hangs up cancels it.
					<-reached
					_ = conn.(*net.TCPConn).CloseWrite()
				}
				answer, _ := io.ReadAll(conn)
				_ = conn.Close()
				if got := <-saw; got != c.want {
					t.Errorf("%s: the upstream saw %s, want %s", name, got, c.want)
				}
				if got := strings.Contains(string(answer), "100 Continue"); got != c.continued {
					t.Errorf("%s: the client was told to continue: %t, want %t; the answer is %q", name, got, c.continued, answer)
				}
				front.Close()
				up.Close()
			}
		})
	}
}
