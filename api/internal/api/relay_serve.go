package api

import (
	"io"
	"net/http"
	"net/http/httputil"
)

// serveRelay relays r through p when r's body goes upstream straight from
// the client's connection, as the coordinator's relay and the Grafana proxy
// send it.
//
// The transport sends a body of known length and then reads it once more for
// its end. The server closes the request body when it writes the answer's
// headers, so when the upstream answers before that read, the read fails, the
// transport closes the upstream connection, and the client gets the status
// with a page cut short (golang/go#83619). Here the body reports its own end
// once its whole length was read, so that read never reaches the closed body.
//
// Full duplex, net/http's switch for this, is not used: when an upstream
// answers before the client has sent its whole body, it can leave the
// client's connection open with its context cancelled, and every later
// request on that connection fails.
//
// Two cases are net/http's own behaviour still. A chunked body's end is known
// only from the connection, so its late read can fail as above. No known
// client of these relays sends one: the Fetch standard refuses a streamed
// body over HTTP/1.1, which is all :443 offers, and a Tailscale client's
// control request has no body. And an upstream that answers before it was
// sent the whole body can have that answer cut short.
//
// A relay whose body is already in memory (the sign-in doors, the node
// ingress) has no such read and does not need this.
func serveRelay(p *httputil.ReverseProxy, w http.ResponseWriter, r *http.Request) {
	if r.Body != nil && r.ContentLength > 0 {
		r = r.WithContext(r.Context()) // a copy: the caller's request keeps its body
		r.Body = &sizedBody{ReadCloser: r.Body, left: r.ContentLength}
	}
	p.ServeHTTP(w, r)
}

// sizedBody is a request body of known length that answers io.EOF itself once
// that length was read, closed or not. Before that, every result is the
// body's own, so one that ends early still fails.
type sizedBody struct {
	io.ReadCloser
	left int64
}

func (b *sizedBody) Read(p []byte) (int, error) {
	if b.left <= 0 {
		return 0, io.EOF
	}
	n, err := b.ReadCloser.Read(p)
	b.left -= int64(n)
	return n, err
}
