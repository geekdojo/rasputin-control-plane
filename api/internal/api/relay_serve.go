package api

import (
	"net/http"
	"net/http/httputil"
)

// serveRelay relays r through p when r's body goes upstream straight from
// the client's connection, as the coordinator's relay and the Grafana proxy
// send it. Such a relay reads the request and writes the answer at the same
// time, which net/http allows an HTTP/1 handler only in full duplex.
//
// Without it, the server closes the request body before it writes the
// answer's headers. The transport sends the body and then reads it once more
// for its end; when the upstream answers before that read, the read fails,
// the transport closes the upstream connection, and the client gets the
// status with a page cut short (golang/go#83619).
//
// A relay whose body is already in memory (the sign-in doors, the node
// ingress) has no such read and does not need this.
func serveRelay(p *httputil.ReverseProxy, w http.ResponseWriter, r *http.Request) {
	// An error means a writer with no HTTP/1 connection under it, a test's
	// recorder: nothing closes the body early there, so the relay goes on.
	_ = http.NewResponseController(w).EnableFullDuplex()
	p.ServeHTTP(w, r)
}
