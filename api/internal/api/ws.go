package api

import (
	"context"
	"log"
	"net/http"
	"time"

	"github.com/coder/websocket"
	"github.com/nats-io/nats.go"
)

// wsAcceptOptions is the upgrade policy every /ws endpoint uses: the origin
// allowlist (auth.OriginAllowlist), the same one CORS and RequireSession read.
// Every /ws route is also behind RequireSession, whose Origin check compares
// the scheme as well as the host.
func (s *Server) wsAcceptOptions() *websocket.AcceptOptions {
	return &websocket.AcceptOptions{OriginPatterns: s.auth.Origins().WebSocketOriginPatterns()}
}

// bridgeSubject returns an http.HandlerFunc that upgrades to WebSocket and
// forwards every message published on subjectFilter straight to the client.
// Used to back the UI's live-update endpoints.
func (s *Server) bridgeSubject(subjectFilter string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		msgs := make(chan []byte, 128)
		sub, err := s.nc.Subscribe(subjectFilter, func(m *nats.Msg) {
			select {
			case msgs <- m.Data:
			default:
				// Slow consumer; drop. UI can refetch via REST if needed.
			}
		})
		if err != nil {
			log.Printf("ws: subscribe %s: %v", subjectFilter, err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		defer func() { _ = sub.Unsubscribe() }()
		serveWS(w, r, s.wsAcceptOptions(), msgs)
	}
}

// serveWS upgrades to WebSocket under accept's origin policy and writes
// each message from msgs to the client until it goes away, with a
// keepalive ping: the loop every /ws route shares (bridgeSubject,
// /ws/accounts).
func serveWS(w http.ResponseWriter, r *http.Request, accept *websocket.AcceptOptions, msgs <-chan []byte) {
	c, err := websocket.Accept(w, r, accept)
	if err != nil {
		log.Printf("ws: accept: %v", err)
		return
	}
	defer c.Close(websocket.StatusInternalError, "")

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	// These endpoints are write-only (server → client), but coder/websocket
	// only processes incoming control frames — pongs and client close —
	// while something is reading. CloseRead runs that reader (discarding any
	// data frames) and cancels ctx when the client goes away. Without it the
	// keepalive Ping below never receives its pong and times out after 5s,
	// so every connection dropped ~35s in (30s ping + 5s timeout) with a
	// 1006 close — the "had to refresh to see the change" bug (bench
	// 2026-07-09).
	ctx = c.CloseRead(ctx)

	pings := time.NewTicker(30 * time.Second)
	defer pings.Stop()

	for {
		select {
		case <-ctx.Done():
			c.Close(websocket.StatusNormalClosure, "")
			return
		case <-pings.C:
			pingCtx, pcancel := context.WithTimeout(ctx, 5*time.Second)
			err := c.Ping(pingCtx)
			pcancel()
			if err != nil {
				return
			}
		case msg := <-msgs:
			writeCtx, wcancel := context.WithTimeout(ctx, 5*time.Second)
			err := c.Write(writeCtx, websocket.MessageText, msg)
			wcancel()
			if err != nil {
				return
			}
		}
	}
}
