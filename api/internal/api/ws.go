package api

import (
	"context"
	"log"
	"log/slog"
	"net/http"
	"time"

	"github.com/coder/websocket"
	"github.com/geekdojo/rasputin-control-plane/api/internal/auth"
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

// meChangedFrame is the one frame /ws/me sends: "your access changed, read
// GET /api/auth/me again". It carries nothing else, so the one me view
// stays handleMe's.
var meChangedFrame = []byte(`{"type":"me.changed"}`)

// msgMeWSUnwired is /ws/me's answer when no hub is wired.
const msgMeWSUnwired = "Live account updates aren't available."

// handleMeWS is GET /ws/me (geekdojo/geekdojo-brain#1022): one fixed frame
// each time the caller's own access changes (auth.WatchedSessions signals
// after a console role rewrite or end). The sub is the session's
// principal's, never the request's, so a socket hears only its own
// account. It watches before the upgrade, so a change after the client is
// connected is never missed.
func (s *Server) handleMeWS(w http.ResponseWriter, r *http.Request) {
	p, ok := auth.PrincipalFrom(r.Context())
	if !ok {
		// Unreachable behind gate's RequireSession.
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	signals, cancel, err := s.auth.WatchMe(p.Sub)
	if err != nil {
		s.log.LogAttrs(r.Context(), slog.LevelError, "/ws/me has no change hub wired, so live account updates are off.",
			slog.String("event", "me_ws.unwired"), slog.String("err", err.Error()))
		writeError(w, http.StatusServiceUnavailable, msgMeWSUnwired)
		return
	}
	defer cancel()
	accept := s.wsAcceptOptions()
	if p.Session.Kind.Account() {
		// An account session's socket is the app door's
		// (geekdojo/geekdojo-brain#319): its origin alone.
		accept = &websocket.AcceptOptions{OriginPatterns: s.auth.AccountOrigins().WebSocketOriginPatterns()}
	}
	serveSignals(w, r, accept, signals, meChangedFrame)
}

// serveSignals is serveWS writing frame once per signal: a signal that
// arrives while a frame is still pending coalesces into it, since each
// frame only says "read again". /ws/accounts and /ws/me share it.
func serveSignals(w http.ResponseWriter, r *http.Request, accept *websocket.AcceptOptions, signals <-chan struct{}, frame []byte) {
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	msgs := make(chan []byte, 1)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-signals:
				select {
				case msgs <- frame:
				default: // a frame is already pending
				}
			}
		}
	}()
	serveWS(w, r, accept, msgs)
}

// serveWS upgrades to WebSocket under accept's origin policy and writes
// each message from msgs to the client until it goes away, with a
// keepalive ping: the loop every /ws route shares (bridgeSubject,
// /ws/accounts, /ws/me).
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
