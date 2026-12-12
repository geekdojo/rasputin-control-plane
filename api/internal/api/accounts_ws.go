package api

import (
	"context"
	"log/slog"
	"net/http"

	"github.com/coder/websocket"
)

// GET /ws/accounts (geekdojo/geekdojo-brain#1020): one fixed frame each
// time the accounts notifier signals (accounts.Notifier, the parent ruling
// of 2026-12-12, option A), so an open Accounts page reads the people
// again. The frame carries no id and no data. AccountsRead, so control
// under iam and behind the control lock.

// accountsChangedFrame is the one frame /ws/accounts sends.
var accountsChangedFrame = []byte(`{"type":"accounts.changed"}`)

// AccountsNotifier signals the accounts' changes (*accounts.Notifier).
type AccountsNotifier interface {
	Subscribe() (<-chan struct{}, func())
}

// SetAccountsNotifier installs the notifier, under keycloak only; until
// then GET /ws/accounts answers 503 identity_not_ready.
func (s *Server) SetAccountsNotifier(n AccountsNotifier) { s.accountsNotifier = n }

func (s *Server) handleAccountsWS(w http.ResponseWriter, r *http.Request) {
	if s.accountsNotifier == nil {
		s.writeCodedError(w, r, http.StatusServiceUnavailable, codeIdentityNotReady, msgAccountsReadNotReady, slog.String("cause", "unwired"))
		return
	}
	AccountsSocket(s.accountsNotifier, s.wsAcceptOptions()).ServeHTTP(w, r)
}

// AccountsSocket is /ws/accounts' socket over n, upgraded under accept's
// origin policy: the route's handler once the router has authorized the
// request, and the functional rig's (TC-1020-24). It subscribes before the
// upgrade, so a change after the client is connected is never missed.
func AccountsSocket(n AccountsNotifier, accept *websocket.AcceptOptions) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		signals, release := n.Subscribe()
		defer release()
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
					case msgs <- accountsChangedFrame:
					default: // a frame is already pending
					}
				}
			}
		}()
		serveWS(w, r, accept, msgs)
	})
}
