package logoutrelay

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/netip"

	"github.com/geekdojo/rasputin-control-plane/secret"
)

// maxLogoutForm bounds the route's form body; a logout token is about a
// kilobyte.
const maxLogoutForm = 64 << 10

// The endpoint's sentences.
const (
	msgPeer     = "This address answers only the cluster's own sign-in service."
	msgNoClient = "There is no such client."
	msgForm     = "The request carries no single logout token."
	msgRefused  = "The logout token was refused."
	msgFailed   = "The sign-out could not be relayed."
)

// Handler is POST /api/identity/backchannel/app-{id}, mounted through
// auth.Service.SetAppBackchannel. It reads the client id from the route's
// {client} value.
type Handler struct {
	relay *Relay
	log   *slog.Logger
}

// NewHandler returns the endpoint over relay. It does no I/O.
func NewHandler(relay *Relay, log *slog.Logger) (*Handler, error) {
	if relay == nil || log == nil {
		return nil, errors.New("logoutrelay: NewHandler: a collaborator is nil")
	}
	return &Handler{relay: relay, log: log.With("component", "logoutrelay")}, nil
}

// ServeHTTP refuses a peer that is not loopback before it reads anything,
// answers 404 for a client that is no declaring app, 400 for a form without
// one logout token or a token refused, 500 for a relay that could not
// start, and 200 once the relay job is submitted.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	client := r.PathValue("client")
	ctx := r.Context()
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil || !ap.Addr().Unmap().IsLoopback() {
		h.refused(r, client, "peer")
		writeErr(w, http.StatusForbidden, msgPeer)
		return
	}
	target, ok, err := h.relay.Target(ctx, client)
	if err != nil {
		h.failed(r, client, err)
		writeErr(w, http.StatusInternalServerError, msgFailed)
		return
	}
	if !ok {
		writeErr(w, http.StatusNotFound, msgNoClient)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxLogoutForm)
	if err := r.ParseForm(); err != nil || len(r.PostForm["logout_token"]) != 1 || r.PostForm.Get("logout_token") == "" {
		h.refused(r, client, "form")
		writeErr(w, http.StatusBadRequest, msgForm)
		return
	}
	raw := secret.New([]byte(r.PostForm.Get("logout_token")))
	jobID, owned, err := h.relay.Accept(ctx, target, raw)
	if !owned {
		raw.Destroy()
	}
	var ref refusedError
	switch {
	case errors.As(err, &ref):
		h.refused(r, client, ref.reason)
		writeErr(w, http.StatusBadRequest, msgRefused)
		return
	case err != nil:
		h.failed(r, client, err)
		writeErr(w, http.StatusInternalServerError, msgFailed)
		return
	}
	h.log.LogAttrs(ctx, slog.LevelInfo, "A back-channel logout was relayed to its app.",
		slog.String("event", "backchannel.relayed"), slog.String("client_id", client),
		slog.String("app_id", target.AppID), slog.String("job_id", jobID))
	w.WriteHeader(http.StatusOK)
}

// refused writes the one WARN record of a refused post.
func (h *Handler) refused(r *http.Request, client, reason string) {
	h.log.LogAttrs(r.Context(), slog.LevelWarn, "A back-channel logout was refused.",
		slog.String("event", "backchannel.refused"), slog.String("reason", reason), slog.String("client_id", client))
}

// failed writes the one ERROR record of a relay that could not start.
func (h *Handler) failed(r *http.Request, client string, err error) {
	h.log.LogAttrs(r.Context(), slog.LevelError, "A back-channel logout could not be relayed.",
		slog.String("event", "backchannel.relay_failed"), slog.String("client_id", client), slog.String("err", err.Error()))
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}
