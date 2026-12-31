package apprelay

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strings"

	"github.com/geekdojo/rasputin-control-plane/api/internal/ghapp"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secrets"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secretstore"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/secret"
	"github.com/nats-io/nats.go"
)

// Caller is the business service the handler calls. *Service satisfies it.
type Caller interface {
	Do(ctx context.Context, c Call) (secret.Value, error)
}

// Publisher publishes a reply. *nats.Conn satisfies it.
type Publisher interface {
	Publish(subj string, data []byte) error
}

// HandlerDeps is everything a Handler needs. IDs returns a fresh
// correlation id; main passes crypto/rand's Text, as the HTTP server's.
type HandlerDeps struct {
	Service Caller
	Log     *slog.Logger
	IDs     func() string
}

// Handler is the bus endpoint for an app's calls (SEC-INPUT, ERR-BOUNDARY).
type Handler struct {
	d HandlerDeps
}

// NewHandler refuses a HandlerDeps with a nil field.
func NewHandler(d HandlerDeps) (*Handler, error) {
	switch {
	case d.Service == nil:
		return nil, errors.New("apprelay: NewHandler: HandlerDeps.Service is nil")
	case d.Log == nil:
		return nil, errors.New("apprelay: NewHandler: HandlerDeps.Log is nil")
	case d.IDs == nil:
		return nil, errors.New("apprelay: NewHandler: HandlerDeps.IDs is nil")
	}
	return &Handler{d: d}, nil
}

// Subscribe subscribes the handler to every node's app calls on nc, the
// api's own connection, and answers on nc. main calls it before agents are
// admitted to the bus (geekdojo/geekdojo-brain#623).
func (h *Handler) Subscribe(nc *nats.Conn) (*nats.Subscription, error) {
	sub, err := nc.Subscribe(proto.AppSecretCallFilter, func(m *nats.Msg) {
		h.Handle(context.Background(), nc, m.Subject, m.Reply, m.Data)
	})
	if err != nil {
		return nil, fmt.Errorf("apprelay: subscribe %s: %w", proto.AppSecretCallFilter, err)
	}
	return sub, nil
}

// The safe sentences each code carries. None names the value or store text.
const (
	msgNotFound    = "The secret does not exist."
	msgExists      = "The secret already exists; replace it instead."
	msgConflict    = "The secret changed while it was being replaced; read it and try again."
	msgForbidden   = "The call was refused: an app may reach only its own runtime secrets, from the node it runs on."
	msgUnavailable = "The secret store could not complete the call; try again later."
	// The key operations' own sentences (geekdojo/geekdojo-brain#1084).
	msgNoKey         = "The key does not exist; create it first."
	msgBadCiphertext = "The ciphertext does not decrypt under this key."
)

// okMessage is the sentence a successful op's reply carries.
var okMessage = map[string]string{
	proto.AppSecretRead:    "The secret was read.",
	proto.AppSecretCreate:  "The secret was created.",
	proto.AppSecretReplace: "The secret was replaced.",
	proto.AppSecretDelete:  "The secret was deleted.",
	proto.AppKeyCreate:     "The key was created.",
	proto.AppKeyEncrypt:    "The value was encrypted.",
	proto.AppKeyDecrypt:    "The value was decrypted.",
	proto.AppKeyDestroy:    "The key was destroyed.",
	proto.AppGitHubTokenOp: "The GitHub token was issued.",
}

// Handle answers one call that arrived on subject, asking for a reply on
// reply. The node is the one the subject names, which the broker lets only
// that node publish; a node the body names is never read. A reply subject
// outside that node's own reply prefix is refused and nothing is published,
// so no node can point the api's answer at another node's lane.
func (h *Handler) Handle(ctx context.Context, pub Publisher, subject, reply string, data []byte) {
	node, ok := proto.AppSecretCallNode(subject)
	if !ok || !validReply(node, reply) {
		h.d.Log.LogAttrs(ctx, slog.LevelWarn, "app relay call dropped: its reply subject is not the calling node's",
			slog.String("component", "apprelay"),
			slog.String("event", "apprelay.reply_refused"),
			slog.String("subject", subject),
			slog.String("reply", reply))
		return
	}
	cid := h.d.IDs()
	call, why := parseCall(node, data)
	defer call.Value.Destroy()
	if why != "" {
		h.refused(ctx, call, cid, "invalid: "+why)
		h.reply(ctx, pub, reply, proto.AppSecretReply{Code: proto.AppSecretInvalid,
			Message: "The call is not valid: " + why + ".", CorrelationID: cid})
		return
	}
	value, err := h.d.Service.Do(ctx, call)
	defer value.Destroy()
	if err != nil {
		h.reply(ctx, pub, reply, h.errorReply(ctx, call, cid, err))
		return
	}
	r := proto.AppSecretReply{Code: proto.AppSecretOK, Message: okMessage[call.Op], CorrelationID: cid}
	switch call.Op {
	case proto.AppSecretRead, proto.AppKeyEncrypt, proto.AppKeyDecrypt, proto.AppGitHubTokenOp:
		r.Value = string(value.Reveal())
	}
	h.reply(ctx, pub, reply, r)
}

// validReply reports whether reply is a subject under node's own reply
// prefix, with a token and no wildcard.
func validReply(node, reply string) bool {
	prefix := proto.AppSecretReplyPrefix(node)
	token, ok := strings.CutPrefix(reply, prefix)
	return ok && token != "" && !strings.ContainsAny(token, "*> \t\r\n")
}

// parseCall parses data into a Call from node: a known op, a canonical app
// id, a runtime secret name and a bounded value. A field the call does not
// define, a node id among them, is never read. why is the reason a person
// reads when it does not parse, and empty when it does. The call is returned
// with whatever did parse, for the refusal record.
func parseCall(node string, data []byte) (Call, string) {
	c := Call{Node: node}
	var w proto.AppSecretCall
	if err := json.Unmarshal(data, &w); err != nil {
		return c, "the body is not a call"
	}
	c.AppID, c.Op, c.Name = w.AppID, w.Op, w.Name
	switch w.Op {
	case proto.AppSecretRead, proto.AppSecretCreate, proto.AppSecretReplace, proto.AppSecretDelete:
	case proto.AppKeyCreate, proto.AppKeyEncrypt, proto.AppKeyDecrypt, proto.AppKeyDestroy:
		return parseKeyCall(c, w)
	case proto.AppGitHubTokenOp:
		return parseTokenCall(c, data)
	default:
		return c, "the operation is not read, create, replace or delete, a key's create, encrypt, decrypt or destroy, or github.token"
	}
	ref, err := secrets.AppRuntimeSecret(w.AppID, w.Name)
	if err != nil {
		return c, "the app id or the secret name is not valid"
	}
	if len(w.Value) > proto.AppRelayMaxValueBytes {
		return c, fmt.Sprintf("the value is longer than %d bytes", proto.AppRelayMaxValueBytes)
	}
	c.Ref = ref
	if w.Op == proto.AppSecretCreate || w.Op == proto.AppSecretReplace {
		c.Value = secret.New([]byte(w.Value))
	}
	return c, ""
}

// parseTokenCall is parseCall for github.token
// (geekdojo/geekdojo-brain#1223), decoded again strictly: a canonical app id,
// the op, and nothing else. A field the call does not define (claims, a
// lifetime, a payload) is refused, and so is a name or a value: the api
// builds and signs the JWT itself, from nothing the caller sends.
func parseTokenCall(c Call, data []byte) (Call, string) {
	var w proto.AppSecretCall
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&w); err != nil {
		return c, "a github.token call carries only the app id and the operation"
	}
	if w.Name != "" || w.Value != "" {
		return c, "a github.token call carries no name and no value"
	}
	if !proto.ValidAppID(w.AppID) || strings.ToUpper(w.AppID) != w.AppID {
		return c, "the app id is not valid"
	}
	return c, ""
}

// ciphertextRE is Transit's ciphertext form: vault:v<version>:<standard
// base64> (F-1084-04). The version is 1 to 10 digits.
var ciphertextRE = regexp.MustCompile(`^vault:v[0-9]{1,10}:[A-Za-z0-9+/]+={0,2}$`)

// parseKeyCall is parseCall for a key op (geekdojo/geekdojo-brain#1084): the
// app key's reference, an encrypt's plaintext as standard base64 within
// proto.AppKeyPlaintextFits, a decrypt's ciphertext in Transit's form within
// proto.AppRelayMaxValueBytes, and no value on create or destroy.
func parseKeyCall(c Call, w proto.AppSecretCall) (Call, string) {
	ref, err := secrets.AppKey(w.AppID, w.Name)
	if err != nil {
		return c, "the app id or the key name is not valid"
	}
	switch w.Op {
	case proto.AppKeyEncrypt:
		if !proto.AppKeyPlaintextFits(w.Value) {
			return c, fmt.Sprintf("the plaintext is longer than %d bytes", proto.AppKeyMaxPlaintextBytes)
		}
		raw, err := base64.StdEncoding.Strict().DecodeString(w.Value)
		clear(raw)
		if err != nil {
			return c, "the plaintext is not standard base64"
		}
	case proto.AppKeyDecrypt:
		if len(w.Value) > proto.AppRelayMaxValueBytes {
			return c, fmt.Sprintf("the ciphertext is longer than %d bytes", proto.AppRelayMaxValueBytes)
		}
		if !ciphertextRE.MatchString(w.Value) {
			return c, "the ciphertext is not of the form vault:v<version>:<base64>"
		}
	}
	c.Ref = ref
	if w.Op == proto.AppKeyEncrypt || w.Op == proto.AppKeyDecrypt {
		c.Value = secret.New([]byte(w.Value))
	}
	return c, ""
}

// isKeyOp reports whether op is one of an app key's operations.
func isKeyOp(op string) bool {
	switch op {
	case proto.AppKeyCreate, proto.AppKeyEncrypt, proto.AppKeyDecrypt, proto.AppKeyDestroy:
		return true
	}
	return false
}

// errorReply maps the service's error to its code and sentence, and logs it
// under the correlation id: a refusal at WARN, a store failure at ERROR.
func (h *Handler) errorReply(ctx context.Context, c Call, cid string, err error) proto.AppSecretReply {
	r := proto.AppSecretReply{CorrelationID: cid}
	if c.Op == proto.AppGitHubTokenOp {
		return h.tokenErrorReply(ctx, c, cid, err)
	}
	switch {
	case errors.Is(err, ErrNoKey), isKeyOp(c.Op) && errors.Is(err, secretstore.ErrNotFound):
		// A key op's not-found is the app naming a key it never created (or
		// one gone from the store): a refusal, at WARN (F-1084-02).
		r.Code, r.Message = proto.AppSecretNotFound, msgNoKey
		h.refused(ctx, c, cid, err.Error())
	case errors.Is(err, secretstore.ErrInvalidCiphertext):
		r.Code, r.Message = proto.AppSecretInvalid, msgBadCiphertext
		h.refused(ctx, c, cid, err.Error())
	case errors.Is(err, secretstore.ErrNotFound):
		r.Code, r.Message = proto.AppSecretNotFound, msgNotFound
	case errors.Is(err, secrets.ErrExists):
		r.Code, r.Message = proto.AppSecretExists, msgExists
	case errors.Is(err, secrets.ErrConflict):
		r.Code, r.Message = proto.AppSecretConflict, msgConflict
	case errors.Is(err, secrets.ErrForbidden), errors.Is(err, ErrNoApp), errors.Is(err, ErrNotGranted), errors.Is(err, ErrWrongNode):
		r.Code, r.Message = proto.AppSecretForbidden, msgForbidden
		h.refused(ctx, c, cid, err.Error())
	case errors.Is(err, secrets.ErrInvalidRef), errors.Is(err, secretstore.ErrInvalidValue):
		r.Code, r.Message = proto.AppSecretInvalid, "The call is not valid: the store does not accept the value."
		h.refused(ctx, c, cid, err.Error())
	default:
		r.Code, r.Message = proto.AppSecretUnavailable, msgUnavailable
		h.d.Log.LogAttrs(ctx, slog.LevelError, "app relay call failed at the secret store",
			append(h.attrs(c, cid, "apprelay.store_failed"), slog.String("err", err.Error()))...)
	}
	return r
}

// The github.token refusals' sentences (geekdojo/geekdojo-brain#1223). None
// names a token, a key or GitHub's own text.
const (
	msgGitHubForbidden   = "The call was refused: this app is not granted GitHub tokens."
	msgGitHubNotBound    = "This app has no GitHub App binding; its owner binds one first."
	msgGitHubSuspended   = "The GitHub App binding is suspended because a key rotation did not finish; its owner rotates the key again."
	msgGitHubRefused     = "GitHub refused the App, or did not list exactly the bound installation; the api log names the cause."
	msgGitHubUnreachable = "GitHub could not be reached; try again later."
	msgGitHubDeadline    = "GitHub did not answer in time; try again later."
	msgGitHubStore       = "The secret store could not read the GitHub App binding; try again later."
	msgGitHubMismatch    = "GitHub no longer reports the bound installation, account or App; its owner checks the App's installation."
	msgGitHubScope       = "The GitHub runner scope no longer passes Rasputin's policy; the pool admits no new work until the owner updates the binding."
)

// tokenErrorReply is errorReply for github.token: a refusal before any
// GitHub call (not granted, not bound) at WARN; everything else unavailable
// at ERROR, each with its own sentence, a permissions mismatch naming the
// required set and the differing keys.
func (h *Handler) tokenErrorReply(ctx context.Context, c Call, cid string, err error) proto.AppSecretReply {
	r := proto.AppSecretReply{CorrelationID: cid, Code: proto.AppSecretUnavailable}
	attrs := append(h.attrs(c, cid, "apprelay.github_failed"), slog.String("err", err.Error()))
	var pe *ghapp.PermissionsError
	var ge *ghapp.GitHubError
	var se *secretstore.Error
	var sce *ghapp.ScopeError
	switch {
	case errors.Is(err, ErrNoApp), errors.Is(err, ErrNotGranted), errors.Is(err, ErrWrongNode), errors.Is(err, ghapp.ErrNotGranted):
		r.Code, r.Message = proto.AppSecretForbidden, msgGitHubForbidden
		h.refused(ctx, c, cid, err.Error())
		return r
	case errors.Is(err, ghapp.ErrNotBound):
		r.Code, r.Message = proto.AppSecretNotFound, msgGitHubNotBound
		h.refused(ctx, c, cid, err.Error())
		return r
	case errors.As(err, &pe):
		r.Message = pe.Sentence()
		attrs = append(attrs, pe.LogAttrs()...)
	case errors.As(err, &sce):
		// The owner reads the reason's sentence in the console; the app is
		// told only that the scope stopped passing.
		r.Message = msgGitHubScope
		attrs = append(attrs, sce.LogAttrs()...)
	case errors.Is(err, ghapp.ErrSuspended):
		r.Message = msgGitHubSuspended
	case errors.Is(err, ghapp.ErrBindingMismatch):
		r.Message = msgGitHubMismatch
	case errors.Is(err, context.DeadlineExceeded):
		r.Message = msgGitHubDeadline
	case errors.Is(err, ghapp.ErrRefused):
		r.Message = msgGitHubRefused
	case errors.Is(err, ghapp.ErrUnavailable):
		r.Message = msgGitHubUnreachable
	case errors.As(err, &se), errors.Is(err, ghapp.ErrStoredInvalid):
		r.Message = msgGitHubStore
		attrs = append(h.attrs(c, cid, "apprelay.store_failed"), slog.String("err", err.Error()))
		if se != nil {
			attrs = append(attrs, se.LogAttrs()...)
		}
	default:
		r.Message = msgGitHubStore
		attrs = append(h.attrs(c, cid, "apprelay.store_failed"), slog.String("err", err.Error()))
	}
	if errors.As(err, &ge) {
		attrs = append(attrs, ge.LogAttrs()...)
	}
	h.d.Log.LogAttrs(ctx, slog.LevelError, "app relay GitHub token call failed", attrs...)
	return r
}

// refused writes the one WARN record of a refused call.
func (h *Handler) refused(ctx context.Context, c Call, cid, reason string) {
	h.d.Log.LogAttrs(ctx, slog.LevelWarn, "app relay call refused",
		append(h.attrs(c, cid, "apprelay.refused"), slog.String("reason", reason))...)
}

// attrs are the fields every call record carries. Never the value.
func (h *Handler) attrs(c Call, cid, event string) []slog.Attr {
	return []slog.Attr{
		slog.String("component", "apprelay"),
		slog.String("event", event),
		slog.String("node", c.Node),
		slog.String("app_id", c.AppID),
		slog.String("op", c.Op),
		slog.String("name", c.Name),
		slog.String("correlation_id", cid),
	}
}

// reply publishes r on subject. A failure is logged: the agent's own bound
// on the call answers the app.
func (h *Handler) reply(ctx context.Context, pub Publisher, subject string, r proto.AppSecretReply) {
	b, err := json.Marshal(r)
	if err == nil {
		err = pub.Publish(subject, b)
	}
	if err != nil {
		h.d.Log.LogAttrs(ctx, slog.LevelWarn, "app relay reply not sent",
			slog.String("component", "apprelay"),
			slog.String("event", "apprelay.reply_failed"),
			slog.String("correlation_id", r.CorrelationID),
			slog.String("err", err.Error()))
	}
}
