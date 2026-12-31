package secrets

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"

	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
	"github.com/geekdojo/rasputin-control-plane/api/internal/secretstore"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// Repository is the model service the Service calls: KVRepository.
type Repository interface {
	Get(ctx context.Context, r Ref) (Secret, error)
	Write(ctx context.Context, r Ref, value secret.Value, cas int) (int, error)
	CurrentVersion(ctx context.Context, r Ref) (int, error)
	Delete(ctx context.Context, r Ref) error
}

// AppTargets answers the one app fact authorization needs: the node app appID
// is deployed to, and whether the app exists at all.
type AppTargets interface {
	TargetNode(ctx context.Context, appID string) (node string, found bool, err error)
}

// Switch sets the secret store's one-way switch marker
// (geekdojo/geekdojo-brain#604, storeswitch): from the first operator value
// on, a deploy never derives a secret without a configured store. It is
// called before the first repository call of every operator write.
type Switch interface {
	MarkSwitched(ctx context.Context) error
}

// TransitStore is the token-free Transit store the key operations call
// (geekdojo/geekdojo-brain#1084): the composition root's key session, logged
// in as rasputin-app-keys, never the kv session.
type TransitStore interface {
	TransitCreateKey(ctx context.Context, k secretstore.TransitKey) error
	TransitEncrypt(ctx context.Context, k secretstore.TransitKey, plaintext secret.Value) (secret.Value, error)
	TransitDecrypt(ctx context.Context, k secretstore.TransitKey, ciphertext secret.Value) (secret.Value, error)
	TransitDestroyKey(ctx context.Context, k secretstore.TransitKey) error
}

// keysMount is the Transit mount every app key lives in. A unit test holds it
// equal to storepolicy.AppKeysMount, which shipped code does not import.
const keysMount = "rasputin-app-keys"

// Deps is everything a Service needs. NewService refuses an incomplete one.
type Deps struct {
	Repo    Repository
	Transit TransitStore
	Apps    AppTargets
	Switch  Switch
	Log     *slog.Logger
}

// Service is the business service for secrets: it authorizes every call and
// owns the create, replace and delete semantics.
type Service struct {
	repo    Repository
	transit TransitStore
	apps    AppTargets
	sw      Switch
	log     *slog.Logger
}

// NewService checks d and returns a Service. It does no I/O.
func NewService(d Deps) (*Service, error) {
	switch {
	case d.Repo == nil:
		return nil, errors.New("secrets: NewService: Deps.Repo is nil")
	case d.Transit == nil:
		return nil, errors.New("secrets: NewService: Deps.Transit is nil")
	case d.Apps == nil:
		return nil, errors.New("secrets: NewService: Deps.Apps is nil")
	case d.Switch == nil:
		return nil, errors.New("secrets: NewService: Deps.Switch is nil")
	case d.Log == nil:
		return nil, errors.New("secrets: NewService: Deps.Log is nil")
	}
	return &Service{repo: d.Repo, transit: d.Transit, apps: d.Apps, sw: d.Switch, log: d.Log}, nil
}

// The operations, as authorization and the log records name them.
const (
	opRead    = "read"
	opCreate  = "create"
	opReplace = "replace"
	opDelete  = "delete"
	opExists  = "exists"
	// The key operations (geekdojo/geekdojo-brain#1084), named as the relay's
	// ops are.
	opKeyCreate  = "key.create"
	opKeyEncrypt = "key.encrypt"
	opKeyDecrypt = "key.decrypt"
	opKeyDestroy = "key.destroy"
)

// isKeyOp reports whether op is one of the key operations.
func isKeyOp(op string) bool {
	switch op {
	case opKeyCreate, opKeyEncrypt, opKeyDecrypt, opKeyDestroy:
		return true
	}
	return false
}

// Read returns r's latest value. Only a deploy job for r's own app, on that
// app's target node, may read it: operators never read a secret back (S21).
func (s *Service) Read(ctx context.Context, a Actor, r Ref) (Secret, error) {
	if err := s.authorize(ctx, opRead, a, r); err != nil {
		return Secret{}, err
	}
	return s.repo.Get(ctx, r)
}

// Exists reports whether r is set, from its metadata alone, so no value is
// fetched. Only the reference check (CheckActor) may ask, and only about an
// app secret (geekdojo/geekdojo-brain#800). A secret that is not set is
// (false, nil); any other store failure is returned, never read as present
// or absent.
func (s *Service) Exists(ctx context.Context, a Actor, r Ref) (bool, error) {
	if err := s.authorize(ctx, opExists, a, r); err != nil {
		return false, err
	}
	if _, err := s.repo.CurrentVersion(ctx, r); err != nil {
		if errors.Is(err, secretstore.ErrNotFound) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// Create sets r to value only if r is not set yet (check-and-set 0), and
// returns version 1. A secret already set is ErrExists. A value the
// environment channel cannot carry is secretstore.ErrInvalidValue, refused
// before any store call (value.go).
//
// Write order (S15 part 2, geekdojo/geekdojo-brain#765): a caller creates the
// entry before it writes the database row that references it, and refers to
// it by path, never by a KV version. A backup snapshots the database first
// and the store after, so every row it captured has its entry in the copy.
//
// An operator's create sets the switch marker first (markSwitched).
func (s *Service) Create(ctx context.Context, a Actor, r Ref, value secret.Value) (int, error) {
	if err := s.authorize(ctx, opCreate, a, r); err != nil {
		return 0, err
	}
	if err := checkDeliverable(r, value); err != nil {
		return 0, err
	}
	if err := s.markSwitched(ctx, a, r); err != nil {
		return 0, err
	}
	v, err := s.repo.Write(ctx, r, value, 0)
	if errors.Is(err, secretstore.ErrCASMismatch) {
		return 0, fmt.Errorf("%w: %s", ErrExists, r)
	}
	if err != nil {
		return 0, err
	}
	s.done(ctx, opCreate, a, r, slog.Int("version", v))
	return v, nil
}

// Replace writes value as r's next version, under check-and-set on the
// version it read first, and returns the new version. A secret that is not
// set is secretstore.ErrNotFound; a write that loses a race with another is
// ErrConflict and is never retried. Reads are latest-by-path, so a restore
// of a backup taken between a Replace and its caller's next row returns the
// replaced value (S15 part 2). An operator's replace sets the switch marker
// first (markSwitched).
func (s *Service) Replace(ctx context.Context, a Actor, r Ref, value secret.Value) (int, error) {
	if err := s.authorize(ctx, opReplace, a, r); err != nil {
		return 0, err
	}
	if err := checkDeliverable(r, value); err != nil {
		return 0, err
	}
	if err := s.markSwitched(ctx, a, r); err != nil {
		return 0, err
	}
	cur, err := s.repo.CurrentVersion(ctx, r)
	if err != nil {
		return 0, err
	}
	v, err := s.repo.Write(ctx, r, value, cur)
	if errors.Is(err, secretstore.ErrCASMismatch) {
		return 0, fmt.Errorf("%w: %s changed after version %d was read", ErrConflict, r, cur)
	}
	if err != nil {
		return 0, err
	}
	s.done(ctx, opReplace, a, r, slog.Int("version", v))
	return v, nil
}

// Delete removes r with every version. A secret that is already absent is
// success: the end state holds either way. A caller should delete
// the database row that references r before it deletes r (S15 part 2). That
// narrows the backup's gap without closing it: a backup snapshots the database
// first and copies the store after, and a delete does not wait for the capture
// lock the backup holds, so one that lands between the two leaves a captured
// row naming an entry the store copy lacks. After a restore,
// store.reference_check (appsecret/refcheck.go) looks for such app references.
func (s *Service) Delete(ctx context.Context, a Actor, r Ref) error {
	if err := s.authorize(ctx, opDelete, a, r); err != nil {
		return err
	}
	if err := s.repo.Delete(ctx, r); err != nil && !errors.Is(err, secretstore.ErrNotFound) {
		return err
	}
	s.done(ctx, opDelete, a, r)
	return nil
}

// CreateKey creates r's Transit key with the one key type the store's policy
// pins. Only r's own app, at runtime from its target node, may create it. A key
// that already exists is left as it is.
func (s *Service) CreateKey(ctx context.Context, a Actor, r Ref) error {
	k, err := s.authorizeKey(ctx, opKeyCreate, a, r)
	if err != nil {
		return err
	}
	if err := s.transit.TransitCreateKey(ctx, k); err != nil {
		return fmt.Errorf("secrets: create key %s: %w", r, err)
	}
	s.keyDone(ctx, opKeyCreate, a, r, "app key created")
	return nil
}

// Encrypt encrypts plaintext, standard base64, under r's key and returns the
// ciphertext; the caller destroys it. Only r's own app, at runtime from its
// target node, may encrypt.
func (s *Service) Encrypt(ctx context.Context, a Actor, r Ref, plaintext secret.Value) (secret.Value, error) {
	k, err := s.authorizeKey(ctx, opKeyEncrypt, a, r)
	if err != nil {
		return secret.Value{}, err
	}
	v, err := s.transit.TransitEncrypt(ctx, k, plaintext)
	if err != nil {
		return secret.Value{}, fmt.Errorf("secrets: encrypt under %s: %w", r, err)
	}
	return v, nil
}

// Decrypt decrypts ciphertext under r's key and returns the plaintext,
// standard base64; the caller destroys it. A ciphertext that does not
// decrypt under the key is secretstore.ErrInvalidCiphertext, and an absent key
// secretstore.ErrNotFound. Only r's own app, at runtime from its target node,
// may decrypt.
func (s *Service) Decrypt(ctx context.Context, a Actor, r Ref, ciphertext secret.Value) (secret.Value, error) {
	k, err := s.authorizeKey(ctx, opKeyDecrypt, a, r)
	if err != nil {
		return secret.Value{}, err
	}
	v, err := s.transit.TransitDecrypt(ctx, k, ciphertext)
	if err != nil {
		return secret.Value{}, fmt.Errorf("secrets: decrypt under %s: %w", r, err)
	}
	return v, nil
}

// DestroyKey destroys r's key, and with it every value encrypted under it. r's
// own app at runtime may destroy it, and so may an operator, whose app delete
// or node removal destroys every key the app had. A key that is already absent
// is success: the end state holds either way.
func (s *Service) DestroyKey(ctx context.Context, a Actor, r Ref) error {
	k, err := s.authorizeKey(ctx, opKeyDestroy, a, r)
	if err != nil {
		return err
	}
	if err := s.transit.TransitDestroyKey(ctx, k); err != nil && !errors.Is(err, secretstore.ErrNotFound) {
		return fmt.Errorf("secrets: destroy key %s: %w", r, err)
	}
	s.keyDone(ctx, opKeyDestroy, a, r, "app key destroyed")
	return nil
}

// authorizeKey authorizes a key op and returns r's key in the mount.
func (s *Service) authorizeKey(ctx context.Context, op string, a Actor, r Ref) (secretstore.TransitKey, error) {
	if err := s.authorize(ctx, op, a, r); err != nil {
		return secretstore.TransitKey{}, err
	}
	k, err := secretstore.NewTransitKey(keysMount, r.keyName())
	if err != nil {
		return secretstore.TransitKey{}, fmt.Errorf("%w: %w", ErrInvalidRef, err)
	}
	return k, nil
}

// markSwitched sets the switch marker before an operator's value reaches the
// store, so rasputin.db says "switched" before the store holds anything that
// cannot be derived. A deploy job's create stores the derived value, which
// needs no marker. A marker that cannot be set refuses the write with
// ErrSwitch, wrapping the cause.
func (s *Service) markSwitched(ctx context.Context, a Actor, r Ref) error {
	if a.kind != actorOperator {
		return nil
	}
	if err := s.sw.MarkSwitched(ctx); err != nil {
		return fmt.Errorf("%w: %s: %w", ErrSwitch, r, err)
	}
	return nil
}

// authorize decides whether a may perform op on r, before any store call.
//
//   - The zero Ref and the zero Actor are refused.
//   - A device secret is reached only by its own device registry
//     (authorizeDevice): DeviceActor("radius") on devices/radius/*. Every
//     other actor is refused on every device secret.
//   - An operator creates and replaces only an existing app's secrets, deletes
//     any app's (the app row may already be gone), and never reads.
//   - A deploy job reads and creates only its own app's secrets, and only for
//     that app's target node; it never replaces or deletes.
//   - The reference check asks whether an app secret exists, and nothing
//     else; nobody else asks that.
//   - An app's runtime entries (refAppRuntime, geekdojo/geekdojo-brain#1081)
//     are read, created, replaced and deleted only by that app at runtime
//     (RuntimeActor), from the node it is deployed to, and deleted by an
//     operator when the app or its node is removed. A runtime caller never
//     reaches any other reference, the values pushed at deploy included.
//   - An app's keys (refAppKey, geekdojo/geekdojo-brain#1084) follow the same
//     rule: created, used and destroyed only by that app at runtime from its
//     node, and destroyed by an operator. A key op never takes a kv
//     reference, and a kv op never takes a key.
//
// An app lookup that fails refuses with its error (ERR-CLOSED).
func (s *Service) authorize(ctx context.Context, op string, a Actor, r Ref) error {
	switch {
	case !r.valid():
		s.denied(ctx, op, a, r, "the reference is the zero Ref")
		return fmt.Errorf("%w: the zero reference", ErrInvalidRef)
	case a.kind == actorNone:
		return s.forbid(ctx, op, a, r, "no actor")
	case r.kind == refAppGitHub || a.kind == actorGitHubSigner:
		return s.authorizeGitHub(ctx, op, a, r)
	case r.kind == refDevice && a.kind == actorDevice:
		return s.authorizeDevice(ctx, op, a, r)
	case r.kind == refDevice:
		return s.forbid(ctx, op, a, r, "device secrets have no consumer yet")
	case isKeyOp(op) != (r.kind == refAppKey):
		return s.forbid(ctx, op, a, r, "a key operation reaches only an app key, and an app key only a key operation")
	}
	if a.kind == actorRuntime || r.kind == refAppRuntime || r.kind == refAppKey {
		return s.authorizeRuntime(ctx, op, a, r)
	}
	switch {
	case a.kind == actorCheck && op == opExists:
		return nil
	case a.kind == actorCheck:
		return s.forbid(ctx, op, a, r, "the reference check only asks whether a secret exists")
	case op == opExists:
		return s.forbid(ctx, op, a, r, "only the reference check asks whether a secret exists")
	}
	switch a.kind {
	case actorOperator:
		switch op {
		case opRead:
			return s.forbid(ctx, op, a, r, "secrets are write-only for operators")
		case opDelete:
			return nil
		}
		_, found, err := s.apps.TargetNode(ctx, r.owner)
		if err != nil {
			return fmt.Errorf("secrets: %s %s: looking up the app: %w", op, r, err)
		}
		if !found {
			return fmt.Errorf("%w: %s", ErrNoSuchApp, r.owner)
		}
		return nil
	case actorDeploy:
		if op != opRead && op != opCreate {
			return s.forbid(ctx, op, a, r, "a deploy job only reads and creates")
		}
		if r.owner != a.app {
			return s.forbid(ctx, op, a, r, "the secret belongs to another app")
		}
		node, found, err := s.apps.TargetNode(ctx, a.app)
		if err != nil {
			return fmt.Errorf("secrets: %s %s: looking up the app: %w", op, r, err)
		}
		if !found {
			return s.forbid(ctx, op, a, r, "the app does not exist")
		}
		if node != a.node {
			return s.forbid(ctx, op, a, r, "the node is not the app's target node")
		}
		return nil
	}
	return s.forbid(ctx, op, a, r, "unknown actor")
}

// authorizeGitHub is authorize for a GitHub App credential and for the
// GitHub signer (geekdojo/geekdojo-brain#1223). The signer only reads a
// credential, and reaches no other reference. An operator creates and
// replaces an existing app's credential, deletes any app's (the row may be
// gone, or its tile no longer granted: revoking never strands the key), and
// never reads it. Every other actor, and every key operation, is refused.
func (s *Service) authorizeGitHub(ctx context.Context, op string, a Actor, r Ref) error {
	switch {
	case r.kind != refAppGitHub:
		return s.forbid(ctx, op, a, r, "the GitHub signer reaches only a GitHub App credential")
	case isKeyOp(op):
		return s.forbid(ctx, op, a, r, "a GitHub App credential is not a key")
	case a.kind == actorGitHubSigner && op == opRead:
		return nil
	case a.kind == actorGitHubSigner:
		return s.forbid(ctx, op, a, r, "the GitHub signer only reads")
	case a.kind != actorOperator:
		return s.forbid(ctx, op, a, r, "a GitHub App credential belongs to the operator and the signer alone")
	}
	switch op {
	case opDelete:
		return nil
	case opCreate, opReplace:
		_, found, err := s.apps.TargetNode(ctx, r.owner)
		if err != nil {
			return fmt.Errorf("secrets: %s %s: looking up the app: %w", op, r, err)
		}
		if !found {
			return fmt.Errorf("%w: %s", ErrNoSuchApp, r.owner)
		}
		return nil
	}
	return s.forbid(ctx, op, a, r, "a GitHub App credential is write-only for operators")
}

// deviceRegistryKinds are the device kinds with a registry: RADIUS's
// network devices (geekdojo/geekdojo-brain#1045) and the outside apps' client
// secrets (geekdojo/geekdojo-brain#1032).
var deviceRegistryKinds = []string{"radius", "outside-apps"}

// authorizeDevice is authorize for a device actor on a device secret: only
// a registry kind's DeviceActor, on its own devices/<kind>/*, and only to
// read, create, replace and delete. Exists and every key operation are
// refused, and so is every other device kind and every other kind's tree, in
// both directions (ERR-CLOSED). A device actor on any other reference never
// reaches here: it falls through authorize to its refusals.
func (s *Service) authorizeDevice(ctx context.Context, op string, a Actor, r Ref) error {
	switch {
	case !slices.Contains(deviceRegistryKinds, a.device):
		return s.forbid(ctx, op, a, r, "no device registry of this kind exists")
	case r.owner != a.device:
		return s.forbid(ctx, op, a, r, "the secret belongs to another device kind")
	}
	switch op {
	case opRead, opCreate, opReplace, opDelete:
		return nil
	}
	return s.forbid(ctx, op, a, r, "a device registry only reads, creates, replaces and deletes its devices' secrets")
}

// authorizeRuntime is authorize for a runtime actor, a runtime entry or an
// app key (geekdojo/geekdojo-brain#1084): the app's own entries and keys, from
// its own node, and an operator's delete or destroy.
func (s *Service) authorizeRuntime(ctx context.Context, op string, a Actor, r Ref) error {
	switch {
	case a.kind == actorOperator && (r.kind == refAppRuntime && op == opDelete || r.kind == refAppKey && op == opKeyDestroy):
		// App delete and node removal: the app row may already be gone.
		return nil
	case a.kind != actorRuntime:
		return s.forbid(ctx, op, a, r, "an app's runtime secrets belong to that app alone")
	case r.kind != refAppRuntime && r.kind != refAppKey:
		return s.forbid(ctx, op, a, r, "an app at runtime reaches only its own runtime secrets")
	case op == opExists:
		return s.forbid(ctx, op, a, r, "only the reference check asks whether a secret exists")
	case r.owner != a.app:
		return s.forbid(ctx, op, a, r, "the secret belongs to another app")
	}
	node, found, err := s.apps.TargetNode(ctx, a.app)
	if err != nil {
		return fmt.Errorf("secrets: %s %s: looking up the app: %w", op, r, err)
	}
	if !found {
		return s.forbid(ctx, op, a, r, "the app does not exist")
	}
	if node != a.node {
		return s.forbid(ctx, op, a, r, "the node is not the app's target node")
	}
	return nil
}

// keyDone writes the one INFO record of a key created or destroyed.
func (s *Service) keyDone(ctx context.Context, op string, a Actor, r Ref, msg string) {
	s.log.LogAttrs(ctx, slog.LevelInfo, msg, s.attrs(ctx, "secrets."+op, op, a, r)...)
}

// forbid logs the refusal and returns ErrForbidden.
func (s *Service) forbid(ctx context.Context, op string, a Actor, r Ref, reason string) error {
	s.denied(ctx, op, a, r, reason)
	return fmt.Errorf("%w: %s %s: %s", ErrForbidden, op, r, reason)
}

// denied writes the one WARN record of a refusal.
func (s *Service) denied(ctx context.Context, op string, a Actor, r Ref, reason string) {
	attrs := append(s.attrs(ctx, "secrets.denied", op, a, r), slog.String("reason", reason))
	s.log.LogAttrs(ctx, slog.LevelWarn, "secret access denied", attrs...)
}

// done writes the one INFO record of a successful change.
func (s *Service) done(ctx context.Context, op string, a Actor, r Ref, extra ...slog.Attr) {
	attrs := append(s.attrs(ctx, "secrets."+op, op, a, r), extra...)
	s.log.LogAttrs(ctx, slog.LevelInfo, "secret "+op+"d", attrs...)
}

// attrs are the fields every service record carries: the component, the
// event, the operation, the reference, the actor and the job's correlation id
// (empty when the caller is not a job).
func (s *Service) attrs(ctx context.Context, event, op string, a Actor, r Ref) []slog.Attr {
	attrs := []slog.Attr{
		slog.String("component", "secrets"),
		slog.String("event", event),
		slog.String("op", op),
		slog.String("ref", r.String()),
		slog.String("actor", a.kindName()),
	}
	switch a.kind {
	case actorOperator:
		attrs = append(attrs, slog.String("user_id", a.user))
	case actorDeploy, actorRuntime:
		attrs = append(attrs, slog.String("app_id", a.app), slog.String("node", a.node))
	case actorDevice:
		attrs = append(attrs, slog.String("device_kind", a.device))
	}
	return append(attrs, slog.String("job_id", jobs.JobIDFromContext(ctx)))
}
