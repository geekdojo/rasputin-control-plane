// Package migrations is the identity realm's append-only migrations and the
// runner that applies them one recorded step at a time
// (geekdojo/geekdojo-brain#981, Identity 3.5; platform.md §4.2).
//
// The realm baseline (identity/realm-baseline.json) is what a fresh install
// imports. Once the baseline is armed (realm-baseline.lock's armed-at names a
// release), it is frozen, and a realm change ships as a new migration here:
// one file mNNNN_<name>.go holding one Migration, appended to All and locked
// by its sha256 in migrations.lock. A shipped migration is never edited;
// TestLock fails CI when one is.
//
// The realm records how far it has come in its attribute rasputin.migrations,
// so a cluster upgraded across several releases applies each migration it
// lacks, in order, once.
package migrations

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"slices"
	"time"

	idclient "github.com/geekdojo/rasputin-control-plane/api/internal/identity/client"
	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/signingkey"
)

// Admin is the api's Admin API session as rasputin-admin (*idclient.Session).
type Admin interface {
	Admin(ctx context.Context, method, path string, in, out any) (idclient.Response, error)
}

// Env is what a migration's Apply works with: the Admin API session, the
// realm migrated, the runner's randomness and clock, and the id of the job
// running it ("" for Run).
type Env struct {
	Admin Admin
	Realm string
	Rand  io.Reader
	Now   func() time.Time
	JobID string
}

// Migration is one realm change.
//
// Apply must be idempotent: a run that fails after Apply and before the
// record is written applies it again. It must not write a field converge
// owns (converge's desired state), because converge puts those back and the
// two would then disagree about the realm. It writes the realm through
// env.Admin, for the realm named env.Realm.
type Migration struct {
	ID    int
	Name  string
	Apply func(ctx context.Context, env Env) error
}

// All is the shipped migrations, in order, IDs 1..n. The baseline is armed
// (armed-at names a release), so every realm change ships here.
var All = []Migration{
	{ID: SigningKeyID, Name: "signing-key", Apply: applySigningKey},
	{ID: 2, Name: "confirmed-email", Apply: applyConfirmedEmail},
	{ID: 3, Name: "retire-administering-flow", Apply: applyRetireAdministering},
}

// SigningKeyID is m0001's ID: the migration that installs the realm's signing
// key.
const SigningKeyID = 1

// Around returns a copy of all in which migration id's Apply calls
// w(ctx, env.JobID, apply). apply runs the original Apply with an Admin that
// passes every call through unchanged and notes each component that a
// successful POST to the realm's components made: the base of its Location,
// and the kid and certificate hash its body carried (signingkey.PostedKey).
// It keeps nothing else of a body. Every other entry, and all itself, are
// left as they were. An id that is not in all is an error.
//
// The composition root wraps m0001 with signingkey.Keeper.Reinstalled, so the
// key m0001 mints after a restore can be recorded (geekdojo/geekdojo-brain#1033).
// m0001 itself is shipped and locked, so it is wrapped rather than changed.
func Around(all []Migration, id int, w func(ctx context.Context, jobID string, apply func(context.Context) ([]signingkey.Posted, error)) error) ([]Migration, error) {
	if w == nil {
		return nil, errors.New("migrations: Around has no wrapper")
	}
	out := slices.Clone(all)
	for i := range out {
		if out[i].ID != id {
			continue
		}
		orig := out[i].Apply
		out[i].Apply = func(ctx context.Context, env Env) error {
			return w(ctx, env.JobID, func(ctx context.Context) ([]signingkey.Posted, error) {
				rec := &createdRecorder{next: env.Admin, components: "/admin/realms/" + url.PathEscape(env.Realm) + "/components"}
				inner := env
				inner.Admin = rec
				if err := orig(ctx, inner); err != nil {
					return nil, err
				}
				return rec.created, nil
			})
		}
		return out, nil
	}
	return nil, fmt.Errorf("migrations: no migration %d to wrap", id)
}

// createdRecorder is an Admin that passes every call through to next and
// notes the components each successful POST to components made.
type createdRecorder struct {
	next       Admin
	components string
	created    []signingkey.Posted
}

func (r *createdRecorder) Admin(ctx context.Context, method, p string, in, out any) (idclient.Response, error) {
	resp, err := r.next.Admin(ctx, method, p, in, out)
	if err == nil && method == http.MethodPost && p == r.components && resp.Location != "" {
		kid, hash, _ := signingkey.PostedKey(in)
		r.created = append(r.created, signingkey.Posted{ID: path.Base(resp.Location), Kid: kid, CertSHA256: hash})
	}
	return resp, err
}
