package signingkey

// The re-import list and the signing certificate (geekdojo/geekdojo-brain#1032,
// Identity 7.8): after a rotation each SAML client must import the new
// certificate; an administrator says so for each device, and the last one
// clears the alert. The certificate a device imports is served only while the
// check passes, and only as the public certificate from /keys.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/jobs"
)

// AcknowledgeKind is the re-import acknowledgement's job kind.
const AcknowledgeKind = "identity.acknowledge_reimport"

// ErrKeyNotRecorded is the certificate asked for while the realm's signing
// key is not the one recorded (or there is no record): no certificate is
// offered.
var ErrKeyNotRecorded = errors.New("signingkey: the signing key is not the recorded one")

// errRecordUnreadable is the acknowledgement's answer to a record that is
// absent, malformed or unreadable.
const errRecordUnreadable = stepError("The signing key's record can't be read, so nothing was changed.")

// AcknowledgeSpec is identity.acknowledge_reimport's spec: the client that
// imported the new certificate.
type AcknowledgeSpec struct {
	ClientID string `json:"clientId"`
}

// Reimport is the SAML clients the record still lists to import the
// certificate again, each with its name as the realm holds it.
func (k *Keeper) Reimport(ctx context.Context) ([]Device, error) {
	rec, st, err := k.readRecord(ctx)
	if err != nil {
		return nil, err
	}
	out := []Device{}
	if st != recordOK || len(rec.Reimport) == 0 {
		return out, nil
	}
	rs, err := k.readRealm(ctx)
	if err != nil {
		return nil, err
	}
	for _, id := range rec.Reimport {
		d := Device{ClientID: id}
		if i := slices.IndexFunc(rs.devices, func(x Device) bool { return x.ClientID == id }); i >= 0 {
			d.Name = rs.devices[i].Name
		}
		out = append(out, d)
	}
	return out, nil
}

// AcknowledgeJob drops clientID from the record's re-import list under the
// realm lock, then runs the check under the same hold, so the alert clears
// with no converge run between when it was the last. An id the list does
// not hold makes no write and succeeds. A record that is absent, malformed
// or unreadable fails with nothing written.
func (k *Keeper) AcknowledgeJob(ctx context.Context, jobID, clientID string) error {
	k.d.Lock.Lock()
	defer k.d.Lock.Unlock()
	rec, st, err := k.readRecord(ctx)
	if err != nil || st != recordOK {
		attrs := []slog.Attr{slog.String("event", "identity.signing_key.reimport_failed"), slog.String("job_id", jobID),
			slog.String("client_id", clientID), slog.String("record", st.String())}
		if err != nil {
			attrs = append(attrs, slog.String("err", err.Error()))
		}
		k.log.LogAttrs(ctx, slog.LevelError, "The signing key's record could not be read for a re-import.", attrs...)
		return errRecordUnreadable
	}
	if !slices.Contains(rec.Reimport, clientID) {
		return nil
	}
	kept := slices.DeleteFunc(slices.Clone(rec.Reimport), func(id string) bool { return id == clientID })
	if err := k.d.Settings.Set(ctx, RecordKey, record{Kid: rec.Kid, CertSHA256: rec.CertSHA256, Reimport: kept}.encode()); err != nil {
		k.log.LogAttrs(ctx, slog.LevelError, "The signing key's record could not be written for a re-import.",
			slog.String("event", "identity.signing_key.reimport_failed"), slog.String("job_id", jobID),
			slog.String("client_id", clientID), slog.String("err", err.Error()))
		return errRecordUnreadable
	}
	k.log.LogAttrs(ctx, slog.LevelInfo, "A device imported the new signing certificate.",
		slog.String("event", "identity.signing_key.reimport_acknowledged"), slog.String("job_id", jobID),
		slog.String("client_id", clientID), slog.Int("remaining", len(kept)))
	return k.Check(ctx, jobID)
}

// AcknowledgeWorkflow is identity.acknowledge_reimport's one step. It is not
// System: an iam operator submits it through POST
// /api/identity/signing-key/reimported. stepTimeout only marks a run gone far
// outside normal as dead.
func AcknowledgeWorkflow(k *Keeper, ready readiness, stepTimeout time.Duration) jobs.Workflow {
	return jobs.Workflow{Kind: AcknowledgeKind, Steps: []jobs.WorkflowStep{{
		Name: "acknowledge", Timeout: stepTimeout,
		Do: func(sc *jobs.StepCtx) (json.RawMessage, error) {
			if err := ready.Ready(sc.Ctx); err != nil {
				return nil, err
			}
			var spec AcknowledgeSpec
			if err := json.Unmarshal(sc.Spec, &spec); err != nil || spec.ClientID == "" {
				return nil, errRecordUnreadable
			}
			return nil, k.AcknowledgeJob(sc.Ctx, sc.JobID, spec.ClientID)
		},
	}}}
}

// Certificate is the recorded signing key's certificate as PEM CERTIFICATE
// blocks, built from /keys' public certificate alone: a component's config,
// which holds the private key, is never read for it. It answers only while
// the check would pass (exactly one enabled RS256 key, ACTIVE, with the
// recorded kid and certificate hash, beside no fallback-* provider);
// otherwise ErrKeyNotRecorded. A read that fails is ErrKeyNotRecorded too,
// wrapping its error: nothing is offered that could not be checked.
func (k *Keeper) Certificate(ctx context.Context) ([]byte, error) {
	rec, st, err := k.readRecord(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrKeyNotRecorded, err)
	}
	if st != recordOK {
		return nil, ErrKeyNotRecorded
	}
	rs, err := k.readRealm(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrKeyNotRecorded, err)
	}
	enabled := rs.enabledRS256()
	if len(enabled) != 1 || enabled[0].Status != "ACTIVE" || len(rs.fallbacks()) != 0 ||
		enabled[0].Kid != rec.Kid || certHash(enabled[0].Certificate) != rec.CertSHA256 {
		return nil, ErrKeyNotRecorded
	}
	der, err := base64.StdEncoding.DecodeString(enabled[0].Certificate)
	if err != nil {
		return nil, ErrKeyNotRecorded
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}
