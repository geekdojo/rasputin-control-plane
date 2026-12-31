// Package poolscope connects the coordinator to the scale sets its runner
// scope needs (geekdojo/geekdojo-brain#1224): one owned set per
// proto.ScaleSetTarget, created once and reused after, recorded in the
// coordinator's own runtime secret; and the admission seam, which checks
// the api's current scope before each new admission.
package poolscope

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/runnerpool/internal/ghclient"
)

// LedgerName is the name of the runtime secret the ledger is kept in.
const LedgerName = "runner-pool-scale-sets"

// ledgerVersion is the only Owned version.
const ledgerVersion = 1

// Owned is the record of the scale sets this coordinator created: one entry
// per target key, under the account they were created for.
type Owned struct {
	Version        int          `json:"version"`
	AccountID      int64        `json:"accountId"`
	InstallationID int64        `json:"installationId"`
	Sets           []OwnedEntry `json:"sets"`
}

// OwnedEntry is one created set: the target key (group:<id> or repo:<id>),
// the Actions service's set ID, its name and its runner group.
type OwnedEntry struct {
	Key           string `json:"key"`
	ScaleSetID    int    `json:"scaleSetId"`
	Name          string `json:"name"`
	RunnerGroupID int64  `json:"runnerGroupId"`
}

// entry is the entry for key, and whether there is one.
func (o Owned) entry(key string) (OwnedEntry, bool) {
	for _, e := range o.Sets {
		if e.Key == key {
			return e, true
		}
	}
	return OwnedEntry{}, false
}

// without is o with no entry for key.
func (o Owned) without(key string) Owned {
	var sets []OwnedEntry
	for _, e := range o.Sets {
		if e.Key != key {
			sets = append(sets, e)
		}
	}
	o.Sets = sets
	return o
}

// Ledger keeps Owned. RelayLedger is the shipped one.
type Ledger interface {
	Load(ctx context.Context) (Owned, error)
	Save(ctx context.Context, o Owned) error
}

// RelayLedger keeps Owned in the runtime secret LedgerName through the
// app relay socket's /v1/secrets/{name}: GET, where 404 is an empty ledger;
// POST to create it, and PUT when it exists (409).
type RelayLedger struct {
	client *http.Client
}

// NewRelayLedger is the ledger over c, a client from ghclient.NewRelayClient.
func NewRelayLedger(c *http.Client) (*RelayLedger, error) {
	if c == nil {
		return nil, errors.New("poolscope: the ledger needs a relay client")
	}
	return &RelayLedger{client: c}, nil
}

// ledgerURL is the secret's route on the relay socket.
var ledgerURL = "https://" + proto.AppRelayServerName + "/v1/secrets/" + LedgerName

// maxLedgerReply bounds the relay's answer to one value and its envelope.
const maxLedgerReply = proto.AppRelayMaxValueBytes + 4<<10

// valueBody is the relay's secret body.
type valueBody struct {
	Value string `json:"value"`
}

// Load reads the ledger; a secret that does not exist yet is an empty
// ledger. Any other refusal, or a value that is not exactly an Owned of
// this version, is an error, never an empty ledger.
func (l *RelayLedger) Load(ctx context.Context) (Owned, error) {
	status, body, err := l.do(ctx, http.MethodGet, nil)
	if err != nil {
		return Owned{}, err
	}
	switch status {
	case http.StatusNotFound:
		return Owned{Version: ledgerVersion}, nil
	case http.StatusOK:
	default:
		return Owned{}, fmt.Errorf("poolscope: load the ledger: %w", ghclient.ReadRelayError(status, body))
	}
	var v valueBody
	if err := strictDecode(body, &v); err != nil {
		return Owned{}, fmt.Errorf("poolscope: load the ledger: the relay's answer is not a value: %w", err)
	}
	return decodeOwned([]byte(v.Value))
}

// decodeOwned decodes a stored ledger strictly.
func decodeOwned(b []byte) (Owned, error) {
	var o Owned
	if err := strictDecode(b, &o); err != nil {
		return Owned{}, fmt.Errorf("poolscope: the ledger is not one document of the known fields: %w", err)
	}
	if o.Version != ledgerVersion {
		return Owned{}, fmt.Errorf("poolscope: the ledger is version %d, not %d", o.Version, ledgerVersion)
	}
	seen := map[string]bool{}
	for _, e := range o.Sets {
		if e.Key == "" || seen[e.Key] || e.ScaleSetID <= 0 || e.RunnerGroupID <= 0 || !proto.ValidScaleSetName(e.Name) {
			return Owned{}, errors.New("poolscope: the ledger holds an entry that is malformed or repeated")
		}
		seen[e.Key] = true
	}
	return o, nil
}

// strictDecode is one JSON value of the known fields and nothing after it.
func strictDecode(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("there is more after the document")
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("there is more after the document")
	}
	return nil
}

// Save writes o: a create, and a replace when the secret exists.
func (l *RelayLedger) Save(ctx context.Context, o Owned) error {
	o.Version = ledgerVersion
	doc, err := json.Marshal(o)
	if err != nil {
		return fmt.Errorf("poolscope: encode the ledger: %w", err)
	}
	body, err := json.Marshal(valueBody{Value: string(doc)})
	if err != nil {
		return fmt.Errorf("poolscope: encode the ledger: %w", err)
	}
	status, reply, err := l.do(ctx, http.MethodPost, body)
	if err != nil {
		return err
	}
	if status == http.StatusConflict {
		if status, reply, err = l.do(ctx, http.MethodPut, body); err != nil {
			return err
		}
	}
	if status != http.StatusCreated && status != http.StatusOK {
		return fmt.Errorf("poolscope: save the ledger: %w", ghclient.ReadRelayError(status, reply))
	}
	return nil
}

// do sends one call to the secret and returns the status and bounded body.
func (l *RelayLedger) do(ctx context.Context, method string, body []byte) (int, []byte, error) {
	var rd io.Reader = http.NoBody
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, ledgerURL, rd)
	if err != nil {
		return 0, nil, fmt.Errorf("poolscope: ledger request: %w", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := l.client.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("poolscope: ledger %s: %w", strings.ToLower(method), err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxLedgerReply))
	if err != nil {
		return 0, nil, fmt.Errorf("poolscope: ledger read: %w", err)
	}
	return resp.StatusCode, b, nil
}
