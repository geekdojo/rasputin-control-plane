// Package poolrelay is the coordinator's demand.Pool over the app relay
// socket's pool routes (geekdojo/geekdojo-brain#1228, #1230). It maps each
// route's answer onto the demand types: an error body carrying a code is a
// *demand.Refusal holding only the relay's safe code and correlation id, and
// anything else that is not the route's success is a plain error, which the
// scheduler treats as a lost reply.
package poolrelay

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"

	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/geekdojo/rasputin-control-plane/runnerpool/internal/demand"
	"github.com/geekdojo/rasputin-control-plane/runnerpool/internal/ghclient"
)

// maxReply bounds one route's answer: a reservations snapshot of a full
// pool is well under it.
const maxReply = 1 << 20

// base is the relay socket's origin.
var base = "https://" + proto.AppRelayServerName

// Client is demand.Pool over a relay client from ghclient.NewRelayClient.
type Client struct {
	c *http.Client
}

var _ demand.Pool = (*Client)(nil)

// New is the pool over c, a client from ghclient.NewRelayClient.
func New(c *http.Client) (*Client, error) {
	if c == nil {
		return nil, errors.New("poolrelay: the pool needs a relay client")
	}
	return &Client{c: c}, nil
}

// Capacity is GET /v1/pool/capacity.
func (p *Client) Capacity(ctx context.Context) (demand.Capacity, error) {
	var rep proto.RunnerPoolReply
	if err := p.call(ctx, "capacity", http.MethodGet, "/v1/pool/capacity", nil, http.StatusOK, &rep); err != nil {
		return demand.Capacity{}, err
	}
	if rep.Capacity == nil {
		return demand.Capacity{}, errors.New("poolrelay: capacity: the relay's answer holds no capacity")
	}
	c := rep.Capacity
	return demand.Capacity{PoolID: c.PoolID, Generation: c.Generation, Limit: c.Limit, Eligible: c.Eligible}, nil
}

// Reserve is POST /v1/pool/reservations.
func (p *Client) Reserve(ctx context.Context, req demand.ReserveRequest) (demand.Reservation, uint64, error) {
	body := struct {
		PoolID     string `json:"poolId"`
		Generation uint64 `json:"generation"`
		TargetKey  string `json:"targetKey"`
	}{req.PoolID, req.Generation, req.TargetKey}
	var rep proto.RunnerPoolReply
	if err := p.call(ctx, "reserve", http.MethodPost, "/v1/pool/reservations", body, http.StatusCreated, &rep); err != nil {
		return demand.Reservation{}, 0, err
	}
	if rep.Reservation == nil {
		return demand.Reservation{}, 0, errors.New("poolrelay: reserve: the relay's answer holds no reservation")
	}
	return row(*rep.Reservation), rep.Seq, nil
}

// Start is POST /v1/pool/reservations/{attemptId}/start.
func (p *Client) Start(ctx context.Context, req demand.StartRequest) (uint64, error) {
	body := struct {
		PoolID     string `json:"poolId"`
		Generation uint64 `json:"generation"`
	}{req.PoolID, req.Generation}
	var rep struct {
		JobID string `json:"jobId"`
		Seq   uint64 `json:"seq"`
	}
	if err := p.call(ctx, "start", http.MethodPost, attemptPath(req.AttemptID, "start"), body, http.StatusAccepted, &rep); err != nil {
		return 0, err
	}
	return rep.Seq, nil
}

// Release is POST /v1/pool/reservations/{attemptId}/release.
func (p *Client) Release(ctx context.Context, poolID, attemptID string) (uint64, error) {
	return p.settle(ctx, "release", poolID, attemptID, http.StatusOK)
}

// Retire is POST /v1/pool/reservations/{attemptId}/retire.
func (p *Client) Retire(ctx context.Context, poolID, attemptID string) (uint64, error) {
	return p.settle(ctx, "retire", poolID, attemptID, http.StatusAccepted)
}

// settle is release's and retire's one shape: {poolId}, answered with seq.
func (p *Client) settle(ctx context.Context, verb, poolID, attemptID string, success int) (uint64, error) {
	body := struct {
		PoolID string `json:"poolId"`
	}{poolID}
	var rep proto.RunnerPoolReply
	if err := p.call(ctx, verb, http.MethodPost, attemptPath(attemptID, verb), body, success, &rep); err != nil {
		return 0, err
	}
	return rep.Seq, nil
}

// Reservations is GET /v1/pool/reservations?poolId=&afterSeq=.
func (p *Client) Reservations(ctx context.Context, poolID string, afterSeq uint64) (demand.Snapshot, error) {
	q := url.Values{"poolId": {poolID}, "afterSeq": {strconv.FormatUint(afterSeq, 10)}}
	var rep proto.RunnerPoolReply
	if err := p.call(ctx, "reservations", http.MethodGet, "/v1/pool/reservations?"+q.Encode(), nil, http.StatusOK, &rep); err != nil {
		return demand.Snapshot{}, err
	}
	snap := demand.Snapshot{Seq: rep.Seq, Rows: make([]demand.Reservation, 0, len(rep.Reservations))}
	for _, r := range rep.Reservations {
		snap.Rows = append(snap.Rows, row(r))
	}
	return snap, nil
}

// row is one ledger row as the scheduler counts it.
func row(r proto.RunnerPoolReservation) demand.Reservation {
	return demand.Reservation{AttemptID: r.AttemptID, TargetKey: r.TargetKey, NodeID: r.NodeID, Phase: r.Phase,
		RefusalCode: r.RefusalCode, RunnerID: r.RunnerID, ScaleSetID: r.ScaleSetID}
}

// attemptPath is the route for verb on one attempt.
func attemptPath(attemptID, verb string) string {
	return "/v1/pool/reservations/" + url.PathEscape(attemptID) + "/" + verb
}

// call sends one route's request and decodes its success body into out.
// The success body is one JSON document, and unknown fields in it are
// accepted (ARCH-COMPAT). Any other status is a refusal or a plain error
// (refusal).
func (p *Client) call(ctx context.Context, op, method, path string, in any, success int, out any) error {
	var rd io.Reader = http.NoBody
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return fmt.Errorf("poolrelay: %s: encode the request: %w", op, err)
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, base+path, rd)
	if err != nil {
		return fmt.Errorf("poolrelay: %s: build the request: %w", op, err)
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := p.c.Do(req)
	if err != nil {
		return fmt.Errorf("poolrelay: %s: %w", op, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxReply+1))
	if err != nil {
		return fmt.Errorf("poolrelay: %s: read the answer: %w", op, err)
	}
	if len(body) > maxReply {
		return fmt.Errorf("poolrelay: %s: the relay's answer is larger than %d bytes", op, maxReply)
	}
	if resp.StatusCode != success {
		return refusal(op, resp.StatusCode, body)
	}
	if err := oneDocument(body, out); err != nil {
		return fmt.Errorf("poolrelay: %s: the relay's answer is not one document: %w", op, err)
	}
	return nil
}

// refusal is a non-success answer: a *demand.Refusal when the body is one
// JSON document carrying a code, and a plain error otherwise. Only the safe
// code and correlation id are kept (ghclient.ReadRelayError); a field it
// rejects comes back empty. The body's sentence is never kept.
func refusal(op string, status int, body []byte) error {
	var e struct {
		Code string `json:"code"`
	}
	if err := oneDocument(body, &e); err != nil || e.Code == "" {
		return fmt.Errorf("poolrelay: %s: the relay answered status %d with no refusal code", op, status)
	}
	re := ghclient.ReadRelayError(status, body)
	return &demand.Refusal{Op: op, Code: safe(re.Code), CorrelationID: safe(re.CorrelationID)}
}

// safe drops the "?" ghclient.ReadRelayError puts in place of a field it
// rejects.
func safe(s string) string {
	if s == "?" {
		return ""
	}
	return s
}

// oneDocument decodes b into out: exactly one JSON value, unknown fields
// allowed.
func oneDocument(b []byte, out any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	if err := dec.Decode(out); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("there is more after the document")
	}
	return nil
}
