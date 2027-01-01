package apprelay

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"

	"github.com/geekdojo/rasputin-control-plane/proto"
)

// maxPoolBodyBytes bounds a pool operation's request body: a pool ID, a
// generation and a target key fit many times over.
const maxPoolBodyBytes = 4 << 10

// poolErrorBody is every error a pool route answers with: a stable code, a
// safe sentence and a correlation id (ERR-BOUNDARY), plus the pool's current
// settings generation on stale_generation.
type poolErrorBody struct {
	Code              string `json:"code"`
	Message           string `json:"message"`
	CorrelationID     string `json:"correlationId"`
	CurrentGeneration uint64 `json:"currentGeneration,omitempty"`
}

// poolStartBody is Start's success body.
type poolStartBody struct {
	JobID string `json:"jobId"`
	Seq   uint64 `json:"seq"`
}

// poolRoutes are the relay's routes for a runner pool coordinator
// (geekdojo/geekdojo-brain#1228):
//
//	GET  /v1/pool/capacity                                                     200
//	POST /v1/pool/reservations                 {"poolId","generation","targetKey"} 201
//	GET  /v1/pool/reservations?poolId=&afterSeq=                               200
//	POST /v1/pool/reservations/{attemptId}/start   {"poolId","generation"}     202 {"jobId","seq"}
//	POST /v1/pool/reservations/{attemptId}/release {"poolId"}                  200
//	POST /v1/pool/reservations/{attemptId}/retire  {"poolId"}                  202
//
// Each call carries the socket's own app ID, whatever the path, query or
// body say: a body is decoded strictly, so one naming an appId, or any field
// the operation does not define, is refused with no forward. The api decides
// everything else.
func poolRoutes(mux *http.ServeMux, appID string, fwd Forwarder, ids func() string) {
	forward := func(w http.ResponseWriter, call proto.RunnerPoolCall, success int) {
		call.Version = proto.RunnerPoolOpVersion
		answerPool(w, success, fwd.ForwardPool(appID, call, ids()))
	}
	mux.HandleFunc("/v1/pool/capacity", func(w http.ResponseWriter, r *http.Request) {
		if !poolMethod(w, r, http.MethodGet, ids) || !noQuery(w, r, ids) {
			return
		}
		forward(w, proto.RunnerPoolCall{Op: proto.RunnerPoolCapacityOp}, http.StatusOK)
	})
	mux.HandleFunc("/v1/pool/reservations", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost:
			var body struct {
				PoolID     string `json:"poolId"`
				Generation uint64 `json:"generation"`
				TargetKey  string `json:"targetKey"`
			}
			if !noQuery(w, r, ids) || !decodePoolBody(w, r, &body, ids) {
				return
			}
			forward(w, proto.RunnerPoolCall{Op: proto.RunnerPoolReserveOp, PoolID: body.PoolID, Generation: body.Generation, TargetKey: body.TargetKey}, http.StatusCreated)
		case http.MethodGet:
			call := proto.RunnerPoolCall{Op: proto.RunnerPoolReservationsOp}
			q := r.URL.Query()
			for k, v := range q {
				if (k != "poolId" && k != "afterSeq") || len(v) != 1 {
					writePoolError(w, http.StatusBadRequest, proto.RunnerPoolInvalid, "The query takes poolId and afterSeq, each once, and nothing else.", ids(), 0)
					return
				}
			}
			call.PoolID = q.Get("poolId")
			if s := q.Get("afterSeq"); s != "" {
				n, err := strconv.ParseUint(s, 10, 64)
				if err != nil {
					writePoolError(w, http.StatusBadRequest, proto.RunnerPoolInvalid, "afterSeq must be a whole number.", ids(), 0)
					return
				}
				call.AfterSeq = n
			}
			forward(w, call, http.StatusOK)
		default:
			w.Header().Set("Allow", "GET, POST")
			writePoolError(w, http.StatusMethodNotAllowed, proto.RunnerPoolMethodNotAllowed, "The method is not one the relay answers for reservations; use GET or POST.", ids(), 0)
		}
	})
	for _, c := range []struct {
		verb, op string
		success  int
		withGen  bool
	}{
		{"start", proto.RunnerPoolStartOp, http.StatusAccepted, true},
		{"release", proto.RunnerPoolReleaseOp, http.StatusOK, false},
		{"retire", proto.RunnerPoolRetireOp, http.StatusAccepted, false},
	} {
		mux.HandleFunc("/v1/pool/reservations/{attemptId}/"+c.verb, func(w http.ResponseWriter, r *http.Request) {
			if !poolMethod(w, r, http.MethodPost, ids) || !noQuery(w, r, ids) {
				return
			}
			call := proto.RunnerPoolCall{Op: c.op, AttemptID: r.PathValue("attemptId")}
			if c.withGen {
				var body struct {
					PoolID     string `json:"poolId"`
					Generation uint64 `json:"generation"`
				}
				if !decodePoolBody(w, r, &body, ids) {
					return
				}
				call.PoolID, call.Generation = body.PoolID, body.Generation
			} else {
				var body struct {
					PoolID string `json:"poolId"`
				}
				if !decodePoolBody(w, r, &body, ids) {
					return
				}
				call.PoolID = body.PoolID
			}
			forward(w, call, c.success)
		})
	}
}

// poolMethod answers 405 unless r's method is method.
func poolMethod(w http.ResponseWriter, r *http.Request, method string, ids func() string) bool {
	if r.Method == method {
		return true
	}
	w.Header().Set("Allow", method)
	writePoolError(w, http.StatusMethodNotAllowed, proto.RunnerPoolMethodNotAllowed, "The method is not one the relay answers on this path; use "+method+".", ids(), 0)
	return false
}

// noQuery answers 400 for a request that carries a query string.
func noQuery(w http.ResponseWriter, r *http.Request, ids func() string) bool {
	if r.URL.RawQuery == "" {
		return true
	}
	writePoolError(w, http.StatusBadRequest, proto.RunnerPoolInvalid, "This path takes no query string.", ids(), 0)
	return false
}

// decodePoolBody decodes r's body into out strictly: one JSON object of
// out's fields and nothing after it. An appId, or any other field out does
// not define, is refused.
func decodePoolBody(w http.ResponseWriter, r *http.Request, out any, ids func() string) bool {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxPoolBodyBytes))
	var tooBig *http.MaxBytesError
	if errors.As(err, &tooBig) {
		writePoolError(w, http.StatusRequestEntityTooLarge, proto.RunnerPoolTooLarge, "The body is larger than 4 KiB.", ids(), 0)
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err == nil {
		err = dec.Decode(out)
	}
	if err == nil && dec.More() {
		err = errors.New("trailing data")
	}
	if err != nil {
		writePoolError(w, http.StatusBadRequest, proto.RunnerPoolInvalid,
			"The body is not a JSON object of this operation's fields alone; the app ID is never sent, the relay adds it.", ids(), 0)
		return false
	}
	return true
}

// answerPool writes the api's reply: success, for ok or accepted, with the
// reply as its body (Start's is its job ID and sequence number alone), and
// every other code as its error status.
func answerPool(w http.ResponseWriter, success int, rep proto.RunnerPoolReply) {
	if rep.Code == proto.RunnerPoolOK || rep.Code == proto.RunnerPoolAccepted {
		if rep.JobID != "" {
			writeJSON(w, success, poolStartBody{JobID: rep.JobID, Seq: rep.Seq})
			return
		}
		writeJSON(w, success, rep)
		return
	}
	var gen uint64
	if rep.Code == proto.RunnerPoolStaleGeneration {
		gen = rep.CurrentGeneration
	}
	writePoolError(w, poolStatusFor(rep.Code), rep.Code, rep.Message, rep.CorrelationID, gen)
}

// poolStatusFor maps a pool reply's code to its HTTP status. A code this
// agent does not know is the api failing, never the coordinator's fault.
func poolStatusFor(code string) int {
	switch code {
	case proto.RunnerPoolInvalid, proto.RunnerPoolUnsupportedVersion:
		return http.StatusBadRequest
	case proto.RunnerPoolForbidden, proto.RunnerPoolOtherScope:
		return http.StatusForbidden
	case proto.RunnerPoolUnbound, proto.RunnerPoolNotFound:
		return http.StatusNotFound
	case proto.RunnerPoolStaleGrantCode, proto.RunnerPoolPaused, proto.RunnerPoolStaleGeneration, proto.RunnerPoolAtLimit,
		proto.RunnerPoolNoEligibleNode, proto.RunnerPoolStarting, proto.RunnerPoolConflict:
		return http.StatusConflict
	case proto.RunnerPoolUnsupported:
		return http.StatusNotImplemented
	case proto.RunnerPoolUnavailable:
		return http.StatusServiceUnavailable
	}
	return http.StatusBadGateway
}

func writePoolError(w http.ResponseWriter, status int, code, message, cid string, currentGeneration uint64) {
	writeJSON(w, status, poolErrorBody{Code: code, Message: message, CorrelationID: cid, CurrentGeneration: currentGeneration})
}
