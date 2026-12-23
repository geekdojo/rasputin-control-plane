package identitytest

import (
	"encoding/json"
	"slices"

	"github.com/geekdojo/rasputin-control-plane/api/internal/authz"
)

// opsOf is a decoded me body's operations as {no, name} entries, or nil
// when v is not an array of them (geekdojo/geekdojo-brain#1285).
func opsOf(v any) []authz.OperationRef {
	if _, ok := v.([]any); !ok {
		return nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	var out []authz.OperationRef
	if json.Unmarshal(b, &out) != nil {
		return nil
	}
	return out
}

// roleOps is For's operations for roles: what me lists for a console
// session holding them, and with none, the self task's alone.
func roleOps(roles ...string) []authz.OperationRef {
	return authz.For(authz.Subject{Sub: "fixture", Roles: roles}).Operations()
}

// holdsAll reports whether got lists every operation in want.
func holdsAll(got, want []authz.OperationRef) bool {
	for _, o := range want {
		if !slices.Contains(got, o) {
			return false
		}
	}
	return true
}

// refusedWith reports whether b is a coded refusal with code and, when
// sentence is not empty, that error sentence.
func refusedWith(b []byte, code, sentence string) bool {
	var e struct {
		Code  string `json:"code"`
		Error string `json:"error"`
	}
	return json.Unmarshal(b, &e) == nil && e.Code == code && (sentence == "" || e.Error == sentence)
}
