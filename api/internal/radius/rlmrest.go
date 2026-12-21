package radius

import (
	"encoding/json"
)

// The attribute lists an accept writes (radius.md §5.1). A gear or
// certificate accept writes the reply; an inner-tunnel accept writes the
// outer request's session-state, which the outer post-auth copies into the
// Access-Accept.
const (
	ListReply             = "reply"
	ListOuterSessionState = "outer.session-state"
)

// restValue is one attribute in rlm_rest's JSON answer. do_xlat is false,
// so FreeRADIUS never expands a value (FR-REST-XLAT): a Custom value of
// %{User-Password} arrives as those characters.
type restValue struct {
	Op     string `json:"op"`
	DoXlat bool   `json:"do_xlat"`
	IsJSON bool   `json:"is_json"`
	Value  any    `json:"value"`
}

// EncodeAnswer is an accept's rlm_rest JSON body: each attribute under
// "<list>:<name>", op ":=", never expanded. Two values of one attribute
// become one array. Any other decision has no body and encodes as nil.
func EncodeAnswer(d Decision) []byte {
	if d.Outcome != OutcomeAccept {
		return nil
	}
	values := map[string][]string{}
	var order []string
	for _, a := range d.Attrs {
		k := d.List + ":" + a.Name
		if _, seen := values[k]; !seen {
			order = append(order, k)
		}
		values[k] = append(values[k], a.Value)
	}
	body := make(map[string]restValue, len(order))
	for _, k := range order {
		var v any = values[k][0]
		if len(values[k]) > 1 {
			v = values[k]
		}
		body[k] = restValue{Op: ":=", Value: v}
	}
	b, err := json.Marshal(body)
	if err != nil {
		// Strings and string slices always marshal; a failure is a
		// programming error in this package.
		panic("radius: encode an answer: " + err.Error())
	}
	return b
}
