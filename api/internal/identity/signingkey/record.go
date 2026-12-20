package signingkey

import (
	"encoding/json"
	"strings"
)

// RecordKey is the setting in rasputin.db holding the realm's expected
// signing key: what the Check compares the realm with. It lives beside the
// identity database's own backup, not in the realm, so it never travels with
// the key it describes.
const RecordKey = "identity.signing_key"

// record is RecordKey's value. Reimport is the SAML clients, by client id,
// that must import the certificate again after a rotation; the alert holds
// while it is not empty.
type record struct {
	Kid        string   `json:"kid"`
	CertSHA256 string   `json:"certSha256"`
	Reimport   []string `json:"reimport"`
}

// recordState is how a stored record reads.
type recordState int

const (
	recordAbsent recordState = iota
	recordOK
	recordMalformed
)

func (s recordState) String() string {
	switch s {
	case recordOK:
		return "ok"
	case recordMalformed:
		return "malformed"
	}
	return "absent"
}

// parseRecord reads a stored value: "" (Get's answer for a key not set) is
// absent; anything that is not a record with a kid and a hash is malformed.
func parseRecord(v string) (record, recordState) {
	if strings.TrimSpace(v) == "" {
		return record{}, recordAbsent
	}
	var r record
	dec := json.NewDecoder(strings.NewReader(v))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil || r.Kid == "" || r.CertSHA256 == "" {
		return record{}, recordMalformed
	}
	return r, recordOK
}

func (r record) encode() string {
	if r.Reimport == nil {
		r.Reimport = []string{}
	}
	b, _ := json.Marshal(r)
	return string(b)
}
