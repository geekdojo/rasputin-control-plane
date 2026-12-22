package radius

import (
	"errors"
	"fmt"
	"slices"
	"unicode/utf8"

	"github.com/geekdojo/rasputin-control-plane/api/internal/identity/pwpolicy"
	"github.com/geekdojo/rasputin-control-plane/secret"
)

// The network password's rules (geekdojo/geekdojo-brain#1044, Identity 9.3;
// radius.md C16): 15 to 64 characters and at most 122 bytes of UTF-8, the
// most network gear takes, and not on the shipped deny list.
const (
	minNetworkPasswordChars = 15
	maxNetworkPasswordChars = 64
	maxNetworkPasswordBytes = 122
)

// The sentences a person reads when a network password is refused
// (ERR-MESSAGE).
const (
	sentencePasswordShort = "A network password must be at least 15 characters."
	sentencePasswordLong  = "This network password is too long for network gear. Use at most 64 characters, or fewer if it has accented letters or symbols."
)

// DenyChecker is the shipped deny list (*pwpolicy.Checker, built from
// passwordBlacklist alone).
type DenyChecker interface {
	Check(pw secret.Value, username, email string) (pwpolicy.Refusal, error)
}

// ErrDenyListUnreadable is a deny list that could not be read: the check
// could not finish, so the password is refused (ERR-CLOSED).
var ErrDenyListUnreadable = errors.New("radius: the password deny list could not be read")

// CheckNetworkPassword returns the sentence of the first rule pw breaks:
// fewer than 15 characters, more than 64 characters or 122 bytes, or the
// deny list; "" when it breaks none. An unreadable deny list is an error
// wrapping ErrDenyListUnreadable. Characters are counted as code points.
func CheckNetworkPassword(pw secret.Value, deny DenyChecker) (string, error) {
	b := pw.Reveal()
	n := utf8.RuneCount(b)
	switch {
	case n < minNetworkPasswordChars:
		return sentencePasswordShort, nil
	case n > maxNetworkPasswordChars || len(b) > maxNetworkPasswordBytes:
		return sentencePasswordLong, nil
	}
	ref, err := deny.Check(pw, "", "")
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrDenyListUnreadable, err)
	}
	if ref.Refused() {
		return ref.Sentence, nil
	}
	return "", nil
}

// MayHoldPassword reports whether grants let a person hold a network
// password: a gear grant, or join while password Wi-Fi is on.
func MayHoldPassword(grants []Level, passwordWiFi bool) bool {
	return passwordGrantRefusal(grants, passwordWiFi) == ""
}

// MayIssueCertificate reports whether grants let a person be issued a
// device certificate: join, while RADIUS is enabled.
func MayIssueCertificate(grants []Level, enabled bool) bool {
	return certificateGrantRefusal(grants, enabled) == ""
}

// The grant refusals' sentences, each naming what is missing.
const (
	sentenceNoGrantForPassword = "You don't have a network grant, so you can't set a network password."
	sentencePasswordWiFiOff    = "Password Wi-Fi is turned off, so you need a gear grant to set a network password."
	sentenceNoJoin             = "You don't have the join grant, so you can't get a Wi-Fi certificate."
	sentenceRadiusOff          = "RADIUS isn't enabled, so a Wi-Fi certificate can't be issued."
)

// passwordGrantRefusal is the sentence refusing a network password to
// grants, or "".
func passwordGrantRefusal(grants []Level, passwordWiFi bool) string {
	gear := slices.Contains(grants, LevelGearRead) || slices.Contains(grants, LevelGearAdmin)
	join := slices.Contains(grants, LevelJoin)
	switch {
	case gear, join && passwordWiFi:
		return ""
	case join:
		return sentencePasswordWiFiOff
	}
	return sentenceNoGrantForPassword
}

// certificateGrantRefusal is the sentence refusing a device certificate to
// grants, or "".
func certificateGrantRefusal(grants []Level, enabled bool) string {
	switch {
	case !enabled:
		return sentenceRadiusOff
	case !slices.Contains(grants, LevelJoin):
		return sentenceNoJoin
	}
	return ""
}
