package pwpolicy

// Summary is the policy's rules as the Accounts page's SIGN-IN POLICY tab
// states them (geekdojo/geekdojo-brain#1021): read from the parsed policy,
// so the tab shows what Check enforces.
type Summary struct {
	// Min and Max are the length bounds in characters, 0 for none.
	Min int `json:"min"`
	Max int `json:"max"`
	// NotUsername and NotEmail refuse a password equal to either.
	NotUsername bool `json:"notUsername"`
	NotEmail    bool `json:"notEmail"`
	// DenyList refuses a password on the common-password list.
	DenyList bool `json:"denyList"`
}

// Summary returns the policy's rules.
func (c *Checker) Summary() Summary {
	return Summary{Min: c.min, Max: c.max, NotUsername: c.username, NotEmail: c.email, DenyList: c.listPath != ""}
}
