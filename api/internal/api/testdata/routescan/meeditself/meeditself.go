// Package meeditself is a fixture for routes_scan_1285_test.go: a route that
// declares me.edit while its handler submits a self kind, which the me.edit
// exemption does not cover.
package meeditself

type rule struct{ ops []string }

func needs(name string) rule { return rule{ops: []string{name}} }

type server struct{}

func (s *server) submit(kind string) {}

func (s *server) handleRemove() { s.submit("accounts.remove_credential") }

func (s *server) handleName() { s.submit("accounts.set_display_name") }

func (s *server) routes() {
	gate := func(pattern string, r rule, h func()) {}
	gate("DELETE /api/fixture/me/credential", needs("me.edit"), s.handleRemove)
	gate("PATCH /api/fixture/me", needs("me.edit"), s.handleName)
}
