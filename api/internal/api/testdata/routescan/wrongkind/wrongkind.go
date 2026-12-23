// Package wrongkind is a fixture for routes_scan_1285_test.go: a route that
// declares node.reboot while its handler submits bmc.power.
package wrongkind

type rule struct{ ops []string }

func needs(name string) rule { return rule{ops: []string{name}} }

func job(kinds ...string) rule { return rule{ops: kinds} }

type server struct{}

func (s *server) submit(kind string) {}

func (s *server) handlePower() { s.submit(powerKind) }

func (s *server) handleReboot() { s.handlePower() }

func (s *server) handleOK() { s.submit("node.reboot") }

const powerKind = "bmc.power"

func (s *server) routes() {
	gate := func(pattern string, r rule, h func()) {}
	gate("POST /api/fixture/reboot", needs("node.reboot"), s.handleReboot)
	gate("POST /api/fixture/ok", job("node.reboot"), s.handleOK)
}
