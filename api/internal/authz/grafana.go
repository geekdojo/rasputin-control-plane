package authz

// grafanaViewer is Grafana's read-only organisation role, exactly as
// Grafana's auth proxy reads it from the role header. Grafana drops a value
// it does not recognise without an error, so the spelling is pinned by test.
const grafanaViewer = "Viewer"

// opObsRead is obs.read, the operation that opens the Grafana dashboards.
const opObsRead Operation = 14

// GrafanaOrgRole is the Grafana organisation role a principal holding s
// reaches the dashboards with (geekdojo/geekdojo-brain#1003;
// capabilities.md row A17): Grafana's Viewer exactly when s holds obs.read.
// The dashboards are read-only for everyone, and nobody is a Grafana editor,
// administrator or server administrator. It returns false when s lacks
// obs.read, and the caller refuses the request.
func GrafanaOrgRole(s Set) (string, bool) {
	if !s.HasOp(opObsRead) {
		return "", false
	}
	return grafanaViewer, true
}
