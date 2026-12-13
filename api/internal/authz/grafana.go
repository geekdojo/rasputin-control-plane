package authz

// grafanaViewer is Grafana's read-only organisation role, exactly as
// Grafana's auth proxy reads it from the role header. Grafana drops a value
// it does not recognise without an error, so the spelling is pinned by test.
const grafanaViewer = "Viewer"

// GrafanaOrgRole is the Grafana organisation role a principal holding roles
// reaches the dashboards with (geekdojo/geekdojo-brain#1003;
// identity-authz.md §3.2, app-sso.md §12). Every console role maps to
// Grafana's Viewer: the dashboards are read-only for everyone, and nobody is
// a Grafana editor, administrator or server administrator. It returns false
// when roles names no console role (an exact, case-sensitive match, as
// TopRole reads them), and the caller refuses the request.
func GrafanaOrgRole(roles []string) (string, bool) {
	if _, ok := TopRole(roles); !ok {
		return "", false
	}
	return grafanaViewer, true
}
