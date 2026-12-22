package api

import (
	"errors"
	"log/slog"
	"net/http"
)

// radiusRoutes registers the RADIUS bridge's three routes on mux. The node
// listener serves them with its other routes (obsIngestRoutes), and
// RadiusBridgeHandler serves them alone.
func (s *Server) radiusRoutes(mux *routeMux) {
	mux.HandleFunc(radiusPasswordPattern, s.handleRadiusPassword)
	mux.HandleFunc(radiusCertificatePattern, s.handleRadiusCertificate)
	mux.HandleFunc(radiusAccountingPattern, s.handleRadiusAccounting)
}

// NewRadiusBridgeServer returns a Server that holds only what the RADIUS
// bridge's routes read: the decider, the logger and the correlation ids.
// It is the seam the identitytest RADIUS rig builds the real bridge with
// (geekdojo/geekdojo-brain#1043), so the rendered FreeRADIUS server can ask
// the production handlers without the api's other twenty collaborators. It
// serves RadiusBridgeHandler only; the composition root builds the api with
// NewServer and never calls this. Each collaborator is required.
func NewRadiusBridgeServer(bridge RadiusBridge, logger *slog.Logger, newCorrelationID func() string) (*Server, error) {
	switch {
	case bridge == nil:
		return nil, errors.New("api: NewRadiusBridgeServer: a RADIUS bridge is required")
	case logger == nil:
		return nil, errors.New("api: NewRadiusBridgeServer: a logger is required")
	case newCorrelationID == nil:
		return nil, errors.New("api: NewRadiusBridgeServer: a correlation id generator is required")
	}
	return &Server{radius: bridge, log: logger, newCorrelationID: newCorrelationID}, nil
}

// RadiusBridgeHandler serves the RADIUS bridge's routes and nothing else,
// through the same handlers and node admission as the node listener, behind
// the security headers. Install the admission gate on its listener with
// WireObsIngest first; without it every request is refused (fail closed).
func (s *Server) RadiusBridgeHandler() http.Handler {
	mux := newRouteMux()
	s.radiusRoutes(mux)
	return securityHeaders(mux)
}
