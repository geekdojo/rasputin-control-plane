package api

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/geekdojo/rasputin-control-plane/api/internal/apps"
	"github.com/geekdojo/rasputin-control-plane/api/internal/catalog"
	"github.com/geekdojo/rasputin-control-plane/proto"
	"github.com/oklog/ulid/v2"
)

// effectiveTiles is the catalog in effect: the most recent verified fetch, or
// the embedded floor if no fetch has ever succeeded (ADR-0006 Decision 6).
//
// Never a union of the two. A merge would make "which tile is live" depend on
// two sources with no obvious precedence, which is the two-sources-of-truth
// failure this project has already been bitten by twice.
func (s *Server) effectiveTiles() []catalog.Tile {
	if s.catalogStore == nil {
		return s.catalog.All()
	}
	b := s.catalogStore.Current()
	out := make([]catalog.Tile, 0, len(b.Tiles))
	for _, bt := range b.Tiles {
		t := bt.Tile
		t.ComposeYAML = bt.Compose
		out = append(out, t)
	}
	return out
}

// effectiveTile is one tile from the catalog in effect. The lookup lives on
// the store so this handler and the backup fan-out cannot resolve a tile id
// two different ways.
func (s *Server) effectiveTile(id string) (catalog.Tile, bool) {
	t, _, ok := s.effectiveTileVersioned(id)
	return t, ok
}

// effectiveTileVersioned is effectiveTile plus the version of the catalog that
// supplied the tile, read together (#409). 0 for the embedded catalog when no
// store is wired, which is also what "not recorded" means on an app row.
func (s *Server) effectiveTileVersioned(id string) (catalog.Tile, int, bool) {
	if s.catalogStore == nil {
		t, ok := s.catalog.Get(id)
		return t, 0, ok
	}
	return s.catalogStore.GetVersioned(id)
}

// GET /api/catalog — list every curated tile in display order.
func (s *Server) handleListCatalog(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.effectiveTiles())
}

// GET /api/catalog/{id} — one tile, including its compose YAML so advanced
// users can preview exactly what they're installing. The list view omits the
// compose (it's `json:"-"` on the Tile) to stay lean; the detail view adds it
// back explicitly.
func (s *Server) handleGetCatalogTile(w http.ResponseWriter, r *http.Request) {
	t, ok := s.effectiveTile(r.PathValue("id"))
	if !ok {
		writeError(w, http.StatusNotFound, "catalog tile not found")
		return
	}
	writeJSON(w, http.StatusOK, struct {
		catalog.Tile
		ComposeYAML string `json:"composeYaml"`
	}{Tile: t, ComposeYAML: t.ComposeYAML})
}

// POST /api/catalog/{id}/install — create an app instance from a tile.
// Body: { "targetNode": "node-dev", "name": "jellyfin" (optional) }
//
// Install only declares the app (seeding compose + published port from the
// tile); it does NOT deploy — the caller POSTs /api/apps/{id}/deploy after,
// same as a hand-authored app. Keeps the create/deploy split consistent.
func (s *Server) handleInstallCatalogTile(w http.ResponseWriter, r *http.Request) {
	tile, catalogVersion, ok := s.effectiveTileVersioned(r.PathValue("id"))
	if !ok {
		writeError(w, http.StatusNotFound, "catalog tile not found")
		return
	}
	if !tile.Available() {
		writeError(w, http.StatusConflict, "this app is a preview and isn't available to install yet")
		return
	}

	var req struct {
		TargetNode string `json:"targetNode"`
		Name       string `json:"name"`
		// ExposeLAN opts the app into LAN reachability (ADR-0004 §9). Absent →
		// false (tailnet-only). The tile's ExposureDefault is a UI hint for
		// pre-filling this; the stored default stays tailnet-only unless the
		// operator explicitly opts in.
		ExposeLAN bool `json:"exposeLan"`
		// AcknowledgeNoBackup is §4.4's install-time acknowledgement (#299):
		// the operator has read that this tile's critical data will not be
		// backed up until a target is claimed, and installs anyway. Required
		// only when the tile declares a `critical` volume AND backups are
		// unconfigured; ignored otherwise. Absent in that case → 409.
		AcknowledgeNoBackup bool `json:"acknowledgeNoBackup"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	req.TargetNode = strings.TrimSpace(req.TargetNode)
	req.Name = strings.TrimSpace(req.Name)
	if req.TargetNode == "" {
		writeError(w, http.StatusBadRequest, "targetNode is required")
		return
	}
	// Default the instance name to the tile id (already a DNS-safe label).
	// Normalize operator input the same way handleCreateApp does — the name
	// becomes a DNS label + TLS SAN (ADR-0004 §4/§5).
	name := normalizeAppName(req.Name)
	if name == "" {
		name = tile.ID
	}
	if !validAppName(name) {
		writeError(w, http.StatusBadRequest, appNameRuleMsg)
		return
	}
	if proto.IsReservedLabel(name) {
		s.writeAppNameReserved(w, r, name)
		return
	}

	// Validate the target node exists and can run apps.
	node, err := s.inv.Get(r.Context(), req.TargetNode)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if node == nil {
		writeError(w, http.StatusBadRequest, "target node not registered")
		return
	}
	if !proto.AcceptsApps(node.Role) {
		writeError(w, http.StatusBadRequest, appTargetRoleMsg)
		return
	}
	if tile.RunnerPool != nil && !s.allowCoordinator(w, r, req.TargetNode) {
		return
	}
	// Arch gate: block only on a clear mismatch. An unreported arch ("") is
	// allowed through — we don't fail on missing inventory data.
	if tile.Arch != "both" && node.Architecture != "" && node.Architecture != tile.Arch {
		writeError(w, http.StatusBadRequest,
			"this app requires a "+tile.Arch+" node; the selected node is "+node.Architecture)
		return
	}

	if existing, _ := s.apps.GetByName(r.Context(), name); existing != nil {
		writeError(w, http.StatusConflict, "an app with that name already exists")
		return
	}

	now := time.Now().UTC()
	// §4.4's install-time gate (#299), last: every cheaper refusal above has
	// had its turn, so an operator ticking the acknowledgement is not then
	// told the node was wrong. See apps_install_gate.go.
	backupAck, refusal, err := s.noBackupGate(r.Context(), tile, req.AcknowledgeNoBackup, now)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if refusal != "" {
		writeError(w, http.StatusConflict, refusal)
		return
	}
	app := &apps.App{
		ID:            ulid.Make().String(),
		Name:          name,
		ComposeYAML:   tile.ComposeYAML,
		TargetNode:    req.TargetNode,
		PublishedPort: tile.WebPort(),
		WebTLS:        tile.WebPortTLS(),
		SourceTile:    tile.ID,
		// The tile's budget is COPIED, not looked up at deploy time: a catalog
		// update can change the tile under a running install, and the budget a
		// deploy is judged against should be the one the owner installed.
		DeployBudgetSeconds: tile.DeployBudgetSeconds,
		// Which catalog the compose came from, so a later upgrade check can
		// tell a newer tile from a catalog that went backwards (#409).
		ComposeCatalogVersion: catalogVersion,
		// The tier the tile declares, so the first upgrade can tell whether it
		// raises it (dec 12, #522). Recorded, not consented: install asks the
		// server for nothing (Bryce, 2026-09-12).
		PrivilegeTier: tile.DeclaredPrivilege().EffectiveTier(),
		// The secrets only the owner can supply (#780), copied for the same
		// reason as the budget. The deploy gate reads them from this row; a
		// name missing here would be derived as the owner's key.
		OperatorSecrets: tile.OperatorSecrets,
		// The sign-in block (#1026), copied for the same reason: the deploy
		// reads it from this row to decide whether the app gets its platform
		// values, and the tile can change under a running install.
		SSO:        tile.SSO,
		ExposeLAN:  req.ExposeLAN,
		LastStatus: proto.AppStatusStopped,
		CreatedAt:  now,
		UpdatedAt:  now,
		BackupAck:  backupAck,
	}
	if err := s.apps.Create(r.Context(), app); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, app)
}

// The coordinator install's refusals (geekdojo/geekdojo-brain#1233).
const (
	codeCoordinatorOnBMCHost = "coordinator_on_bmc_host"
	codeBMCHostUnread        = "bmc_host_unread"
	msgCoordinatorBMCUnread  = "The app was not installed, because the cluster's BMC host setting could not be read. Try again; the api log names the cause."
)

// allowCoordinator reports whether a runner pool's coordinator may be
// installed on node, answering the request when it may not: 409 with the
// runner-pool holds' CoordinatorRefusal sentence on the BMC host (WARN), 500
// when the BMC host setting could not be read, never taken as "no BMC host"
// (ERROR). The rule and its one reader of the BMC host are the holds'
// (ARCH-BL), so unwired holds refuse: the install cannot be checked. Install
// is the only route that places a coordinator: no route moves an app to
// another node.
func (s *Server) allowCoordinator(w http.ResponseWriter, r *http.Request, node string) bool {
	if s.nodeClaims == nil {
		s.writeCodedFailure(w, r, http.StatusInternalServerError, codeBMCHostUnread, msgCoordinatorBMCUnread,
			slog.String("node_id", node), slog.String("err", "the runner-pool holds are not wired"))
		return false
	}
	reason, err := s.nodeClaims.CoordinatorRefusal(r.Context(), node)
	if err != nil {
		s.writeCodedFailure(w, r, http.StatusInternalServerError, codeBMCHostUnread, msgCoordinatorBMCUnread,
			slog.String("node_id", node), slog.String("err", err.Error()))
		return false
	}
	if reason != "" {
		s.writeCodedError(w, r, http.StatusConflict, codeCoordinatorOnBMCHost, reason, slog.String("node_id", node))
		return false
	}
	return true
}
