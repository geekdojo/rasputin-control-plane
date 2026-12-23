package apps

const schema = `
CREATE TABLE IF NOT EXISTS apps (
    id              TEXT PRIMARY KEY,         -- ULID
    name            TEXT NOT NULL UNIQUE,
    compose_yaml    TEXT NOT NULL,
    target_node     TEXT NOT NULL,            -- node id; resolved against inventory
    published_port  INTEGER NOT NULL DEFAULT 0, -- primary host port for the reverse proxy (0 = none)
    source_tile     TEXT NOT NULL DEFAULT '',  -- catalog tile id this app was installed from ('' = custom compose)
    deploy_budget_s INTEGER NOT NULL DEFAULT 0, -- per-app deploy budget in seconds from the tile (0 = default)
    expose_lan      INTEGER NOT NULL DEFAULT 0, -- LAN exposure opt-in (0 = tailnet-only default); ADR-0004 §9
    web_tls         INTEGER NOT NULL DEFAULT 0, -- the app serves HTTPS on published_port, so dial the upstream over TLS (#387)
    last_status     TEXT NOT NULL DEFAULT 'stopped',
    last_detail     TEXT NOT NULL DEFAULT '',
    last_deployed   INTEGER,
    last_stopped    INTEGER,
    last_status_at  INTEGER,
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL,
    backup_ack_at   INTEGER,                  -- §4.4 install-time no-backup acknowledgement (#299); NULL = none was needed
    backup_ack_by   TEXT NOT NULL DEFAULT '', -- the acknowledging user's name (never a token)
    compose_sha256  TEXT NOT NULL DEFAULT '',  -- hex sha256 of compose_yaml: what is installed, compared against the tile (#409)
    compose_catalog_version INTEGER NOT NULL DEFAULT 0, -- catalog version compose_yaml came from (0 = unknown or custom)
    previous_compose_yaml   TEXT NOT NULL DEFAULT '',  -- the compose the last compose change replaced ('' = never changed)
    previous_compose_catalog_version INTEGER NOT NULL DEFAULT 0, -- compose_catalog_version as it was beside previous_compose_yaml (#411)
    previous_published_port INTEGER NOT NULL DEFAULT 0, -- published_port as it was beside previous_compose_yaml
    previous_web_tls        INTEGER NOT NULL DEFAULT 0, -- web_tls as it was beside previous_compose_yaml
    previous_deploy_budget_s INTEGER NOT NULL DEFAULT 0, -- deploy_budget_s as it was beside previous_compose_yaml
    privilege_tier          TEXT NOT NULL DEFAULT '',  -- the installed compose's tile tier ('' = custom, or not recorded) (#522)
    previous_privilege_tier TEXT NOT NULL DEFAULT '',  -- privilege_tier as it was beside previous_compose_yaml
    privilege_ack_at        INTEGER,                   -- consent to a tier-raising upgrade (dec 12); NULL = none needed yet
    privilege_ack_by        TEXT NOT NULL DEFAULT '',  -- the consenting user's name (never a token)
    privilege_ack_what      TEXT NOT NULL DEFAULT '',  -- JSON PrivilegeConsent: what was accepted
    operator_secrets        TEXT NOT NULL DEFAULT '',  -- JSON []tileschema.OperatorSecret the compose's tile declares ('' = none) (#780)
    previous_operator_secrets TEXT NOT NULL DEFAULT '', -- operator_secrets as it was beside previous_compose_yaml
    sso                     TEXT NOT NULL DEFAULT '',  -- JSON tileschema.SSO the compose's tile declares ('' = none) (#1026)
    previous_sso            TEXT NOT NULL DEFAULT '',  -- sso as it was beside previous_compose_yaml
    platform_ca_sha256      TEXT NOT NULL DEFAULT '',  -- fingerprint of the cluster CA the last successful deploy carried ('' = none)
    sso_off                 INTEGER NOT NULL DEFAULT 0, -- 1 = the app keeps its own login though its tile signs in (#1027)
    sso_client_hash         TEXT NOT NULL DEFAULT '',  -- the sign-in client record: '', pending, removing, or the client's hash (#1027)
    sso_first_exchange      INTEGER NOT NULL DEFAULT 0 -- 1 = the app door saw this client's first successful code exchange (#1028)
);
CREATE INDEX IF NOT EXISTS idx_apps_target_node ON apps(target_node);
CREATE INDEX IF NOT EXISTS idx_apps_status      ON apps(last_status);
-- app_secret_refs: every secret store entry the cluster has created or read
-- for an app's ${secret:} token, recorded once the entry was confirmed
-- (geekdojo/geekdojo-brain#800). The store reference check reads it to tell
-- an entry created and then lost from one never created. Deleting the app
-- removes its rows.
CREATE TABLE IF NOT EXISTS app_secret_refs (
    app_id TEXT NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    name   TEXT NOT NULL,
    PRIMARY KEY (app_id, name)
);

-- app_runtime_secrets: the name of every entry an app has written itself at
-- runtime through its relay socket, apps/<id>/_runtime/<name>
-- (geekdojo/geekdojo-brain#1081). A deletion index and nothing else: the
-- store's policy grants no list, so this is how delete and node removal find
-- the entries to destroy. A row is recorded before its entry is created and
-- forgotten after its entry is deleted, so no entry exists that no row names.
-- Deleting the app removes its rows.
CREATE TABLE IF NOT EXISTS app_runtime_secrets (
    app_id TEXT NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    name   TEXT NOT NULL,
    PRIMARY KEY (app_id, name)
);

-- app_transit_keys: the name of every Transit key an app has created through
-- its relay socket, app-<id>-<name> in the store (geekdojo/geekdojo-brain#1084).
-- The deletion index of the keys, as app_runtime_secrets is of the entries,
-- and the fact an encrypt or decrypt checks before it calls the store. A row
-- is recorded before its key is created and forgotten after its key is
-- destroyed, or when the store refuses the create that added it. Deleting the
-- app removes its rows.
CREATE TABLE IF NOT EXISTS app_transit_keys (
    app_id TEXT NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    name   TEXT NOT NULL,
    PRIMARY KEY (app_id, name)
);
`

// migrations are forward-only DDL applied after schema on every open. They must
// tolerate re-runs — applyMigrations swallows "duplicate column" errors, which
// is the expected outcome on a DB that already has the column (and on a fresh
// DB where schema above already created it).
//
// published_port: Guard #1 from app-access.md — the reverse proxy needs the
// app's primary host port as structured data, not buried in compose_yaml text.
// Seeded from the catalog tile at install; 0 for hand-authored compose apps
// until we extract it (or the user sets it).
var migrations = []string{
	`ALTER TABLE apps ADD COLUMN published_port INTEGER NOT NULL DEFAULT 0`,
	// source_tile: the catalog tile an app was installed from (AP-9). Lets the
	// UI show the tile's docs / description / first-run note for a running app.
	// '' for hand-authored (custom compose) apps.
	`ALTER TABLE apps ADD COLUMN source_tile TEXT NOT NULL DEFAULT ''`,
	// expose_lan: LAN exposure is an explicit per-app opt-in (ADR-0004 §9).
	// Default 0 = tailnet-only: the app gets only the bare (tailnet) FQDN and
	// its node-local proxy binds the tailnet interface only. 1 adds the .lan
	// FQDN + the LAN-interface bind.
	`ALTER TABLE apps ADD COLUMN expose_lan INTEGER NOT NULL DEFAULT 0`,
	// deploy_budget_s: how long the agent may spend bringing THIS app up, from
	// its catalog tile. 0 means the tile declared nothing, which is every app
	// installed before this column existed — and 0 maps to the default, not to
	// zero patience. See proto.AppDeployWorkFor.
	`ALTER TABLE apps ADD COLUMN deploy_budget_s INTEGER NOT NULL DEFAULT 0`,
	// web_tls: the app speaks HTTPS on published_port, so the node-local proxy
	// must dial its upstream over TLS (#387). 0 — plain HTTP — is right for
	// every app installed before this column existed and for nearly every app
	// since; a tile has to declare it, because the port number does not imply
	// it. Only the Caddy→container leg is affected.
	`ALTER TABLE apps ADD COLUMN web_tls INTEGER NOT NULL DEFAULT 0`,
	// backup_ack_at / backup_ack_by: the §4.4 install-time acknowledgement
	// (#299) — a tile with a `critical` volume installed while no backup target
	// was claimed. NULL for every app installed before this column existed and
	// for every install that needed no acknowledgement; the two are the same
	// answer ("nobody was asked"), and the nag does not read this column, so
	// an old install with no target is nagged exactly like a new one.
	`ALTER TABLE apps ADD COLUMN backup_ack_at INTEGER`,
	`ALTER TABLE apps ADD COLUMN backup_ack_by TEXT NOT NULL DEFAULT ''`,
	// compose_sha256 / compose_catalog_version / previous_compose_yaml: the
	// in-place upgrade's record (geekdojo/geekdojo-brain#409). The hash is
	// what "is an upgrade available?" compares against the current tile, so
	// it is backfilled from compose_yaml straight after these run (see
	// backfillComposeHash) — the installed compose is by definition what is
	// installed, so every existing app starts in a known state rather than
	// reading as upgradable because its hash is blank. The catalog version is
	// NOT backfilled: nothing recorded which catalog an existing install came
	// from, and 0 says "unknown" instead of inventing one.
	`ALTER TABLE apps ADD COLUMN compose_sha256 TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE apps ADD COLUMN compose_catalog_version INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE apps ADD COLUMN previous_compose_yaml TEXT NOT NULL DEFAULT ''`,
	// previous_compose_catalog_version / previous_published_port /
	// previous_web_tls / previous_deploy_budget_s: the rest of the record that
	// went with previous_compose_yaml (geekdojo/geekdojo-brain#411), so
	// re-applying the previous compose restores the route, the budget and the
	// catalog version it ran with, not just its text. The route is built from
	// the row, so a previous compose re-applied under the current port would
	// run on one port and be proxied to another.
	//
	// Not backfilled, and nothing to backfill from: the only rows with a
	// previous compose are ones the #409 build upgraded, and no published
	// control-plane release contains that build (the newest release when this
	// was written, v2026.08.5-dev.149 / v2026.08.5, predates its merge). A row
	// upgraded by an unreleased build between the two would re-apply its
	// previous compose with port 0, no TLS, the default budget and an unknown
	// catalog version.
	`ALTER TABLE apps ADD COLUMN previous_compose_catalog_version INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE apps ADD COLUMN previous_published_port INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE apps ADD COLUMN previous_web_tls INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE apps ADD COLUMN previous_deploy_budget_s INTEGER NOT NULL DEFAULT 0`,
	// privilege_tier / previous_privilege_tier / privilege_ack_*: server-
	// enforced consent on a catalog upgrade that raises the app's tier
	// (auth-methodology §9 dec 12, geekdojo/geekdojo-brain#522).
	//
	// privilege_tier is NOT backfilled, and '' is the honest answer: nothing
	// recorded which tier an existing install's tile declared, and the catalog
	// in effect may no longer carry that compose. An upgrade reads '' as
	// routine, so an existing elevated or host-trusting install asks for
	// consent once, on its next tier-carrying upgrade — the direction that
	// asks rather than the one that assumes.
	`ALTER TABLE apps ADD COLUMN privilege_tier TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE apps ADD COLUMN previous_privilege_tier TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE apps ADD COLUMN privilege_ack_at INTEGER`,
	`ALTER TABLE apps ADD COLUMN privilege_ack_by TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE apps ADD COLUMN privilege_ack_what TEXT NOT NULL DEFAULT ''`,
	// operator_secrets / previous_operator_secrets: the operator-supplied
	// secrets the installed compose's tile declares, as JSON names and labels
	// (geekdojo/geekdojo-brain#780). '' reads as none, which is true of every
	// existing row: no tile declared any before this column existed. The
	// previous twin is swapped on a re-apply like previous_privilege_tier, so
	// a reverted compose is gated by the declarations that went with it.
	`ALTER TABLE apps ADD COLUMN operator_secrets TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE apps ADD COLUMN previous_operator_secrets TEXT NOT NULL DEFAULT ''`,
	// sso / previous_sso / platform_ca_sha256: the tile's app sign-in block
	// and the CA fingerprint its last deploy carried
	// (geekdojo/geekdojo-brain#1026). '' reads as no block and no CA, which is
	// true of every existing row: every build before this one refused a tile
	// with an sso block. previous_sso is swapped on a re-apply like
	// previous_operator_secrets.
	`ALTER TABLE apps ADD COLUMN sso TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE apps ADD COLUMN previous_sso TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE apps ADD COLUMN platform_ca_sha256 TEXT NOT NULL DEFAULT ''`,
	// sso_off / sso_client_hash: app sign-in's switch and the record of its
	// client in the identity service (geekdojo/geekdojo-brain#1027). 0 and ''
	// are true of every existing row: no build before this one wrote a
	// client, and no row could carry an sso block (tile.sso was not known
	// until contract 1.9, geekdojo/geekdojo-brain#1029).
	// An upgrade that adds sso to a row without it sets sso_off, so an
	// older install keeps its own login (UpgradeCompose).
	`ALTER TABLE apps ADD COLUMN sso_off INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE apps ADD COLUMN sso_client_hash TEXT NOT NULL DEFAULT ''`,
	// sso_first_exchange: the app door saw the app's client's first
	// successful code exchange, which closes an administrators-first app's
	// window (geekdojo/geekdojo-brain#1028). 0 is true of every existing
	// row's window being open; no build before this one could switch a
	// sign-in tile on, so no existing row holds a client anyone signed in to.
	`ALTER TABLE apps ADD COLUMN sso_first_exchange INTEGER NOT NULL DEFAULT 0`,
}
