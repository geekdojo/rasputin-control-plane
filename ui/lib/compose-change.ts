// Changing an installed app's compose from the Apps page —
// geekdojo/geekdojo-brain#414, driving PUT /api/apps/{id}/compose (#409–#412).
//
// One route carries every change, and the body names the compose the app
// should run in exactly one of three ways:
//
//   {"source":"catalog"}   upgrade a catalog app to its tile's compose
//   {"composeYaml":"…"}    replace a custom app's compose
//   {"sha256":"…"}         re-apply the previous compose (revert)
//
// optionally beside `deleteVolumes`, the named volumes the owner agrees to
// delete because the change no longer declares them (#412).
//
// The answers the UI tells apart:
//
//   202  a job started
//   200  nothing to change — the body names what is already installed
//   409  refused; either a plain {error}, or the dropped-volume shape
//        {error, droppedVolumes:[…], notDropped:[…]}
//   400  malformed body
//   413  body over 1 MiB
//
// Every decision below is a pure function, so `npm test` executes it (see
// tsconfig.test.json for why this frontend's tests look like this).
//
// A custom compose can inline secrets. Nothing here logs one, stores one, or
// puts one anywhere but the body of the request in flight.

import { TIER_COPY, type PrivilegeTier } from './privilege';
import type { App, DroppedVolume, Job } from './types';

/**
 * The only warning the upgrade confirm carries, verbatim (Bryce, 2026-09-12).
 * No image diff and no database warning. The one addition since is dec 12
 * (Bryce, 2026-09-26; #522): an upgrade that RAISES the app's privilege tier
 * shows what is being escalated and needs the owner's explicit consent, which
 * the server enforces. An upgrade that keeps or lowers the tier shows nothing
 * new.
 */
export const UPGRADE_WARNING = 'Be sure you have reviewed changes on GitHub before upgrading!';

/**
 * UPGRADE_WARNING split around the word that links to the catalog changes.
 * `before + link + after` is the warning, verbatim.
 */
export const UPGRADE_WARNING_PARTS = (() => {
  const link = 'GitHub';
  const at = UPGRADE_WARNING.indexOf(link);
  return { before: UPGRADE_WARNING.slice(0, at), link, after: UPGRADE_WARNING.slice(at + link.length) };
})();

// A github.com owner or repository name. The repo comes from the API, and a
// URL is built from it, so anything else is not linked.
const REPO_SEGMENT = /^(?!\.{1,2}$)[A-Za-z0-9._-]+$/;

function catalogVersion(v: number | undefined): number {
  return typeof v === 'number' && Number.isSafeInteger(v) && v > 0 ? v : 0;
}

/**
 * Where "GitHub" in the upgrade warning points: the catalog changes the owner
 * should review before upgrading.
 *
 *   - installed and target both known, target newer: the compare view between
 *     the two catalog releases, which is exactly what changed;
 *   - installed unknown (0 or absent): the target catalog release;
 *   - no github.com source repo, or no target version: null, and "GitHub"
 *     stays plain text rather than a guessed link.
 */
export function upgradeReviewUrl(
  sourceRepo: string | undefined,
  app: Pick<App, 'composeCatalogVersion' | 'upgradeCatalogVersion'>,
): string | null {
  const [owner, name, ...rest] = (sourceRepo ?? '').split('/');
  if (rest.length > 0 || !REPO_SEGMENT.test(owner ?? '') || !REPO_SEGMENT.test(name ?? '')) return null;
  const target = catalogVersion(app.upgradeCatalogVersion);
  if (!target) return null;
  const base = `https://github.com/${owner}/${name}`;
  const installed = catalogVersion(app.composeCatalogVersion);
  if (installed && installed < target) return `${base}/compare/catalog-v${installed}...catalog-v${target}`;
  return `${base}/releases/tag/catalog-v${target}`;
}

/** The revert confirm's one static prompt, verbatim (Bryce, 2026-09-12). */
export const REVERT_PROMPT = 'Reverting does not restore your data and may cause unexpected behavior. Proceed?';

export type ComposeChangeKind = 'upgrade' | 'edit' | 'revert';

export type ComposeChangeBody =
  | { source: 'catalog'; acceptPrivilegeTier?: PrivilegeTier; deleteVolumes?: string[] }
  // webPort: the port on the node the compose publishes for the app's web
  // page (#1089, #1090). Absent: the app's stored port is kept.
  // webTls: the app serves HTTPS on that port (#1153). Absent: the stored
  // value is kept.
  | { composeYaml: string; webPort?: number | string; webTls?: boolean; deleteVolumes?: string[] }
  | { sha256: string; deleteVolumes?: string[] };

// ----- which actions an app offers ------------------------------------------

/** A custom app is one not installed from a catalog tile. */
export function isCustomApp(app: Pick<App, 'sourceTile'>): boolean {
  return !app.sourceTile;
}

function isTransient(app: Pick<App, 'lastStatus'>): boolean {
  return app.lastStatus === 'deploying' || app.lastStatus === 'stopping';
}

export interface ComposeActions {
  /** UPDATE AVAILABLE badge beside the name. */
  updateBadge: boolean;
  /** The explicit UPGRADE action. */
  upgrade: boolean;
  /** EDIT COMPOSE, for a custom app. */
  edit: boolean;
  /** REVERT: re-apply the app's previous compose. */
  revert: boolean;
}

/**
 * What the Apps page offers for one app. The API's flags decide; the UI adds
 * only that nothing new is started while a deploy or stop is mid-flight.
 *
 *   - the badge and UPGRADE: a catalog app whose tile carries a newer compose;
 *   - EDIT COMPOSE: a custom app (no source tile);
 *   - REVERT: any app that has a previous compose, and its hash, whatever its
 *     status — so an upgrade that succeeded but misbehaves can be reverted
 *     too, not only a failed one (Bryce, 2026-09-12: "show on any app that
 *     has a previous compose").
 */
export function composeActions(
  app: Pick<App, 'sourceTile' | 'lastStatus' | 'upgradeAvailable' | 'revertAvailable' | 'previousComposeSha256'>,
): ComposeActions {
  const catalog = !isCustomApp(app);
  const updateBadge = catalog && app.upgradeAvailable === true;
  const idle = !isTransient(app);
  return {
    updateBadge,
    upgrade: updateBadge && idle,
    edit: !catalog && idle,
    revert: app.revertAvailable === true && !!app.previousComposeSha256 && idle,
  };
}

// ----- request bodies --------------------------------------------------------

/**
 * The upgrade body. `acceptPrivilegeTier` is the owner's consent to a raise in
 * privilege tier, sent only when they gave it.
 */
export function upgradeBody(acceptPrivilegeTier?: PrivilegeTier): ComposeChangeBody {
  return acceptPrivilegeTier ? { source: 'catalog', acceptPrivilegeTier } : { source: 'catalog' };
}

/**
 * The edit body. `webPort` and `webTls` are each sent only when defined: an
 * absent key keeps the app's stored value, and no request removes a port.
 */
export function editBody(composeYaml: string, webPort?: number | string, webTls?: boolean): ComposeChangeBody {
  const body: { composeYaml: string; webPort?: number | string; webTls?: boolean } = { composeYaml };
  if (webPort !== undefined) body.webPort = webPort;
  if (webTls !== undefined) body.webTls = webTls;
  return body;
}

/** The re-apply body. Throws when the app has no previous compose to name. */
export function revertBody(app: Pick<App, 'revertAvailable' | 'previousComposeSha256'>): ComposeChangeBody {
  if (!app.revertAvailable || !app.previousComposeSha256) {
    throw new Error('this app has no previous compose to re-apply');
  }
  return { sha256: app.previousComposeSha256 };
}

/**
 * The body for a change of `kind`, for the app as the page last read it.
 * `acceptPrivilegeTier` applies to an upgrade only, `webPort` and `webTls` to
 * an edit only.
 */
export function bodyFor(
  kind: ComposeChangeKind,
  app: Pick<App, 'revertAvailable' | 'previousComposeSha256'>,
  composeYaml?: string,
  acceptPrivilegeTier?: PrivilegeTier,
  webPort?: number | string,
  webTls?: boolean,
): ComposeChangeBody {
  switch (kind) {
    case 'upgrade':
      return upgradeBody(acceptPrivilegeTier);
    case 'edit':
      return editBody(composeYaml ?? '', webPort, webTls);
    case 'revert':
      return revertBody(app);
  }
}

/**
 * The same body, resubmitted naming `names` for deletion. The variant key and
 * its value are carried over untouched; any deleteVolumes the body already
 * had is replaced, not merged, so a resubmit names exactly what the owner
 * selected this time.
 */
export function withDeleteVolumes(body: ComposeChangeBody, names: readonly string[]): ComposeChangeBody {
  const deleteVolumes = [...new Set(names)];
  // Consent given for the refused body is consent to the same upgrade, so it
  // rides along: the owner is not asked twice.
  if ('source' in body) {
    return body.acceptPrivilegeTier
      ? { source: body.source, acceptPrivilegeTier: body.acceptPrivilegeTier, deleteVolumes }
      : { source: body.source, deleteVolumes };
  }
  // The port and HTTPS flag the owner set ride along too, or the redeploy
  // would skip them (F-1153-02).
  if ('composeYaml' in body) {
    return { ...editBody(body.composeYaml, body.webPort, body.webTls), deleteVolumes };
  }
  return { sha256: body.sha256, deleteVolumes };
}

/** An edit the API would refuse as empty (400) is not sent. */
export function canSubmitEdit(composeYaml: string): boolean {
  return composeYaml.trim().length > 0;
}

// ----- responses -------------------------------------------------------------

export type ComposeOutcome =
  /** 202: the change started as this job. */
  | { kind: 'started'; job: Job }
  /** 200: the body names what is already installed. Nothing started. */
  | { kind: 'noop'; app: App }
  /**
   * 409 with droppedVolumes: the change would orphan these volumes. The API's
   * `error` string is deliberately not carried: it names the request field
   * (deleteVolumes) and the full volume names, and the dropped-volume view
   * already explains the choice in its own words (Bryce, 2026-09-12).
   */
  | { kind: 'dropped'; dropped: DroppedVolume[]; notDropped: string[] }
  /**
   * 409 with privilegeRaise: the upgrade raises the app's privilege tier and
   * the request did not consent to it (#522). `message` is the server's own
   * plain statement of what is raised and what consent is needed.
   */
  | { kind: 'privilege'; raise: PrivilegeRaise; message: string }
  /** Any other refusal, in words an owner can act on. */
  | { kind: 'error'; status: number; message: string };

function errorText(body: unknown): string {
  if (body && typeof body === 'object' && typeof (body as { error?: unknown }).error === 'string') {
    return (body as { error: string }).error;
  }
  return '';
}

/**
 * The api's own sentence when the refusal is a coded one: a body with a
 * non-empty string `code` and a non-empty string `error`, the shape the api's
 * writeCodedError answers with. Such a sentence is written for the owner, so
 * it is shown alone, at any status and for any code, including codes this
 * build does not know (ERR-MESSAGE). null for an uncoded refusal.
 */
function codedSentence(body: unknown): string | null {
  if (!body || typeof body !== 'object') return null;
  const o = body as { code?: unknown; error?: unknown };
  return typeof o.code === 'string' && o.code !== '' && typeof o.error === 'string' && o.error !== '' ? o.error : null;
}

function isDroppedVolume(v: unknown): v is DroppedVolume {
  if (!v || typeof v !== 'object') return false;
  const o = v as Record<string, unknown>;
  return typeof o.name === 'string' && typeof o.volume === 'string';
}

/**
 * The owner-facing sentence for a refused change. The API's own reason is
 * kept, because it is specific ("tile X is not in the catalog in effect");
 * what is added is which kind of refusal it was.
 */
export function composeErrorMessage(status: number, apiError: string): string {
  const why = apiError ? `: ${apiError}` : '.';
  switch (status) {
    case 400:
      return `The change was not accepted — the request was malformed${why}`;
    case 404:
      return 'This app no longer exists.';
    case 409:
      return `The change was refused${why}`;
    case 413:
      return `The compose is too large to submit — the limit is 1 MiB${apiError ? ` (${apiError})` : ''}.`;
    default:
      return `The change failed (HTTP ${status})${why}`;
  }
}

// A tier string this build can show. Membership only: the page never ranks
// tiers — whether an upgrade raises one is the API's answer.
function isTier(v: unknown): v is PrivilegeTier {
  return typeof v === 'string' && Object.prototype.hasOwnProperty.call(TIER_COPY, v);
}

/** Reads the 409's privilegeRaise, or null when it is not one this build can show. */
function readPrivilegeRaise(v: unknown): PrivilegeRaise | null {
  if (!v || typeof v !== 'object') return null;
  const o = v as Record<string, unknown>;
  if (!isTier(o.tier) || !isTier(o.fromTier)) return null;
  return {
    fromTier: o.fromTier,
    fromTierRecorded: o.fromTierRecorded === true,
    tier: o.tier,
    dockerSocket: o.dockerSocket === true,
    grants: Array.isArray(o.grants) ? o.grants.filter((g): g is string => typeof g === 'string') : [],
    ...(typeof o.why === 'string' && o.why ? { why: o.why } : {}),
  };
}

/**
 * Reads a PUT /api/apps/{id}/compose answer. `body` is the parsed JSON, or
 * undefined when the response had none.
 */
export function parseComposeResponse(status: number, body: unknown): ComposeOutcome {
  if (status === 202) return { kind: 'started', job: body as Job };
  if (status === 200) return { kind: 'noop', app: body as App };
  const message = errorText(body);
  if (status === 409 && body && typeof body === 'object' && 'privilegeRaise' in body) {
    const raise = readPrivilegeRaise((body as { privilegeRaise?: unknown }).privilegeRaise);
    // A shape this build cannot read still refuses in words: the server's own.
    if (raise) return { kind: 'privilege', raise, message: composeErrorMessage(status, message) };
  }
  if (status === 409 && body && typeof body === 'object' && Array.isArray((body as { droppedVolumes?: unknown }).droppedVolumes)) {
    const raw = body as { droppedVolumes: unknown[]; notDropped?: unknown };
    const dropped = raw.droppedVolumes.filter(isDroppedVolume).map((v) => ({
      name: v.name,
      volume: v.volume,
      ...(typeof v.backup === 'string' && v.backup ? { backup: v.backup } : {}),
      lastCaptured: v.lastCaptured ?? null,
    }));
    const notDropped = Array.isArray(raw.notDropped) ? raw.notDropped.filter((n): n is string => typeof n === 'string') : [];
    if (dropped.length > 0) return { kind: 'dropped', dropped, notDropped };
    // Nothing is dropped, but deleteVolumes named volumes the change keeps:
    // there is nothing to ask the owner, only a refusal to explain.
    const kept = notDropped.length ? ` (still declared or not on the node: ${notDropped.join(', ')})` : '';
    return { kind: 'error', status, message: composeErrorMessage(status, message) + kept };
  }
  const coded = codedSentence(body);
  if (coded !== null) return { kind: 'error', status, message: coded };
  return { kind: 'error', status, message: composeErrorMessage(status, message) };
}

// ----- privilege consent on a tier-raising upgrade (#522) --------------------

/**
 * What a tier-raising upgrade escalates, as the consent prompt shows it. Built
 * from the app row the page already has (upgradePrivilege) or from the 409
 * that refused an upgrade the page did not know raised anything.
 */
export interface PrivilegeRaise {
  /** The installed tier; routine when none was recorded (fromTierRecorded false). */
  fromTier: PrivilegeTier;
  fromTierRecorded: boolean;
  /** The tier the upgrade takes the app to. */
  tier: PrivilegeTier;
  dockerSocket: boolean;
  /** Contract grant strings — render with grantLabel, never invent one. */
  grants: string[];
  why?: string;
}

/**
 * The raise an upgrade on offer carries, from the app as the page read it, or
 * null when the upgrade keeps or lowers the tier. The API decides
 * (upgradeRaisesPrivilege); the page never compares tiers itself.
 */
export function upgradeRaiseOf(
  app: Pick<App, 'upgradeAvailable' | 'upgradeRaisesPrivilege' | 'upgradePrivilege' | 'privilegeTier'>,
): PrivilegeRaise | null {
  if (!app.upgradeAvailable || !app.upgradeRaisesPrivilege) return null;
  const p = app.upgradePrivilege;
  if (!p || !isTier(p.tier)) return null;
  const recorded = isTier(app.privilegeTier);
  return {
    fromTier: recorded ? (app.privilegeTier as PrivilegeTier) : 'routine',
    fromTierRecorded: recorded,
    tier: p.tier,
    dockerSocket: p.dockerSocket === true,
    grants: p.grants ?? [],
    ...(p.why ? { why: p.why } : {}),
  };
}

/** Nothing is consented to until the owner ticks the box. */
export const PRIVILEGE_CONSENT_DEFAULT = false;

/**
 * Whether the upgrade confirm may be sent: always when nothing is raised,
 * otherwise only once the owner has consented.
 */
export function canConfirmUpgrade(raise: PrivilegeRaise | null, consented: boolean): boolean {
  return raise === null || consented;
}

/** The tier the upgrade body accepts: the raise's, and only with consent. */
export function consentedTier(raise: PrivilegeRaise | null, consented: boolean): PrivilegeTier | undefined {
  return raise && consented ? raise.tier : undefined;
}

/** The one-line statement of what the upgrade escalates. */
export function privilegeRaiseStatement(appName: string, raise: PrivilegeRaise): string {
  const from = TIER_COPY[raise.fromTier].label;
  const to = TIER_COPY[raise.tier].label;
  const was = raise.fromTierRecorded ? from : `${from} (no tier was recorded for the installed version)`;
  const socket = raise.dockerSocket ? ' It also gains control of the container runtime socket.' : '';
  return `This upgrade raises "${appName}" from ${was} to ${to}: ${TIER_COPY[raise.tier].summary}${socket}`;
}

/** The consent checkbox's label: exactly what ticking it accepts. */
export function privilegeConsentLabel(appName: string, raise: PrivilegeRaise, node: string): string {
  return `I accept that "${appName}" will run as ${TIER_COPY[raise.tier].label} on ${node}.`;
}

// ----- the dropped-volume refusal ---------------------------------------------

/** Nothing is selected for deletion until the owner selects it. */
export const DROP_SELECTION_DEFAULT: readonly string[] = [];

/**
 * The API deletes only when deleteVolumes is exactly the dropped set (a
 * partial set is another 409), so resubmitting is possible only once every
 * listed volume is selected, and nothing else is.
 */
export function canResubmitWithDeletions(dropped: readonly DroppedVolume[], selected: readonly string[]): boolean {
  if (dropped.length === 0) return false;
  const want = new Set(dropped.map((v) => v.name));
  const got = new Set(selected);
  if (got.size !== want.size) return false;
  for (const n of got) if (!want.has(n)) return false;
  return true;
}

/** Toggles one volume in the selection, preserving the dropped list's order. */
export function toggleDropSelection(dropped: readonly DroppedVolume[], selected: readonly string[], name: string): string[] {
  const next = new Set(selected);
  if (next.has(name)) next.delete(name);
  else next.add(name);
  return dropped.map((v) => v.name).filter((n) => next.has(n));
}

/**
 * The statement shown beside the selection: whose data goes. null while
 * nothing is selected — the default is not deleting.
 */
export function dropDeletionStatement(dropped: readonly DroppedVolume[], selected: readonly string[]): string | null {
  const chosen = dropped.filter((v) => selected.includes(v.name));
  if (chosen.length === 0) return null;
  const names = chosen.map((v) => v.volume || v.name).join(', ');
  return `The data in ${names} will be permanently deleted once the change is applied. This cannot be undone.`;
}

// ----- what the page says afterwards ------------------------------------------

const VERB: Record<ComposeChangeKind, string> = {
  upgrade: 'Upgrade',
  edit: 'Redeploy',
  revert: 'Revert',
};

/** The quiet line for a 200: nothing started, nothing to watch. */
export function noopNote(kind: ComposeChangeKind, appName: string): string {
  switch (kind) {
    case 'upgrade':
      return `${appName} is already up to date.`;
    case 'edit':
      return `${appName} already runs this compose — nothing to redeploy.`;
    case 'revert':
      return `${appName} already runs that compose — nothing to revert.`;
  }
}

/** The line for a 202, beside the way through to the job. */
export function startedNote(kind: ComposeChangeKind, appName: string): string {
  return `${VERB[kind]} of ${appName} started.`;
}

// ----- orphan rows (#274's anonymous volumes) ---------------------------------

/**
 * How an orphan volume is named in the list and the reclaim prompt. A named
 * volume is its compose key. An anonymous volume has none — `volume` is empty
 * — so it is named by where it was mounted: service and path.
 */
export function orphanVolumeLabel(v: { name: string; volume: string; anonymous?: boolean; service?: string; path?: string }): string {
  if (v.volume) return v.volume;
  const where = v.service && v.path ? `${v.service}:${v.path}` : v.service || v.path || '';
  if (where) return `${where} (anonymous)`;
  return `anonymous ${v.name.slice(0, 12)}`;
}
