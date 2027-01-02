'use client';

import { useEffect, useMemo, useRef, useState, type MutableRefObject } from 'react';
import { ApiError, errorSentence } from '../../lib/api';
import {
  discoverBody,
  permissionList,
  selectionComplete,
  selectionKey,
  selectionNeed,
  type GitHubReadiness,
  type Selection,
} from '../../lib/runner-pool';
import type { GitHubAppRequest, GitHubDiscovery, GitHubDocLink, GitHubSetupStatements } from '../../lib/types';
import { ACCENT } from '../ui-theme';
import { Badge, Btn, DIM, FG, HAIR, Hint, Input, PANEL, SectionLabel, Select, Textarea } from '../kit';

// The GitHub part of the deploy drawer and of the pool page's connect form
// (geekdojo/geekdojo-brain#1233): a private App's client ID and key, what
// the App reaches, the group or repositories, the runs-on name, and the
// preview of exactly what a binding would give the pool.
//
// The key is received once: a paste or a dropped .pem file goes straight
// into the caller's ref, never into the field, which then shows only that it
// was received. Discovery runs by itself: once when both the client ID and a
// key are present, then once per completed selection change, never per
// keystroke, and at most one at a time (F-1233-19). The preview counts only
// while it is for exactly the current selection and name and none is in
// flight (F-1233-17). Every sentence shown is the api's (F-1233-23).

/** A preview answer, and the selection it is for. */
interface PreviewFor {
  key: string;
  result: GitHubDiscovery | null;
  error: string | null;
}

/** A discover refusal, and whether the owner can fix it on GitHub and check again. */
interface Refusal {
  sentence: string;
  checkAgain: boolean;
}

export type Discover = (body: GitHubAppRequest) => Promise<GitHubDiscovery>;

export interface GitHubConnectOptions {
  discover: Discover;
  /** The pool's architecture: the runs-on name follows it until edited. */
  arch: string;
  /** The caller's ref the key is received into; the caller clears it. */
  keyRef: MutableRefObject<string | null>;
  initialClientId?: string;
  /** The bound selection, when changing a binding. */
  initialSelection?: Selection | null;
  /** A bound App discovers with its stored key, so no key is needed. */
  keyOptional?: boolean;
}

export interface GitHubConnection {
  clientId: string;
  discovery: GitHubDiscovery | null;
  selection: Selection | null;
  /** The preview on screen, for exactly the current selection and name; null otherwise. */
  shown: PreviewFor | null;
  readiness: GitHubReadiness;
  // The fields' own state and handlers.
  setClientId: (v: string) => void;
  commitClientId: (v?: string) => void;
  keyReceived: boolean;
  keyDraft: string;
  onKeyText: (v: string) => void;
  receiveKey: (v: string) => void;
  refusal: Refusal | null;
  inFlight: boolean;
  privateGroup: number;
  setPrivateGroup: (id: number) => void;
  publicGroup: number;
  setPublicGroup: (id: number) => void;
  repos: number[];
  toggleRepo: (id: number) => void;
  nameValue: string;
  onNameChange: (v: string) => void;
  onNameBlur: () => void;
  checkAgain: () => void;
}

/** One of GitHub's pages, as the api names it; nothing when the api sends none. */
function DocAnchor({ doc }: { doc?: GitHubDocLink }) {
  if (!doc?.url) return null;
  return (
    <a href={doc.url} target="_blank" rel="noreferrer" style={{ color: ACCENT }}>
      {doc.title} ↗
    </a>
  );
}

const FOUND_WITHOUT_GROUPS = 'organization_without_runner_groups';
// A refusal the owner fixes on GitHub (a public App, a permissions
// difference, a scope refusal) or GitHub being unreachable: CHECK AGAIN
// sends the same details once more (F-1233-36).
const CHECK_AGAIN_STATUS = new Set([422, 503]);

export function useGitHubConnect({ discover, arch, keyRef, initialClientId = '', initialSelection = null, keyOptional = false }: GitHubConnectOptions): GitHubConnection {
  const [clientId, setClientId] = useState(initialClientId);
  const [committed, setCommitted] = useState(initialClientId);
  const [keyVersion, setKeyVersion] = useState(0);
  const [keyDraft, setKeyDraft] = useState('');
  const [nonce, setNonce] = useState(0);
  const [discovery, setDiscovery] = useState<GitHubDiscovery | null>(null);
  const [refusal, setRefusal] = useState<Refusal | null>(null);
  const [privateGroup, setPrivateGroup] = useState(0);
  const [publicGroup, setPublicGroup] = useState(0);
  const [repos, setRepos] = useState<number[]>([]);
  const [name, setName] = useState<string | null>(initialSelection?.scaleSetName ?? null);
  const [nameDraft, setNameDraft] = useState<string | null>(null);
  const [preview, setPreview] = useState<PreviewFor | null>(null);
  const [inFlight, setInFlight] = useState(false);
  const sentIdentity = useRef<string | null>(null);
  const sentPreview = useRef<string | null>(null);
  const usedInitial = useRef(false);
  const live = useRef(true);

  useEffect(() => {
    live.current = true;
    return () => {
      live.current = false;
    };
  }, []);

  const scaleSetName = name ?? `rasputin-${arch}`;
  const scope = discovery?.scope ?? null;
  const selection: Selection | null = useMemo(
    () => (scope ? { scope, repositoryIds: repos, privateRunnerGroupId: privateGroup, publicRunnerGroupId: publicGroup, scaleSetName } : null),
    [scope, repos, privateGroup, publicGroup, scaleSetName],
  );
  const currentKey = selectionComplete(selection) ? selectionKey(selection) : null;
  const haveKey = keyVersion > 0 || keyOptional;
  const identityKey = committed.trim() && haveKey ? `${committed.trim()}|${keyVersion}|${nonce}` : null;

  // The discovery: once per client ID, key and CHECK AGAIN.
  useEffect(() => {
    if (!identityKey || inFlight || sentIdentity.current === identityKey) return;
    sentIdentity.current = identityKey;
    sentPreview.current = null;
    setInFlight(true);
    discover(discoverBody(committed, undefined, keyRef.current, null)).then(
      (d) => {
        if (!live.current) return;
        setInFlight(false);
        setRefusal(null);
        setPreview(null);
        setDiscovery(d);
        const keep = !usedInitial.current && initialSelection && initialSelection.scope === d.scope ? initialSelection : null;
        usedInitial.current = true;
        if (keep) {
          setPrivateGroup(keep.privateRunnerGroupId);
          setPublicGroup(keep.publicRunnerGroupId);
          setRepos(keep.repositoryIds);
          return;
        }
        // A lone fitting private group is the one the owner made for this;
        // repositories are never ticked for them (#1215's most-secure start).
        const fitting = (d.runnerGroups ?? []).filter((g) => !g.privateFit);
        setPrivateGroup(d.scope === 'organization' && fitting.length === 1 ? fitting[0].id : 0);
        setPublicGroup(0);
        setRepos([]);
      },
      (e: unknown) => {
        if (!live.current) return;
        setInFlight(false);
        setDiscovery(null);
        setPreview(null);
        setRefusal({
          sentence: errorSentence(e, 'GitHub could not be read with these details.'),
          checkAgain: e instanceof ApiError && CHECK_AGAIN_STATUS.has(e.status),
        });
      },
    );
  }, [identityKey, inFlight, committed, discover, keyRef, initialSelection]);

  // The preview: once per completed selection, after the one in flight.
  useEffect(() => {
    if (!discovery || !currentKey || !selection || inFlight || sentPreview.current === currentKey) return;
    sentPreview.current = currentKey;
    const key = currentKey;
    setInFlight(true);
    discover(discoverBody(committed, undefined, keyRef.current, selection)).then(
      (result) => {
        if (!live.current) return;
        setInFlight(false);
        setPreview({ key, result, error: null });
      },
      (e: unknown) => {
        if (!live.current) return;
        setInFlight(false);
        setPreview({ key, result: null, error: errorSentence(e, 'The preview could not be read from GitHub.') });
      },
    );
  }, [discovery, currentKey, selection, inFlight, committed, discover, keyRef]);

  const shown = preview && preview.key === currentKey ? preview : null;
  const readiness: GitHubReadiness = {
    refused: !!refusal,
    discovered: !!discovery,
    inFlight,
    previewShown: !!shown && !inFlight,
    previewRefused: !!shown && (!!shown.error || !!shown.result?.previewRefusal || !shown.result?.preview),
    needs: selectionNeed(selection),
  };

  function receiveKey(text: string) {
    if (!text.trim()) return;
    keyRef.current = text;
    setKeyDraft('');
    setKeyVersion((v) => v + 1);
  }

  return {
    clientId,
    discovery,
    selection,
    shown,
    readiness,
    setClientId,
    commitClientId: (v) => setCommitted((v ?? clientId).trim()),
    keyReceived: keyVersion > 0,
    keyDraft,
    // Typed rather than pasted: the key leaves the field as soon as it is whole.
    onKeyText: (v) => (/-----END [A-Z ]*PRIVATE KEY-----/.test(v) ? receiveKey(v) : setKeyDraft(v)),
    receiveKey,
    refusal,
    inFlight,
    privateGroup,
    setPrivateGroup,
    publicGroup,
    setPublicGroup,
    repos,
    toggleRepo: (id) => setRepos((r) => (r.includes(id) ? r.filter((x) => x !== id) : [...r, id])),
    nameValue: nameDraft ?? scaleSetName,
    onNameChange: setNameDraft,
    onNameBlur: () => {
      if (nameDraft !== null && nameDraft.trim() !== scaleSetName) setName(nameDraft.trim());
      setNameDraft(null);
    },
    checkAgain: () => setNonce((n) => n + 1),
  };
}

const RECEIVED = 'PRIVATE KEY RECEIVED — NOT SHOWN';

/** The client ID and key fields, what discovery found, and the choices it offers. */
export function GitHubConnect({ conn, statements, disabled = false }: { conn: GitHubConnection; statements?: GitHubSetupStatements; disabled?: boolean }) {
  const d = conn.discovery;
  const shownStatements = d?.statements ?? statements;
  const publicEnabled = d?.publicRepositoriesEnabled ?? false;
  return (
    <div data-panel="github" style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
      {shownStatements && (
        <Hint>
          {`${shownStatements.privateApp} `}
          <DocAnchor doc={shownStatements.privateAppDoc} />
        </Hint>
      )}
      <Input
        value={conn.clientId}
        onChange={(e) => conn.setClientId(e.target.value)}
        onBlur={() => conn.commitClientId()}
        onPaste={(e) => {
          const t = e.clipboardData?.getData('text') ?? '';
          if (!t.trim()) return;
          e.preventDefault();
          conn.setClientId(t.trim());
          conn.commitClientId(t);
        }}
        placeholder="App client ID"
        aria-label="Client ID"
        autoComplete="off"
        spellCheck={false}
        disabled={disabled}
      />
      <Textarea
        value={conn.keyDraft}
        onChange={(e) => conn.onKeyText(e.target.value)}
        onPaste={(e) => {
          const t = e.clipboardData?.getData('text') ?? '';
          if (!t.trim()) return;
          e.preventDefault();
          conn.receiveKey(t);
        }}
        onDrop={(e) => {
          const f = e.dataTransfer?.files?.[0];
          if (!f) return;
          e.preventDefault();
          void f.text().then(conn.receiveKey);
        }}
        placeholder={conn.keyReceived ? RECEIVED : "Paste the App's private key, or drop the .pem file"}
        data-key={conn.keyReceived ? 'received' : 'empty'}
        aria-label="Private key"
        autoComplete="off"
        spellCheck={false}
        rows={conn.keyReceived ? 1 : 3}
        disabled={disabled}
      />

      {conn.inFlight && !d && <Hint>Reading the App from GitHub…</Hint>}
      {conn.refusal && (
        <div data-panel="refusal" style={{ display: 'flex', gap: 8, alignItems: 'flex-start', flexWrap: 'wrap' }}>
          <Hint warn>{conn.refusal.sentence}</Hint>
          {conn.refusal.checkAgain && (
            <Btn small disabled={disabled || conn.inFlight} onClick={conn.checkAgain}>
              CHECK AGAIN
            </Btn>
          )}
        </div>
      )}

      {d && (
        <div data-panel="found" style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
          <div style={{ display: 'flex', gap: 8, alignItems: 'flex-start', flexWrap: 'wrap' }}>
            <Badge color="#4ade80">PRIVATE APP</Badge>
            <Hint>{d.foundSentence}</Hint>
            {d.found === FOUND_WITHOUT_GROUPS && (
              <Btn small disabled={disabled || conn.inFlight} onClick={conn.checkAgain}>
                CHECK AGAIN
              </Btn>
            )}
          </div>
          {d.scope === 'organization' ? (
            <>
              <div style={{ display: 'flex', gap: 8, alignItems: 'center', color: DIM, fontSize: 10 }}>
                <span style={{ width: 96 }}>Runner group</span>
                <Select
                  value={String(conn.privateGroup)}
                  onChange={(e) => conn.setPrivateGroup(Number(e.target.value))}
                  aria-label="Private runner group"
                  disabled={disabled}
                >
                  <option value="0">Choose a group</option>
                  {(d.runnerGroups ?? []).map((g) => (
                    <option key={g.id} value={String(g.id)} disabled={!!g.privateFit}>
                      {g.privateFit ? `${g.name} — ${g.privateFit}` : g.name}
                    </option>
                  ))}
                </Select>
              </div>
              {publicEnabled && (
                <div style={{ display: 'flex', gap: 8, alignItems: 'center', color: DIM, fontSize: 10 }}>
                  <span style={{ width: 96 }}>Public group</span>
                  <Select
                    value={String(conn.publicGroup)}
                    onChange={(e) => conn.setPublicGroup(Number(e.target.value))}
                    aria-label="Public runner group"
                    disabled={disabled}
                  >
                    <option value="0">None</option>
                    {(d.runnerGroups ?? []).map((g) => (
                      <option key={g.id} value={String(g.id)} disabled={!!g.publicFit}>
                        {g.publicFit ? `${g.name} — ${g.publicFit}` : g.name}
                      </option>
                    ))}
                  </Select>
                </div>
              )}
            </>
          ) : (
            <fieldset style={{ border: 'none', margin: 0, padding: 0 }}>
              <legend style={{ color: DIM, fontSize: 10 }}>Repositories</legend>
              {(d.repositories ?? []).map((r) => (
                <label key={r.id} style={{ display: 'flex', gap: 8, alignItems: 'center', fontSize: 10, color: r.excluded ? DIM : FG }}>
                  <input
                    type="checkbox"
                    aria-label={`Use ${r.fullName}`}
                    checked={conn.repos.includes(r.id)}
                    disabled={!!r.excluded || disabled}
                    onChange={() => conn.toggleRepo(r.id)}
                  />
                  {r.fullName}
                  {r.excluded && <span> — {r.excluded}</span>}
                </label>
              ))}
            </fieldset>
          )}
          <div style={{ display: 'flex', gap: 8, alignItems: 'center', color: DIM, fontSize: 10 }}>
            <span style={{ width: 96 }}>runs-on name</span>
            <Input
              value={conn.nameValue}
              onChange={(e) => conn.onNameChange(e.target.value)}
              onBlur={conn.onNameBlur}
              aria-label="Runs-on name"
              autoComplete="off"
              spellCheck={false}
              disabled={disabled}
              style={{ flex: 1 }}
            />
          </div>
        </div>
      )}
    </div>
  );
}

/**
 * The exact scope a binding gives the pool, beside the button that accepts
 * it: the members by full name, the public count and the App's permissions
 * with GitHub's pages; then each boundary in one line.
 */
export function ScopeBox({ conn, label }: { conn: GitHubConnection; label: string }) {
  const d = conn.discovery;
  if (!d) return null;
  const s = conn.shown;
  const waiting = !!conn.selection && selectionComplete(conn.selection) && (conn.inFlight || !s);
  const ok = s?.result?.preview && !s.result.previewRefusal && !conn.inFlight ? s.result : null;
  const members = ok?.preview?.members ?? [];
  return (
    <>
      {(ok || waiting || s) && (
        <div data-panel="scope" style={{ background: PANEL, border: `1px solid ${HAIR}`, padding: '8px 10px', display: 'flex', flexDirection: 'column', gap: 5 }}>
          <SectionLabel style={{ margin: 0 }}>{label}</SectionLabel>
          {waiting && <Hint>Reading what this selection gives the pool…</Hint>}
          {!waiting && s?.error && <Hint warn>{s.error}</Hint>}
          {!waiting && s?.result?.previewRefusal && <Hint warn>{s.result.previewRefusal.message}</Hint>}
          {ok && (
            <>
              <div data-members style={{ fontSize: 9, color: FG, lineHeight: 1.7 }}>
                {`${members.length} ${members.length === 1 ? 'repository' : 'repositories'}: ${members.map((m) => m.fullName).join(', ')}. Public repositories: ${ok.preview?.publicRepositories ?? 0}.`}
              </div>
              <div style={{ fontSize: 9, color: FG, lineHeight: 1.7 }}>
                {`Permissions: ${permissionList(ok.app.permissions)}.`}{' '}
                {ok.residualPrivilege.docs.map((doc) => (
                  <a key={doc.url} href={doc.url} target="_blank" rel="noreferrer" style={{ color: ACCENT, marginRight: 8 }}>
                    {doc.title} ↗
                  </a>
                ))}
              </div>
            </>
          )}
        </div>
      )}
      <div data-panel="boundaries" style={{ display: 'flex', flexDirection: 'column', gap: 3 }}>
        {d.scope === 'organization' &&
          d.statements.privateGroup.map((line, i) => (
            <Hint key={line}>
              {`· ${line}`}
              {i === 0 && (
                <>
                  {' '}
                  <DocAnchor doc={d.statements.privateGroupDoc} />
                </>
              )}
            </Hint>
          ))}
        <Hint>
          {`· ${d.statements.forkPullRequests} `}
          <DocAnchor doc={d.statements.forkPullRequestsDoc} />
        </Hint>
        {!d.publicRepositoriesEnabled && <Hint>{`· ${d.statements.publicNotYet}`}</Hint>}
      </div>
    </>
  );
}
