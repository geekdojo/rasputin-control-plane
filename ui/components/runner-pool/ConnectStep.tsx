'use client';

import { useEffect, useMemo, useRef, useState } from 'react';
import { deleteGitHubApp, discoverGitHubApp, errorSentence, putGitHubApp } from '../../lib/api';
import { bindBody, boundSelection, discoverBody, driftAction, selectionKey, type SetupAccess } from '../../lib/runner-pool';
import type { GitHubAppRequest, GitHubAppStatus, GitHubDiscovery } from '../../lib/types';
import { ConfirmModal } from '../ConfirmModal';
import { Badge, Btn, FG, Hint, SectionLabel } from '../kit';
import { GitHubConnect, ScopeBox, useGitHubConnect } from './GitHubConnect';

// The pool page's GitHub section (geekdojo/geekdojo-brain#1233). A bound App
// shows its status; a widened group is reviewed by name, from one keyless
// discover per Status answer (F-1233-18), before one CONFIRM, which is
// enabled only while that list is on screen (F-1233-17). CHANGE GITHUB
// SETTINGS rotates the key or changes the scope through the same connect
// form a new App uses. DISCONNECT keeps its one confirmation: it deletes the
// stored key.

/** The section's api calls, injected (ARCH-IOC). */
export interface ConnectApi {
  discoverGitHubApp: typeof discoverGitHubApp;
  putGitHubApp: typeof putGitHubApp;
  deleteGitHubApp: typeof deleteGitHubApp;
}

export const connectApi: ConnectApi = { discoverGitHubApp, putGitHubApp, deleteGitHubApp };

/** The drift review's answer, and the selection it is for. */
interface DriftFor {
  key: string;
  result: GitHubDiscovery | null;
  error: string | null;
}

export function ConnectStep({
  appId,
  arch,
  status,
  access,
  onChanged,
  api = connectApi,
}: {
  appId: string;
  arch: string;
  status: GitHubAppStatus | null;
  access: SetupAccess;
  onChanged: () => void;
  api?: ConnectApi;
}) {
  const bound = !!status?.bound && !!status.binding;
  const [changing, setChanging] = useState(false);
  const [disconnecting, setDisconnecting] = useState(false);
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState<{ text: string; warn: boolean } | null>(null);
  const driftFor = useRef<GitHubAppStatus | null>(null);
  const [drift, setDrift] = useState<DriftFor | null>(null);

  // One keyless discover of the bound selection per Status answer that
  // reports a widened group, with the bound installation.
  useEffect(() => {
    if (!status || driftFor.current === status) return;
    driftFor.current = status;
    setDrift(null);
    const sel = boundSelection(status);
    if (driftAction(status) !== 'review' || !sel || !status.binding || !access.connect) return;
    const k = selectionKey(sel);
    api.discoverGitHubApp(appId, discoverBody(status.binding.clientId, status.binding.installationId, undefined, sel)).then(
      (result) => driftFor.current === status && setDrift({ key: k, result, error: null }),
      (e: unknown) => driftFor.current === status && setDrift({ key: k, result: null, error: errorSentence(e, 'The members could not be read from GitHub.') }),
    );
  }, [status, appId, access.connect, api]);

  async function confirmMembers() {
    const sel = boundSelection(status);
    if (!sel || !status?.binding) return;
    setBusy(true);
    setNote(null);
    try {
      await api.putGitHubApp(appId, bindBody(status.binding.clientId, status.binding.installationId, undefined, sel));
      setNote({ text: 'The current members were confirmed.', warn: false });
      onChanged();
    } catch (e) {
      setNote({ text: errorSentence(e, 'The members could not be confirmed.'), warn: true });
    } finally {
      setBusy(false);
    }
  }

  async function disconnect() {
    setDisconnecting(false);
    setBusy(true);
    setNote(null);
    try {
      await api.deleteGitHubApp(appId);
      setChanging(false);
      setNote({ text: 'The GitHub App was disconnected and its key deleted.', warn: false });
      onChanged();
    } catch (e) {
      setNote({ text: errorSentence(e, 'The GitHub App could not be disconnected.'), warn: true });
    } finally {
      setBusy(false);
    }
  }

  const driftOk = drift?.result?.preview && !drift.result.previewRefusal ? drift.result.preview : null;

  return (
    <section>
      <SectionLabel>GITHUB</SectionLabel>
      {bound && status?.binding && (
        <div data-panel="status" style={{ marginBottom: 12, display: 'flex', flexDirection: 'column', gap: 6 }}>
          <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
            <Badge color={status.check?.ok ? '#4ade80' : '#f87171'}>{status.check?.ok ? 'CONNECTED' : 'NOT ISSUING'}</Badge>
            <span style={{ color: FG, fontSize: 10 }}>
              {status.binding.account.login} · {status.binding.scope} scope · {status.binding.scaleSetName}
            </span>
          </div>
          {status.check && !status.check.ok && status.check.message && <Hint warn>{status.check.message}</Hint>}
          {drift && (
            <div data-panel="drift">
              {drift.error && <Hint warn>{drift.error}</Hint>}
              {drift.result?.previewRefusal && <Hint warn>{drift.result.previewRefusal.message}</Hint>}
              {driftOk && (
                <>
                  <ul style={{ margin: '4px 0', paddingLeft: 16, color: FG, fontSize: 10 }}>
                    {(driftOk.members ?? []).map((m) => (
                      <li key={m.id}>
                        {m.fullName} {!m.confirmed && <Badge color="#facc15">NEW</Badge>}
                      </li>
                    ))}
                  </ul>
                  {access.connect && (
                    <Btn variant="primary" small disabled={busy} onClick={confirmMembers}>
                      CONFIRM CURRENT MEMBERS
                    </Btn>
                  )}
                </>
              )}
            </div>
          )}
          {access.connect && (
            <div style={{ display: 'flex', gap: 8 }}>
              {!changing && (
                <Btn small disabled={busy} onClick={() => setChanging(true)}>
                  CHANGE GITHUB SETTINGS
                </Btn>
              )}
              <Btn variant="danger" small disabled={busy} onClick={() => setDisconnecting(true)}>
                DISCONNECT
              </Btn>
            </div>
          )}
        </div>
      )}

      {access.connect && (!bound || changing) && (
        <ConnectForm
          key={bound ? 'change' : 'new'}
          appId={appId}
          arch={arch}
          status={status}
          api={api}
          onConnected={(text) => {
            setChanging(false);
            setNote({ text, warn: false });
            onChanged();
          }}
        />
      )}
      {!access.connect && !bound && <Hint>You need the app.set_secret permission to connect GitHub. An administrator can give it.</Hint>}

      {note && (
        <Hint warn={note.warn} style={{ marginTop: 6 }}>
          {note.text}
        </Hint>
      )}

      {disconnecting && (
        <ConfirmModal
          title="Disconnect the GitHub App"
          message="Disconnecting deletes the stored key, so without its .pem file you must generate a new key on GitHub to connect again."
          confirmLabel="DISCONNECT"
          danger
          onConfirm={disconnect}
          onCancel={() => setDisconnecting(false)}
        />
      )}
    </section>
  );
}

/**
 * A new App, a rotated key or a changed scope: the connect form, with the
 * app-scoped discover, and one CONNECT beside exactly what it accepts.
 */
function ConnectForm({
  appId,
  arch,
  status,
  api,
  onConnected,
}: {
  appId: string;
  arch: string;
  status: GitHubAppStatus | null;
  api: ConnectApi;
  onConnected: (text: string) => void;
}) {
  const keyRef = useRef<string | null>(null);
  useEffect(
    () => () => {
      keyRef.current = null;
    },
    [],
  );
  const bound = !!status?.bound;
  const initialSelection = useMemo(() => boundSelection(status), [status]);
  const discover = useMemo(() => (body: GitHubAppRequest) => api.discoverGitHubApp(appId, body), [api, appId]);
  const conn = useGitHubConnect({
    discover,
    arch,
    keyRef,
    initialClientId: status?.binding?.clientId ?? '',
    initialSelection,
    keyOptional: bound,
  });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const r = conn.readiness;
  const ready = !busy && r.discovered && !r.refused && r.previewShown && !r.previewRefused && !!conn.selection;

  async function connect() {
    if (!ready || !conn.discovery || !conn.selection) return;
    setBusy(true);
    setError(null);
    try {
      await api.putGitHubApp(appId, bindBody(conn.clientId, conn.discovery.installationId, keyRef.current, conn.selection));
      keyRef.current = null;
      onConnected('The GitHub App is connected.');
    } catch (e) {
      setError(errorSentence(e, 'The GitHub App could not be connected.'));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div data-panel="connect" style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
      {bound && <Hint>Leave the key empty to keep the stored key, or paste a new one to rotate it.</Hint>}
      <GitHubConnect conn={conn} statements={status?.statements} disabled={busy} />
      <ScopeBox conn={conn} label="CONNECT GIVES THE POOL" />
      <div>
        <Btn variant="primary" small disabled={!ready} onClick={connect}>
          CONNECT AND ACCEPT THESE PERMISSIONS
        </Btn>
      </div>
      {error && <Hint warn>{error}</Hint>}
    </div>
  );
}
