'use client';

// Accounts → APPS (geekdojo/geekdojo-brain#1032, Identity 7.8): what an
// outside server or SAML device needs to sign people in with Rasputin, and
// the apps that do. SIGN-IN ADDRESSES holds the four addresses, each to
// copy, the two certificates to download, and the mode's requirement and
// notes exactly as the api words them: the console writes no requirement of
// its own. FROM THE CATALOG is read-only. OUTSIDE APPS AND DEVICES lists each
// with its id to copy, EDIT and REMOVE, and ADD AN OUTSIDE APP. SIGNING KEY
// holds REPLACE AFTER A COMPROMISE… and the devices still to be given the new
// signing certificate, each with I UPDATED THIS DEVICE. REMOVE asks first, in
// the Accounts screens' ConfirmModal, naming the app (F-1032-31).

import { useCallback, useEffect, useMemo, useState } from 'react';
import { ConfirmModal } from '../ConfirmModal';
import { Btn, CopyButton, DIM, FG, Hint, PageBody, tdStyle } from '../kit';
import { ACCENT, MONO } from '../ui-theme';
import { errorSentence } from '../../lib/api';
import type { ChangeAnswer } from '../../lib/accounts';
import {
  acknowledgeReimport,
  addOutside,
  editOutside,
  getIdentityClients,
  removeOutside,
  rotateSigningKey,
  type IdentityClients,
  type OutsideApp,
} from '../../lib/outside-apps';
import { go as goTo } from '../profile/PreUpdateSignIn';
import { rowLabel } from './AccessChoices';
import { ChangeOutcome } from './ChangeOutcome';
import { OutsideAppDialog, type OutsideDialogDeps } from './OutsideAppDialog';
import { useAccountChange } from './useAccountChange';

export const APPS_UNREAD = "The sign-in settings could not be read. Try again.";
export const UNREADABLE_ROW = "Rasputin can't read this app's settings, so it can't sign people in. Remove it and add it again.";
/** The question REMOVE asks before it sends anything. */
export const removeQuestion = (name: string) => `Remove ${name}? It stops signing people in until it is added again.`;

/**
 * The file an address value's exemption is keyed to (ui/forbidden-words.json):
 * the DOM scan reads the value element's text under this file's exemptions,
 * which cover only the exact path the identity service serves its addresses
 * under. Nothing else on the page is read under them.
 */
export const ADDRESS_EXEMPTION_FILE = 'components/accounts/AppsTab.tsx';
export const REIMPORT_LINE = 'Import the signing certificate into each device below.';

export interface AppsTabDeps {
  read: () => Promise<IdentityClients>;
  remove: (id: string) => Promise<ChangeAnswer>;
  acknowledge: (clientId: string) => Promise<ChangeAnswer>;
  rotate: (stateToken?: string) => Promise<ChangeAnswer>;
  dialog: OutsideDialogDeps;
}

export const DEFAULT_APPS_DEPS: AppsTabDeps = {
  read: getIdentityClients,
  remove: removeOutside,
  acknowledge: acknowledgeReimport,
  rotate: rotateSigningKey,
  dialog: {
    copy: async (value) => {
      await navigator.clipboard?.writeText(value);
    },
    add: addOutside,
    edit: editOutside,
  },
};

const noFollow = () => {};
const linkStyle = { color: ACCENT, fontSize: 10, fontFamily: MONO } as const;

function Address({ label, value }: { label: string; value: string }) {
  return (
    <div data-address={label} style={{ display: 'flex', gap: 12, alignItems: 'center', marginBottom: 6, fontSize: 11, fontFamily: MONO }}>
      <span style={{ color: DIM, minWidth: 150, fontSize: 9, letterSpacing: '0.1em' }}>{label}</span>
      <span data-exempt-file={ADDRESS_EXEMPTION_FILE} style={{ color: FG, wordBreak: 'break-all' }}>
        {value}
      </span>
      <CopyButton value={value} ariaLabel={`Copy ${label}`} />
    </div>
  );
}

function kindWords(a: OutsideApp): string {
  return [a.kind === 'device' ? 'Network device' : 'Server', a.protocol === 'saml' ? 'SAML' : 'OIDC', a.shape === 'groups' ? 'group names' : 'role']
    .filter(Boolean)
    .join(' · ');
}

/** I UPDATED THIS DEVICE: on its 202 the device leaves the list. */
function ReimportRow({ device, deps, onDone }: { device: { clientId: string; name: string }; deps: AppsTabDeps; onDone: () => void }) {
  const change = useAccountChange(useMemo(() => ({ follow: () => onDone(), go: goTo }), [onDone]));
  return (
    <li data-reimport={device.clientId} style={{ marginBottom: 6 }}>
      <span style={{ color: FG, fontSize: 11, marginRight: 10 }}>{device.name || device.clientId}</span>
      <Btn small aria-label={`I UPDATED ${device.name || device.clientId}`} disabled={change.busy} onClick={() => void change.run(() => deps.acknowledge(device.clientId))}>
        I UPDATED THIS DEVICE
      </Btn>
      <ChangeOutcome change={change} sent="" />
    </li>
  );
}

export function AppsTab({ deps = DEFAULT_APPS_DEPS }: { deps?: AppsTabDeps }) {
  const [view, setView] = useState<IdentityClients | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [dialog, setDialog] = useState<{ app: OutsideApp | null } | null>(null);
  const [acked, setAcked] = useState<string[]>([]);
  const [removing, setRemoving] = useState<OutsideApp | null>(null);
  const remove = useAccountChange(useMemo(() => ({ follow: noFollow, go: goTo }), []));
  const rotate = useAccountChange(useMemo(() => ({ follow: noFollow, go: goTo }), []));

  const read = useCallback(() => {
    deps.read().then(
      (v) => {
        setView(v);
        setError(null);
      },
      (e) => setError(errorSentence(e, APPS_UNREAD)),
    );
  }, [deps]);
  useEffect(() => read(), [read]);

  if (error) {
    return (
      <PageBody>
        <Hint warn>{error}</Hint>
      </PageBody>
    );
  }
  if (!view) return <PageBody>{null}</PageBody>;
  const a = view.addresses;
  const reimport = view.reimport.filter((d) => !acked.includes(d.clientId));
  return (
    <PageBody>
      <section data-signin-addresses style={{ marginBottom: 20 }}>
        <p style={rowLabel}>SIGN-IN ADDRESSES</p>
        <Address label="ISSUER" value={a.issuer} />
        <Address label="DISCOVERY" value={a.discovery} />
        <Address label="SAML METADATA" value={a.samlMetadata} />
        <Address label="SAML SIGN-IN" value={a.samlSignIn} />
        <div style={{ display: 'flex', gap: 8, margin: '8px 0' }}>
          <a href={view.certificate} download style={linkStyle}>
            DOWNLOAD THIS SYSTEM&apos;S CERTIFICATE
          </a>
          <a href={view.signingCertificate} download style={linkStyle}>
            DOWNLOAD THE SIGNING CERTIFICATE
          </a>
        </div>
        {view.requirement && <Hint style={{ margin: '6px 0' }}>{view.requirement}</Hint>}
        {view.notes.map((n) => (
          <Hint key={n} style={{ margin: '6px 0' }}>
            {n}
          </Hint>
        ))}
      </section>

      <section data-catalog-apps style={{ marginBottom: 20 }}>
        <p style={rowLabel}>FROM THE CATALOG</p>
        {view.catalog.length === 0 ? (
          <Hint>No catalog app signs in with Rasputin yet.</Hint>
        ) : (
          <ul style={{ margin: 0, paddingLeft: 16, color: FG, fontSize: 11 }}>
            {view.catalog.map((c) => (
              <li key={c.name}>{c.name}</li>
            ))}
          </ul>
        )}
      </section>

      <section data-outside-apps style={{ marginBottom: 20 }}>
        <p style={rowLabel}>OUTSIDE APPS AND DEVICES</p>
        {view.outside.length === 0 ? (
          <Hint>No outside apps or devices yet.</Hint>
        ) : (
          <table style={{ borderCollapse: 'collapse', width: '100%' }}>
            <tbody>
              {view.outside.map((o) => (
                <tr key={o.id} data-outside={o.id}>
                  <td style={tdStyle}>{o.name}</td>
                  {o.unreadable ? (
                    <td style={tdStyle} colSpan={2}>
                      <span data-unreadable style={{ color: '#facc15' }}>
                        {UNREADABLE_ROW}
                      </span>
                    </td>
                  ) : (
                    <>
                      <td style={{ ...tdStyle, color: DIM }}>{kindWords(o)}</td>
                      <td style={tdStyle}>
                        <span style={{ marginRight: 8, wordBreak: 'break-all' }}>{o.clientId}</span>
                        <CopyButton value={o.clientId} ariaLabel={`Copy the id of ${o.name}`} />
                      </td>
                    </>
                  )}
                  <td style={tdStyle}>
                    <div style={{ display: 'flex', gap: 6 }}>
                      {!o.unreadable && (
                        <Btn small aria-label={`EDIT ${o.name}`} onClick={() => setDialog({ app: o })}>
                          EDIT
                        </Btn>
                      )}
                      <Btn small variant="danger" aria-label={`REMOVE ${o.name}`} disabled={remove.busy} onClick={() => setRemoving(o)}>
                        REMOVE
                      </Btn>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        <ChangeOutcome change={remove} />
        {removing && (
          <ConfirmModal
            title="CONFIRM"
            message={removeQuestion(removing.name)}
            confirmLabel="REMOVE"
            danger
            onConfirm={() => {
              const id = removing.id;
              setRemoving(null);
              void remove.run(() => deps.remove(id));
            }}
            onCancel={() => setRemoving(null)}
          />
        )}
        <div style={{ marginTop: 8 }}>
          <Btn small onClick={() => setDialog({ app: null })}>
            ADD AN OUTSIDE APP
          </Btn>
        </div>
      </section>

      <section data-signing-key>
        <p style={rowLabel}>SIGNING KEY</p>
        <Btn small variant="danger" disabled={rotate.busy} onClick={() => void rotate.run((tok) => deps.rotate(tok))}>
          REPLACE AFTER A COMPROMISE…
        </Btn>
        <ChangeOutcome change={rotate} />
        {reimport.length > 0 && (
          <div data-reimport-list style={{ marginTop: 10 }}>
            <Hint style={{ marginBottom: 6 }}>{REIMPORT_LINE}</Hint>
            <a href={view.signingCertificate} download style={linkStyle}>
              DOWNLOAD THE SIGNING CERTIFICATE
            </a>
            <ul style={{ listStyle: 'none', padding: 0, marginTop: 8 }}>
              {reimport.map((d) => (
                <ReimportRow key={d.clientId} device={d} deps={deps} onDone={() => setAcked((xs) => [...xs, d.clientId])} />
              ))}
            </ul>
          </div>
        )}
      </section>

      {dialog && (
        <OutsideAppDialog
          key={dialog.app?.id ?? 'new'}
          app={dialog.app}
          deps={deps.dialog}
          onClose={() => {
            setDialog(null);
            read();
          }}
        />
      )}
    </PageBody>
  );
}
