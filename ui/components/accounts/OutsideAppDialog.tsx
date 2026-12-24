'use client';

// ADD AN OUTSIDE APP and EDIT (geekdojo/geekdojo-brain#1032, Identity 7.8).
// It asks "What is it?" first: a network device signs in by SAML only; a
// server defaults to OIDC, with SAML, the loopback declaration and the
// custom-scheme declaration under ADVANCED. A client secret is write-only:
// the field is masked, GENERATE AND COPY fills it and copies it without ever
// showing it as text, the field is emptied once sent, and it then reads SET.
// The api checks every field, never the browser; its 400 sentence is shown
// verbatim beside the field it names.

import { X } from 'lucide-react';
import { useMemo, useState } from 'react';
import { Btn, DIM, FG, Hint, Input, Textarea } from '../kit';
import { ModalPortal, useModalChrome } from '../modal';
import { MONO } from '../ui-theme';
import { errorSentence } from '../../lib/api';
import type { ChangeAnswer } from '../../lib/accounts';
import {
  OutsideRefusal,
  type OutsideApp,
  type OutsideBody,
  type OutsideClientType,
  type OutsideKind,
  type OutsideProtocol,
  type OutsideShape,
} from '../../lib/outside-apps';
import { generateSharedSecret, type RandomBytes } from '../../lib/radius';
import { go as goTo } from '../profile/PreUpdateSignIn';
import { rowLabel } from './AccessChoices';
import { ChangeOutcome } from './ChangeOutcome';
import { CHANGE_FAILED, useAccountChange } from './useAccountChange';

export const WHAT_IS_IT = 'What is it?';

export interface OutsideDialogDeps {
  rand?: RandomBytes;
  /** Copies a generated secret; the default is the clipboard. */
  copy: (value: string) => Promise<void>;
  add: (body: OutsideBody) => Promise<ChangeAnswer>;
  edit: (id: string, body: OutsideBody) => Promise<ChangeAnswer>;
}

const noFollow = () => {};
const lines = (s: string) =>
  s
    .split('\n')
    .map((l) => l.trim())
    .filter(Boolean);

const fieldLabel = { color: DIM, fontSize: 9, letterSpacing: '0.1em', fontFamily: MONO, margin: '8px 0 4px' } as const;

/** A labelled field, with the api's sentence beside it when the refusal names it. */
function Field({ name, label, error, children }: { name: string; label: string; error: { field?: string; sentence: string } | null; children: React.ReactNode }) {
  return (
    <div data-field={name}>
      <p style={fieldLabel}>{label}</p>
      {children}
      {error && error.field === name && (
        <Hint warn style={{ marginTop: 4 }}>
          <span data-field-error={name}>{error.sentence}</span>
        </Hint>
      )}
    </div>
  );
}

function Choice<T extends string>({ label, value, options, onChange }: { label: string; value: T; options: Array<[T, string]>; onChange: (v: T) => void }) {
  return (
    <div role="radiogroup" aria-label={label} style={{ display: 'flex', gap: 14, color: FG, fontSize: 11, fontFamily: MONO }}>
      {options.map(([v, words]) => (
        <label key={v} style={{ display: 'inline-flex', gap: 6 }}>
          <input type="radio" name={label} aria-label={words} checked={value === v} onChange={() => onChange(v)} />
          {words}
        </label>
      ))}
    </div>
  );
}

export function OutsideAppDialog({ app, deps, onClose }: { app: OutsideApp | null; deps: OutsideDialogDeps; onClose: () => void }) {
  const { initialFocusRef } = useModalChrome({ open: true, onClose });
  const s = app?.settings;
  const [kind, setKind] = useState<OutsideKind | null>(app?.kind ?? null);
  const [protocol, setProtocol] = useState<OutsideProtocol>(app?.protocol ?? 'oidc');
  const [shape, setShape] = useState<OutsideShape>(app?.shape ?? 'role');
  const [client, setClient] = useState<OutsideClientType>(s?.client ?? 'public');
  const [name, setName] = useState(s?.name ?? app?.name ?? '');
  const [entityId, setEntityId] = useState(s?.entityId ?? '');
  const [acs, setAcs] = useState((s?.acs ?? []).join('\n'));
  const [roleAttribute, setRoleAttribute] = useState(s?.roleAttribute ?? '');
  const [redirects, setRedirects] = useState((s?.redirectUris ?? []).join('\n'));
  const [postLogout, setPostLogout] = useState((s?.postLogoutRedirectUris ?? []).join('\n'));
  const [loopback, setLoopback] = useState(s?.loopback ?? false);
  const [scheme, setScheme] = useState(s?.scheme ?? '');
  const [advanced, setAdvanced] = useState(false);
  const [secret, setSecret] = useState('');
  const [secretSet, setSecretSet] = useState(app?.secretSet ?? false);
  const [refusal, setRefusal] = useState<{ field?: string; sentence: string } | null>(null);
  const change = useAccountChange(useMemo(() => ({ follow: noFollow, go: goTo }), []));
  const saml = kind === 'device' || protocol === 'saml';

  const generate = () => {
    const v = generateSharedSecret(deps.rand);
    setSecret(v);
    void deps.copy(v).catch(() => {
      // A clipboard that refuses leaves the value in the field to paste by hand.
    });
  };

  const submit = () => {
    const typed = secret;
    setSecret('');
    setRefusal(null);
    const body: OutsideBody = { kind: kind ?? 'server', protocol: saml ? 'saml' : 'oidc', shape: saml ? 'role' : shape, name: name.trim() };
    if (saml) {
      Object.assign(body, { entityId: entityId.trim(), acs: lines(acs), roleAttribute: roleAttribute.trim() });
    } else {
      Object.assign(body, { client, redirectUris: lines(redirects), postLogoutRedirectUris: lines(postLogout), loopback, scheme: scheme.trim() });
      if (client === 'secret' && typed) body.secret = typed;
    }
    void change.run(async () => {
      try {
        const ans = app ? await deps.edit(app.id, body) : await deps.add(body);
        if (body.secret) setSecretSet(true);
        return ans;
      } catch (e) {
        if (e instanceof OutsideRefusal && e.field) {
          setRefusal({ field: e.field, sentence: errorSentence(e, CHANGE_FAILED) });
          return { type: 'jobs', jobs: [] };
        }
        throw e;
      }
    });
  };

  const title = app ? `EDIT ${app.name}` : 'ADD AN OUTSIDE APP';
  return (
    <ModalPortal>
      <div onClick={onClose} aria-hidden style={{ position: 'fixed', inset: 0, background: 'rgba(0,0,0,0.6)', zIndex: 1000 }} />
      <div
        role="dialog"
        aria-modal="true"
        aria-label={title}
        data-outside-dialog
        style={{
          position: 'fixed',
          inset: 0,
          margin: 'auto',
          height: 'fit-content',
          maxHeight: '90vh',
          overflowY: 'auto',
          zIndex: 1001,
          background: 'var(--rasp-panel)',
          border: '1px solid rgba(var(--rasp-fg-rgb),0.18)',
          padding: 24,
          width: 460,
          fontFamily: MONO,
        }}
      >
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
          <p style={rowLabel}>{title}</p>
          <button
            ref={initialFocusRef as React.RefObject<HTMLButtonElement | null>}
            type="button"
            onClick={onClose}
            aria-label="Close"
            style={{ background: 'none', border: 'none', cursor: 'pointer', padding: 0 }}
          >
            <X size={14} color="var(--rasp-dim)" />
          </button>
        </div>
        {!app && (
          <Field name="kind" label={WHAT_IS_IT} error={refusal}>
            <Choice<OutsideKind>
              label={WHAT_IS_IT}
              value={kind ?? ('' as OutsideKind)}
              options={[
                ['server', 'A server or app'],
                ['device', 'A network device'],
              ]}
              onChange={(v) => {
                setKind(v);
                if (v === 'device') setProtocol('saml');
                else setProtocol('oidc');
              }}
            />
          </Field>
        )}
        {kind && (
          <>
            <Field name="name" label="NAME" error={refusal}>
              <Input aria-label="Name" value={name} onChange={(e) => setName(e.target.value)} />
            </Field>
            {kind === 'device' && <Hint style={{ marginTop: 8 }}>A network device signs in by SAML.</Hint>}
            {saml ? (
              <>
                <Field name="entityId" label="ENTITY ID" error={refusal}>
                  <Input aria-label="Entity ID" value={entityId} disabled={!!app} onChange={(e) => setEntityId(e.target.value)} />
                </Field>
                <Field name="acs" label="SIGN-IN RETURN ADDRESSES (ACS), ONE PER LINE" error={refusal}>
                  <Textarea aria-label="ACS addresses" value={acs} onChange={(e) => setAcs(e.target.value)} />
                </Field>
                <Field name="roleAttribute" label="ROLE ATTRIBUTE NAME (OPTIONAL)" error={refusal}>
                  <Input aria-label="Role attribute name" value={roleAttribute} onChange={(e) => setRoleAttribute(e.target.value)} />
                </Field>
              </>
            ) : (
              <>
                <Field name="shape" label="ACCESS COMES FROM" error={refusal}>
                  <Choice<OutsideShape>
                    label="Access comes from"
                    value={shape}
                    options={[
                      ['role', 'A role'],
                      ['groups', 'Group names'],
                    ]}
                    onChange={setShape}
                  />
                </Field>
                <Field name="client" label="HOW IT PROVES ITSELF" error={refusal}>
                  <Choice<OutsideClientType>
                    label="How it proves itself"
                    value={client}
                    options={[
                      ['public', 'PKCE'],
                      ['secret', 'A client secret'],
                    ]}
                    onChange={setClient}
                  />
                </Field>
                {client === 'secret' && (
                  <Field name="secret" label="CLIENT SECRET" error={refusal}>
                    <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                      <Input
                        aria-label="Client secret"
                        type="password"
                        autoComplete="off"
                        placeholder={secretSet ? 'Leave empty to keep the saved secret' : 'Client secret'}
                        value={secret}
                        onChange={(e) => setSecret(e.target.value)}
                      />
                      <Btn small onClick={generate}>
                        GENERATE AND COPY
                      </Btn>
                      {secretSet && <span data-secret-set style={{ color: DIM, fontSize: 10 }}>SET</span>}
                    </div>
                  </Field>
                )}
                <Field name="redirectUris" label="SIGN-IN RETURN ADDRESSES, ONE PER LINE" error={refusal}>
                  <Textarea aria-label="Return addresses" value={redirects} onChange={(e) => setRedirects(e.target.value)} />
                </Field>
                <Field name="postLogoutRedirectUris" label="SIGN-OUT RETURN ADDRESSES (OPTIONAL), ONE PER LINE" error={refusal}>
                  <Textarea aria-label="Sign-out return addresses" value={postLogout} onChange={(e) => setPostLogout(e.target.value)} />
                </Field>
              </>
            )}
            {kind === 'server' && !app && (
              <div style={{ marginTop: 10 }}>
                <Btn small variant="ghost" aria-expanded={advanced} onClick={() => setAdvanced((a) => !a)}>
                  ADVANCED
                </Btn>
              </div>
            )}
            {kind === 'server' && (advanced || (app && (protocol === 'saml' || loopback || !!scheme))) && (
              <div data-advanced style={{ marginTop: 8, display: 'flex', flexDirection: 'column', gap: 6, color: FG, fontSize: 11 }}>
                <label style={{ display: 'inline-flex', gap: 6 }}>
                  <input
                    type="checkbox"
                    aria-label="It signs in by SAML"
                    checked={protocol === 'saml'}
                    disabled={!!app}
                    onChange={(e) => setProtocol(e.target.checked ? 'saml' : 'oidc')}
                  />
                  It signs in by SAML
                </label>
                {protocol === 'oidc' && (
                  <>
                    <label style={{ display: 'inline-flex', gap: 6 }}>
                      <input type="checkbox" aria-label="It signs in at this computer's own address" checked={loopback} onChange={(e) => setLoopback(e.target.checked)} />
                      It signs in at this computer&apos;s own address (http://127.0.0.1)
                    </label>
                    <Field name="scheme" label="ITS OWN ADDRESS SCHEME (OPTIONAL)" error={refusal}>
                      <Input aria-label="Address scheme" placeholder="com.example.app" value={scheme} onChange={(e) => setScheme(e.target.value)} />
                    </Field>
                  </>
                )}
              </div>
            )}
            <ChangeOutcome change={change} />
            <div style={{ display: 'flex', gap: 8, marginTop: 12, justifyContent: 'flex-end' }}>
              <Btn small onClick={onClose}>
                CANCEL
              </Btn>
              <Btn small variant="primary" disabled={change.busy || !name.trim()} onClick={submit}>
                {app ? 'SAVE' : 'ADD'}
              </Btn>
            </div>
          </>
        )}
      </div>
    </ModalPortal>
  );
}
