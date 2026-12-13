'use client';

// SIGN-IN METHODS (geekdojo/geekdojo-brain#319, ui.md §3.1-3.2). Each add or
// change leaves the page for a fresh sign-in (POST /api/me/sign-in-methods
// answers where to go) and comes back to Profile. REMOVE asks to confirm the
// api's consequence sentence, then leaves for the fresh sign-in at whose
// callback the removal runs. RENAME changes a label in place, as a Job.
//
// ADD A PASSKEY FOR APPS (Bryce, 2026-11-30, note 2) links the console to
// "Your account" at the app door, where an APP SIGN-IN passkey is made: a
// sign-in there, then the fresh sign-in that adds it (F-319-12).
//
// Whether a method can be removed is the api's (removable, removeRefusal:
// the removal Job's own rule); this page holds no copy of the rule. Nothing
// says "backed up": the identity service stores no backup flags.

import { useState, type ReactNode } from 'react';
import { Btn, btnStyle, DIM, FG, Hint, Input, SectionLabel } from '../kit';
import { MONO } from '../ui-theme';
import { ChangeOutcome } from '../accounts/ChangeOutcome';
import { useAccountChange, type AccountChange } from '../accounts/useAccountChange';
import type { Method, ProfileClient, ProfileCredential } from '../../lib/profile';
import {
  APP_PASSKEY_LINK,
  APP_PASSKEY_NOTE,
  CHANGE_SENT,
  CLOCK_NOT_SET,
  CODES_WITH_SECOND_STEP,
  CODES_WITHOUT_SECOND_STEP,
  dateWords,
  METHODS_HEADER,
  NONE,
  PASSKEY_ADD_ON,
  PASSKEYS_NOTE,
  SECOND_STEP_ONLY,
  usedWords,
  WHERE_WORDS,
} from './copy';
import { noFollow, SECOND_STEP_KINDS } from './parts';

type Client = Pick<ProfileClient, 'addMethod' | 'renameCredential' | 'removeCredential'>;

const groupLabel = { color: DIM, fontSize: 10, letterSpacing: '0.1em', fontFamily: MONO, minWidth: 150 } as const;
const cell = { color: FG, fontSize: 11, fontFamily: MONO } as const;
const dim = { color: DIM, fontSize: 10, fontFamily: MONO } as const;

/** One kind's block: its name, a note, its rows and its add button. */
function Group({ name, note, children }: { name: string; note?: string; children: ReactNode }) {
  return (
    <div data-group={name} style={{ margin: '12px 0', display: 'flex', flexDirection: 'column', gap: 6 }}>
      <div style={{ display: 'flex', gap: 12, alignItems: 'baseline' }}>
        <span style={groupLabel}>{name}</span>
        {note && <span style={dim}>{note}</span>}
      </div>
      {children}
    </div>
  );
}

/** REMOVE: enabled exactly when the api says removable, else disabled with its sentence. */
function RemoveButton({ c, change, client }: { c: ProfileCredential; change: AccountChange; client: Client }) {
  return (
    <>
      <Btn
        small
        variant="danger"
        disabled={!c.removable || change.busy}
        onClick={() => change.run((token) => client.removeCredential(c.id, token))}
      >
        REMOVE
      </Btn>
      {!c.removable && c.removeRefusal && <span style={dim}>{c.removeRefusal}</span>}
    </>
  );
}

/** A passkey or security key: its name, where it works, added, used, RENAME and REMOVE. */
function KeyRow({ c, change, client }: { c: ProfileCredential; change: AccountChange; client: Client }) {
  const [renaming, setRenaming] = useState(false);
  const [label, setLabel] = useState(c.label);
  return (
    <div data-credential={c.id} style={{ display: 'flex', flexWrap: 'wrap', gap: 12, alignItems: 'center', paddingLeft: 16 }}>
      {renaming ? (
        <>
          <Input aria-label={`New name for ${c.label || 'this method'}`} value={label} onChange={(e) => setLabel(e.target.value)} />
          <Btn
            small
            disabled={change.busy}
            onClick={async () => {
              await change.run(() => client.renameCredential(c.id, label));
              setRenaming(false);
            }}
          >
            SAVE
          </Btn>
          <Btn small variant="ghost" onClick={() => setRenaming(false)}>
            CANCEL
          </Btn>
        </>
      ) : (
        <>
          <span style={cell}>{c.label || '-'}</span>
          {c.where && <span style={dim}>{WHERE_WORDS[c.where] ?? WHERE_WORDS.unknown}</span>}
          <span style={dim}>added {dateWords(c.createdAt)}</span>
          <span style={dim}>used {usedWords(c.usedAt)}</span>
          <Btn
            small
            onClick={() => {
              setLabel(c.label);
              setRenaming(true);
            }}
          >
            RENAME
          </Btn>
          <RemoveButton c={c} change={change} client={client} />
        </>
      )}
    </div>
  );
}

export function SignInMethods({
  credentials,
  clockSet,
  appDoor,
  client,
  go,
}: {
  credentials: ProfileCredential[];
  clockSet: boolean;
  /** "Your account" at the app door, for ADD A PASSKEY FOR APPS; null hides it. */
  appDoor: string | null;
  client: Client;
  go: (next: string) => void;
}) {
  const change = useAccountChange({ follow: noFollow, go });
  const of = (kind: string) => credentials.filter((c) => c.kind === kind);
  const add = (m: Method) => () => change.run(() => client.addMethod(m));
  const password = of('password')[0];
  const codes = of('recovery_codes')[0];
  const secondStep = credentials.some((c) => SECOND_STEP_KINDS.includes(c.kind));
  const keys = (kind: string, addLabel: string, m: Method) => (
    <>
      {of(kind).length === 0 && <span style={{ ...dim, paddingLeft: 16 }}>{NONE}</span>}
      {of(kind).map((c) => (
        <KeyRow key={c.id} c={c} change={change} client={client} />
      ))}
      {m === 'passkey' && <Hint style={{ paddingLeft: 16 }}>{PASSKEY_ADD_ON}</Hint>}
      <div style={{ paddingLeft: 16 }}>
        <Btn small disabled={change.busy} onClick={add(m)}>
          {addLabel}
        </Btn>
      </div>
    </>
  );

  return (
    <section style={{ marginBottom: 24 }}>
      <SectionLabel id="sign-in-methods">SIGN-IN METHODS</SectionLabel>
      <Hint>{METHODS_HEADER}</Hint>
      <ChangeOutcome change={change} sent={CHANGE_SENT} />

      <Group name="PASSWORD">
        <div style={{ display: 'flex', gap: 12, alignItems: 'center', paddingLeft: 16 }}>
          {password && <span style={dim}>changed {dateWords(password.createdAt)}</span>}
          <Btn small disabled={change.busy} onClick={add('password')}>
            CHANGE PASSWORD
          </Btn>
        </div>
      </Group>

      <Group name="PASSKEYS" note={PASSKEYS_NOTE}>
        {keys('passkey', 'ADD A PASSKEY', 'passkey')}
        {appDoor && (
          <div data-app-passkey style={{ paddingLeft: 16, display: 'flex', flexDirection: 'column', gap: 6 }}>
            <Hint>{APP_PASSKEY_NOTE}</Hint>
            <div>
              <a href={appDoor} style={btnStyle('default', true, false, false)}>
                {APP_PASSKEY_LINK}
              </a>
            </div>
          </div>
        )}
      </Group>

      <Group name="SECURITY KEYS" note={SECOND_STEP_ONLY}>
        {keys('security_key', 'ADD A SECURITY KEY', 'security_key')}
      </Group>

      <Group name="AUTHENTICATOR APP" note={SECOND_STEP_ONLY}>
        {of('authenticator_app').length === 0 && <span style={{ ...dim, paddingLeft: 16 }}>{NONE}</span>}
        {of('authenticator_app').map((c) => (
          <div key={c.id} data-credential={c.id} style={{ display: 'flex', gap: 12, alignItems: 'center', paddingLeft: 16 }}>
            <span style={cell}>{c.label || '-'}</span>
            <span style={dim}>set up {dateWords(c.createdAt)}</span>
            <RemoveButton c={c} change={change} client={client} />
          </div>
        ))}
        <div style={{ paddingLeft: 16 }}>
          {clockSet ? (
            <Btn small disabled={change.busy} onClick={add('authenticator_app')}>
              SET UP
            </Btn>
          ) : (
            <span style={dim}>{CLOCK_NOT_SET}</span>
          )}
        </div>
      </Group>

      <Group name="RECOVERY CODES">
        <div
          data-credential={codes?.id}
          style={{ display: 'flex', flexWrap: 'wrap', gap: 12, alignItems: 'center', paddingLeft: 16 }}
        >
          {codes ? (
            <>
              {codes.remaining !== undefined && codes.total !== undefined && (
                <span style={cell}>
                  {codes.remaining} of {codes.total} left
                </span>
              )}
              <RemoveButton c={codes} change={change} client={client} />
            </>
          ) : (
            <span style={dim}>{NONE}</span>
          )}
          <Btn small disabled={change.busy} onClick={add('recovery_codes')}>
            MAKE NEW CODES
          </Btn>
        </div>
        <Hint style={{ paddingLeft: 16 }}>{secondStep ? CODES_WITH_SECOND_STEP : CODES_WITHOUT_SECOND_STEP}</Hint>
      </Group>
    </section>
  );
}
