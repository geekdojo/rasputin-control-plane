'use client';

// The app drawer's SIGN-IN section (geekdojo/geekdojo-brain#1027): the switch
// that turns an app's sign-in with Rasputin accounts on or off, the
// confirmation turning it on asks for, and, for an app whose owner pastes the
// settings in, the two values to paste. No secret is ever shown here. For an
// app whose first user becomes its administrator it also shows the
// administrators-first window, and reopens it (geekdojo/geekdojo-brain#1028).
// While sign-in is on it says what signing a person out does to the app
// (geekdojo/geekdojo-brain#1029).

import { ClipboardList } from 'lucide-react';
import { useEffect, useState } from 'react';
import { errorSentence } from '../lib/api';
import {
  getAppSSO,
  ownerSecretLine,
  ownerValues,
  reopenAdminsFirst,
  setAppSSO,
  ssoSwitchLabel,
  WINDOW_OPEN_LINE,
  WINDOW_REOPEN_LINE,
  type AppSSOState,
} from '../lib/app-sso';
import { ConfirmModal } from './ConfirmModal';
import { Btn, CopyButton, DIM, EnabledToggle, FG, Hint, Input, LinkBtn, SectionLabel } from './kit';

const READ_FAILED = "This app's sign-in could not be read. Reopen the app to try again.";
const SWITCH_FAILED = "This app's sign-in could not be switched. Try again.";
const REOPEN_FAILED = 'The window could not be reopened. Try again.';

function OwnerValue({ label, value }: { label: string; value: string }) {
  return (
    <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginTop: 6 }}>
      <span style={{ color: DIM, fontSize: 9, width: 64 }}>{label}</span>
      {/* The value is copied verbatim into the app, so it sits in a read-only field. */}
      <Input value={value} readOnly aria-readonly="true" aria-label={label} style={{ flex: 1, fontSize: 10 }} />
      <CopyButton value={value} label="COPY" ariaLabel={`Copy ${label.toLowerCase()}`} />
    </div>
  );
}

export function AppSignIn({ appId, appName }: { appId: string; appName: string }) {
  const [state, setState] = useState<AppSSOState | null>(null);
  const [readError, setReadError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [confirm, setConfirm] = useState<{ sentence: string; stateToken: string } | null>(null);
  const [note, setNote] = useState<{ text: string; warn: boolean; jobId?: string } | null>(null);

  useEffect(() => {
    getAppSSO(appId)
      .then(setState)
      .catch((e) => setReadError(errorSentence(e, READ_FAILED)));
  }, [appId]);

  async function send(on: boolean, stateToken?: string) {
    setBusy(true);
    setNote(null);
    try {
      const a = await setAppSSO(appId, on, stateToken);
      if (a.type === 'confirm') {
        setConfirm({ sentence: a.sentence, stateToken: a.stateToken });
      } else if (a.type === 'jobs') {
        setState((s) => (s ? { ...s, on } : s));
        setNote({
          text: on
            ? 'Turning sign-in on. The app redeploys to sign people in with their Rasputin accounts.'
            : 'Turning sign-in off. The app redeploys with its own login.',
          warn: false,
          jobId: a.jobs[0],
        });
      }
    } catch (e) {
      setNote({ text: errorSentence(e, SWITCH_FAILED), warn: true });
    } finally {
      setBusy(false);
    }
  }

  async function reopen() {
    setBusy(true);
    setNote(null);
    try {
      const jobId = await reopenAdminsFirst(appId);
      setState((s) => (s ? { ...s, adminsFirst: 'open' } : s));
      setNote({ text: 'Reopening this app to administrators first.', warn: false, jobId });
    } catch (e) {
      setNote({ text: errorSentence(e, REOPEN_FAILED), warn: true });
    } finally {
      setBusy(false);
    }
  }

  if (readError) {
    return (
      <div>
        <SectionLabel>SIGN-IN</SectionLabel>
        <Hint warn>{readError}</Hint>
      </div>
    );
  }
  if (!state) return null;
  const values = ownerValues(state);
  const secretLine = ownerSecretLine(state);
  return (
    <div>
      <SectionLabel>SIGN-IN</SectionLabel>
      <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
        <EnabledToggle
          enabled={state.on}
          onToggle={() => {
            if (!busy) void send(!state.on);
          }}
          aria-label={`Sign-in with Rasputin accounts for ${appName}`}
          title={state.on ? 'Click to give this app back its own login' : 'Click to sign in with Rasputin accounts'}
        />
        <span style={{ color: FG, fontSize: 10 }}>{busy ? 'saving…' : ssoSwitchLabel(state.on)}</span>
      </div>
      {values && (
        <div style={{ marginTop: 8 }}>
          <Hint>Paste these into this app&apos;s sign-in settings.</Hint>
          {values.issuer ? (
            <OwnerValue label="ISSUER" value={values.issuer} />
          ) : (
            <Hint warn style={{ marginTop: 6 }}>
              This cluster&apos;s sign-in addresses are off, so there is no issuer to paste yet.
            </Hint>
          )}
          <OwnerValue label="CLIENT ID" value={values.clientId} />
        </div>
      )}
      {secretLine && <Hint style={{ marginTop: 6 }}>{secretLine}</Hint>}
      {/* What signing out does to this app, in the api's own sentences (geekdojo/geekdojo-brain#1029). */}
      {state.on &&
        (state.signOut?.lines ?? []).map((line) => (
          <Hint key={line} style={{ marginTop: 6 }}>
            {line}
          </Hint>
        ))}
      {/* The window means nothing while the app uses its own login (F-1028-11). */}
      {state.on && state.adminsFirst === 'open' && <Hint style={{ marginTop: 6 }}>{WINDOW_OPEN_LINE}</Hint>}
      {state.on && state.adminsFirst === 'closed' && (
        <div style={{ marginTop: 8 }}>
          <Btn small disabled={busy} onClick={() => void reopen()}>
            REOPEN FOR ADMINISTRATORS FIRST
          </Btn>
          <Hint style={{ marginTop: 4 }}>{WINDOW_REOPEN_LINE}</Hint>
        </div>
      )}
      {note && (
        <Hint warn={note.warn} style={{ marginTop: 6 }}>
          <span role="status">{note.text}</span>
        </Hint>
      )}
      {note?.jobId && (
        <div style={{ marginTop: 6 }}>
          <LinkBtn href={`/tasks?id=${encodeURIComponent(note.jobId)}`} small aria-label="View the sign-in task">
            <ClipboardList size={10} /> VIEW TASK
          </LinkBtn>
        </div>
      )}
      {confirm && (
        <ConfirmModal
          title="TURN ON SIGN-IN"
          message={confirm.sentence}
          confirmLabel="TURN ON"
          onConfirm={() => void send(true, confirm.stateToken)}
          onCancel={() => setConfirm(null)}
        />
      )}
    </div>
  );
}
