'use client';

// The console's sign-in launcher (geekdojo/geekdojo-brain#989, Identity 4.7).
// It holds no credential field: SIGN IN goes to /api/auth/signin, which sends
// the browser to the cluster's sign-in page and back. What it shows besides
// that one link is a sentence for why the last sign-in came back (the
// ?signin= value the api sends the browser to), above /login's state
// (lib/login.ts, geekdojo/geekdojo-brain#1023):
//
//   wrong-host  the address to sign in at, and nothing to press
//   not-ready   the not-ready sentence and TRY AGAIN; at first run, the way
//               to restore from a backup
//   name-down   the name-down sentence and TRY AGAIN
//   first-run   the first-run sentence, SIGN IN, CREATE THE FIRST ACCOUNT
//               (/api/auth/signup, the cluster's sign-up page;
//               geekdojo/geekdojo-brain#990) and the way to restore
//   ready       SIGN IN and CREATE ACCOUNT
//
// It is a component of its own, apart from app/login/page.tsx, so the page's
// router and fetches stay out of what the DOM tests render.

import { RefreshCw } from 'lucide-react';
import { DIM, FG, HAIR, HAIR_SOFT, launcherButton, PANEL } from './kit';
import { ACCENT } from './ui-theme';
import { FIRST_RUN_SENTENCE, NAME_DOWN_SENTENCE, wrongHostSentence, type LoginView } from '../lib/login';

/** The reasons the api sends a sign-in back to the launcher for. */
export type SignInReturn =
  | 'failed'
  | 'expired'
  | 'unavailable'
  | 'wrong-host'
  | 'reset-done'
  | 'reset-incomplete'
  | 'reset-failed'
  | 'action-failed'
  | 'method-cancelled';

/** One sentence for each reason. */
export const SIGN_IN_SENTENCES: Record<SignInReturn, string> = {
  failed: 'The sign-in did not complete. Sign in again.',
  expired: 'That sign-in took too long, or was started in another window. Sign in again.',
  unavailable: 'Sign-in is not available right now. Try again once Rasputin has finished starting.',
  'wrong-host': "Sign in from this cluster's own address, the name ending in .local, not an IP address or another name.",
  // A password reset's return (geekdojo/geekdojo-brain#992).
  'reset-done': 'Your password is changed. Sign in with it.',
  'reset-incomplete':
    "Your password is changed, but Rasputin couldn't end your other sign-ins. Ask an administrator to sign you out everywhere.",
  'reset-failed':
    "Rasputin couldn't confirm the password reset. If you chose a new password, sign in with it. Otherwise start the reset again.",
  // A fresh-sign-in action that ran and failed, or could not start.
  'action-failed': "Rasputin couldn't finish the change you signed in again for. Try it again.",
  // A sign-in method the person cancelled adding (geekdojo/geekdojo-brain#1150).
  'method-cancelled': "Nothing was added to your account. You can add a sign-in method when you're ready.",
};

/** The create-account link's label: the first account at first run. */
export function createAccountLabel(firstRun: boolean): string {
  return firstRun ? 'CREATE THE FIRST ACCOUNT' : 'CREATE ACCOUNT';
}

/**
 * The sentence shown while sign-in is not ready: the api's own not-ready
 * sentence (api/internal/api/sites.go), so the console and the doors say the
 * same thing.
 */
export const NOT_READY_SENTENCE =
  "Sign-in isn't available right now. Try again in a moment. If it stays like this, tell whoever runs this cluster.";

/** The ?signin= value, or null for none or one the launcher does not know. */
export function signInReturn(search: string): SignInReturn | null {
  const v = new URLSearchParams(search).get('signin');
  return v !== null && v in SIGN_IN_SENTENCES ? (v as SignInReturn) : null;
}

/** The view a status without the name and host facts gives. */
function viewOf(ready: boolean, firstRun: boolean): LoginView {
  if (!ready) return 'not-ready';
  return firstRun ? 'first-run' : 'ready';
}

const SENTENCE = { color: DIM, fontSize: 11, lineHeight: 1.6, margin: 0 } as const;

/** The TRY AGAIN control: the page re-reads the status only when it is pressed (C20). */
export function TryAgain({ onClick }: { onClick: () => void }) {
  return (
    <button type="button" onClick={onClick} style={{ ...launcherButton(HAIR), background: 'transparent', cursor: 'pointer' }}>
      <RefreshCw size={11} style={{ marginRight: 8, verticalAlign: '-1px' }} />
      TRY AGAIN
    </button>
  );
}

/**
 * The launcher. view is /login's state; without it, ready and firstRun pick
 * not-ready, first-run or ready. signInAt is the wrong-host state's address.
 * onTryAgain, when given, is TRY AGAIN in the not-ready and name-down states.
 */
export function SignInLauncher({
  ready,
  firstRun,
  returned,
  view = viewOf(ready, firstRun),
  signInAt = '',
  onTryAgain,
}: {
  ready: boolean;
  firstRun: boolean;
  returned: SignInReturn | null;
  view?: LoginView;
  signInAt?: string;
  onTryAgain?: () => void;
}) {
  const signIn = view === 'first-run' || view === 'ready';
  const restore = view === 'first-run' || (view === 'not-ready' && firstRun);
  const tryAgain = (view === 'not-ready' || view === 'name-down') && onTryAgain;
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      {returned && (
        <p role="status" style={{ color: '#facc15', fontSize: 11, lineHeight: 1.6, margin: 0 }}>
          {SIGN_IN_SENTENCES[returned]}
        </p>
      )}
      {view === 'wrong-host' && <p style={{ ...SENTENCE, color: FG }}>{wrongHostSentence(signInAt)}</p>}
      {view === 'not-ready' && <p style={SENTENCE}>{NOT_READY_SENTENCE}</p>}
      {view === 'name-down' && <p style={SENTENCE}>{NAME_DOWN_SENTENCE}</p>}
      {view === 'first-run' && <p style={{ ...SENTENCE, color: FG }}>{FIRST_RUN_SENTENCE}</p>}
      {tryAgain && <TryAgain onClick={onTryAgain} />}
      {signIn && (
        <a href="/api/auth/signin" style={{ ...launcherButton(ACCENT), background: PANEL }}>
          SIGN IN
        </a>
      )}
      {signIn && (
        <a href="/api/auth/signup" style={launcherButton(HAIR)}>
          {createAccountLabel(view === 'first-run')}
        </a>
      )}
      {restore && (
        <div style={{ borderTop: `1px solid ${HAIR_SOFT}`, paddingTop: 14, display: 'flex', flexDirection: 'column', gap: 8 }}>
          <p style={SENTENCE}>Bringing this cluster back from a backup disk? Restore it instead of setting up fresh.</p>
          <a href="/restore" style={{ color: FG, fontSize: 11, letterSpacing: '0.1em', border: `1px solid ${HAIR}`, padding: '8px 12px', textDecoration: 'none' }}>
            RESTORE FROM BACKUP →
          </a>
        </div>
      )}
    </div>
  );
}
