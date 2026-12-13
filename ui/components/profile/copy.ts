// Every sentence Profile shows (geekdojo/geekdojo-brain#319, ui.md §3.1,
// §3.4), in one place so the tests read the same words the page renders.

import { timeAgo } from '../../lib/time';

export const PROFILE_TITLE = 'PROFILE';

// YOUR ACCOUNT
export const EMAIL_NOTE = 'Ask an administrator to change it.';

// SIGN-IN METHODS
export const METHODS_HEADER = 'Your password works everywhere. A passkey works where you made it.';
/**
 * #219's add-on sentence, verbatim: the sign-in page's rasputinPasskeyAddOn
 * (identity-theme messages_en.properties). It names no provider.
 */
export const PASSKEY_ADD_ON =
  'A passkey is an extra way to sign in. Your password keeps working. A passkey can be kept by a credential provider in your browser, on a security key, or on a phone that scans a QR code.';
export const PASSKEYS_NOTE = 'one tap on its own, or the second step';
export const SECOND_STEP_ONLY = 'second step only';
export const WHERE_WORDS: Record<'home' | 'app' | 'unknown', string> = {
  home: 'HOME SIGN-IN',
  app: 'APP SIGN-IN',
  unknown: 'where it works: unknown',
};
export const CODES_WITH_SECOND_STEP = 'Stand in for your second step, or reset a forgotten password.';
export const CODES_WITHOUT_SECOND_STEP = 'Reset a forgotten password.';
export const CLOCK_NOT_SET = "Authenticator apps can be set up once Rasputin's clock is set.";
export const NONE = 'none';
/** The console's app-side passkey (Bryce, 2026-11-30, note 2): a link to "Your account". */
export const APP_PASSKEY_LINK = 'ADD A PASSKEY FOR APPS';
export const APP_PASSKEY_NOTE = "Add a passkey for one-tap sign-in to apps. You'll sign in at the app sign-in page to add it.";

/**
 * The codes-running-low banner above SIGN-IN METHODS
 * (geekdojo/geekdojo-brain#330), shown when the api marks the codes low.
 */
export function codesLowBanner(n: number): string {
  const codes = n === 1 ? '1 recovery code' : `${n} recovery codes`;
  return `You have ${codes} left, and your account asks for a second step at every sign-in. Make new codes so that losing a device doesn't lock you out.`;
}

// REQUIRE A SECOND STEP
export const REQUIRE_ON = 'Your account asks for a second step at every sign-in.';
export const REQUIRE_OFF = 'Your account signs in without a second step. Turn this on to ask for one at every sign-in.';

// The role-less banner (ui.md §3.4)
export const BANNER_NO_ACCESS =
  "Your account is ready, but an administrator hasn't given you access yet. Until then you can set up how you sign in. Ask an administrator to open Settings → Accounts.";
export const BANNER_ACCESS = 'You have access. Sign in to apps with this account.';

// Outcomes
/** A change Profile sent as a Job: the page re-reads when it is done. */
export const CHANGE_SENT = 'Your change is on its way. This page shows it once it is done.';
/** A read the api could not answer. */
export const PROFILE_UNREAD = "Your account can't be read right now. Try again in a moment.";

// "Your account" at the app door (ui.md §3.5)
export const ACCOUNT_TITLE = 'YOUR ACCOUNT';
/** The passkey nudge, which runs ADD A PASSKEY at the app door. */
export const PASSKEY_NUDGE = 'Add a passkey for one-tap sign-in to apps.';

/**
 * The administrator's line at "Your account": the console is on the home
 * network at https://<cid>.local, and the app door is signin.<cid>.internal
 * (proto.SignInFQDN), so the cluster id is read from the page's own host.
 * Any other host names no address.
 */
export function adminLine(host: string): string {
  const cid = /^signin\.([a-z0-9-]+)\.internal$/i.exec(host)?.[1];
  return cid
    ? `To manage Rasputin, open https://${cid.toLowerCase()}.local on your home network.`
    : 'To manage Rasputin, open its address ending in .local on your home network.';
}

/** SESSIONS: how many browsers are signed in. */
export function browsersSentence(n: number): string {
  return `Signed in on ${n} ${n === 1 ? 'browser' : 'browsers'}.`;
}

/** A date a method was added or set up, such as 1 Nov 2026. */
export function dateWords(ms: number): string {
  return new Date(ms).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' });
}

/** A passkey's "used": how long ago, or "-" until it is used. */
export function usedWords(ms: number | undefined, now: number = Date.now()): string {
  return ms === undefined ? '-' : timeAgo(new Date(ms).toISOString(), now);
}
