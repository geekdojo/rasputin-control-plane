// /login's state (geekdojo/geekdojo-brain#1023): one of five, picked from
// GET /api/auth/status alone, in this precedence. The page handles a
// signed-in person before it asks.
//
//   wrong-host  the page was reached at an address sign-in can't use
//   not-ready   sign-in can't start now
//   name-down   sign-in is ready, but its name isn't known to be published
//   first-run   no first administrator yet
//   ready       anything else
//
// The api decides wrong-host with the predicate the sign-in itself uses; the
// browser never works it out from its own address.

import type { AuthStatus } from './auth';

export type LoginView = 'wrong-host' | 'not-ready' | 'name-down' | 'first-run' | 'ready';

/** The facts loginView reads. */
export type LoginFacts = Pick<AuthStatus, 'ready' | 'firstRun' | 'wrongHost' | 'signInNameUp'>;

export function loginView(s: LoginFacts): LoginView {
  if (s.wrongHost === true) return 'wrong-host';
  if (!s.ready) return 'not-ready';
  // Fail closed: only a status that says the name is up reads up; an
  // absent fact is name-down.
  if (s.signInNameUp !== true) return 'name-down';
  if (s.firstRun) return 'first-run';
  return 'ready';
}

/** What /login says in each state that has a sentence of its own. */
export const FIRST_RUN_SENTENCE = 'The first account becomes the administrator.';
export const NAME_DOWN_SENTENCE =
  "Sign-in isn't reachable right now. Rasputin is still running; an administrator can see why on the alerts page.";

/** The wrong-host sentence, naming the address to sign in at. */
export function wrongHostSentence(signInAt: string): string {
  return `Sign in at ${signInAt}. This address can't be used to sign in.`;
}

/** When the status can't be read: the api didn't answer, or answered an error. */
export const API_UNREACHABLE_SENTENCE =
  "Rasputin isn't answering. If it was just switched on or restarted, wait for it to finish starting, then try again.";
export const STATUS_ERROR_SENTENCE = "Rasputin couldn't check whether sign-in is ready. Try again.";
