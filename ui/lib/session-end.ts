// A console session the api has ended (sign-out elsewhere, a role grant's
// rolechange.ended, the lifetime) answers 401 on every call. The signed-in
// pages must then go to /login instead of keeping stale content up
// (geekdojo/geekdojo-brain#1005, F-1005-24). lib/api.ts reports each 401 here;
// the signed-in layout watches and navigates. A 403 is a signed-in account
// lacking a role and is not reported: that page stays (#1022).

/** The event lib/api.ts raises on a 401. */
export const SESSION_ENDED_EVENT = 'rasputin:session-ended';

/** Where an ended session goes. */
export const SIGN_IN_PAGE = '/login';

// The pages a person reaches signed out. A 401 there is expected and never
// navigates, so /login cannot loop on itself.
const SIGNED_OUT_PAGES = ['/login', '/restore', '/repair', '/trust'];

/** True when path is a page reached signed out. */
export function isSignedOutPage(path: string): boolean {
  return SIGNED_OUT_PAGES.some((p) => path === p || path.startsWith(`${p}/`));
}

/** Raises SESSION_ENDED_EVENT on target when status is 401. */
export function reportStatus(status: number, target: EventTarget): void {
  if (status === 401) target.dispatchEvent(new Event(SESSION_ENDED_EVENT));
}

/**
 * Calls go(SIGN_IN_PAGE) on the first SESSION_ENDED_EVENT raised on target
 * while path() is a signed-in page, and never again. Returns the unsubscribe.
 */
export function watchSessionEnd(target: EventTarget, path: () => string, go: (to: string) => void): () => void {
  let gone = false;
  const onEnded = () => {
    if (gone || isSignedOutPage(path())) return;
    gone = true;
    go(SIGN_IN_PAGE);
  };
  target.addEventListener(SESSION_ENDED_EVENT, onEnded);
  return () => target.removeEventListener(SESSION_ENDED_EVENT, onEnded);
}
