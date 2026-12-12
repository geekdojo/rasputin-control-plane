'use client';

import { useCallback, useEffect, useRef, useState } from 'react';
import { usePathname, useRouter } from 'next/navigation';
import { sameAccess, shellFor } from '../../lib/access';
import { getMe, logout, type CurrentUser } from '../../lib/auth';
import { MeContext } from '../../lib/me-context';
import { openMeWS } from '../../lib/me-ws';
import { ACCESS_REFUSED_EVENT, SIGN_IN_PAGE, watchSessionEnd } from '../../lib/session-end';
import { AccountShell } from '../../components/shell/AccountShell';
import { ConsoleShell } from '../../components/shell/ConsoleShell';
import { MONO } from '../../components/ui-theme';

// The signed-in layout: it reads me, keeps it current, and renders the
// shell me's capabilities pick (geekdojo/geekdojo-brain#1022, ui.md §7) —
// the console shell with view, the account shell without it, and no shell
// (LOADING…) while there is no me. The repair shell is /repair (#321), which
// is outside this layout.
//
// me is re-read on each /ws/me frame, on each /ws/me (re)connect (a frame
// missed while the socket was down), and on each 403 a page's call gets, so a
// capability granted or removed mid-session is followed. A re-read that
// changed nothing replaces nothing, and a re-read that fails goes to /login,
// never keeping the old capabilities (ERR-CLOSED).
export default function AuthedLayout({ children }: { children: React.ReactNode }) {
  const router = useRouter();
  const pathname = usePathname() ?? '/';
  const [me, setMe] = useState<CurrentUser | null>(null);
  const signedIn = me !== null;
  // The newest read wins: an older read answering late never overwrites it.
  const latest = useRef(0);
  // Every failure goes to /login once, however many reads fail.
  const gone = useRef(false);

  const signOut = useCallback(() => {
    latest.current++;
    setMe(null);
    if (gone.current) return;
    gone.current = true;
    router.replace(SIGN_IN_PAGE);
  }, [router]);

  const readMe = useCallback(() => {
    const seq = ++latest.current;
    getMe()
      .then((u) => {
        if (seq !== latest.current) return;
        if (u === null) signOut();
        else setMe((prev) => (sameAccess(prev, u) ? prev : u));
      })
      .catch(() => {
        if (seq === latest.current) signOut();
      });
  }, [signOut]);

  useEffect(() => readMe(), [readMe]);

  // A session the api ends while a page is open (a role grant's
  // rolechange.ended, a sign-out elsewhere) answers 401 on the next call.
  // Go to /login once, rather than keep the stale page up
  // (geekdojo/geekdojo-brain#1005, F-1005-24).
  useEffect(() => watchSessionEnd(window, () => window.location.pathname, (to) => router.replace(to)), [router]);

  // Opened only once there is a me, so a failed first read opens nothing.
  useEffect(() => {
    if (!signedIn) return;
    window.addEventListener(ACCESS_REFUSED_EVENT, readMe);
    const closeMeWS = openMeWS(readMe);
    return () => {
      window.removeEventListener(ACCESS_REFUSED_EVENT, readMe);
      closeMeWS();
    };
  }, [signedIn, readMe]);

  const handleLogout = useCallback(async () => {
    await logout();
    router.replace(SIGN_IN_PAGE);
  }, [router]);

  const shell = shellFor(me);
  if (me === null || shell === 'none') {
    return (
      <div
        style={{
          height: '100vh',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          background: 'var(--rasp-bg)',
          color: 'var(--rasp-dim)',
          fontFamily: MONO,
          fontSize: 12,
          letterSpacing: '0.08em',
        }}
      >
        LOADING…
      </div>
    );
  }

  return (
    <MeContext.Provider value={me}>
      {shell === 'console' ? (
        <ConsoleShell me={me} path={pathname} onLogout={handleLogout}>
          {children}
        </ConsoleShell>
      ) : (
        <AccountShell me={me} path={pathname} onLogout={handleLogout}>
          {children}
        </AccountShell>
      )}
    </MeContext.Provider>
  );
}
