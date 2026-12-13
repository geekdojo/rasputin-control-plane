'use client';

import { createContext, useContext, useEffect, useState } from 'react';
import { getWaitingCount, openAccountsWS } from '../../lib/accounts';

// The number of people waiting for access, behind the ACCOUNTS (n) tab badge
// and the dot on the side nav's Settings icon (geekdojo/geekdojo-brain#1022,
// ui.md §1.3). The console shell reads it once and hands it down; nothing
// else fetches it.
//
// The count is GET /api/accounts/waiting, read on every /ws/accounts
// (re)connect and on every frame. It is shown only while the socket is open
// and its newest read succeeded (ERR-CLOSED, ui.md §10): a failed read, or a
// dropped socket, shows no count rather than a stale one, and an answer that
// a newer read or a drop has overtaken is discarded.

/**
 * The waiting count while enabled, or null: not enabled, not read yet, the
 * newest read failed, or the socket is down. Enabled opens /ws/accounts;
 * turning it off (or unmounting) closes the socket.
 */
export function useWaitingCount(enabled: boolean): number | null {
  const [count, setCount] = useState<number | null>(null);

  useEffect(() => {
    if (!enabled) return;
    // Each read and each drop takes the next number; only the read that
    // still holds the newest number may store its answer.
    let latest = 0;
    let live = true;
    const read = () => {
      const seq = ++latest;
      getWaitingCount().then(
        (n) => {
          if (live && seq === latest) setCount(Number.isInteger(n) && n >= 0 ? n : null);
        },
        () => {
          if (live && seq === latest) setCount(null);
        },
      );
    };
    const drop = () => {
      latest++;
      setCount(null);
    };
    const close = openAccountsWS(read, read, drop);
    return () => {
      live = false;
      close();
      setCount(null);
    };
  }, [enabled]);

  return count;
}

/** The waiting count the console shell provides; null (no badge) everywhere else. */
export const WaitingContext = createContext<number | null>(null);

export function useWaiting(): number | null {
  return useContext(WaitingContext);
}
