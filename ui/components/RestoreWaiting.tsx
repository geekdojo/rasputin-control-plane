'use client';

// The restore page's wait for the restarted api (geekdojo/geekdojo-brain#1023).
// After a restore the api exits and comes back on the restored database. This
// re-reads the open GET /api/auth/status every 2 s and moves only on what it
// answers: firstRun:false with ready:true is the restored cluster, ready to
// sign in, and calls onRestored. firstRun:false with ready:false is the
// restored cluster whose sign-in hasn't come up yet. A failed read, or a
// firstRun:true answer (the api from before the restart, still serving), is
// still waiting. There is no deadline: an identity cold start takes minutes,
// and the guidance line says what to do if it never comes back.

import { useEffect, useRef, useState } from 'react';
import { getStatus } from '../lib/auth';
import { DIM, FG } from './kit';

/** How often the status is re-read. */
export const RESTORE_READ_MS = 2000;

export const RESTORE_WAITING = 'WAITING FOR THE CONTROLPLANE…';
export const RESTORE_BACK = "Rasputin is back. Its sign-in isn't ready yet.";
export const RESTORE_GUIDANCE =
  "If Rasputin doesn't come back, restart the control plane; the restore applies on its next start. Nothing on the backup disk was changed.";

export function RestoreWaiting({ onRestored }: { onRestored: () => void }) {
  const [back, setBack] = useState(false);
  // The latest onRestored, so a new function from the parent doesn't restart the reads.
  const restored = useRef(onRestored);
  useEffect(() => {
    restored.current = onRestored;
  }, [onRestored]);

  useEffect(() => {
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const read = async () => {
      if (cancelled) return;
      try {
        const s = await getStatus();
        if (cancelled) return;
        if (!s.firstRun && s.ready) {
          restored.current();
          return;
        }
        setBack(!s.firstRun);
      } catch {
        // Down while it restarts.
        if (cancelled) return;
        setBack(false);
      }
      timer = setTimeout(read, RESTORE_READ_MS);
    };
    timer = setTimeout(read, RESTORE_READ_MS);
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, []);

  return (
    <>
      <p style={{ color: back ? FG : DIM, fontSize: 11, margin: 0 }}>{back ? RESTORE_BACK : RESTORE_WAITING}</p>
      <p style={{ color: DIM, fontSize: 10, lineHeight: 1.6, margin: 0 }}>{RESTORE_GUIDANCE}</p>
    </>
  );
}
