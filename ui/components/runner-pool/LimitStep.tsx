'use client';

import { useState } from 'react';
import { errorSentence } from '../../lib/api';
import { parseLimit, type SetupAccess } from '../../lib/runner-pool';
import type { RunnerPoolView } from '../../lib/types';
import { Btn, DIM, Hint, Input, SectionLabel } from '../kit';
import { jobFailure, type RunOwnerJob } from './jobs';

// The pool page's Job limit section (geekdojo/geekdojo-brain#1233): how many
// jobs run at once, 1 to 64, saved in one click, and PAUSE in one click. No
// worker is kept warm, so none runs while no job is waiting.

export function LimitStep({
  appId,
  view,
  access,
  runJob,
  onChanged,
}: {
  appId: string;
  view: RunnerPoolView;
  access: SetupAccess;
  runJob: RunOwnerJob;
  onChanged: () => void;
}) {
  const members = view.members?.length ?? 0;
  const [limit, setLimit] = useState(String(view.maxRunning > 0 ? view.maxRunning : Math.max(members, 1)));
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState<{ text: string; warn: boolean } | null>(null);
  const parsed = parseLimit(limit);

  async function setMax(maxRunning: number, done: string) {
    setBusy(true);
    setNote(null);
    try {
      const failed = jobFailure(await runJob('runner_pool.set_limit', { appId, maxRunning }));
      setNote(failed ? { text: failed, warn: true } : { text: done, warn: false });
      if (!failed) onChanged();
    } catch (e) {
      setNote({ text: errorSentence(e, 'The limit could not be saved.'), warn: true });
    } finally {
      setBusy(false);
    }
  }

  return (
    <section>
      <SectionLabel>JOB LIMIT</SectionLabel>
      <Hint>No worker runs while no job is waiting.</Hint>
      <Hint>{view.maxRunning > 0 ? `Up to ${view.maxRunning} ${view.maxRunning === 1 ? 'job' : 'jobs'} at once.` : 'Paused: no job runs.'}</Hint>
      <div style={{ display: 'flex', gap: 8, alignItems: 'center', color: DIM, fontSize: 10, margin: '8px 0' }}>
        JOBS AT ONCE
        <Input value={limit} onChange={(e) => setLimit(e.target.value)} inputMode="numeric" aria-label="Jobs at once" style={{ width: 60 }} disabled={!access.limit || busy} />
      </div>
      {!parsed.ok && <Hint warn>{parsed.sentence}</Hint>}
      {access.limit && (
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
          <Btn variant="primary" small disabled={busy || !parsed.ok} onClick={() => parsed.ok && setMax(parsed.n, 'The limit was saved.')}>
            SAVE
          </Btn>
          {view.maxRunning > 0 && (
            <Btn small disabled={busy} onClick={() => setMax(0, 'The pool is paused.')}>
              PAUSE
            </Btn>
          )}
        </div>
      )}
      {note && (
        <Hint warn={note.warn} style={{ marginTop: 6 }}>
          {note.text}
        </Hint>
      )}
    </section>
  );
}
