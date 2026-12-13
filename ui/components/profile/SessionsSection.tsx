'use client';

// SESSIONS (geekdojo/geekdojo-brain#319, ui.md §3.3): how many browsers are
// signed in, and SIGN OUT EVERYWHERE ELSE, the self Job accounts.sign_out,
// which keeps this browser's session.

import { Btn, FG, SectionLabel } from '../kit';
import { MONO } from '../ui-theme';
import { ChangeOutcome } from '../accounts/ChangeOutcome';
import { useAccountChange } from '../accounts/useAccountChange';
import type { ProfileClient } from '../../lib/profile';
import { browsersSentence, CHANGE_SENT } from './copy';
import { noFollow } from './parts';

export function SessionsSection({
  browsers,
  client,
  go,
  canEnd,
}: {
  browsers: number | null;
  client: Pick<ProfileClient, 'endOtherSessions'>;
  go: (next: string) => void;
  /** False while the pre-update prompt stands in for the sign-in methods. */
  canEnd: boolean;
}) {
  const change = useAccountChange({ follow: noFollow, go });
  return (
    <section style={{ marginBottom: 24 }}>
      <SectionLabel id="sessions">SESSIONS</SectionLabel>
      <div style={{ display: 'flex', gap: 16, alignItems: 'center' }}>
        {browsers !== null && <p style={{ color: FG, fontSize: 11, fontFamily: MONO, margin: 0 }}>{browsersSentence(browsers)}</p>}
        {canEnd && (
          <Btn small disabled={change.busy} onClick={() => change.run(() => client.endOtherSessions())}>
            SIGN OUT EVERYWHERE ELSE
          </Btn>
        )}
      </div>
      <ChangeOutcome change={change} sent={CHANGE_SENT} />
    </section>
  );
}
