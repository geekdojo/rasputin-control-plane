'use client';

// The role-less banner (geekdojo/geekdojo-brain#319, ui.md §3.4): a live
// region, so a screen reader announces the swap when a /ws/me frame brings
// access. It shows only for an account with no Rasputin role whose app access
// was read: with appAccess absent nothing is known, so nothing is said.

import { FG } from '../kit';
import { accentA, MONO } from '../ui-theme';
import type { CurrentUser } from '../../lib/auth';
import { roleNamesOf } from '../../lib/access';
import { BANNER_ACCESS, BANNER_NO_ACCESS } from './copy';

const SENTENCES: Readonly<Record<string, string>> = { none: BANNER_NO_ACCESS, user: BANNER_ACCESS, admin: BANNER_ACCESS };

export function AccessBanner({ me }: { me: Pick<CurrentUser, 'roleNames' | 'appAccess'> }) {
  if ((roleNamesOf(me.roleNames) ?? []).length > 0 || !me.appAccess) return null;
  const sentence = SENTENCES[me.appAccess];
  if (!sentence) return null;
  return (
    <div
      role="status"
      style={{
        padding: '8px 12px',
        marginBottom: 16,
        background: accentA(0.08),
        border: `1px solid ${accentA(0.3)}`,
        color: FG,
        fontSize: 11,
        fontFamily: MONO,
        lineHeight: 1.6,
      }}
    >
      {sentence}
    </div>
  );
}
