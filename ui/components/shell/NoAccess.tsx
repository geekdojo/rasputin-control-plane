'use client';

import Link from 'next/link';
import { PROFILE_PATH } from '../../lib/access';
import { ACCENT, MONO } from '../ui-theme';
import { FG, PageBody, PageShell } from '../kit';

/** What a shell shows on a route the person may not see. */
export const NO_ACCESS_SENTENCE = 'An administrator needs to give you access.';

/**
 * The page a shell renders in place of a route the person's capabilities
 * don't allow (geekdojo/geekdojo-brain#1022, ui.md §7): the sentence and a
 * link to Profile. The route's own page is never mounted, so it makes no
 * call. Only the shells use it, so it lives here, built from kit parts.
 */
export function NoAccess({ sentence = NO_ACCESS_SENTENCE }: { sentence?: string }) {
  return (
    <PageShell>
      <PageBody>
        <p style={{ color: FG, fontSize: 12, fontFamily: MONO, lineHeight: 1.6, margin: 0 }}>{sentence}</p>
        <Link
          href={PROFILE_PATH}
          style={{ color: ACCENT, fontSize: 11, fontFamily: MONO, letterSpacing: '0.06em', textDecoration: 'none' }}
        >
          GO TO YOUR PROFILE →
        </Link>
      </PageBody>
    </PageShell>
  );
}
