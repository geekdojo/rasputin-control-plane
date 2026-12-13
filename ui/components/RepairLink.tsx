'use client';

// The /login page's repair link (geekdojo/geekdojo-brain#321): shown in the
// states where signing in can't work from here (lib/repair.ts
// repairLinkShown). A component of its own so the DOM tests render it
// without the page's router.

import { DIM } from './kit';
import { MONO } from './ui-theme';
import type { LoginView } from '../lib/login';
import { REPAIR_LINK_SENTENCE, repairLinkShown } from '../lib/repair';

export function RepairLink({ view }: { view: LoginView }) {
  if (!repairLinkShown(view)) return null;
  return (
    <a href="/repair" style={{ color: DIM, fontSize: 10, fontFamily: MONO, letterSpacing: '0.04em' }}>
      {REPAIR_LINK_SENTENCE}
    </a>
  );
}
