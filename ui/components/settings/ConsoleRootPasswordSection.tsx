'use client';

// CONSOLE ROOT PASSWORD on Settings → Node access: the change-and-re-apply
// surface (geekdojo/geekdojo-brain#587, decision #558). The form, the
// per-node report and the rules live in components/ConsoleRootPassword so the
// first-run wizard's console_root step asks exactly the same question.

import { SectionLabel } from '../kit';
import { ConsoleRootPassword } from '../ConsoleRootPassword';
import { SECTION } from './routes';

export function ConsoleRootPasswordSection() {
  return (
    <>
      <SectionLabel id={SECTION.consoleRootPassword}>CONSOLE ROOT PASSWORD</SectionLabel>
      <ConsoleRootPassword />
    </>
  );
}
