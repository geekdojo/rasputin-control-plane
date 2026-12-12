'use client';

// The Accounts tab's PEOPLE screen (geekdojo/geekdojo-brain#1020, ui.md
// §2.1-2.2): the status strip, WAITING FOR ACCESS, PEOPLE and the person
// drawer on ?id=<opaque id>. A refused read shows the api's sentence and no
// rows. go is how a fresh sign-in's {next} leaves the page (a whole-page
// navigation, since next is an api route); tests pass a recorder.

import { usePathname, useRouter, useSearchParams } from 'next/navigation';
import { useEffect, useMemo, useState } from 'react';
import { Hint, PageBody } from '../kit';
import { getMe } from '../../lib/auth';
import type { PersonRow } from '../../lib/accounts';
import { go as goTo } from '../profile/PreUpdateSignIn';
import { AccountsStrip } from './AccountsStrip';
import { ChangeOutcome } from './ChangeOutcome';
import { GiveAccessDialog } from './GiveAccessDialog';
import { PeopleTable } from './PeopleTable';
import { PersonDrawer } from './PersonDrawer';
import { useAccountChange } from './useAccountChange';
import { useAccounts } from './useAccounts';
import { WaitingList } from './WaitingList';

export function AccountsScreen({ go = goTo }: { go?: (next: string) => void }) {
  const router = useRouter();
  const pathname = usePathname() ?? '';
  const search = useSearchParams();
  const { people, status, waiting, error, follow } = useAccounts();
  const deps = useMemo(() => ({ follow, go }), [follow, go]);
  const change = useAccountChange(deps);
  const [me, setMe] = useState<string | null>(null);
  // The drawer follows ?id=: opening pushes it, and when the URL changes
  // under the page (browser Back or Forward), the open person follows the URL
  // (F-1020-28). Adjusted during render, React's pattern for state that
  // tracks a prop.
  const idParam = search.get('id');
  const [openId, setOpenId] = useState<string | null>(idParam);
  const [seenIdParam, setSeenIdParam] = useState<string | null>(idParam);
  if (idParam !== seenIdParam) {
    setSeenIdParam(idParam);
    setOpenId(idParam);
  }
  const [giving, setGiving] = useState<PersonRow | null>(null);

  useEffect(() => {
    getMe().then(
      (u) => setMe(u?.sub ?? null),
      () => setMe(null),
    );
  }, []);

  const open = (p: PersonRow) => {
    setOpenId(p.id);
    router.push(`${pathname}?id=${encodeURIComponent(p.id)}`);
  };
  const close = () => {
    setOpenId(null);
    router.replace(pathname);
  };

  const waitingRows = (people ?? []).filter((p) => p.waiting);
  const withAccess = (people ?? []).filter((p) => !p.waiting);
  const drawn = openId ? people?.find((p) => p.id === openId) : undefined;

  return (
    <>
      <AccountsStrip status={status} people={people ? people.length : null} waiting={waiting} />
      <PageBody>
        {error && <Hint warn>{error}</Hint>}
        <ChangeOutcome change={change} />
        {people && (
          <>
            <WaitingList waiting={waitingRows} onGiveAccess={setGiving} change={change} />
            <PeopleTable people={withAccess} onOpen={open} change={change} />
          </>
        )}
      </PageBody>
      {giving && (
        <GiveAccessDialog person={giving} emailApps={status?.emailApps ?? []} onClose={() => setGiving(null)} deps={deps} />
      )}
      {drawn && <PersonDrawer person={drawn} me={me} deps={deps} onClose={close} />}
    </>
  );
}
