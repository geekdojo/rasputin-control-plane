'use client';

// The Accounts tab's PEOPLE screen (geekdojo/geekdojo-brain#1020, ui.md
// §2.1-2.2): the status strip, WAITING FOR ACCESS, PEOPLE and the person
// drawer on ?id=<opaque id>. A refused read shows the api's sentence and no
// rows. go is how a fresh sign-in's {next} leaves the page (a whole-page
// navigation, since next is an api route); tests pass a recorder. The groups
// are read once the people are and again whenever they are (a fact, never a
// timer), for the person drawer's GROUPS (geekdojo/geekdojo-brain#1197). The
// role table and operations are read the same way (useRoles,
// geekdojo/geekdojo-brain#1290).

import { usePathname, useRouter, useSearchParams } from 'next/navigation';
import { useEffect, useMemo, useState } from 'react';
import { Hint, PageBody } from '../kit';
import { getMe } from '../../lib/auth';
import { readGroups, type GroupsRead, type PersonRow } from '../../lib/accounts';
import { useRead } from '../../lib/accounts-defs';
import { go as goTo } from '../profile/PreUpdateSignIn';
import { AccountsStrip } from './AccountsStrip';
import { ChangeOutcome } from './ChangeOutcome';
import { GiveAccessDialog } from './GiveAccessDialog';
import { PeopleTable } from './PeopleTable';
import { PersonDrawer } from './PersonDrawer';
import { useAccountChange } from './useAccountChange';
import { READ_FAILED, useAccounts } from './useAccounts';
import { DEFAULT_ROLES_DEPS, useRoles, type RolesDeps } from './useRoles';
import { WaitingList } from './WaitingList';

export interface AccountsScreenDeps {
  readGroups: () => Promise<GroupsRead>;
  /** The role reads; the api's by default. */
  roles?: RolesDeps;
}

const DEFAULT_DEPS: AccountsScreenDeps = { readGroups, roles: DEFAULT_ROLES_DEPS };

/** A read that never answers: the groups wait until the people are read. */
const notYet = () => new Promise<GroupsRead>(() => {});

export function AccountsScreen({ go = goTo, deps: screenDeps = DEFAULT_DEPS }: { go?: (next: string) => void; deps?: AccountsScreenDeps }) {
  const router = useRouter();
  const pathname = usePathname() ?? '';
  const search = useSearchParams();
  const { people, status, waiting, error, follow } = useAccounts();
  const deps = useMemo(() => ({ follow, go }), [follow, go]);
  const change = useAccountChange(deps);
  const peopleRead = people !== null;
  const readGroupsNow = useMemo(() => (peopleRead ? screenDeps.readGroups : notYet), [peopleRead, screenDeps.readGroups]);
  const groupsRead = useRead(readGroupsNow, people, READ_FAILED);
  const groups = useMemo(() => ({ data: groupsRead.data?.groups ?? null, error: groupsRead.error }), [groupsRead]);
  const roles = useRoles(people, screenDeps.roles);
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
            <PeopleTable people={withAccess} onOpen={open} change={change} namer={roles} />
          </>
        )}
      </PageBody>
      {giving && (
        <GiveAccessDialog person={giving} emailApps={status?.emailApps ?? []} onClose={() => setGiving(null)} roles={roles} deps={deps} />
      )}
      {drawn && people && <PersonDrawer person={drawn} people={people} groups={groups} me={me} roles={roles} deps={deps} onClose={close} />}
    </>
  );
}
