'use client';

// GROUPS (geekdojo/geekdojo-brain#1021, ui.md §2.3): the flat groups, each
// with how many people are in it (from the people's group ids), ADD GROUP
// (accounts.define_group), and the group's drawer on ?id=<group id>. The
// groups are read again whenever the people are, which useAccounts does on
// every /ws/accounts frame, on reconnect and when a followed Job ends. A
// line under the header says what groups do in this release.

import { usePathname, useRouter, useSearchParams } from 'next/navigation';
import { useMemo, useState } from 'react';
import { Btn, Hint, Input, PageBody, SectionLabel, tdStyle, thStyle } from '../kit';
import { listGroups, requestChange, type Group } from '../../lib/accounts';
import { useRead } from '../../lib/accounts-defs';
import { go as goTo } from '../profile/PreUpdateSignIn';
import { ChangeOutcome } from './ChangeOutcome';
import { GroupDrawer } from './GroupDrawer';
import { READ_FAILED, useAccounts } from './useAccounts';
import { useAccountChange } from './useAccountChange';

export interface GroupsDeps {
  listGroups: () => Promise<Group[]>;
  go: (next: string) => void;
}

const DEFAULT_DEPS: GroupsDeps = { listGroups, go: goTo };

export const GROUPS_LINE = 'No app receives groups in this release. They give no Rasputin role and no access to catalog apps.';

export function GroupsTab({ deps = DEFAULT_DEPS }: { deps?: GroupsDeps }) {
  const router = useRouter();
  const pathname = usePathname() ?? '';
  const openId = useSearchParams().get('id');
  const { people, follow, error: peopleError } = useAccounts();
  const groups = useRead(deps.listGroups, people, READ_FAILED);
  const changeDeps = useMemo(() => ({ follow, go: deps.go }), [follow, deps.go]);
  const change = useAccountChange(changeDeps);
  const [name, setName] = useState('');

  const members = (id: string) => (people ?? []).filter((p) => (p.groupIds ?? []).includes(id));
  const open = (g: Group) => router.push(`${pathname}?id=${encodeURIComponent(g.id)}`);
  const close = () => router.replace(pathname);
  const error = groups.error ?? peopleError;
  const drawn = openId ? groups.data?.find((g) => g.id === openId) : undefined;

  return (
    <PageBody>
      {error && <Hint warn>{error}</Hint>}
      <ChangeOutcome change={change} />
      <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
        <SectionLabel>GROUPS{groups.data ? ` (${groups.data.length})` : ''}</SectionLabel>
        <Input aria-label="New group name" placeholder="group name" value={name} onChange={(e) => setName(e.target.value)} style={{ marginLeft: 'auto', width: 200 }} />
        <Btn
          small
          disabled={change.busy || !name.trim()}
          onClick={() => change.run((token) => requestChange({ kind: 'accounts.define_group', spec: { name: name.trim() } }, token))}
        >
          ADD GROUP
        </Btn>
      </div>
      <Hint style={{ margin: '0 0 12px' }}>{GROUPS_LINE}</Hint>
      {groups.data && people && (
        <table style={{ borderCollapse: 'collapse', width: '100%', marginTop: 8 }}>
          <thead>
            <tr>
              <th style={thStyle}>GROUP</th>
              <th style={thStyle}>MEMBERS</th>
            </tr>
          </thead>
          <tbody>
            {groups.data.map((g) => (
              <tr key={g.id} data-group={g.id}>
                <td style={tdStyle}>
                  <Btn small variant="ghost" onClick={() => open(g)}>
                    {g.name}
                  </Btn>
                </td>
                <td style={tdStyle} data-members>
                  {members(g.id).length}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {drawn && people && <GroupDrawer group={drawn} people={people} deps={changeDeps} onClose={close} />}
    </PageBody>
  );
}
