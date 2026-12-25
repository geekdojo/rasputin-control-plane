'use client';

// GIVE ACCESS (ui.md §2.2, D14, C12): the person's sign-in name and email,
// "This email address is theirs.", apps and devices (default User), the
// Rasputin roles, a set (default none; geekdojo/geekdojo-brain#1290) and
// groups, each with the roles it gives
// (geekdojo/geekdojo-brain#1197). Every grant is its own Job, sent as
// one batch so one fresh sign-in covers every privileged grant (plan,
// "Separate requests for each grant" rejected). While RADIUS is enabled a
// NETWORK block pre-ticks "Join the network" with no gear access
// (geekdojo/geekdojo-brain#1047), and its grants are the batch's last Job.

import { useEffect, useState } from 'react';
import { Btn, DIM, Drawer, FG, Hint } from '../kit';
import { MONO } from '../ui-theme';
import { errorSentence } from '../../lib/api';
import { listGroups, requestChanges, type Change, type Group, type PersonRow } from '../../lib/accounts';
import { AccessChoices, rowLabel } from './AccessChoices';
import { ChangeOutcome } from './ChangeOutcome';
import { NetworkChoices } from './NetworkChoices';
import { DEFAULT_NETWORK_CHOICE, grantsOf } from './networkGrants';
import { useRadiusOn } from './radiusState';
import { rolesWords } from './roleSets';
import { emailAppsSentence } from './state';
import { useAccountChange, type ChangeDeps } from './useAccountChange';
import type { Roles } from './useRoles';

const GROUPS_FAILED = "Rasputin couldn't read the groups. Access can still be given without them.";

/**
 * The changes a GIVE ACCESS sends, in order. set_roles carries the chosen
 * set, sorted, and goes only with a role chosen from a readable table
 * (roles is then non-null).
 */
export function giveAccessChanges(
  id: string,
  choice: { apps: string; roles: readonly string[] | null; groupIds: string[]; emailTheirs: boolean; network?: string[] },
): Change[] {
  const out: Change[] = [];
  if (choice.apps) out.push({ kind: 'accounts.grant_access', spec: { accountId: id, level: choice.apps } });
  if (choice.roles?.length) out.push({ kind: 'accounts.set_roles', spec: { accountId: id, roles: [...new Set(choice.roles)].sort() } });
  if (choice.groupIds.length) out.push({ kind: 'accounts.set_groups', spec: { accountId: id, groupIds: choice.groupIds } });
  if (choice.emailTheirs) out.push({ kind: 'accounts.confirm_email', spec: { accountId: id } });
  if (choice.network?.length) out.push({ kind: 'accounts.set_network', spec: { accountId: id, grants: choice.network } });
  return out;
}

export function GiveAccessDialog({
  person,
  emailApps,
  onClose,
  roles: read,
  deps,
}: {
  person: PersonRow;
  emailApps: string[];
  onClose: () => void;
  /** The role table and operations, read once for the screen. */
  roles: Roles;
  deps: ChangeDeps;
}) {
  const [apps, setApps] = useState('user');
  const [roles, setRoles] = useState<string[]>([]);
  const [emailTheirs, setEmailTheirs] = useState(false);
  const [groups, setGroups] = useState<Group[]>([]);
  const [groupsErr, setGroupsErr] = useState<string | null>(null);
  const [chosen, setChosen] = useState<string[]>([]);
  const change = useAccountChange(deps);
  const radiusOn = useRadiusOn();
  const [network, setNetwork] = useState(DEFAULT_NETWORK_CHOICE);

  useEffect(() => {
    let live = true;
    listGroups().then(
      (gs) => live && setGroups(gs),
      (e: unknown) => live && setGroupsErr(errorSentence(e, GROUPS_FAILED)),
    );
    return () => {
      live = false;
    };
  }, []);

  const changes = giveAccessChanges(person.id, {
    apps,
    roles: read.table ? roles : null,
    groupIds: chosen,
    emailTheirs,
    network: radiusOn ? grantsOf(network) : undefined,
  });
  const appsNote = !person.emailConfirmed && !emailTheirs ? emailAppsSentence(emailApps, person) : null;

  return (
    <Drawer title={`GIVE ACCESS TO ${person.username}`} onClose={onClose}>
      <div style={{ flex: 1, overflowY: 'auto', padding: '16px 20px', fontFamily: MONO }}>
        <p style={{ color: FG, fontSize: 11, margin: '0 0 14px' }}>
          {person.username}
          {person.email ? ` · ${person.email}` : ''}
        </p>
        {person.email && !person.emailConfirmed && (
          <div style={{ marginBottom: 12 }}>
            <p style={rowLabel}>EMAIL</p>
            <label style={{ display: 'flex', gap: 8, color: FG, fontSize: 11 }}>
              <input type="checkbox" aria-label="This email address is theirs." checked={emailTheirs} onChange={(e) => setEmailTheirs(e.target.checked)} />
              This email address is theirs.
            </label>
            <Hint>Apps receive it only once this is ticked. Not needed to give access.</Hint>
            {appsNote && <Hint>{appsNote}</Hint>}
          </div>
        )}
        <AccessChoices person={person} apps={apps} onApps={setApps} roles={roles} onRoles={setRoles} read={read} />
        {(groups.length > 0 || groupsErr) && (
          <fieldset style={{ border: 'none', padding: 0, margin: '0 0 12px' }}>
            <legend style={rowLabel}>GROUPS</legend>
            {groupsErr && <Hint warn>{groupsErr}</Hint>}
            {groups.map((g) => (
              <label key={g.id} style={{ display: 'inline-flex', gap: 6, marginRight: 14, color: FG, fontSize: 11 }}>
                <input
                  type="checkbox"
                  aria-label={`Group ${g.name}`}
                  checked={chosen.includes(g.id)}
                  onChange={(e) => setChosen((c) => (e.target.checked ? [...c, g.id] : c.filter((x) => x !== g.id)))}
                />
                {g.name}
                {(g.roles ?? []).length > 0 && <span style={{ color: DIM }}>{rolesWords(g.roles ?? [], read)}</span>}
              </label>
            ))}
          </fieldset>
        )}
        {radiusOn && <NetworkChoices choice={network} onChange={setNetwork} name="give-access-gear" />}
        <ChangeOutcome change={change} />
      </div>
      <div style={{ display: 'flex', gap: 8, justifyContent: 'flex-end', padding: '12px 20px' }}>
        <Btn onClick={onClose}>CANCEL</Btn>
        <Btn
          variant="primary"
          disabled={change.busy || changes.length === 0}
          onClick={() => change.run((token) => requestChanges(changes, token))}
        >
          GIVE ACCESS
        </Btn>
      </div>
    </Drawer>
  );
}
