'use client';

// PEOPLE (ui.md §2.1): every account with access, every role it holds (its
// own and its groups', D30, geekdojo/geekdojo-brain#1197), apps and devices,
// sign-in methods, last sign-in and STATE, a word. The filter runs in the
// browser: no name or email ever enters a URL. UNLOCK shows on a LOCKED row
// and ENABLE on a TURNED OFF one.

import { useState } from 'react';
import { Btn, Input, SectionLabel, srOnly, tdStyle, thStyle } from '../kit';
import { ACCENT, MONO } from '../ui-theme';
import { SECTION } from '../settings/routes';
import { requestChange, type PersonRow } from '../../lib/accounts';
import { rolesWords, type RoleNamer } from './roleSets';
import { appsWord, lastSignInWords, personState, signInWords } from './state';
import type { AccountChange } from './useAccountChange';

function matches(p: PersonRow, q: string): boolean {
  const n = q.trim().toLowerCase();
  return !n || [p.username, p.displayName, p.email].some((s) => s.toLowerCase().includes(n));
}

export function PeopleTable({
  people,
  onOpen,
  change,
  namer,
}: {
  people: PersonRow[];
  onOpen: (p: PersonRow) => void;
  change: AccountChange;
  /** How a role is named (useRoles). */
  namer: RoleNamer;
}) {
  const [filter, setFilter] = useState('');
  const shown = people.filter((p) => matches(p, filter));
  const act = (p: PersonRow, kind: 'accounts.unlock' | 'accounts.enable') =>
    change.run((token) => requestChange({ kind, spec: { accountId: p.id } }, token));

  return (
    <section>
      <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
        <SectionLabel id={SECTION.people}>PEOPLE ({people.length})</SectionLabel>
        <Input
          aria-label="Filter people"
          placeholder="filter people"
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
          style={{ marginLeft: 'auto', width: 200 }}
        />
      </div>
      <table style={{ borderCollapse: 'collapse', width: '100%', marginTop: 8 }}>
        <thead>
          <tr>
            <th style={thStyle}>NAME</th>
            <th style={thStyle}>ROLE</th>
            <th style={thStyle}>APPS &amp; DEVICES</th>
            <th style={thStyle}>SIGN-IN</th>
            <th style={thStyle}>LAST SIGN-IN</th>
            <th style={thStyle}>STATE</th>
            <th style={thStyle}>
              <span style={srOnly}>ACTIONS</span>
            </th>
          </tr>
        </thead>
        <tbody>
          {shown.map((p) => {
            const state = personState(p);
            return (
              <tr key={p.id} data-person={p.id}>
                <td style={tdStyle}>
                  <button
                    type="button"
                    onClick={() => onOpen(p)}
                    style={{ background: 'none', border: 'none', padding: 0, color: ACCENT, cursor: 'pointer', fontFamily: MONO, fontSize: 10 }}
                  >
                    {p.username}
                  </button>{' '}
                  {p.displayName}
                </td>
                <td style={tdStyle} data-role>
                  {rolesWords(p.effectiveRoles ?? [], namer)}
                </td>
                <td style={tdStyle}>{appsWord(p.appAccess)}</td>
                <td style={tdStyle}>{signInWords(p.signIn)}</td>
                <td style={tdStyle}>{lastSignInWords(p.lastSignIn)}</td>
                <td style={tdStyle} data-state>
                  {state}
                </td>
                <td style={tdStyle}>
                  {state === 'LOCKED' && (
                    <Btn small disabled={change.busy} onClick={() => act(p, 'accounts.unlock')}>
                      UNLOCK
                    </Btn>
                  )}
                  {state === 'TURNED OFF' && (
                    <Btn small disabled={change.busy} onClick={() => act(p, 'accounts.enable')}>
                      ENABLE
                    </Btn>
                  )}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </section>
  );
}
