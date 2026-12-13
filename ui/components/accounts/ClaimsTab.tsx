'use client';

// CLAIMS (geekdojo/geekdojo-brain#1021, ui.md §2.3): the custom claims, each
// with its kind, allowed values, the apps that receive it and EDIT; the
// built-in claims and the names an app reads for its own access, read-only;
// and ADD CLAIM. Read from GET /api/accounts/claims, again whenever the
// people are read again. Until an app can receive claims the tab says so.

import { useMemo, useState } from 'react';
import { Btn, Hint, PageBody, SectionLabel, srOnly, tdStyle, thStyle } from '../kit';
import { getClaims, useRead, type ClaimRow, type Claims } from '../../lib/accounts-defs';
import { go as goTo } from '../profile/PreUpdateSignIn';
import { ClaimDialog, CLAIM_KINDS } from './ClaimDialog';
import { READ_FAILED, useAccounts } from './useAccounts';

export interface ClaimsDeps {
  getClaims: () => Promise<Claims>;
  go: (next: string) => void;
}

const DEFAULT_DEPS: ClaimsDeps = { getClaims, go: goTo };

export const NO_APPS = 'No app can receive claims yet. Claims and their values can be set now, and reach an app once it can receive them.';

export const kindWord = (k: string) => CLAIM_KINDS.find((x) => x.value === k)?.label ?? k;

export function ClaimsTab({ deps = DEFAULT_DEPS }: { deps?: ClaimsDeps }) {
  const { people, follow, error: peopleError } = useAccounts();
  const { data, error } = useRead(deps.getClaims, people, READ_FAILED);
  const changeDeps = useMemo(() => ({ follow, go: deps.go }), [follow, deps.go]);
  const [editing, setEditing] = useState<{ claim?: ClaimRow } | null>(null);
  const appName = (id: string) => data?.apps.find((a) => a.clientId === id)?.name ?? id;

  return (
    <PageBody>
      {(error ?? peopleError) && <Hint warn>{error ?? peopleError}</Hint>}
      {data && (
        <>
          {data.apps.length === 0 && <Hint style={{ margin: '0 0 12px' }}>{NO_APPS}</Hint>}
          <div style={{ display: 'flex', alignItems: 'center' }}>
            <SectionLabel>CUSTOM CLAIMS ({data.claims.length})</SectionLabel>
            <span style={{ marginLeft: 'auto' }}>
              <Btn small onClick={() => setEditing({})}>
                ADD CLAIM
              </Btn>
            </span>
          </div>
          <table style={{ borderCollapse: 'collapse', width: '100%', marginTop: 8 }}>
            <thead>
              <tr>
                <th style={thStyle}>NAME</th>
                <th style={thStyle}>KIND</th>
                <th style={thStyle}>ALLOWED VALUES</th>
                <th style={thStyle}>APPS</th>
                <th style={thStyle}>
                  <span style={srOnly}>ACTIONS</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {data.claims.map((c) => (
                <tr key={c.name} data-claim={c.name}>
                  <td style={tdStyle}>{c.name}</td>
                  <td style={tdStyle}>{kindWord(c.kind)}</td>
                  <td style={tdStyle}>{c.values.length ? c.values.join(', ') : 'Any'}</td>
                  <td style={tdStyle}>{c.clients.length ? c.clients.map(appName).join(', ') : 'None'}</td>
                  <td style={tdStyle}>
                    <Btn small aria-label={`EDIT ${c.name}`} onClick={() => setEditing({ claim: c })}>
                      EDIT
                    </Btn>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          <SectionLabel style={{ marginTop: 20 }}>BUILT IN AND READ BY APPS</SectionLabel>
          <table style={{ borderCollapse: 'collapse', width: '100%', marginTop: 8 }}>
            <tbody>
              {data.fixed.map((f) => (
                <tr key={`${f.app ?? ''}/${f.name}`} data-fixed={f.name}>
                  <td style={tdStyle}>{f.name}</td>
                  <td style={tdStyle}>{f.app ? `Read by ${f.app} for its own access` : 'Built in'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}
      {editing && data && <ClaimDialog claim={editing.claim} apps={data.apps} deps={changeDeps} onClose={() => setEditing(null)} />}
    </PageBody>
  );
}
