'use client';

// The person drawer's NETWORK (geekdojo/geekdojo-brain#1047, ui.md §2.8),
// shown while RADIUS is enabled. It reads GET /api/accounts/{id}/network,
// again whenever the shared RADIUS state is read again (on every job's end),
// and a failed read shows the api's sentence and no controls.
//
// Another person's drawer: the network choices, SAVE (exactly the grants the
// drawer shows, F-1047-03), their Wi-Fi certificates with REVOKE, and their
// network password as SET or NOT SET with CLEAR. Your own drawer shows your
// grants as words and keeps REVOKE; you can't change your own network
// access, so it has no SAVE and no CLEAR (F-1047-13). Every change goes
// through the drawer's account change.

import { useState } from 'react';
import { Btn, FG, Hint, tdStyle } from '../kit';
import { requestChange } from '../../lib/accounts';
import { useRead } from '../../lib/accounts-defs';
import { deviceWords, getPersonNetwork, type PersonNetworkView } from '../../lib/radius';
import { rowLabel } from './AccessChoices';
import { NetworkChoices } from './NetworkChoices';
import { choiceOf, grantsOf, grantWords } from './networkGrants';
import { useRadius } from './radiusState';
import type { AccountChange } from './useAccountChange';

export const NETWORK_READ_FAILED = "Rasputin couldn't read this person's network access. Try again.";
export const OWN_NETWORK = "You can't change your own network access.";

export interface PersonNetworkDeps {
  getPersonNetwork: (id: string) => Promise<PersonNetworkView>;
}

const DEFAULT_DEPS: PersonNetworkDeps = { getPersonNetwork };

function Grants({ id, view, change }: { id: string; view: PersonNetworkView; change: AccountChange }) {
  const [choice, setChoice] = useState(() => choiceOf(view.grants));
  return (
    <>
      <NetworkChoices choice={choice} onChange={setChoice} name={`drawer-gear-${id}`} />
      <Btn
        variant="primary"
        small
        disabled={change.busy}
        onClick={() => change.run((token) => requestChange({ kind: 'accounts.set_network', spec: { accountId: id, grants: grantsOf(choice) } }, token))}
      >
        SAVE NETWORK ACCESS
      </Btn>
    </>
  );
}

export function PersonNetwork({
  id,
  own,
  change,
  deps = DEFAULT_DEPS,
}: {
  id: string;
  own: boolean;
  change: AccountChange;
  deps?: PersonNetworkDeps;
}) {
  const radius = useRadius();
  const on = radius.data?.enabled === true;
  if (!on) return null;
  return <PersonNetworkRead id={id} own={own} change={change} deps={deps} again={radius.data} />;
}

function PersonNetworkRead({
  id,
  own,
  change,
  deps,
  again,
}: {
  id: string;
  own: boolean;
  change: AccountChange;
  deps: PersonNetworkDeps;
  /** A new value reads again: the shared RADIUS read, taken on every job's end. */
  again: unknown;
}) {
  const [read] = useState(() => () => deps.getPersonNetwork(id));
  const { data, error } = useRead(read, again, NETWORK_READ_FAILED);
  const revoke = (deviceId: string) => () =>
    change.run((token) => requestChange({ kind: 'accounts.revoke_device_certificate', spec: { accountId: id, deviceId } }, token));
  return (
    <section data-person-network style={{ margin: '16px 0' }}>
      {error && <Hint warn>{error}</Hint>}
      {data && (
        <>
          {own ? (
            <>
              <p style={rowLabel}>NETWORK</p>
              <p style={{ color: FG, fontSize: 11, margin: '0 0 6px' }}>{grantWords(data.grants)}</p>
              <Hint style={{ marginBottom: 8 }}>{OWN_NETWORK}</Hint>
            </>
          ) : (
            <Grants key={data.grants.join(',')} id={id} view={data} change={change} />
          )}
          <p style={{ ...rowLabel, marginTop: 12 }}>WI-FI CERTIFICATES</p>
          {data.devices.length === 0 ? (
            <Hint>No Wi-Fi certificates.</Hint>
          ) : (
            <table style={{ borderCollapse: 'collapse', width: '100%' }}>
              <tbody>
                {data.devices.map((d) => (
                  <tr key={d.id} data-network-device={d.id}>
                    <td style={tdStyle}>{deviceWords(d)}</td>
                    <td style={tdStyle}>
                      <Btn small disabled={change.busy} onClick={revoke(d.id)} aria-label={`REVOKE ${d.name}`}>
                        REVOKE
                      </Btn>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          <p style={{ ...rowLabel, marginTop: 12 }}>NETWORK PASSWORD</p>
          <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
            <span style={{ color: FG, fontSize: 11 }}>{data.passwordSet ? 'SET' : 'NOT SET'}</span>
            {!own && data.passwordSet && (
              <Btn
                small
                disabled={change.busy}
                onClick={() => change.run((token) => requestChange({ kind: 'accounts.clear_network_password', spec: { accountId: id } }, token))}
              >
                CLEAR
              </Btn>
            )}
          </div>
        </>
      )}
    </section>
  );
}
