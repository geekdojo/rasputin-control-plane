'use client';

// YOUR DEVICES and ADD A DEVICE (geekdojo/geekdojo-brain#1036, ui.md §3.1),
// on Profile and "Your account". The list is read again whenever account is,
// on each /ws/me frame. REMOVE asks to confirm the api's sentence first. The
// app's name, its address and its commands are GET /api/mesh/client's.

import type { ReactNode } from 'react';
import { DIM, FG, Btn, Hint, SectionLabel } from '../kit';
import { MONO } from '../ui-theme';
import { ChangeOutcome } from '../accounts/ChangeOutcome';
import { useAccountChange } from '../accounts/useAccountChange';
import { useRead } from '../../lib/accounts-defs';
import type { CurrentUser } from '../../lib/auth';
import { deviceState, DEVICES_UNREAD, getMeshClient, listMyDevices, removeMyDevice, type MeshClientApp } from '../../lib/devices';
import type { ProfileAccount } from '../../lib/profile';
import { CHANGE_SENT } from './copy';
import { noFollow } from './parts';

export const NO_DEVICES = "You haven't added a device yet.";
export const ADD_ONCE = 'Do this once for each device, while it is on your home network.';
export const NEEDS_ACCESS = 'Available once an administrator gives you access.';
const CLIENT_UNREAD = "The steps can't be read right now. Try again in a moment.";

const line = { color: FG, fontSize: 11, fontFamily: MONO, lineHeight: 1.6 } as const;
const dim = { color: DIM, fontSize: 10, fontFamily: MONO } as const;

function Command({ children }: { children: ReactNode }) {
  return <code style={{ fontFamily: MONO, overflowWrap: 'anywhere', userSelect: 'all' }}>{children}</code>;
}

function Steps({ app }: { app: MeshClientApp }) {
  return (
    <ol style={{ ...line, margin: '8px 0', paddingLeft: 24 }}>
      <li>
        If the device hasn&apos;t opened Rasputin before, open <Command>{`http://${new URL(app.server).hostname}/trust`}</Command> on it and
        install the certificate.
      </li>
      <li>
        Install {app.name}. On a phone, tablet or Mac, get it from the app store. On Windows, download it from the {app.name} website. On Linux,
        run: <Command>{app.install}</Command>
      </li>
      <li>
        Connect it to Rasputin.
        <ul style={{ margin: 0, paddingLeft: 16 }}>
          <li>
            Phone or tablet: in the app&apos;s account settings, choose the custom or alternate server option and enter{' '}
            <Command>{app.server}</Command>.
          </li>
          <li>
            Windows: open Command Prompt and run: <Command>{app.signIn.windows}</Command>
          </li>
          <li>
            Mac: open {app.name}, then open Terminal and run: <Command>{app.signIn.mac}</Command>
          </li>
          <li>Linux: the command in step 2 already did this.</li>
        </ul>
      </li>
      <li>Sign in when it asks. The device appears here when you reload this page.</li>
    </ol>
  );
}

function AddSteps() {
  const { data, error } = useRead(getMeshClient, null, CLIENT_UNREAD);
  if (error) return <Hint warn>{error}</Hint>;
  return (
    data && (
      <>
        <Hint>{ADD_ONCE}</Hint>
        <Steps app={data} />
      </>
    )
  );
}

export function DevicesSection({ me, account, go }: { me: CurrentUser; account: ProfileAccount; go: (next: string) => void }) {
  const change = useAccountChange({ follow: noFollow, go });
  const { data, error } = useRead(listMyDevices, account, DEVICES_UNREAD);
  return (
    <>
      <section style={{ marginBottom: 24 }}>
        <SectionLabel id="your-devices">YOUR DEVICES</SectionLabel>
        <ChangeOutcome change={change} sent={CHANGE_SENT} />
        {error && <Hint warn>{error}</Hint>}
        {data?.length === 0 && <Hint>{NO_DEVICES}</Hint>}
        {data?.map((d) => (
          <div key={d.id} data-device={d.id} style={{ display: 'flex', flexWrap: 'wrap', gap: 12, alignItems: 'center', margin: '6px 0' }}>
            <span style={line}>{d.name || '-'}</span>
            <span style={dim}>{deviceState(d)}</span>
            <Btn
              small
              variant="danger"
              aria-label={`REMOVE ${d.name}`}
              disabled={change.busy}
              onClick={() => change.run((token) => removeMyDevice(d.id, token))}
            >
              REMOVE
            </Btn>
          </div>
        ))}
      </section>
      <section style={{ marginBottom: 24 }}>
        <SectionLabel id="add-a-device">ADD A DEVICE</SectionLabel>
        {me.appAccess === 'none' ? <Hint>{NEEDS_ACCESS}</Hint> : <AddSteps />}
      </section>
    </>
  );
}
