'use client';

// The Accounts tab's RADIUS sub-tab (geekdojo/geekdojo-brain#1047, radius.md
// §9), shown while RADIUS is enabled. It reads the shared RADIUS state: the
// status strip, SERVER (the address, its ports and the certificate name,
// each to copy, and this system's certificate to download), in Mode B the
// reservation nudge and the VLAN routing line, DEVICES, password Wi-Fi and
// the Wi-Fi names, who can sign in, and the standing line about each
// device's own admin login. It never holds the switch or any way to turn
// RADIUS off: that is SIGN-IN POLICY's (Bryce, 2026-12-22).

import { useEffect, useState } from 'react';
import { Btn, CopyButton, DIM, EnabledToggle, FG, Hint, PageBody, Textarea } from '../kit';
import { ACCENT, MONO } from '../ui-theme';
import { getSetupState } from '../../lib/api';
import type { DeploymentMode } from '../../lib/types';
import type { RadiusView } from '../../lib/radius';
import { rowLabel } from './AccessChoices';
import { RadiusDevices, type RadiusDevicesDeps } from './RadiusDevices';
import { RadiusJobOutcome, useRadius, useRadiusJob } from './radiusState';

export const RADIUS_OFF = "RADIUS isn't enabled. Turn it on in SIGN-IN POLICY.";
export const KEEP_ADMIN_LOGIN = "Keep each device's own admin login: if Rasputin can't answer, that is how you get back in.";
/** The Mode B routing line, with the api's ports. */
export function vlanLine(v: Pick<RadiusView, 'authPort' | 'accountingPort'>): string {
  return `Gear on another VLAN needs your own routing: UDP ${v.authPort} and ${v.accountingPort} in to this address, and UDP 3799 out to the gear.`;
}
export const WHO_CAN_SIGN_IN =
  "People sign in with their Rasputin account once they have network access. Give it with GIVE ACCESS, or in the person's drawer on PEOPLE.";

export interface RadiusTabDeps {
  getSetupState: () => Promise<{ mode: DeploymentMode }>;
  devices?: RadiusDevicesDeps;
}

const DEFAULT_DEPS: RadiusTabDeps = { getSetupState };

const STRIP: Record<string, string> = { running: 'RUNNING', not_running: 'NOT RUNNING', starting: 'STARTING' };

function Strip({ v }: { v: RadiusView }) {
  const color = v.state === 'running' ? '#4ade80' : v.state === 'not_running' ? '#f87171' : DIM;
  return (
    <div data-radius-strip style={{ display: 'flex', gap: 12, alignItems: 'baseline', marginBottom: 16, fontFamily: MONO }}>
      <span style={{ color, fontSize: 11, letterSpacing: '0.1em' }}>{STRIP[v.state ?? 'starting'] ?? 'STARTING'}</span>
      {v.state === 'not_running' && v.detail && <span style={{ color: FG, fontSize: 11 }}>{v.detail}</span>}
    </div>
  );
}

function Fact({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div style={{ display: 'flex', gap: 12, alignItems: 'center', marginBottom: 6, fontSize: 11, fontFamily: MONO }}>
      <span style={{ color: DIM, minWidth: 150, fontSize: 9, letterSpacing: '0.1em' }}>{label}</span>
      <span style={{ color: FG }}>{children}</span>
    </div>
  );
}

/** The Mode B reservation nudge and the VLAN line; nothing in any other mode. */
function Nudge({ mode, v }: { mode: DeploymentMode | null; v: RadiusView }) {
  const mac = v.controlPlaneMac;
  if (mode !== 'lan_peer') return null;
  return (
    <div data-radius-nudge style={{ margin: '8px 0 12px' }}>
      <Hint>
        Your router gives Rasputin this address. Reserve it for Rasputin in your router
        {mac ? (
          <>
            {' '}(hardware address <span style={{ color: FG }}>{mac}</span>) <CopyButton value={mac} ariaLabel="Copy the hardware address" />
          </>
        ) : null}
        .
      </Hint>
      <Hint style={{ marginTop: 6 }}>{vlanLine(v)}</Hint>
    </div>
  );
}

function WiFiNames({ names }: { names: string[] }) {
  const [text, setText] = useState(names.join('\n'));
  const job = useRadiusJob();
  const list = text
    .split('\n')
    .map((n) => n.trim())
    .filter(Boolean);
  return (
    <section style={{ margin: '16px 0' }}>
      <p style={rowLabel}>WI-FI NAMES</p>
      <Hint style={{ marginBottom: 6 }}>One per line: the Wi-Fi networks a Wi-Fi certificate is set up for.</Hint>
      <Textarea aria-label="Wi-Fi names" rows={3} value={text} onChange={(e) => setText(e.target.value)} style={{ width: 320 }} />
      <div style={{ marginTop: 6 }}>
        <Btn small disabled={job.busy} onClick={() => void job.run('radius.set_wifi_names', { names: list })}>
          SAVE WI-FI NAMES
        </Btn>
      </div>
      <RadiusJobOutcome job={job} />
    </section>
  );
}

function Enabled({ v, deps }: { v: RadiusView; deps: RadiusTabDeps }) {
  const [mode, setMode] = useState<DeploymentMode | null>(null);
  const pw = useRadiusJob();
  useEffect(() => {
    let live = true;
    deps.getSetupState().then(
      (s) => live && setMode(s.mode),
      // A failed read shows no nudge: the address and its COPY still show.
      () => live && setMode(null),
    );
    return () => {
      live = false;
    };
  }, [deps]);
  return (
    <>
      <Strip v={v} />
      <section style={{ margin: '0 0 16px' }}>
        <p style={rowLabel}>SERVER</p>
        {v.controlPlaneIp && (
          <Fact label="ADDRESS">
            {v.controlPlaneIp} <CopyButton value={v.controlPlaneIp} ariaLabel="Copy the address" />
          </Fact>
        )}
        <Fact label="PORTS">
          UDP {v.authPort} for sign-in, UDP {v.accountingPort} for accounting
        </Fact>
        <Fact label="CERTIFICATE NAME">
          {v.certificateName} <CopyButton value={v.certificateName} ariaLabel="Copy the certificate name" />
        </Fact>
        <Nudge mode={mode} v={v} />
        <a href="/mesh-ca.pem" download style={{ color: ACCENT, fontSize: 10, fontFamily: MONO }}>
          DOWNLOAD THIS SYSTEM&apos;S CERTIFICATE
        </a>
      </section>
      <RadiusDevices devices={v.devices} deps={deps.devices} />
      <section style={{ margin: '16px 0' }}>
        <p style={rowLabel}>PASSWORD WI-FI</p>
        <div style={{ display: 'flex', gap: 10, alignItems: 'center' }}>
          <EnabledToggle
            enabled={v.passwordWifi}
            disabled={pw.busy}
            aria-label="Allow network passwords for Wi-Fi"
            onToggle={() => void pw.run('radius.set_password_wifi', { on: !v.passwordWifi })}
          />
          <span style={{ color: FG, fontSize: 11, fontFamily: MONO }}>Allow network passwords for Wi-Fi</span>
        </div>
        <RadiusJobOutcome job={pw} />
      </section>
      <WiFiNames key={v.wifiNames.join('\n')} names={v.wifiNames} />
      <section style={{ margin: '16px 0' }}>
        <p style={rowLabel}>WHO CAN SIGN IN</p>
        <Hint>{WHO_CAN_SIGN_IN}</Hint>
      </section>
      <Hint warn>{KEEP_ADMIN_LOGIN}</Hint>
    </>
  );
}

export function RadiusTab({ deps = DEFAULT_DEPS }: { deps?: RadiusTabDeps }) {
  const { data, error } = useRadius();
  return (
    <PageBody>
      {error && <Hint warn>{error}</Hint>}
      {data && !data.enabled && <Hint>{RADIUS_OFF}</Hint>}
      {data?.enabled && <Enabled v={data} deps={deps} />}
    </PageBody>
  );
}
