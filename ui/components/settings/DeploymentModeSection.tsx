'use client';

// DEPLOYMENT MODE on Settings → Cluster: the post-setup change of setup.mode,
// the only surface for it once the first-run wizard has completed. Backend:
// POST /api/setup/mode, the endpoint the wizard uses. A change publishes the
// state the api returns to the signed-in layout, so the side nav drops or
// restores Firewall without a reload (geekdojo/geekdojo-brain#242).
//
// The section keeps its own state read rather than taking the layout's: the
// layout swallows its read error, and this section must say when it failed.

import { useEffect, useState } from 'react';
import { FG, Hint, SectionLabel } from '../kit';
import { DeploymentModePicker, MODES } from '../DeploymentModePicker';
import { ConfirmModal } from '../ConfirmModal';
import { errorSentence, getSetupState, setDeploymentMode } from '../../lib/api';
import { usePublishSetupState } from '../../lib/setup-state-context';
import type { DeploymentMode, SetupState } from '../../lib/types';
import { SECTION } from './routes';

// consequenceOf returns the confirm-dialog copy for switching TO `target`.
// The sharp edge is LAN-peer: it idles a live firewall (DHCP + threat detection
// off), which can drop devices offline if Rasputin is the one running the
// network. Copy stays plain-language / vendor-neutral (no "DHCP"/OpenWrt).
export function consequenceOf(target: Exclude<DeploymentMode, ''>, firewallCapable: boolean): {
  message: string;
  danger: boolean;
} {
  if (target === 'lan_peer') {
    if (firewallCapable) {
      return {
        danger: true,
        message:
          'Switching to “Join my existing network” turns your firewall node off — it stops handing out addresses and stops watching for threats. If Rasputin is currently running your network, connected devices — including the one you’re using right now — may drop offline when their address lease renews. Only switch if another router on the network hands out addresses.',
      };
    }
    return {
      danger: false,
      message:
        'Rasputin will run as a device on your existing network. Your current router keeps doing the firewalling — nothing else changes.',
    };
  }
  if (target === 'router') {
    return {
      danger: false,
      message:
        'Rasputin becomes your router — it starts handing out addresses, running the firewall, and watching for threats on its network port.',
    };
  }
  return {
    danger: false,
    message:
      'Rasputin runs its own protected network — it starts handing out addresses, running the firewall, and watching for threats on that network.',
  };
}

export function DeploymentModeSection() {
  const publish = usePublishSetupState();
  const [state, setState] = useState<SetupState | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [pending, setPending] = useState<Exclude<DeploymentMode, ''> | null>(null);

  useEffect(() => {
    let alive = true;
    getSetupState()
      .then((s) => alive && setState(s))
      .catch((e) => alive && setErr(errorSentence(e, "Rasputin couldn't read the deployment mode.")));
    return () => {
      alive = false;
    };
  }, []);

  async function apply(mode: Exclude<DeploymentMode, ''>) {
    setBusy(true);
    setErr(null);
    try {
      const s = await setDeploymentMode(mode);
      setState(s);
      publish(s);
    } catch (e) {
      setErr(errorSentence(e, "The deployment mode wasn't changed."));
    } finally {
      setBusy(false);
      setPending(null);
    }
  }

  const currentLabel = state ? MODES.find((m) => m.id === state.mode)?.label : null;
  const consequence = pending ? consequenceOf(pending, state?.firewallCapable ?? false) : null;

  return (
    <>
      <SectionLabel id={SECTION.deploymentMode}>DEPLOYMENT MODE</SectionLabel>
      <Hint style={{ marginBottom: 16 }}>
        How Rasputin sits on your network. Changing this reconfigures the firewall node — it takes
        effect within a minute or two.{' '}
        {currentLabel && (
          <>
            Currently: <span style={{ color: FG }}>{currentLabel}</span>.
          </>
        )}
      </Hint>

      {state === null && !err && <Hint>Loading…</Hint>}
      {err && <Hint warn>{err}</Hint>}

      {state && (
        <div style={{ maxWidth: 560 }}>
          <DeploymentModePicker
            mode={state.mode}
            firewallCapable={state.firewallCapable}
            busy={busy}
            onSelect={(m) => setPending(m)}
          />
        </div>
      )}

      {pending && consequence && (
        <ConfirmModal
          title="Change deployment mode?"
          message={consequence.message}
          confirmLabel={busy ? 'SWITCHING…' : 'SWITCH MODE'}
          danger={consequence.danger}
          onConfirm={() => apply(pending)}
          onCancel={() => setPending(null)}
        />
      )}
    </>
  );
}
