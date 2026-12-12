'use client';

// NETWORK DNS on Settings → Cluster (AA-11 forwarding stub). Lets the control
// plane serve DNS for the whole LAN (Mode B): internal names answered
// authoritatively, everything else forwarded on. The reservation nudge (CP IP
// + MAC) is the durable fix for DHCP moving the CP's address out from under a
// "point your router at Rasputin" setup (ADR-0004 §10).
//
// App names resolve for LAN devices only under the .lan subzone
// (<app>.lan.<cluster>.internal); the bare base domain is the private
// network's name, so the hint names the .lan form.

import { useEffect, useState } from 'react';
import { Btn, CopyButton, DIM, EnabledToggle, FG, Hint, Input, SectionLabel } from '../kit';
import { MONO } from '../ui-theme';
import { errorSentence, getDNSForwarding, setDNSForwarding } from '../../lib/api';
import type { DNSForwarding } from '../../lib/types';
import { SECTION } from './routes';

export function NetworkDNSSection() {
  const [cfg, setCfg] = useState<DNSForwarding | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [upstream, setUpstream] = useState('');

  useEffect(() => {
    let alive = true;
    getDNSForwarding()
      .then((c) => {
        if (!alive) return;
        setCfg(c);
        setUpstream(c.upstream);
      })
      .catch((e) => alive && setErr(errorSentence(e, "Rasputin couldn't read the network DNS settings.")));
    return () => {
      alive = false;
    };
  }, []);

  async function apply(next: { enabled: boolean; upstream: string }) {
    setBusy(true);
    setErr(null);
    try {
      const c = await setDNSForwarding(next);
      setCfg(c);
      setUpstream(c.upstream);
    } catch (e) {
      setErr(errorSentence(e, "The network DNS settings weren't saved."));
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <SectionLabel id={SECTION.networkDNS}>NETWORK DNS</SectionLabel>
      <Hint style={{ marginBottom: 16 }}>
        Let Rasputin answer DNS for your whole network, so app names like{' '}
        <span style={{ color: DIM }}>&lt;app&gt;.lan.&lt;your-cluster&gt;.internal</span> work on every device.
        Rasputin resolves your cluster&apos;s internal names and forwards everything else on to the internet. Off
        by default; most useful when Rasputin is a device on your existing network (Mode B).
      </Hint>

      {cfg === null && !err && <Hint>Loading…</Hint>}

      {cfg && (
        <div style={{ maxWidth: 640 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 12, marginBottom: 12 }}>
            <EnabledToggle enabled={cfg.enabled} onToggle={() => !busy && apply({ enabled: !cfg.enabled, upstream })} />
            <span style={{ color: DIM, fontFamily: MONO, fontSize: 10, letterSpacing: '0.08em' }}>
              {cfg.enabled ? 'ANSWERING DNS' : 'OFF'}
            </span>
          </div>

          {!cfg.enabled && (
            <Hint>
              Turn on to make Rasputin your network&apos;s DNS resolver. You&apos;ll then point your router&apos;s DNS
              at the control plane.
            </Hint>
          )}

          {cfg.enabled && (
            <>
              {cfg.controlPlaneIp && (
                <Hint style={{ marginBottom: 12 }}>
                  Point your router&apos;s DNS server at <span style={{ color: FG }}>{cfg.controlPlaneIp}</span>.
                  {cfg.controlPlaneMac && (
                    <>
                      {' '}To keep it working after a reboot, reserve this address in your router by MAC —{' '}
                      <span style={{ color: FG }}>{cfg.controlPlaneMac}</span>{' '}
                      <CopyButton value={cfg.controlPlaneMac} label="COPY" /> — so the control plane&apos;s address never
                      changes.
                    </>
                  )}
                </Hint>
              )}

              <div style={{ display: 'flex', gap: 8, alignItems: 'center', marginBottom: 8, flexWrap: 'wrap' }}>
                <span style={{ color: DIM, fontSize: 10, minWidth: 150 }}>Forward other lookups to</span>
                <Input value={upstream} onChange={(e) => setUpstream(e.target.value)} placeholder="auto" style={{ width: 180 }} />
                <Btn small disabled={busy} onClick={() => apply({ enabled: true, upstream })}>
                  SAVE
                </Btn>
              </div>

              {cfg.effectiveUpstream && !cfg.fellBack && (
                <Hint>
                  Forwarding to <span style={{ color: FG }}>{cfg.effectiveUpstream}</span>
                  {upstream.trim() === '' && ' (auto)'}.
                </Hint>
              )}
              {cfg.fellBack && (
                <Hint warn>
                  Couldn&apos;t auto-detect a safe upstream on your network, so lookups go to {cfg.effectiveUpstream} for
                  now. Enter your own resolver above if you&apos;d prefer.
                </Hint>
              )}
            </>
          )}
        </div>
      )}

      {err && (
        <Hint warn style={{ marginTop: 8 }}>
          {err}
        </Hint>
      )}
    </>
  );
}
