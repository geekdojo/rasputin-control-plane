'use client';

// BMC on Settings → Node access — settings-driven backend selection (wiki
// design/control-plane/bmc-settings.md §7). Hard on/off: the cluster has no
// BMC until an operator explicitly selects one here; the mock is an ordinary
// explicit selection for dev. The picker renders the api-served supported
// list.

import { useEffect, useRef, useState } from 'react';
import { Btn, DIM, FG, HAIR, Hint, Input, SectionLabel, Select, Tok } from '../kit';
import { ConfirmModal } from '../ConfirmModal';
import { ACCENT, MONO } from '../ui-theme';
import {
  errorSentence,
  getBMCBackends,
  getBMCConfig,
  listNodes,
  probeBMC,
  setBMCConfig,
  type BMCProbeResult,
} from '../../lib/api';
import { awaitJobOutcome, isTerminal } from '../../lib/job-outcome';
import { taskHref } from '../../lib/task-focus';
import type { BMCBackendInfo, BMCConfigView, Job, Node } from '../../lib/types';
import { SECTION } from './routes';

/** The bitscope address map as typed: blank is an empty map; anything else must be JSON. */
export function parseAddressMap(text: string): { ok: boolean; targets: unknown } {
  if (!text.trim()) return { ok: true, targets: [] };
  try {
    return { ok: true, targets: JSON.parse(text) };
  } catch {
    return { ok: false, targets: [] };
  }
}

// Shown before a BMC host is chosen or moved (geekdojo/geekdojo-brain#1233).
export const BMC_HOST_POOL_LINE =
  'The node you pick as BMC host is kept out of runner pools for good, even if the BMC later moves to another node or is switched off.';

export function BMCSection() {
  const [backends, setBackends] = useState<BMCBackendInfo[]>([]);
  const [current, setCurrent] = useState<BMCConfigView | null>(null);
  const [nodes, setNodes] = useState<Node[]>([]);
  const [err, setErr] = useState<string | null>(null);

  // Form state (staged until APPLY).
  const [kind, setKind] = useState('');
  const [hostNode, setHostNode] = useState('');
  const [mockTargets, setMockTargets] = useState<Set<string>>(new Set());
  const [bsDev, setBsDev] = useState('');
  const [bsUnlock, setBsUnlock] = useState('');
  const [bsUnlockSet, setBsUnlockSet] = useState(false);
  const [bsMapJSON, setBsMapJSON] = useState('');
  const [tpEndpoint, setTpEndpoint] = useState('');
  const [tpUser, setTpUser] = useState('root');
  const [tpPass, setTpPass] = useState('');
  const [tpPassSet, setTpPassSet] = useState(false);
  const [tpPin, setTpPin] = useState('');
  const [tpRedetect, setTpRedetect] = useState('');
  const [tpSlots, setTpSlots] = useState<Record<number, string>>({ 1: '', 2: '', 3: '', 4: '' });
  const [tpProbing, setTpProbing] = useState(false);
  const [tpProbe, setTpProbe] = useState<BMCProbeResult | null>(null);
  const [tpAccepted, setTpAccepted] = useState(false);

  const [confirming, setConfirming] = useState(false);
  const [busy, setBusy] = useState(false);
  const [jobNote, setJobNote] = useState<string | null>(null);
  // The configure job whose outcome failed or could not be read, for the Tasks link.
  const [failedJob, setFailedJob] = useState<string | null>(null);
  // Aborted on unmount, so a wait for the job's outcome ends with the section.
  const waits = useRef<AbortController | null>(null);

  const reload = () =>
    Promise.all([getBMCBackends(), getBMCConfig(), listNodes()])
      .then(([b, c, n]) => {
        setBackends(b);
        setCurrent(c);
        setNodes(n);
        seedForm(c);
        setErr(null);
      })
      .catch((e) => setErr(errorSentence(e, "Rasputin couldn't read the BMC settings.")));

  function seedForm(c: BMCConfigView) {
    setKind(c.backend ?? '');
    setHostNode(c.hostNodeId ?? '');
    const cfg = (c.config ?? {}) as Record<string, unknown>;
    if (c.backend === 'mock' && Array.isArray(cfg.targets)) {
      setMockTargets(new Set(cfg.targets.filter((t): t is string => typeof t === 'string')));
    } else {
      setMockTargets(new Set());
    }
    if (c.backend === 'bitscope') {
      setBsDev(typeof cfg.dev === 'string' ? cfg.dev : '');
      setBsUnlockSet(cfg.unlockSet === true);
      setBsMapJSON(Array.isArray(cfg.targets) ? JSON.stringify(cfg.targets, null, 2) : '');
    } else {
      setBsDev('');
      setBsUnlockSet(false);
      setBsMapJSON('');
    }
    setBsUnlock('');

    if (c.backend === 'turingpi') {
      setTpEndpoint(typeof cfg.endpoint === 'string' ? cfg.endpoint : '');
      setTpUser(typeof cfg.user === 'string' ? cfg.user : 'root');
      setTpPassSet(cfg.passSet === true);
      setTpPin(typeof cfg.pin === 'string' ? cfg.pin : '');
      // The api decides this, not the form: a stored selection that cannot be
      // dispatched any more says so in one sentence, shown as written.
      setTpRedetect(c.redetectReason ?? '');
      const slots: Record<number, string> = { 1: '', 2: '', 3: '', 4: '' };
      if (Array.isArray(cfg.targets)) {
        for (const t of cfg.targets as Array<{ node_id?: string; slot?: number }>) {
          if (t && typeof t.slot === 'number' && typeof t.node_id === 'string') slots[t.slot] = t.node_id;
        }
      }
      setTpSlots(slots);
    } else {
      setTpEndpoint('');
      setTpUser('root');
      setTpPassSet(false);
      setTpPin('');
      setTpRedetect('');
      setTpSlots({ 1: '', 2: '', 3: '', 4: '' });
    }
    setTpPass('');
  }

  useEffect(() => {
    void reload();
    const ac = new AbortController();
    waits.current = ac;
    return () => ac.abort();
  }, []);

  // Discovery, not a form field. The probe runs on the BMC-host agent
  // with no credentials: mDNS is link-local so only that node can resolve
  // the board's name, and an unauthenticated 401 identifies the board
  // before a password exists. The operator accepts the pin we captured
  // rather than reading one out of openssl themselves.
  // Two-step by necessity, one press by design.
  //
  // Finding the board needs no credentials; reading its slots does. We
  // must not send a password to a board whose key the operator has not
  // accepted — pinning to something captured on the same unverified
  // handshake would authorise whatever answered.
  //
  // The first build made that an implicit second press of the same
  // button, which reads as the button not working (Bryce, bench
  // 2026-07-29). So the board now gets an explicit accept, exactly like
  // ssh asking about an unknown host key, and accepting runs the
  // credentialed half straight away.
  async function runProbe(acceptedPin?: string) {
    setTpProbing(true);
    setErr(null);
    try {
      const res = await probeBMC({
        kind: 'turingpi',
        endpoint: tpEndpoint.trim() || undefined,
        user: tpUser.trim() || undefined,
        pass: tpPass || undefined,
        pin: acceptedPin,
      });
      setTpProbe(res);
      if (!res.ok) return;
      if (res.endpoint) setTpEndpoint(res.endpoint);
      if (res.slots?.length) {
        setTpSlots((prev) => {
          const next = { ...prev };
          for (const sl of res.slots ?? []) {
            if (sl.nodeId) next[sl.slot] = sl.nodeId;
          }
          return next;
        });
      }
      return res;
    } catch (e) {
      setErr(errorSentence(e, "Rasputin couldn't detect the board."));
    } finally {
      setTpProbing(false);
    }
  }

  async function detectBoard() {
    setTpProbe(null);
    setTpAccepted(false);
    await runProbe(tpPin.trim() || undefined);
  }

  // Accepting is the trust decision, so it is its own act — and it is
  // the only thing that lets a credential leave this cluster.
  async function acceptKey() {
    const pin = tpProbe?.pin;
    if (!pin) return;
    setTpPin(pin);
    // Whatever was stored before, the board has now been detected and its key
    // accepted, which is exactly what clears a "detect the board again" state.
    setTpRedetect('');
    setTpAccepted(true);
    await runProbe(pin);
  }

  function buildConfig(): unknown {
    if (kind === 'mock') return { targets: [...mockTargets] };
    if (kind === 'bitscope') {
      const cfg: Record<string, unknown> = { targets: parseAddressMap(bsMapJSON).targets };
      if (bsDev.trim()) cfg.dev = bsDev.trim();
      if (bsUnlock) cfg.unlock = bsUnlock; // empty = keep stored (write-only)
      return cfg;
    }
    if (kind === 'turingpi') {
      const targets = Object.entries(tpSlots)
        .filter(([, id]) => id.trim() !== '')
        .map(([slot, id]) => ({ node_id: id, slot: Number(slot) }));
      const cfg: Record<string, unknown> = {
        targets,
        endpoint: tpEndpoint.trim(),
        user: tpUser.trim(),
      };
      if (tpPin.trim()) cfg.pin = tpPin.trim();
      if (tpPass) cfg.pass = tpPass; // empty = keep stored (write-only)
      return cfg;
    }
    return undefined;
  }

  // APPLY checks what the form can check before anything is sent.
  function requestApply() {
    setJobNote(null);
    setFailedJob(null);
    if (kind === 'bitscope' && !parseAddressMap(bsMapJSON).ok) {
      setErr('The address map is not valid JSON.');
      return;
    }
    setErr(null);
    setConfirming(true);
  }

  async function apply() {
    const signal = waits.current?.signal;
    setBusy(true);
    setErr(null);
    setJobNote(null);
    setFailedJob(null);
    let job: Job;
    try {
      job = await setBMCConfig({
        kind: kind || 'none',
        hostNodeId: hostNode || undefined,
        config: kind ? buildConfig() : undefined,
      });
    } catch (e) {
      setErr(errorSentence(e, "The BMC change wasn't applied."));
      setBusy(false);
      setConfirming(false);
      return;
    }
    setConfirming(false);
    // The outcome comes from the job's own events on /ws/jobs, not a timer;
    // the push is bounded server-side, so the wait ends.
    let final = job;
    if (!isTerminal(job.status)) {
      try {
        final = await awaitJobOutcome(job.id, { signal });
      } catch {
        if (signal?.aborted) return;
        setErr("Rasputin couldn't read how the BMC change ended.");
        setFailedJob(job.id);
        setBusy(false);
        return;
      }
    }
    // Re-read first: a successful reload clears the section's warning, and
    // the outcome below must outlive it.
    await reload();
    if (final.status === 'succeeded') {
      setJobNote(kind ? 'Applied — BMC controls now follow the advertised targets.' : 'BMC is off.');
    } else {
      setErr("The BMC change didn't apply.");
      setFailedJob(job.id);
    }
    setBusy(false);
  }

  const pinned = current?.pinnedNode;
  const activeLabel =
    current?.backend
      ? `${current.backend.toUpperCase()} via ${current.hostNodeId ?? '?'}`
      : 'OFF';

  return (
    <>
      <SectionLabel id={SECTION.bmc}>BMC / POWER &amp; CONSOLE</SectionLabel>
      <Hint style={{ marginBottom: 16 }}>
        Out-of-band power control and serial console for nodes reached by a BMC. Off until a
        backend is selected here — controls appear only for nodes the BMC host advertises.
        Currently: <Tok>{activeLabel}</Tok>
      </Hint>

      {pinned && (
        <Hint warn style={{ marginBottom: 12 }}>
          BMC is pinned by RASPUTIN_BMC_BACKEND on node {pinned} — remove the env var and restart
          that agent to manage it here.
        </Hint>
      )}

      {!pinned && current !== null && (
        <div style={{ maxWidth: 560, display: 'flex', flexDirection: 'column', gap: 10 }}>
          <label htmlFor="bmc-backend" style={{ color: DIM, fontFamily: MONO, fontSize: 10, letterSpacing: '0.08em' }}>
            BACKEND
            <Select id="bmc-backend" value={kind} onChange={(e) => setKind(e.target.value)} style={{ display: 'block', marginTop: 4, width: '100%' }}>
              <option value="">None (BMC off)</option>
              {backends.map((b) => (
                <option key={b.kind} value={b.kind} disabled={b.status !== 'available'}>
                  {b.label}
                  {b.status !== 'available' ? ' — coming later' : ''}
                </option>
              ))}
            </Select>
          </label>

          {kind && (
            <label htmlFor="bmc-host-node" style={{ color: DIM, fontFamily: MONO, fontSize: 10, letterSpacing: '0.08em' }}>
              BMC HOST NODE (owns the bus)
              <Select id="bmc-host-node" value={hostNode} onChange={(e) => setHostNode(e.target.value)} style={{ display: 'block', marginTop: 4, width: '100%' }}>
                <option value="">— select a node —</option>
                {nodes.map((n) => (
                  <option key={n.id} value={n.id}>
                    {n.id} ({n.role})
                  </option>
                ))}
              </Select>
            </label>
          )}
          {/* Read on load, not on select: reload() would reseed the form and
              drop what the owner typed (geekdojo/geekdojo-brain#1229). */}
          {kind && hostNode && current.hostJobWarnings?.[hostNode] && <Hint warn>{current.hostJobWarnings[hostNode]}</Hint>}
          {kind && hostNode && current.hostRefusals?.[hostNode] && <Hint warn>{current.hostRefusals[hostNode]}</Hint>}
          {/* Before a host is chosen or moved: the api bars every node that
              has been the BMC host from runner pools for good
              (geekdojo/geekdojo-brain#1233). */}
          {kind && (!current.hostNodeId || hostNode !== current.hostNodeId) && <Hint>{BMC_HOST_POOL_LINE}</Hint>}

          {kind === 'mock' && (
            <div>
              <div style={{ color: DIM, fontFamily: MONO, fontSize: 10, letterSpacing: '0.08em', marginBottom: 4 }}>
                TARGETS (nodes the mock pretends to reach)
              </div>
              {nodes.map((n) => (
                <label key={n.id} style={{ display: 'flex', alignItems: 'center', gap: 8, color: FG, fontFamily: MONO, fontSize: 11, padding: '2px 0' }}>
                  <input
                    type="checkbox"
                    aria-label={n.id}
                    checked={mockTargets.has(n.id)}
                    onChange={(e) => {
                      const next = new Set(mockTargets);
                      if (e.target.checked) next.add(n.id);
                      else next.delete(n.id);
                      setMockTargets(next);
                    }}
                  />
                  {n.id}
                </label>
              ))}
            </div>
          )}

          {kind === 'bitscope' && (
            <>
              <label htmlFor="bmc-serial-device" style={{ color: DIM, fontFamily: MONO, fontSize: 10, letterSpacing: '0.08em' }}>
                SERIAL DEVICE
                <Input id="bmc-serial-device" value={bsDev} onChange={(e) => setBsDev(e.target.value)} placeholder="/dev/ttyS0" style={{ display: 'block', marginTop: 4, width: '100%' }} />
              </label>
              <label htmlFor="bmc-unlock" style={{ color: DIM, fontFamily: MONO, fontSize: 10, letterSpacing: '0.08em' }}>
                UNLOCK SEQUENCE {bsUnlockSet ? '(set — leave blank to keep)' : '(blank = factory default)'}
                <Input id="bmc-unlock" type="password" value={bsUnlock} onChange={(e) => setBsUnlock(e.target.value)} placeholder={bsUnlockSet ? '••••••••' : 'UnLockMe'} style={{ display: 'block', marginTop: 4, width: '100%' }} />
              </label>
              <label style={{ color: DIM, fontFamily: MONO, fontSize: 10, letterSpacing: '0.08em' }}>
                ADDRESS MAP (JSON rows: {'{"pos":"A-0","node_id":"…"}'})
                <textarea
                  value={bsMapJSON}
                  onChange={(e) => setBsMapJSON(e.target.value)}
                  aria-label="Address map JSON"
                  rows={6}
                  spellCheck={false}
                  style={{
                    display: 'block', marginTop: 4, width: '100%', background: 'transparent',
                    border: `1px solid ${HAIR}`, color: FG, fontFamily: MONO, fontSize: 11, padding: 8,
                  }}
                />
              </label>
            </>
          )}

          {kind === 'turingpi' && (
            <>
              <label htmlFor="bmc-username" style={{ color: DIM, fontFamily: MONO, fontSize: 10, letterSpacing: '0.08em' }}>
                BMC USERNAME
                <Input id="bmc-username" value={tpUser} onChange={(e) => setTpUser(e.target.value)} placeholder="root" style={{ display: 'block', marginTop: 4, width: '100%' }} />
              </label>
              <label htmlFor="bmc-password" style={{ color: DIM, fontFamily: MONO, fontSize: 10, letterSpacing: '0.08em' }}>
                BMC PASSWORD {tpPassSet ? '(set — leave blank to keep)' : ''}
                <Input id="bmc-password" type="password" value={tpPass} onChange={(e) => setTpPass(e.target.value)} placeholder={tpPassSet ? '••••••••' : 'turing'} style={{ display: 'block', marginTop: 4, width: '100%' }} />
              </label>
              {/* Typing a new password here reads like a reset. It is not: the
                  field is what Rasputin signs in with, so a value the board does
                  not already have only makes every request fail. */}
              <Hint>
                The BMC&rsquo;s current root password. Rasputin stores it to talk to the board; it does not change the
                password on the board. To change it, run <Tok>passwd</Tok> on the BMC over SSH, then enter the new one here.
              </Hint>
              {/* The board ships root/turing and its BMC also serves SSH, so
                  factory credentials on a LAN-reachable board are real exposure
                  — say so rather than let the default ride silently. */}
              {tpPass === 'turing' && (
                <Hint warn>That is the factory default password. The BMC is reachable on your LAN and its account also has SSH — change it on the board and use the new one here.</Hint>
              )}

              <div style={{ display: 'flex', gap: 8, alignItems: 'flex-end' }}>
                <label htmlFor="bmc-address" style={{ flex: 1, color: DIM, fontFamily: MONO, fontSize: 10, letterSpacing: '0.08em' }}>
                  BMC ADDRESS
                  <Input id="bmc-address" value={tpEndpoint} onChange={(e) => setTpEndpoint(e.target.value)} placeholder="turingpi.local" style={{ display: 'block', marginTop: 4, width: '100%' }} />
                </label>
                <Btn disabled={tpProbing || !hostNode} onClick={() => void detectBoard()}>
                  {tpProbing ? 'DETECTING…' : 'DETECT BOARD'}
                </Btn>
              </div>
              {tpRedetect && (
                <Hint warn>
                  {tpRedetect}. Until then this board is not being contacted at all, and its password has not been
                  sent anywhere.
                </Hint>
              )}
              <Hint>
                Leave the address blank and press DETECT BOARD to find it automatically — the search runs from{' '}
                {hostNode || 'the BMC host node'}, which is on the board&rsquo;s network. It reads the board&rsquo;s
                key and shows you its pin; accepting it pins the board and fills in the slot list.
              </Hint>
              {tpProbe && (
                <div style={{ border: `1px solid ${HAIR}`, padding: 10, display: 'flex', flexDirection: 'column', gap: 6 }}>
                  <div style={{ color: tpProbe.ok && tpProbe.identified ? FG : DIM, fontFamily: MONO, fontSize: 11 }}>
                    {tpProbe.ok && tpProbe.identified ? 'FOUND A TURING PI' : tpProbe.ok ? 'SOMETHING ANSWERED' : 'NO BOARD FOUND'}
                  </div>
                  {tpProbe.detail && <Hint warn={!tpProbe.identified}>{tpProbe.detail}</Hint>}
                  {tpProbe.certSubject && (
                    <div style={{ color: DIM, fontFamily: MONO, fontSize: 10 }}>certificate: {tpProbe.certSubject}</div>
                  )}
                  {tpProbe.pin && (
                    <>
                      <div style={{ color: FG, fontFamily: MONO, fontSize: 10, wordBreak: 'break-all' }}>{tpProbe.pin}</div>
                      <Hint>
                        This board&rsquo;s certificate is self-signed and dated 1970 — normal for a board with no clock at
                        boot, and why it cannot be checked against a certificate authority. Accepting pins the board&rsquo;s
                        key, the same kind of pin the cluster bus uses; if it ever changes, Rasputin refuses to connect
                        rather than trusting the new one silently.
                      </Hint>
                      {/* The trust decision is its own act, like ssh asking
                          about an unknown host key — and it is the only thing
                          that lets the password leave this cluster. */}
                      {!tpAccepted && (
                        <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                          <Btn variant="primary" disabled={tpProbing} onClick={() => void acceptKey()}>
                            {tpProbing ? 'READING SLOTS…' : 'ACCEPT THIS BOARD'}
                          </Btn>
                          <span style={{ color: DIM, fontFamily: MONO, fontSize: 10 }}>
                            {tpPass || tpPassSet ? 'then the slot list fills in' : 'add the password above first'}
                          </span>
                        </div>
                      )}
                      {tpAccepted && (
                        <div style={{ color: DIM, fontFamily: MONO, fontSize: 10 }}>&#10003; accepted and pinned</div>
                      )}
                    </>
                  )}
                </div>
              )}

              <label htmlFor="bmc-pin" style={{ color: DIM, fontFamily: MONO, fontSize: 10, letterSpacing: '0.08em' }}>
                BOARD PIN
                <Input id="bmc-pin" value={tpPin} onChange={(e) => setTpPin(e.target.value)} placeholder="sha256/…" style={{ display: 'block', marginTop: 4, width: '100%' }} />
              </label>
              <Hint>DETECT BOARD fills this in. Only type it by hand if you already have the pin from elsewhere.</Hint>

              <div style={{ color: DIM, fontFamily: MONO, fontSize: 10, letterSpacing: '0.08em' }}>WHICH NODE IS IN WHICH SLOT</div>
              <Hint>
                Slots are numbered 1&ndash;4 as printed on the board. Pick the Rasputin node in each one, and leave empty
                slots set to &ldquo;not installed&rdquo;. With a password set, DETECT BOARD reads each slot&rsquo;s console and
                fills these in &mdash; replacing whatever is selected, so press it whenever you want the board re-read.
              </Hint>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                {[1, 2, 3, 4].map((slot) => {
                  const found = tpProbe?.slots?.find((sl) => sl.slot === slot);
                  return (
                    <div key={slot} style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                      <span style={{ color: DIM, fontFamily: MONO, fontSize: 11, width: 56 }}>SLOT {slot}</span>
                      <select
                        value={tpSlots[slot] ?? ''}
                        onChange={(e) => setTpSlots((prev) => ({ ...prev, [slot]: e.target.value }))}
                        style={{
                          flex: 1, background: 'transparent', border: `1px solid ${HAIR}`,
                          color: FG, fontFamily: MONO, fontSize: 11, padding: 6,
                        }}
                      >
                        <option value="">— not installed —</option>
                        {nodes.map((n) => (
                          <option key={n.id} value={n.id}>{n.id}</option>
                        ))}
                      </select>
                      {found && (
                        <span style={{ color: DIM, fontFamily: MONO, fontSize: 10, flex: 1 }}>
                          {found.nodeId
                            ? `detected: ${found.nodeId}`
                            : found.detail
                              ? found.detail
                              : found.powered
                                ? 'powered, not identified'
                                : 'powered off'}
                        </span>
                      )}
                    </div>
                  );
                })}
              </div>
              <Hint>This board&rsquo;s BMC offers power and reset, but not a console Rasputin can use — no CONSOLE button appears for its nodes.</Hint>
            </>
          )}

          <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
            <Btn variant="primary" disabled={busy || (kind !== '' && !hostNode)} onClick={requestApply}>
              {busy ? 'APPLYING…' : 'APPLY'}
            </Btn>
            {jobNote && <span style={{ color: DIM, fontFamily: MONO, fontSize: 10 }}>{jobNote}</span>}
          </div>
        </div>
      )}

      {current === null && !err && <Hint>Loading…</Hint>}

      {err && (
        <Hint warn style={{ marginTop: 10 }}>
          {err}
          {failedJob && (
            <>
              {' '}
              <a href={taskHref(failedJob)} style={{ color: ACCENT }}>
                See its task in Tasks →
              </a>
            </>
          )}
        </Hint>
      )}

      {confirming && (
        <ConfirmModal
          title={kind ? `Configure ${kind.toUpperCase()} BMC?` : 'Turn BMC off?'}
          message={
            kind
              ? `The selection is pushed to ${hostNode || 'the host node'}, which takes over the BMC bus and re-registers. Any open serial console closes. Power and CONSOLE controls appear only for the advertised targets.`
              : 'The host clears its BMC configuration and stops advertising targets. Every power and console control disappears and the api refuses BMC operations — hard off.'
          }
          confirmLabel={busy ? 'APPLYING…' : 'APPLY'}
          onConfirm={() => void apply()}
          onCancel={() => setConfirming(false)}
        />
      )}
    </>
  );
}
