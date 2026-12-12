'use client';

// METRICS & LOGS on Settings → Cluster: the canonical on/off surface for
// observability. Before this existed the only way to turn the stack on was to
// restart the api with RASPUTIN_OBS_ENABLED=1 — impossible on an appliance
// (read-only rootfs, no shell, no SSH server). See wiki
// design/control-plane/observability-stack.md §3.8.
//
// Copy here is deliberately vendor-neutral per architecture.md's UI-strings
// rule: the operator turns on "metrics & logs", not the engines behind it.
// It's also NOT an upsell — the cost we state is disk and time, not money.

import { useEffect, useState } from 'react';
import { DIM, EnabledToggle, Hint, SectionLabel } from '../kit';
import { ConfirmModal } from '../ConfirmModal';
import { ACCENT, MONO } from '../ui-theme';
import { disableObs, enableObs, errorSentence, getObsStatus } from '../../lib/api';
import type { ObsStatus } from '../../lib/types';
import { SECTION } from './routes';

export function MetricsAndLogsSection() {
  const [status, setStatus] = useState<ObsStatus | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [pending, setPending] = useState<'on' | 'off' | null>(null);
  const [jobId, setJobId] = useState<string | null>(null);

  const state = status?.state ?? 'off';

  useEffect(() => {
    let alive = true;
    const load = () =>
      getObsStatus()
        .then((s) => alive && setStatus(s))
        .catch((e) => alive && setErr(errorSentence(e, "Rasputin couldn't read whether metrics & logs are on.")));
    load();
    // Poll while the stack is warming up so the section converges on its own
    // — a cold enable can take minutes and there's no push channel for status.
    // Idle at a slow tick otherwise; this page isn't a dashboard. (Legacy,
    // F-1019-12: unchanged until a status push channel exists.)
    const every = state === 'starting' ? 3000 : 15000;
    const t = setInterval(load, every);
    return () => {
      alive = false;
      clearInterval(t);
    };
  }, [state]);

  async function apply(next: 'on' | 'off') {
    setBusy(true);
    setErr(null);
    try {
      const job = next === 'on' ? await enableObs() : await disableObs();
      setJobId(job.id);
      setStatus(await getObsStatus());
    } catch (e) {
      setErr(
        errorSentence(e, next === 'on' ? "Metrics & logs weren't turned on." : "Metrics & logs weren't turned off."),
      );
    } finally {
      setBusy(false);
      setPending(null);
    }
  }

  return (
    <>
      <SectionLabel id={SECTION.metricsAndLogs}>METRICS &amp; LOGS</SectionLabel>
      <Hint style={{ marginBottom: 16 }}>
        Records each node&apos;s CPU, memory and disk over time, plus container activity, searchable
        logs, and threshold alerts. Node status, tasks and basic alerts work without this — turning it
        on adds the history and the charts.
      </Hint>

      {status === null && !err && <Hint>Loading…</Hint>}

      {status && (
        <div style={{ maxWidth: 560 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 12, marginBottom: 10 }}>
            <EnabledToggle
              enabled={state !== 'off'}
              onToggle={() => !busy && state !== 'starting' && setPending(state === 'off' ? 'on' : 'off')}
              title={state === 'starting' ? 'Starting — please wait' : undefined}
            />
            <span style={{ color: DIM, fontFamily: MONO, fontSize: 10, letterSpacing: '0.08em' }}>
              {state === 'on' && 'RECORDING'}
              {state === 'starting' && 'STARTING…'}
              {state === 'off' && 'NOT RECORDING'}
            </span>
          </div>

          {state === 'starting' && (
            <Hint style={{ marginBottom: 10 }}>
              Downloading and starting. The first run fetches roughly 500 MB and can take several
              minutes — you can leave this page.{' '}
              {jobId && (
                <a href={`/tasks?id=${encodeURIComponent(jobId)}`} style={{ color: ACCENT }}>
                  Follow it in Tasks →
                </a>
              )}
            </Hint>
          )}

          {state === 'off' && (
            <Hint style={{ marginBottom: 10 }}>
              Uses roughly 500 MB of downloads on first start, then grows as it records. Best on a
              control plane with an SSD or NVMe drive.
            </Hint>
          )}

          {/* A stuck "starting" is almost always a pull or health failure —
              surface it here rather than making the operator find Tasks. */}
          {state === 'starting' && status.lastError && <Hint warn>{status.lastError}</Hint>}
        </div>
      )}

      {err && <Hint warn>{err}</Hint>}

      {pending === 'on' && (
        <ConfirmModal
          title="Turn on metrics & logs?"
          message={
            'Rasputin will download about 500 MB the first time, then start recording history to this control plane. Expect a few minutes before charts fill in.\n\n' +
            'Recorded data keeps growing over time and is not size-capped yet, so this is best on a control plane with an SSD or NVMe drive rather than a memory card.'
          }
          confirmLabel={busy ? 'TURNING ON…' : 'TURN ON'}
          onConfirm={() => apply('on')}
          onCancel={() => setPending(null)}
        />
      )}

      {pending === 'off' && (
        <ConfirmModal
          title="Turn off metrics & logs?"
          message={
            'Charts, container activity, log search and threshold alerts stop working, and node history stops being recorded.\n\n' +
            'Everything already recorded is kept — turning this back on later picks up where it left off. Node status and basic alerts are unaffected.'
          }
          confirmLabel={busy ? 'TURNING OFF…' : 'TURN OFF'}
          onConfirm={() => apply('off')}
          onCancel={() => setPending(null)}
        />
      )}
    </>
  );
}
