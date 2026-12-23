'use client';

// The one RADIUS state the Accounts tab shares (geekdojo/geekdojo-brain#1047,
// F-1047-01): the tab bar, SIGN-IN POLICY, PEOPLE (GIVE ACCESS and the
// drawer) and the RADIUS tab all read it through useRadius(). The provider
// is mounted once, in the Accounts layout, which outlives its sub-tabs. It
// reads GET /api/radius on mount, on every job's end on /ws/jobs, and on
// that socket's (re)connect: facts, never a timer. A job event names no
// kind, so any job's end reads again; that also catches the converge that
// moves the status strip. One read runs at a time and one more may queue.
//
// useRadiusJob submits a RADIUS job and follows it to its end with
// awaitJobOutcome; a failed job shows its sentence and a Tasks link
// (F-1047-05). The re-read comes from the provider.

import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react';
import { Hint } from '../kit';
import { ACCENT } from '../ui-theme';
import { createJob, errorSentence, openJobsWS } from '../../lib/api';
import { awaitJobOutcome } from '../../lib/job-outcome';
import { getRadius, type RadiusView } from '../../lib/radius';
import { taskHref } from '../../lib/task-focus';
import type { Job, JobEvent } from '../../lib/types';
import { coalesce } from './useAccounts';

/** Shown when the RADIUS read fails without an api sentence. */
export const RADIUS_READ_FAILED = "Rasputin couldn't read RADIUS. Check the connection and try again.";
/** Shown when a RADIUS job fails without a sentence of its own. */
export const RADIUS_JOB_FAILED = "The RADIUS change didn't finish.";
/** Shown when a RADIUS job can't be sent. */
export const RADIUS_JOB_UNSENT = "Rasputin couldn't send the RADIUS change. Check the connection and try again.";

export interface RadiusDeps {
  getRadius: () => Promise<RadiusView>;
  openJobsWS: (onEvent: (ev: JobEvent) => void, onOpen?: () => void) => () => void;
  createJob: (kind: string, spec: unknown) => Promise<Job>;
  awaitJob: (jobId: string) => Promise<Job>;
}

export const DEFAULT_RADIUS_DEPS: RadiusDeps = {
  getRadius,
  openJobsWS,
  createJob,
  awaitJob: (jobId) => awaitJobOutcome(jobId),
};

export interface Radius {
  /** The last read; null before it answers and after a failed one. */
  data: RadiusView | null;
  /** The failed read's sentence. */
  error: string | null;
  /** Whether a provider holds this state; outside one, nothing is shown. */
  provided: boolean;
  deps: RadiusDeps;
}

// Outside a provider RADIUS reads as not known: nothing RADIUS-only is
// shown, and no RADIUS request can be made (ERR-CLOSED).
const RadiusContext = createContext<Radius>({ data: null, error: null, provided: false, deps: DEFAULT_RADIUS_DEPS });

export function RadiusProvider({ deps = DEFAULT_RADIUS_DEPS, children }: { deps?: RadiusDeps; children: ReactNode }) {
  const [state, setState] = useState<{ data: RadiusView | null; error: string | null }>({ data: null, error: null });
  useEffect(() => {
    let live = true;
    const run = coalesce(async () => {
      try {
        const data = await deps.getRadius();
        if (live) setState({ data, error: null });
      } catch (e) {
        if (live) setState({ data: null, error: errorSentence(e, RADIUS_READ_FAILED) });
      }
    });
    run();
    const close = deps.openJobsWS((ev) => {
      if (ev.type === 'succeeded' || ev.type === 'failed') run();
    }, run);
    return () => {
      live = false;
      close();
    };
  }, [deps]);
  const value = useMemo(() => ({ ...state, provided: true, deps }), [state, deps]);
  return <RadiusContext.Provider value={value}>{children}</RadiusContext.Provider>;
}

export function useRadius(): Radius {
  return useContext(RadiusContext);
}

/** Whether RADIUS is known to be enabled: a failed or missing read is off. */
export function useRadiusOn(): boolean {
  return useRadius().data?.enabled === true;
}

export interface RadiusJob {
  run: (kind: string, spec: unknown) => Promise<void>;
  busy: boolean;
  /** A job that ended failed: its sentence and its id, for the Tasks link. */
  failed: { sentence: string; jobId: string } | null;
  /** A job that could not be sent: the api's sentence. */
  error: string | null;
}

export function useRadiusJob(): RadiusJob {
  const { deps } = useRadius();
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState<RadiusJob['failed']>(null);
  const [error, setError] = useState<string | null>(null);
  const run = useCallback(
    async (kind: string, spec: unknown) => {
      setBusy(true);
      setFailed(null);
      setError(null);
      try {
        const job = await deps.createJob(kind, spec);
        const end = await deps.awaitJob(job.id);
        if (end.status !== 'succeeded') setFailed({ sentence: end.error || RADIUS_JOB_FAILED, jobId: job.id });
      } catch (e) {
        setError(errorSentence(e, RADIUS_JOB_UNSENT));
      } finally {
        setBusy(false);
      }
    },
    [deps],
  );
  return { run, busy, failed, error };
}

/** A RADIUS job's refusal, or its failure with a link to follow it in Tasks. */
export function RadiusJobOutcome({ job }: { job: RadiusJob }) {
  if (job.error) {
    return (
      <Hint warn style={{ margin: '8px 0' }}>
        {job.error}
      </Hint>
    );
  }
  if (!job.failed) return null;
  return (
    <Hint warn style={{ margin: '8px 0' }}>
      {job.failed.sentence}{' '}
      <a href={taskHref(job.failed.jobId)} style={{ color: ACCENT }}>
        Follow it in Tasks →
      </a>
    </Hint>
  );
}
