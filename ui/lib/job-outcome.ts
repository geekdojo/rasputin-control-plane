import { getJob, openJobsWS } from './api';
import type { Job, JobEvent, JobStatus } from './types';

// awaitJobOutcome waits for a job to reach a terminal status, driven by the
// job's own events on /ws/jobs rather than a timer (ARCH-FACTS).
//
// It reads the job on every (re)open of the socket, so a job that ended
// before the socket opened, or while it was reconnecting, is still seen, and
// again on the job's own succeeded or failed event. It resolves with the job
// at the first read that finds it succeeded, failed or cancelled, and then
// closes the socket. An abort closes the socket and rejects with AbortError;
// a failed read rejects with that error.
//
// The wait is finite because the job is: its steps are bounded server-side
// and the runner always emits succeeded or failed.

export interface JobOutcomeDeps {
  openJobsWS: (onEvent: (ev: JobEvent) => void, onOpen?: () => void) => () => void;
  getJob: (jobId: string) => Promise<Job>;
}

const TERMINAL: ReadonlySet<JobStatus> = new Set<JobStatus>(['succeeded', 'failed', 'cancelled']);

/** True when a job in this status will not change again. */
export function isTerminal(status: JobStatus): boolean {
  return TERMINAL.has(status);
}

function abortError(): Error {
  const e = new Error('The wait for the job was stopped.');
  e.name = 'AbortError';
  return e;
}

export function awaitJobOutcome(
  jobId: string,
  { signal }: { signal?: AbortSignal } = {},
  deps: JobOutcomeDeps = { openJobsWS, getJob },
): Promise<Job> {
  return new Promise<Job>((resolve, reject) => {
    if (signal?.aborted) {
      reject(abortError());
      return;
    }
    let done = false;
    let close: (() => void) | null = null;
    const finish = (settle: () => void) => {
      if (done) return;
      done = true;
      signal?.removeEventListener('abort', onAbort);
      close?.();
      settle();
    };
    const onAbort = () => finish(() => reject(abortError()));
    const read = () => {
      deps.getJob(jobId).then(
        (job) => {
          if (isTerminal(job.status)) finish(() => resolve(job));
        },
        (e: unknown) => finish(() => reject(e)),
      );
    };
    signal?.addEventListener('abort', onAbort);
    close = deps.openJobsWS((ev) => {
      if (ev.jobId === jobId && (ev.type === 'succeeded' || ev.type === 'failed')) read();
    }, read);
  });
}
