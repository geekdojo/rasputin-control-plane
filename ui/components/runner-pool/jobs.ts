import { createJob } from '../../lib/api';
import { awaitJobOutcome } from '../../lib/job-outcome';
import type { Job } from '../../lib/types';

// runOwnerJob submits one runner pool owner job (runner_pool.set_members,
// set_network, set_limit) and waits on its own events for the outcome. The
// drawer and the pool's page take it as a prop, so a test drives the outcome
// directly. An aborted signal stops the wait; the job carries on server-side.
export type RunOwnerJob = (kind: string, spec: unknown, signal?: AbortSignal) => Promise<Job>;

export const runOwnerJob: RunOwnerJob = async (kind, spec, signal) => awaitJobOutcome((await createJob(kind, spec)).id, { signal });

/** Waits for a job the api already started (app.deploy). */
export type AwaitJob = (jobId: string, signal?: AbortSignal) => Promise<Job>;

export const awaitJob: AwaitJob = (jobId, signal) => awaitJobOutcome(jobId, { signal });

/** The sentence a finished job leaves: null when it succeeded. */
export function jobFailure(job: Job): string | null {
  if (job.status === 'succeeded') return null;
  return job.error || 'The change did not finish. The task list names the cause.';
}
