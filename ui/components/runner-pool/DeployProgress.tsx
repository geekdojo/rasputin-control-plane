'use client';

import { useCallback, useEffect, useRef, useState } from 'react';
import { errorSentence } from '../../lib/api';
import { DEPLOY_STEPS, type DeployStep } from '../../lib/runner-pool';
import type { Job } from '../../lib/types';
import { ACCENT } from '../ui-theme';
import { DIM, FG, Hint } from '../kit';
import { jobFailure } from './jobs';

// DEPLOY's five steps as rows (geekdojo/geekdojo-brain#1233): done ✓,
// running ◌, waiting · and failed ✕ with the api's sentence. The drawer and
// the pool page's FINISH SETUP run them through one runner. Which steps run
// is deployPlan's answer over the api's state; the runner only runs them in
// order and stops at the first failure. Unmounting aborts: the wait stops,
// and no further call is sent.

export type StepState = 'done' | 'running' | 'waiting' | 'failed';

export interface Progress {
  states: Record<DeployStep, StepState>;
  failed: { step: DeployStep; sentence: string } | null;
  running: boolean;
  finished: boolean;
}

/** One step's call. It throws on failure; a job failure is its own sentence. */
export type StepAction = (signal: AbortSignal) => Promise<void>;

/** Thrown by a step whose job finished without succeeding, with that job's sentence. */
export class StepFailed extends Error {
  readonly sentence: string;
  constructor(sentence: string) {
    super(sentence);
    this.sentence = sentence;
  }
}

/** Throws StepFailed unless job succeeded. */
export function mustSucceed(job: Job): void {
  const failed = jobFailure(job);
  if (failed) throw new StepFailed(failed);
}

const FALLBACK: Record<DeployStep, string> = {
  install: 'The app could not be added.',
  bind: 'The GitHub App could not be connected.',
  members: 'The nodes could not be set.',
  limit: 'The limit could not be set.',
  deploy: 'The coordinator could not be started.',
};

function isAbort(e: unknown): boolean {
  return e instanceof Error && e.name === 'AbortError';
}

/** The progress before plan runs: every step not in it is already done. */
export function progressFor(plan: readonly DeployStep[]): Progress {
  const states = {} as Record<DeployStep, StepState>;
  for (const s of DEPLOY_STEPS) states[s] = plan.includes(s) ? 'waiting' : 'done';
  return { states, failed: null, running: false, finished: plan.length === 0 };
}

/**
 * The runner: run(plan, actions) runs each planned step in order, each only
 * after the one before succeeded, and stops at a failure with its sentence.
 */
export function useDeployRunner() {
  const [progress, setProgress] = useState<Progress | null>(null);
  const abort = useRef<AbortController | null>(null);

  useEffect(
    () => () => {
      abort.current?.abort();
    },
    [],
  );

  const run = useCallback(async (plan: readonly DeployStep[], actions: Record<DeployStep, StepAction>): Promise<boolean> => {
    const ctl = new AbortController();
    abort.current = ctl;
    let p = { ...progressFor(plan), running: plan.length > 0 };
    setProgress(p);
    for (const step of plan) {
      p = { ...p, states: { ...p.states, [step]: 'running' } };
      setProgress(p);
      try {
        await actions[step](ctl.signal);
      } catch (e) {
        if (isAbort(e) || ctl.signal.aborted) return false;
        const sentence = e instanceof StepFailed ? e.sentence : errorSentence(e, FALLBACK[step]);
        setProgress({ ...p, states: { ...p.states, [step]: 'failed' }, failed: { step, sentence }, running: false });
        return false;
      }
      if (ctl.signal.aborted) return false;
      p = { ...p, states: { ...p.states, [step]: 'done' } };
      setProgress(p);
    }
    setProgress({ ...p, running: false, finished: true });
    return true;
  }, []);

  return { progress, run, setProgress };
}

const MARK: Record<StepState, string> = { done: '✓', running: '◌', waiting: '·', failed: '✕' };
const MARK_COLOR: Record<StepState, string> = { done: '#4ade80', running: ACCENT, waiting: DIM, failed: '#f87171' };

/** The step's label, with the limit and the coordinator's node. */
export function stepLabel(step: DeployStep, n: number, coordinator: string): string {
  switch (step) {
    case 'install':
      return 'Add the app';
    case 'bind':
      return 'Store the key and connect GitHub';
    case 'members':
      return 'Set the nodes';
    case 'limit':
      return `Set the limit to ${n} ${n === 1 ? 'job' : 'jobs'}`;
    case 'deploy':
      return `Start the coordinator on ${coordinator}`;
  }
}

export function StepList({ progress, n, coordinator }: { progress: Progress; n: number; coordinator: string }) {
  return (
    <div data-panel="steps" style={{ display: 'flex', flexDirection: 'column', gap: 6, fontSize: 10 }}>
      {DEPLOY_STEPS.map((step) => {
        const st = progress.states[step];
        return (
          <div key={step} data-step={step} data-state={st} style={{ display: 'grid', gridTemplateColumns: '16px 1fr', gap: 8, color: st === 'waiting' ? DIM : FG }}>
            <span style={{ color: MARK_COLOR[st], textAlign: 'center' }}>{MARK[st]}</span>
            <span style={{ color: st === 'failed' ? '#f87171' : undefined }}>
              {stepLabel(step, n, coordinator)}
              {st === 'failed' && progress.failed && (
                <span data-why style={{ display: 'block', color: FG, fontSize: 9, lineHeight: 1.6, marginTop: 2 }}>
                  {progress.failed.sentence}
                </span>
              )}
            </span>
          </div>
        );
      })}
      <Hint>No job runs until every step is done.</Hint>
    </div>
  );
}

/** The RETRY button's label for the failed step. */
export function retryLabel(step: DeployStep, n: number, coordinator: string): string {
  return `RETRY FROM ${stepLabel(step, n, coordinator).toUpperCase()}`;
}
