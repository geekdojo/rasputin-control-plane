'use client';

// What a change answered, where it was asked: the api's sentence, or the
// Tasks link for the Job it started, and the confirmation it needs. A
// setup_needed answer shows its sentence. Profile passes sent, a sentence
// shown in place of the Tasks link (geekdojo/geekdojo-brain#319): it never
// links to Tasks.

import { ConfirmModal } from '../ConfirmModal';
import { Hint } from '../kit';
import { ACCENT } from '../ui-theme';
import { taskHref } from '../../lib/task-focus';
import type { AccountChange } from './useAccountChange';

export function ChangeOutcome({ change, sent }: { change: AccountChange; sent?: string }) {
  return (
    <>
      {change.error && (
        <Hint warn style={{ margin: '8px 0' }}>
          {change.error}
        </Hint>
      )}
      {change.setup && (
        <Hint warn style={{ margin: '8px 0' }}>
          {change.setup.sentence}
        </Hint>
      )}
      {sent !== undefined && change.jobs && <Hint style={{ margin: '8px 0' }}>{sent}</Hint>}
      {sent === undefined && change.jobs && change.jobs.length > 0 && (
        <Hint style={{ margin: '8px 0' }}>
          <a href={taskHref(change.jobs[0])} style={{ color: ACCENT }}>
            Follow it in Tasks →
          </a>
        </Hint>
      )}
      {change.confirm && (
        <ConfirmModal
          title="CONFIRM"
          message={change.confirm.sentence}
          confirmLabel="CONFIRM"
          danger
          onConfirm={change.confirm.resend}
          onCancel={change.cancel}
        />
      )}
    </>
  );
}
