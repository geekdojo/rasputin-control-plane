// What Profile's sections share.

/**
 * Profile follows no Job: a change it sent as a Job shows CHANGE_SENT, and
 * the page re-reads on the /ws/me frame the change causes.
 */
export function noFollow(): void {}

/** The kinds that count as a second step (markers.IsSecondStep's types). */
export const SECOND_STEP_KINDS: readonly string[] = ['passkey', 'security_key', 'authenticator_app'];

/** Opens /ws/me: onChange on each frame and (re)connect; returns a close. */
export type Watch = (onChange: () => void) => () => void;
