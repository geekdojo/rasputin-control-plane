'use client';

// REQUIRE A SECOND STEP (geekdojo/geekdojo-brain#1167, #319): TURN ON and
// TURN OFF go through PUT /api/me/require-mfa, whose change runs at a fresh
// sign-in. While the account lacks what the setting needs, the api answers
// setup_needed with its sentence and the methods that meet it: one button per
// method starts that setup with requireMFA, so its successful end also turns
// the setting on.

import { Btn, Hint, SectionLabel } from '../kit';
import { ChangeOutcome } from '../accounts/ChangeOutcome';
import { useAccountChange } from '../accounts/useAccountChange';
import { REQUIRE_SECOND_STEP_ID } from '../../lib/access';
import type { Method, ProfileClient } from '../../lib/profile';
import { CHANGE_SENT, REQUIRE_OFF, REQUIRE_ON } from './copy';
import { noFollow } from './parts';

/** The button for each method setup_needed can name; any other name is not shown. */
export const SETUP_BUTTONS: Readonly<Record<string, string>> = {
  passkey: 'ADD A PASSKEY',
  security_key: 'ADD A SECURITY KEY',
  authenticator_app: 'SET UP AN AUTHENTICATOR APP',
  recovery_codes: 'MAKE RECOVERY CODES',
};

export function RequireSecondStep({
  on,
  client,
  go,
}: {
  on: boolean;
  client: Pick<ProfileClient, 'setRequireMFA' | 'addMethod'>;
  go: (next: string) => void;
}) {
  const change = useAccountChange({ follow: noFollow, go });
  const methods = (change.setup?.methods ?? []).filter((m) => m in SETUP_BUTTONS);
  return (
    <section style={{ marginBottom: 24 }}>
      <SectionLabel id={REQUIRE_SECOND_STEP_ID}>REQUIRE A SECOND STEP</SectionLabel>
      <Hint style={{ marginBottom: 8 }}>{on ? REQUIRE_ON : REQUIRE_OFF}</Hint>
      <Btn small disabled={change.busy} onClick={() => change.run((token) => client.setRequireMFA(!on, token))}>
        {on ? 'TURN OFF' : 'TURN ON'}
      </Btn>
      <ChangeOutcome change={change} sent={CHANGE_SENT} />
      {methods.length > 0 && (
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
          {methods.map((m) => (
            <Btn key={m} small disabled={change.busy} onClick={() => change.run(() => client.addMethod(m as Method, true))}>
              {SETUP_BUTTONS[m]}
            </Btn>
          ))}
        </div>
      )}
    </section>
  );
}
