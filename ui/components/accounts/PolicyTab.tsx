'use client';

// SIGN-IN POLICY (geekdojo/geekdojo-brain#1021, ui.md §2.4): read-only, the
// rules the api and the sign-in service enforce, each number from GET
// /api/accounts/policy. Since ADR-0013's 2026-11-30 amendments no role
// always uses a second step: it is optional for everyone, and an account
// whose person requires it is asked for it at every sign-in. Once the rules
// have loaded, a notice above them says they are for information only and
// links to the one rule a person sets: their own second step (Bryce,
// 2026-12-16). The one setting is Enable RADIUS, in its own block below the
// rules (geekdojo/geekdojo-brain#1047; Bryce, 2026-12-22), and while RADIUS
// is enabled WHERE ACCOUNTS WORK names Wi-Fi and network gear too.

import type { ReactNode } from 'react';
import { DIM, FG, Hint, LinkBtn, PageBody } from '../kit';
import { MONO } from '../ui-theme';
import { REQUIRE_SECOND_STEP_HREF } from '../../lib/access';
import { getPolicy, useRead, type SignInPolicy } from '../../lib/accounts-defs';
import { RadiusToggle } from './RadiusToggle';
import { useRadiusOn } from './radiusState';
import { READ_FAILED } from './useAccounts';

export interface PolicyDeps {
  getPolicy: () => Promise<SignInPolicy>;
}

const DEFAULT_DEPS: PolicyDeps = { getPolicy };

export const POLICY_INFO_ONLY =
  "For information only. Rasputin sets these sign-in rules, and they can't be changed. The one setting here is Enable RADIUS, below them.";
export const POLICY_OWN_SECOND_STEP = 'You can still have your own account ask for a second step at every sign-in.';
export const POLICY_PROFILE_LINK = 'REQUIRE A SECOND STEP IN YOUR PROFILE →';

/** A wait in words: whole minutes when it is one, else seconds. */
function minutes(seconds: number): number | null {
  return seconds % 60 === 0 ? seconds / 60 : null;
}

function waits(min: number, max: number): string {
  const a = minutes(min);
  const b = minutes(max);
  return a !== null && b !== null ? `${a} to ${b} minutes` : `${min} to ${max} seconds`;
}

/** The policy's rows, each a label and its sentences; radiusOn adds RADIUS to where accounts work. */
export function policyRows(p: SignInPolicy, radiusOn = false): Array<{ label: string; text: string }> {
  const second = [p.secondStep.requiredForAll ? 'Required for everyone.' : 'Optional for everyone.'];
  if (p.secondStep.personCanRequire) {
    second.push(
      'Anyone can require it for their own account.',
      "Then every sign-in asks for a passkey, security key or authenticator app, with a recovery code standing in when it isn't at hand.",
    );
  }
  const pw = [`At least ${p.password.min} characters${p.password.max ? `, at most ${p.password.max}` : ''}.`];
  const not = [p.password.notUsername && 'your sign-in name', p.password.notEmail && 'your email'].filter(Boolean).join(' or ');
  if (not && p.password.denyList) pw.push(`Not ${not}, and not a common password.`);
  else if (not) pw.push(`Not ${not}.`);
  else if (p.password.denyList) pw.push('Not a common password.');
  const f = p.failedSignIns;
  const days = p.sessionSeconds / 86400;
  return [
    { label: 'SECOND SIGN-IN STEP', text: second.join(' ') },
    { label: 'PASSWORDS', text: pw.join(' ') },
    {
      label: 'FAILED SIGN-INS',
      text:
        `After ${f.freeFailures} failed sign-ins, a device waits ${waits(f.minWaitSeconds, f.maxWaitSeconds)} before it can try again. ` +
        `The account still works from every other device. After ${f.accountHoldAfter} failed sign-ins the account itself is held, until it is unlocked.`,
    },
    {
      label: 'NEW ACCOUNTS',
      text:
        (p.newAccounts.homeNetworkOnly ? 'Anyone on your home network can create an account.' : 'Anyone can create an account.') +
        ` New accounts get no access until you give it. Up to ${p.newAccounts.maxWaiting} can wait for access at once.`,
    },
    {
      label: 'WHERE ACCOUNTS WORK',
      text: radiusOn
        ? 'Rasputin (by role), apps, your private network, and Wi-Fi and network gear through RADIUS.'
        : 'Rasputin (by role), apps, and your private network.',
    },
    {
      label: 'SESSIONS',
      text: Number.isInteger(days) ? `Rasputin sign-ins last ${days} day${days === 1 ? '' : 's'}.` : `Rasputin sign-ins last ${p.sessionSeconds / 3600} hours.`,
    },
  ];
}

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div style={{ display: 'flex', gap: 16, marginBottom: 12, fontFamily: MONO }} data-policy={label}>
      <span style={{ color: DIM, minWidth: 170, fontSize: 9, letterSpacing: '0.1em' }}>{label}</span>
      <span style={{ color: FG, fontSize: 11, lineHeight: 1.6 }}>{children}</span>
    </div>
  );
}

export function PolicyTab({ deps = DEFAULT_DEPS }: { deps?: PolicyDeps }) {
  const { data, error } = useRead(deps.getPolicy, null, READ_FAILED);
  const radiusOn = useRadiusOn();
  return (
    <PageBody>
      {error && <Hint warn>{error}</Hint>}
      {data && (
        <div style={{ marginBottom: 16 }}>
          <Hint style={{ marginBottom: 8 }}>
            {POLICY_INFO_ONLY} {POLICY_OWN_SECOND_STEP}
          </Hint>
          <LinkBtn small href={REQUIRE_SECOND_STEP_HREF}>
            {POLICY_PROFILE_LINK}
          </LinkBtn>
        </div>
      )}
      {data &&
        policyRows(data, radiusOn).map((r) => (
          <Row key={r.label} label={r.label}>
            {r.text}
          </Row>
        ))}
      <RadiusToggle />
    </PageBody>
  );
}
