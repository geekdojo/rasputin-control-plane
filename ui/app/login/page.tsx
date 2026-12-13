'use client';

// /login — the launcher. The console signs people in only through the
// cluster's sign-in page (geekdojo/geekdojo-brain#989): this page holds no
// credential field, and a signed-in person is routed on.
//
// It reads GET /api/auth/status once, and again only when TRY AGAIN is
// pressed (C20): nothing here runs on a timer. The status picks one of
// lib/login.ts's states (geekdojo/geekdojo-brain#1023). ?next=signup opens
// the sign-up page, but only for a person who isn't signed in, in a state
// that offers it. A status that can't be read gets a sentence of its own,
// never the error's text.

import { useCallback, useEffect, useState } from 'react';
import { useRouter } from 'next/navigation';
import { getSetupState } from '../../lib/api';
import { landingFor } from '../../lib/access';
import { getStatus, type AuthError, type AuthStatus, type CurrentUser } from '../../lib/auth';
import { API_UNREACHABLE_SENTENCE, loginView, STATUS_ERROR_SENTENCE } from '../../lib/login';
import { DIM, FG, HAIR, PANEL } from '../../components/kit';
import { MONO } from '../../components/ui-theme';
import { SignInLauncher, signInReturn, TryAgain, type SignInReturn } from '../../components/SignInLauncher';
import { RepairLink } from '../../components/RepairLink';
import { BridgeOffer, go } from '../../components/profile/PreUpdateSignIn';
import { repairSessionLive } from '../../lib/repair';

// Where a signed-in person goes: Profile without view, so a new account
// never reads the setup state (geekdojo/geekdojo-brain#1022); otherwise / or
// /setup, and / when the setup state can't be read.
function postAuthDestination(user: CurrentUser): Promise<string> {
  return landingFor(user, () =>
    getSetupState()
      .then((s) => s.completed)
      .catch(() => true),
  );
}

/** Whether the page was opened as ?next=signup. */
function signUpNext(): boolean {
  return new URLSearchParams(window.location.search).get('next') === 'signup';
}

export default function LoginPage() {
  const router = useRouter();
  const [status, setStatus] = useState<AuthStatus | null>(null);
  // Read once on the client. The launcher, which shows it, renders only
  // after the status fetch, so the prerendered page never holds it.
  const [returned] = useState<SignInReturn | null>(() =>
    typeof window === 'undefined' ? null : signInReturn(window.location.search),
  );
  // Why the status couldn't be read: the api didn't answer, or answered an error.
  const [failed, setFailed] = useState<'unreachable' | 'error' | null>(null);

  const read = useCallback(() => {
    getStatus()
      .then(async (s) => {
        setFailed(null);
        setStatus(s);
        // Signed-in routing comes first: a signed-in person never follows
        // ?next=signup (F-1023-03).
        if (s.user) {
          router.replace(await postAuthDestination(s.user));
          return;
        }
        const view = loginView(s);
        if (signUpNext() && (view === 'first-run' || view === 'ready')) go('/api/auth/signup');
      })
      .catch((e: AuthError) => {
        setStatus(null);
        setFailed(typeof e?.status === 'number' ? 'error' : 'unreachable');
      });
  }, [router]);

  useEffect(() => {
    read();
    // A browser holding a live break-glass repair session (#321) belongs on
    // /repair, which is all that session can use.
    repairSessionLive().then((live) => {
      if (live) router.replace('/repair');
    });
  }, [read, router]);

  const view = status ? loginView(status) : null;

  return (
    <div
      style={{
        minHeight: '100vh',
        background: 'var(--rasp-bg)',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        fontFamily: MONO,
        padding: 24,
      }}
    >
      <div
        style={{
          width: 360,
          maxWidth: '100%',
          background: PANEL,
          border: `1px solid ${HAIR}`,
          padding: '28px 26px',
          display: 'flex',
          flexDirection: 'column',
          gap: 18,
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
          <div style={{ width: 8, height: 8, borderRadius: '50%', background: '#4ade80', boxShadow: '0 0 6px #4ade80' }} />
          <span style={{ color: FG, fontSize: 13, letterSpacing: '0.18em' }}>RASPUTIN</span>
        </div>

        {!status || !view ? (
          failed ? (
            <>
              <p style={{ color: '#facc15', fontSize: 11, lineHeight: 1.6, margin: 0 }}>
                {failed === 'unreachable' ? API_UNREACHABLE_SENTENCE : STATUS_ERROR_SENTENCE}
              </p>
              <TryAgain onClick={read} />
            </>
          ) : (
            <p style={{ color: DIM, fontSize: 11, letterSpacing: '0.08em', margin: 0 }}>CONNECTING…</p>
          )
        ) : (
          <>
            <SignInLauncher
              ready={status.ready}
              firstRun={status.firstRun}
              returned={returned}
              view={view}
              signInAt={status.signInAt}
              onTryAgain={read}
            />
            {/* The move's bridge (#1005): shown only while it is offered, and
                never at an address sign-in can't use. */}
            {view !== 'wrong-host' && <BridgeOffer />}
            <RepairLink view={view} />
          </>
        )}
      </div>
    </div>
  );
}
