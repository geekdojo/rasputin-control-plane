'use client';

// "Your account" at the app door (geekdojo/geekdojo-brain#319, ui.md §3.5):
// https://signin.<cid>.internal/account, on a self-only rasputin-account
// session. It shows Profile's sections (ProfileSections) without APPEARANCE,
// the passkey nudge, and, for an account with a Rasputin role, where to
// manage Rasputin.
//
// It sits outside the signed-in layout, so it reads GET /api/auth/me itself:
// on mount, and again on each /ws/me frame, with Profile's own reads. Any 401
// means the session has ended (lib/api.ts reports each one on the window,
// SESSION_ENDED_EVENT): the page then shows SIGN IN, which starts the app
// door's sign-in, and never goes to /login, which the app door does not serve
// (F-319-10). Signed out, it holds no /ws/me open.

import { useCallback, useEffect, useRef, useState } from 'react';
import { UserRound } from 'lucide-react';
import { Btn, FG, Hint, launcherButton, PageBody, PageHeader, PageShell, PANEL } from '../kit';
import { ACCENT, MONO } from '../ui-theme';
import type { SignInReturn } from '../SignInLauncher';
import { ChangeOutcome } from '../accounts/ChangeOutcome';
import { useAccountChange } from '../accounts/useAccountChange';
import { errorSentence } from '../../lib/api';
import type { CurrentUser } from '../../lib/auth';
import { roleNamesOf } from '../../lib/access';
import { SIGN_IN_PATH } from '../../lib/bridge';
import type { ProfileClient } from '../../lib/profile';
import type { NetworkClient, SaveFile } from '../../lib/radius';
import { SESSION_ENDED_EVENT } from '../../lib/session-end';
import { ACCOUNT_TITLE, adminLine, CHANGE_SENT, PASSKEY_NUDGE, PROFILE_UNREAD } from './copy';
import { noFollow, type Watch } from './parts';
import { ProfileSections } from './ProfileSections';
import { ReturnLine } from './ProfileScreen';
import { useProfileReads } from './useProfileReads';

export interface AccountDeps {
  client: ProfileClient;
  /** GET /api/auth/me: the signed-in person, null on a 401. */
  getMe: () => Promise<CurrentUser | null>;
  /** Sends the whole page to a fresh sign-in. */
  go: (next: string) => void;
  /** Opens /ws/me: onChange on each frame and (re)connect; returns a close. */
  watch: Watch;
  /** NETWORK's client (geekdojo/geekdojo-brain#1047); absent shows no NETWORK. */
  network?: { client: NetworkClient; saveFile?: SaveFile };
}

const LINE = { color: FG, fontSize: 11, fontFamily: MONO, lineHeight: 1.6, margin: 0 } as const;

/** The signed-in page: the administrator's line, the nudge and Profile's sections. */
function SignedIn({ me, host, deps, onFrame }: { me: CurrentUser; host: string; deps: AccountDeps; onFrame: () => void }) {
  const { client, go } = deps;
  // One /ws/me: each frame re-reads me as well as Profile's two reads.
  const watch = useCallback<Watch>(
    (onChange) =>
      deps.watch(() => {
        onFrame();
        onChange();
      }),
    [deps, onFrame],
  );
  const reads = useProfileReads(client, watch);
  const nudge = useAccountChange({ follow: noFollow, go });
  return (
    <>
      {(roleNamesOf(me.roleNames) ?? []).length > 0 && (
        <p data-admin-line style={{ ...LINE, marginBottom: 16 }}>
          {adminLine(host)}
        </p>
      )}
      <div data-nudge style={{ display: 'flex', flexWrap: 'wrap', gap: 12, alignItems: 'center', marginBottom: 16 }}>
        <span style={LINE}>{PASSKEY_NUDGE}</span>
        <Btn small disabled={nudge.busy} onClick={() => nudge.run(() => client.addMethod('passkey'))}>
          ADD A PASSKEY
        </Btn>
        <ChangeOutcome change={nudge} sent={CHANGE_SENT} />
      </div>
      <ProfileSections me={me} reads={reads} client={client} go={go} appDoor={null} network={deps.network} />
    </>
  );
}

export function AccountScreen({
  returned,
  host,
  deps,
}: {
  /** Why the last sign-in came back (?signin=), shown once. */
  returned: SignInReturn | null;
  /** The page's own host name, signin.<cid>.internal. */
  host: string;
  deps: AccountDeps;
}) {
  // undefined until the first read of me answers; null while signed out.
  const [me, setMe] = useState<CurrentUser | null | undefined>(undefined);
  const [unread, setUnread] = useState<string | null>(null);
  const latest = useRef(0);

  const readMe = useCallback(() => {
    const seq = ++latest.current;
    deps.getMe().then(
      (m) => {
        if (seq !== latest.current) return;
        setMe(m?.session === 'account' ? m : null);
        setUnread(null);
      },
      (e) => {
        if (seq === latest.current) setUnread(errorSentence(e, PROFILE_UNREAD));
      },
    );
  }, [deps]);

  useEffect(() => {
    // Ending the session, or unmounting, takes the next number, so no read
    // of me still in flight stores.
    const seqs = latest;
    const ended = () => {
      seqs.current++;
      setMe(null);
    };
    window.addEventListener(SESSION_ENDED_EVENT, ended);
    readMe();
    return () => {
      seqs.current++;
      window.removeEventListener(SESSION_ENDED_EVENT, ended);
    };
  }, [readMe]);

  return (
    <div style={{ height: '100vh', display: 'flex', flexDirection: 'column', background: 'var(--rasp-bg)' }}>
      <PageShell>
        <PageHeader icon={UserRound} title={ACCOUNT_TITLE} />
        <PageBody>
          {/* Shown only once me is read, so the exported page never holds it. */}
          {me !== undefined && <ReturnLine returned={returned} />}
          {unread && (
            <Hint warn style={{ marginBottom: 16 }}>
              {unread}
            </Hint>
          )}
          {me === null && (
            <div style={{ maxWidth: 360 }}>
              <a href={SIGN_IN_PATH} style={{ ...launcherButton(ACCENT), background: PANEL }}>
                SIGN IN
              </a>
            </div>
          )}
          {me && <SignedIn me={me} host={host} deps={deps} onFrame={readMe} />}
        </PageBody>
      </PageShell>
    </div>
  );
}
