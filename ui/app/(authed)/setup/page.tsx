'use client';

import { Check, Circle, Rocket } from 'lucide-react';
import { useEffect, useState } from 'react';
import { useRouter } from 'next/navigation';
import { ApiError, completeSetup, getSetupState, setDeploymentMode, setInstallName } from '../../../lib/api';
import { listPeople } from '../../../lib/accounts';
import { signInWords } from '../../../components/accounts/state';
import type { DeploymentMode, SetupState, SetupStep } from '../../../lib/types';
import { Badge, Btn, DIM, FG, HAIR, PageBody, PageHeader, PageShell, PANEL } from '../../../components/kit';
import { ACCENT, MONO } from '../../../components/ui-theme';
import { DeploymentModePicker } from '../../../components/DeploymentModePicker';
import { ConsoleRootPassword } from '../../../components/ConsoleRootPassword';
import { InstallNameForm } from '../../../components/InstallNameForm';

export default function SetupPage() {
  const router = useRouter();
  const [state, setState] = useState<SetupState | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);

  useEffect(() => {
    refresh();
  }, []);

  async function refresh() {
    try {
      setState(await getSetupState());
    } catch (e) {
      setErr(String(e));
    }
  }

  async function handleSaveName(name: string) {
    setBusy('install_name');
    setErr(null);
    try {
      setState(await setInstallName(name));
    } catch (e) {
      setErr(String(e));
    } finally {
      setBusy(null);
    }
  }

  async function handleSetMode(mode: DeploymentMode) {
    setBusy('deployment_mode');
    setErr(null);
    try {
      setState(await setDeploymentMode(mode));
    } catch (e) {
      setErr(String(e));
    } finally {
      setBusy(null);
    }
  }

  async function handleComplete() {
    setBusy('complete');
    setErr(null);
    try {
      const s = await completeSetup();
      setState(s);
      if (s.completed) router.replace('/');
    } catch (e) {
      setErr(String(e));
    } finally {
      setBusy(null);
    }
  }

  const requiredDone = state ? state.steps.every((s) => !s.required || s.done) : false;

  return (
    <PageShell>
      <PageHeader icon={Rocket} title="FIRST-RUN SETUP" />
      <PageBody>
        <p style={{ color: DIM, fontSize: 11, fontFamily: MONO, lineHeight: 1.6, marginTop: 0, marginBottom: 18, maxWidth: 640 }}>
          Steps to make your Rasputin useful. Each is derived live from the system — revisit any time to make changes.
        </p>

        {err && <div style={{ color: '#f87171', fontSize: 10, fontFamily: MONO, marginBottom: 14 }}>{err}</div>}

        {!state ? (
          <p style={{ color: DIM, fontSize: 11, fontFamily: MONO }}>LOADING…</p>
        ) : (
          <>
            <ol style={{ listStyle: 'none', margin: 0, padding: 0, display: 'flex', flexDirection: 'column', gap: 10, maxWidth: 640 }}>
              {state.steps.map((step) => (
                <StepCard
                  key={step.id}
                  step={step}
                  state={state}
                  busy={busy}
                  onSaveName={handleSaveName}
                  onSetMode={handleSetMode}
                  onRefresh={refresh}
                />
              ))}
            </ol>

            <div style={{ marginTop: 20, maxWidth: 640 }}>
              {state.completed ? (
                <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8, color: '#4ade80', fontSize: 11, fontFamily: MONO }}>
                  <Check size={13} color="#4ade80" /> SETUP COMPLETE
                  {state.completedAt ? ` · ${new Date(state.completedAt).toLocaleString()}` : ''}
                </span>
              ) : (
                <Btn
                  variant="primary"
                  disabled={!requiredDone || busy !== null}
                  onClick={handleComplete}
                  title={!requiredDone ? 'Finish the required steps first' : 'Mark setup complete and continue'}
                >
                  {busy === 'complete' ? 'FINISHING…' : 'FINISH SETUP & CONTINUE'}
                </Btn>
              )}
            </div>
          </>
        )}
      </PageBody>
    </PageShell>
  );
}

function StepCard({
  step,
  state,
  busy,
  onSaveName,
  onSetMode,
  onRefresh,
}: {
  step: SetupStep;
  state: SetupState;
  busy: string | null;
  onSaveName: (name: string) => void;
  onSetMode: (mode: DeploymentMode) => void;
  onRefresh: () => void;
}) {
  return (
    <li
      style={{
        background: PANEL,
        border: `1px solid ${step.done ? 'rgba(74,222,128,0.25)' : HAIR}`,
        padding: '14px 16px',
        display: 'flex',
        flexDirection: 'column',
        gap: 8,
      }}
    >
      <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
        {step.done ? <Check size={14} color="#4ade80" /> : <Circle size={14} color={ACCENT} />}
        <span style={{ color: FG, fontSize: 12, fontFamily: MONO, letterSpacing: '0.04em' }}>{step.title}</span>
        {step.required && !step.done && (
          <span style={{ marginLeft: 'auto' }}>
            <Badge color="#facc15">REQUIRED</Badge>
          </span>
        )}
      </div>
      {step.detail && <p style={{ color: DIM, fontSize: 10, fontFamily: MONO, lineHeight: 1.6, margin: 0 }}>{step.detail}</p>}
      <StepBody
        step={step}
        state={state}
        busy={busy}
        onSaveName={onSaveName}
        onSetMode={onSetMode}
        onRefresh={onRefresh}
      />
    </li>
  );
}

function Hint({ children, warn = false }: { children: React.ReactNode; warn?: boolean }) {
  return (
    <p style={{ color: warn ? '#facc15' : DIM, fontSize: 10, fontFamily: MONO, lineHeight: 1.6, margin: 0 }}>{children}</p>
  );
}

function Mono({ children }: { children: React.ReactNode }) {
  return <span style={{ color: FG }}>{children}</span>;
}

function StepBody({
  step,
  state,
  busy,
  onSaveName,
  onSetMode,
  onRefresh,
}: {
  step: SetupStep;
  state: SetupState;
  busy: string | null;
  onSaveName: (name: string) => void;
  onSetMode: (mode: DeploymentMode) => void;
  onRefresh: () => void;
}) {
  switch (step.id) {
    case 'admin_account':
      return <AdminAccountStep />;
    case 'install_name':
      return <InstallNameForm installName={state.installName} busy={busy === 'install_name'} onSave={onSaveName} />;
    case 'deployment_mode':
      return <DeploymentModeStep state={state} busy={busy} onSetMode={onSetMode} />;
    case 'console_root':
      // The card above already carries the step's own copy, so the shared
      // surface renders compact. Saving re-derives the wizard state, which
      // is what ticks this step.
      return <ConsoleRootPassword compact onSaved={onRefresh} />;
    case 'trust':
      return step.done ? (
        <Hint>Update signing is verified — OS updates are checked for authenticity before they install.</Hint>
      ) : (
        <Hint warn>
          The update trust root is missing, so OS updates can&apos;t be verified — and are therefore
          refused: nothing stages or installs until it is in place. On Rasputin hardware this is
          preinstalled — if you&apos;re seeing this on a real system, re-flash the OS image
          (images from 2026.06.0-dev.12 onward wire it up automatically). Developing locally? Run{' '}
          <Mono>./scripts/pki-init.sh</Mono> and restart the api with <Mono>RASPUTIN_TRUST_ROOT</Mono> set to
          the <Mono>root-ca.pem</Mono> it writes. There is no mode that skips the check.
        </Hint>
      );
    default:
      return null;
  }
}

/** The administrator account card's sentence when the accounts can't be read. */
export const ADMIN_UNCHECKED = "Rasputin can't check the administrator account right now.";

/**
 * The administrators and how each signs in (geekdojo/geekdojo-brain#1023):
 * one line per account holding the admin role, its own or a group's
 * (geekdojo/geekdojo-brain#1197). A read the api refuses (403)
 * adds nothing; any other failure says it can't check, never "none".
 */
function AdminAccountStep() {
  const [rows, setRows] = useState<string[] | null>(null);
  const [unchecked, setUnchecked] = useState(false);
  useEffect(() => {
    listPeople()
      .then((people) => setRows(people.filter((p) => (p.effectiveRoles ?? []).includes('admin')).map((p) => `${p.username}: ${signInWords(p.signIn)}`)))
      .catch((e: unknown) => setUnchecked(!(e instanceof ApiError && e.status === 403)));
  }, []);
  if (unchecked) return <Hint warn>{ADMIN_UNCHECKED}</Hint>;
  if (!rows || rows.length === 0) return null;
  return (
    <ul style={{ listStyle: 'none', margin: 0, padding: 0 }}>
      {rows.map((r) => (
        <li key={r}>
          <Hint>
            <Mono>{r}</Mono>
          </Hint>
        </li>
      ))}
    </ul>
  );
}

function DeploymentModeStep({
  state,
  busy,
  onSetMode,
}: {
  state: SetupState;
  busy: string | null;
  onSetMode: (mode: DeploymentMode) => void;
}) {
  // The mode cards + copy live in the shared DeploymentModePicker (also used by
  // the post-setup Settings surface). In the wizard, picking a mode applies it
  // immediately — no confirm, since setup isn't live yet.
  return (
    <DeploymentModePicker
      mode={state.mode}
      firewallCapable={state.firewallCapable}
      busy={busy === 'deployment_mode'}
      onSelect={onSetMode}
    />
  );
}
