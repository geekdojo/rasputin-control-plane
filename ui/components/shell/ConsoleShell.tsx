'use client';

import { useEffect, useMemo, useState, type ReactNode } from 'react';
import Link from 'next/link';
import { getSetupState, listAlerts, listJobs, listNodes, openInventoryWS, openJobsWS } from '../../lib/api';
import { firstRunBannerShown, routeAllowed, waitingShown } from '../../lib/access';
import type { CurrentUser } from '../../lib/auth';
import { countOnLan } from '../../lib/node-presence';
import { SetupStateContext } from '../../lib/setup-state-context';
import type { Alert, Node, SetupState } from '../../lib/types';
import { HudBackground } from '../HudBackground';
import { SideNav } from '../SideNav';
import { TopBar } from '../TopBar';
import { ACCENT, accentA, MONO } from '../ui-theme';
import { NoAccess } from './NoAccess';
import { useWaitingCount, WaitingContext } from './waiting';

/**
 * The console shell (geekdojo/geekdojo-brain#1022, ui.md §7): a signed-in
 * person with a read-flag operation. It holds the cluster summary, the side nav, the
 * first-run banner (for setup.complete only), the setup state and the waiting count
 * behind the ACCOUNTS (n) badge and the Settings dot, and renders the
 * route's page when the person's operations allow it, NoAccess otherwise.
 */
export function ConsoleShell({
  me,
  path,
  onLogout,
  children,
}: {
  me: CurrentUser;
  path: string;
  onLogout: () => void;
  children: ReactNode;
}) {
  const [setup, setSetup] = useState<SetupState | null>(null);
  const [nodes, setNodes] = useState<Node[]>([]);
  const [tasksRunning, setTasksRunning] = useState(0);
  const [alerts, setAlerts] = useState<Alert[]>([]);
  // A page that changes the setup state (Settings' mode and name) hands the
  // api's reply here, so the side nav and top bar follow it with no reload
  // and no re-fetch (geekdojo/geekdojo-brain#242).
  const setupState = useMemo(() => ({ publish: setSetup }), []);
  // The people waiting for access, for the ACCOUNTS (n) badge and the
  // Settings dot (ui.md §1.3): read only for a person who may open ACCOUNTS.
  const waiting = useWaitingCount(waitingShown(me));

  // Re-fetched on every route change, not just layout mount: the App
  // Router keeps this layout alive across client-side navigations, so a
  // mount-only fetch left the "Finish setup" banner up after the operator
  // clicked Finish and was redirected to / (first Mu bench runs,
  // 2026-06-12). The state read is a tiny unauthenticated GET.
  useEffect(() => {
    getSetupState().then(setSetup).catch(() => {});
  }, [path]);

  // TopBar cluster summary:
  //   NODES ONLINE  — 15s poll; node status transitions are slow (heartbeat
  //                   threshold is 30s) so a faster poll wouldn't add signal.
  //   TASKS RUNNING — event-driven off /ws/jobs (most jobs finish sub-second
  //                   on the mock backend so polling alone made the badge
  //                   look dead). Incremental: +1 on 'started', -1 on
  //                   'succeeded' | 'failed'. step_* and log events ignored
  //                   to keep this O(jobs) not O(events).
  //   ALERTS        — sourced from /api/alerts so the count matches the
  //                   /alerts page exactly. Re-fetched on inventory + job
  //                   WS events (the upstream sources today). 15s backstop
  //                   poll absorbs missed events during WS reconnects.
  // The shell is mounted only for a person with view, and unmounting it
  // (a swap to the account shell) closes both sockets and the poll.
  useEffect(() => {
    const refreshNodes = () => {
      listNodes().then(setNodes).catch(() => {});
    };
    const refreshJobs = () => {
      listJobs(100)
        .then((jobs) => setTasksRunning(jobs.filter((j) => j.status === 'running').length))
        .catch(() => {});
    };
    const refreshAlerts = () => {
      listAlerts().then(setAlerts).catch(() => {});
    };

    refreshNodes();
    refreshJobs();
    refreshAlerts();

    const closeJobsWS = openJobsWS((ev) => {
      // 'created' is queued, not running — the matching 'started' bumps it.
      if (ev.type === 'started') setTasksRunning((n) => n + 1);
      else if (ev.type === 'succeeded' || ev.type === 'failed') setTasksRunning((n) => Math.max(0, n - 1));
      // Any job lifecycle event might add/clear an alert (e.g. a job-failed
      // alert appears on 'failed', not on 'started'). Re-fetch — alerts is
      // a small JSON response.
      if (ev.type === 'failed' || ev.type === 'succeeded' || ev.type === 'started') {
        refreshAlerts();
      }
    });

    const closeInvWS = openInventoryWS(() => {
      // Status transitions (online ↔ stale ↔ offline) flip node-source
      // alerts. Re-fetch both the local nodes view and the alerts count.
      refreshNodes();
      refreshAlerts();
    });

    const t = setInterval(() => {
      refreshNodes();
      refreshJobs();
      refreshAlerts();
    }, 15_000);

    return () => {
      closeJobsWS();
      closeInvWS();
      clearInterval(t);
    };
  }, []);

  // Off-bus nodes are not counted here (see countOnLan): the tile counts what
  // the bus can hear; ON MESH beside it is where an off-bus node still shows.
  const online = countOnLan(nodes);
  // Mesh membership is only countable once the API has actually determined it.
  // If ANY node has undefined membership we report undetermined rather than a
  // number, because a count that silently omits the nodes we could not check is
  // the same false confidence this replaced (geekdojo/geekdojo-brain#202).
  const meshKnown = nodes.length > 0 && nodes.every((n) => n.mesh !== undefined);
  const onMesh = meshKnown ? nodes.filter((n) => n.mesh?.state === 'joined').length : undefined;

  return (
    <div
      style={{
        height: '100vh',
        width: '100%',
        background: 'var(--rasp-bg)',
        display: 'flex',
        flexDirection: 'column',
        fontFamily: MONO,
        overflow: 'hidden',
      }}
    >
      <HudBackground />

      <div style={{ position: 'relative', zIndex: 1, flexShrink: 0 }}>
        <TopBar
          summary={{
            clusterName: setup?.installName ?? '',
            nodesOnline: online,
            nodesOnMesh: onMesh,
            nodesTotal: nodes.length,
            alertsCrit: alerts.filter((a) => a.severity === 'crit').length,
            alertsWarn: alerts.filter((a) => a.severity === 'warn').length,
            tasksRunning,
          }}
          me={me}
          onLogout={onLogout}
        />
      </div>

      {firstRunBannerShown(me, setup, path) && (
        <div
          style={{
            position: 'relative',
            zIndex: 1,
            display: 'flex',
            alignItems: 'center',
            gap: 12,
            padding: '6px 16px',
            background: accentA(0.08),
            borderBottom: `1px solid ${accentA(0.3)}`,
            fontSize: 11,
            color: 'var(--rasp-fg)',
            flexShrink: 0,
          }}
        >
          <span>First-run setup isn&apos;t complete.</span>
          <Link href="/setup" style={{ color: ACCENT, textDecoration: 'none', letterSpacing: '0.06em' }}>
            FINISH SETUP →
          </Link>
        </div>
      )}

      <div style={{ position: 'relative', zIndex: 1, flex: 1, display: 'flex', overflow: 'hidden' }}>
        <SideNav hideFirewall={setup?.mode === 'lan_peer'} waiting={waiting} />
        <div style={{ flex: 1, display: 'flex', flexDirection: 'column', overflow: 'hidden' }}>
          <SetupStateContext.Provider value={setupState}>
            <WaitingContext.Provider value={waiting}>
              {routeAllowed(me, path) ? children : <NoAccess />}
            </WaitingContext.Provider>
          </SetupStateContext.Provider>
        </div>
      </div>
    </div>
  );
}
