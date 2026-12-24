// GET /api/roles and /api/roles/operations as the tests read them
// (geekdojo/geekdojo-brain#1290): a subset of the live operations, with
// their real numbers, tasks and flags, and the three built-in roles over it.

import type { OperationRef, OperationsRead, OperationView, RoleView } from '../lib/roles';

function op(no: number, name: string, task: string, sentence: string, flags: Partial<OperationView> = {}): OperationView {
  return { no, name, sentence, task, read: false, self: false, privileged: false, assignable: true, ...flags };
}

export const OPS: OperationView[] = [
  op(2, 'nodes.read', 'view', 'read nodes', { read: true }),
  op(3, 'metrics.read', 'view', "read a node's metrics", { read: true }),
  op(13, 'alerts.read', 'view', 'read alerts', { read: true }),
  op(33, 'node.update', 'updates', 'update a node', { privileged: true }),
  op(40, 'node.reboot', 'nodes', 'restart a node', { privileged: true }),
  op(41, 'node.remove', 'nodes', 'remove a node', { privileged: true }),
  op(70, 'bmc.sol', 'bmc', "open a node's serial console", { privileged: true }),
  op(83, 'accounts.read', 'iam', 'read the accounts', { privileged: true }),
  op(85, 'accounts.set_roles', 'iam', "change someone's roles", { privileged: true }),
  op(139, 'accounts.read_roles', 'iam', 'read the roles', { privileged: true }),
  op(128, 'me.read', 'self', "read one's own profile", { self: true, assignable: false }),
  op(131, 'jobs.submit', 'self', 'ask for a job by kind', { assignable: false }),
  op(138, 'repair', 'repair', "a repair session's own routes", { assignable: false }),
];

export const OPS_READ: OperationsRead = {
  tasks: [
    { id: 'view', title: 'View' },
    { id: 'updates', title: 'Updates' },
    { id: 'nodes', title: 'Nodes' },
    { id: 'bmc', title: 'BMC' },
    { id: 'iam', title: 'Accounts' },
    { id: 'self', title: 'Your own account' },
    { id: 'repair', title: 'Repair' },
  ],
  operations: OPS,
};

export const refs = (...names: string[]): OperationRef[] =>
  names.map((n) => {
    const o = OPS.find((x) => x.name === n);
    if (!o) throw new Error(`no fixture operation ${n}`);
    return { no: o.no, name: o.name };
  });

export const ASSIGNABLE = OPS.filter((o) => o.assignable).map((o) => o.name);

export const ADMINISTRATOR: RoleView = {
  id: 'admin',
  name: 'Administrator',
  description: 'Changes anything, including accounts.',
  builtIn: true,
  operations: refs(...ASSIGNABLE),
};
export const OPERATOR: RoleView = {
  id: 'operator',
  name: 'Operator',
  description: 'Deploys and updates catalog apps, sets their secrets and runs system updates; sees the rest.',
  builtIn: true,
  operations: refs('nodes.read', 'metrics.read', 'alerts.read', 'node.update'),
};
export const VIEWER: RoleView = {
  id: 'viewer',
  name: 'Viewer',
  description: 'Sees the cluster, changes nothing.',
  builtIn: true,
  operations: refs('nodes.read', 'metrics.read', 'alerts.read'),
};
export const BUILT_IN_ROLES: RoleView[] = [ADMINISTRATOR, OPERATOR, VIEWER];

export const HELPERS: RoleView = {
  id: 'r-help',
  name: 'Helpers',
  description: 'Day-to-day help',
  builtIn: false,
  operations: refs('alerts.read', 'node.reboot'),
};

/** The self task's operations a person row carries beside its roles'. */
export const SELF_REFS: OperationRef[] = [
  { no: 128, name: 'me.read' },
  { no: 131, name: 'jobs.submit' },
];
