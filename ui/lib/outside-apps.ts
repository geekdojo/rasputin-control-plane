// Outside apps and devices (geekdojo/geekdojo-brain#1032, Identity 7.8): the
// Accounts → APPS read and its writes. The read carries the addresses and
// certificates an outside server or SAML device needs, the mode's
// requirement and notes as the api words them, the catalog's apps, the
// outside apps and devices, and the devices that still need the new signing
// certificate. No read carries a client secret: only whether one is set.

import { postChange, type ChangeAnswer } from './accounts';
import { ApiError, apiFetch, jsonFetch } from './api';

export type OutsideKind = 'server' | 'device';
export type OutsideProtocol = 'oidc' | 'saml';
export type OutsideShape = 'role' | 'groups';
export type OutsideClientType = 'public' | 'secret';

/** An outside app's settings, as the api returns and takes them. */
export interface OutsideSettings {
  name: string;
  entityId?: string;
  client?: OutsideClientType;
  redirectUris?: string[];
  postLogoutRedirectUris?: string[];
  acs?: string[];
  roleAttribute?: string;
  loopback?: boolean;
  scheme?: string;
}

/** One outside app or device. An unreadable row carries only its ids and name. */
export interface OutsideApp {
  id: string;
  clientId: string;
  name: string;
  kind?: OutsideKind;
  protocol?: OutsideProtocol;
  shape?: OutsideShape;
  state?: string;
  secretSet: boolean;
  settings?: OutsideSettings;
  unreadable?: boolean;
}

/** GET /api/identity/clients. */
export interface IdentityClients {
  addresses: { issuer: string; discovery: string; samlMetadata: string; samlSignIn: string };
  certificate: string;
  signingCertificate: string;
  requirement: string;
  notes: string[];
  catalog: Array<{ name: string }>;
  outside: OutsideApp[];
  reimport: Array<{ clientId: string; name: string }>;
}

/** The add and edit body. secret is sent only when one was typed or generated. */
export interface OutsideBody extends OutsideSettings {
  kind?: OutsideKind;
  protocol?: OutsideProtocol;
  shape?: OutsideShape;
  secret?: string;
}

/** A refusal: the api's sentence, and the field it names when it names one. */
export class OutsideRefusal extends ApiError {
  readonly field?: string;
  constructor(status: number, sentence: string | undefined, field: string | undefined) {
    super(`/api/identity/clients → ${status}${sentence ? `: ${sentence}` : ''}`, status, sentence);
    this.field = field;
  }
}

export function getIdentityClients(): Promise<IdentityClients> {
  return jsonFetch<IdentityClients>('/api/identity/clients');
}

/** Sends an add or edit, and reads a 400's field beside its sentence. */
async function sendClient(path: string, method: 'POST' | 'PATCH', body: OutsideBody): Promise<ChangeAnswer> {
  const res = await apiFetch(path, { method, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  let b: Record<string, unknown> = {};
  try {
    const parsed = await res.json();
    if (parsed && typeof parsed === 'object') b = parsed as Record<string, unknown>;
  } catch {
    // no JSON body: the status decides below
  }
  const sentence = typeof b.error === 'string' && b.error ? b.error : undefined;
  if (!res.ok) throw new OutsideRefusal(res.status, sentence, typeof b.field === 'string' && b.field ? b.field : undefined);
  if (typeof b.job === 'string') return { type: 'jobs', jobs: [b.job] };
  throw new ApiError(`${path} → ${res.status}: no job in the answer`, res.status);
}

/** POST /api/identity/clients: identity.clients.add. */
export function addOutside(body: OutsideBody): Promise<ChangeAnswer> {
  return sendClient('/api/identity/clients', 'POST', body);
}

/** PATCH /api/identity/clients/{id}: identity.clients.edit; with no secret the stored one is kept. */
export function editOutside(id: string, body: OutsideBody): Promise<ChangeAnswer> {
  return sendClient(`/api/identity/clients/${encodeURIComponent(id)}`, 'PATCH', body);
}

/** DELETE /api/identity/clients/{id}: identity.clients.remove. */
export function removeOutside(id: string): Promise<ChangeAnswer> {
  return postChange(`/api/identity/clients/${encodeURIComponent(id)}`, {}, 'DELETE');
}

/** POST /api/identity/signing-key/reimported: identity.acknowledge_reimport. */
export function acknowledgeReimport(clientId: string): Promise<ChangeAnswer> {
  return postChange('/api/identity/signing-key/reimported', { clientId });
}

/** POST /api/identity/signing-key/rotate: a 409 asks to confirm, then the token sends it. */
export function rotateSigningKey(stateToken?: string): Promise<ChangeAnswer> {
  return postChange('/api/identity/signing-key/rotate', stateToken ? { stateToken } : {});
}
