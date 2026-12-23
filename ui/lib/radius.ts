// RADIUS in the UI (geekdojo/geekdojo-brain#1047, Identity 9.6): the RADIUS
// tab's read, a person's network view for the Accounts drawer, a person's own
// network credentials for Profile and "Your account", and the device
// registry's writes. No read carries a stored shared secret or a network
// password verifier: the api returns only whether one is set.

import { postChange, type ChangeAnswer } from './accounts';
import { ApiError, apiFetch, jsonFetch } from './api';

/** The strip's state while RADIUS is enabled. */
export type RadiusState = 'running' | 'not_running' | 'starting';

/** A registered device's custom attributes, by level. */
export type DeviceProfile = Record<string, Array<{ name: string; value: string }>>;

/** One registered network device: never its shared secret. */
export interface RadiusDevice {
  id: string;
  name: string;
  address: string;
  uses: { gear: boolean; access: boolean };
  transport: 'udp' | 'radsec' | string;
  profile: DeviceProfile;
  disconnectPort: number;
  moved: boolean;
}

/** GET /api/radius. state, detail and disableWarning are set only while enabled. */
export interface RadiusView {
  enabled: boolean;
  state?: RadiusState;
  detail?: string;
  passwordWifi: boolean;
  wifiNames: string[];
  certificateName: string;
  authPort: number;
  accountingPort: number;
  disableWarning?: string;
  devices: RadiusDevice[];
  controlPlaneIp: string;
  controlPlaneMac: string;
}

/** One Wi-Fi certificate issued to an account; created is unix milliseconds, 0 when unknown. */
export interface NetworkDevice {
  id: string;
  name: string;
  platform: string;
  created: number;
}

/** GET /api/accounts/{id}/network: another person's network grants and credentials. */
export interface PersonNetworkView {
  grants: string[];
  passwordSet: boolean;
  devices: NetworkDevice[];
}

/** GET /api/me/network: what a person may set up, and their own credentials. */
export interface SelfNetworkView {
  offer: { password: boolean; certificates: boolean };
  passwordSet: boolean;
  devices: NetworkDevice[];
  /** The job ids of the files this session may download once. */
  files: string[];
}

export function getRadius(): Promise<RadiusView> {
  return jsonFetch<RadiusView>('/api/radius');
}

export function getPersonNetwork(id: string): Promise<PersonNetworkView> {
  return jsonFetch<PersonNetworkView>(`/api/accounts/${encodeURIComponent(id)}/network`);
}

/** The add and edit body. secret is sent only when one was typed. */
export interface DeviceBody {
  name: string;
  address: string;
  uses: { gear: boolean; access: boolean };
  transport: 'udp' | 'radsec';
  secret?: string;
  profile?: DeviceProfile;
  disconnectPort?: number;
}

/** POST /api/radius/devices: radius.device_add. */
export function addDevice(body: DeviceBody): Promise<ChangeAnswer> {
  return postChange('/api/radius/devices', { ...body });
}

/** POST /api/radius/devices/{id}: radius.device_edit; with no secret the stored one is kept. */
export function editDevice(id: string, body: DeviceBody): Promise<ChangeAnswer> {
  return postChange(`/api/radius/devices/${encodeURIComponent(id)}`, { ...body });
}

/** A downloaded file: its bytes and the name the api gave it. */
export interface DownloadedFile {
  blob: Blob;
  fileName: string;
}

/** The Wi-Fi certificate platforms a person can ask for. */
export type CertificatePlatform = 'apple' | 'windows' | 'linux';

/** Each platform's name, in the order Profile offers them. */
export const PLATFORM_LABELS: ReadonlyArray<{ platform: CertificatePlatform; label: string }> = [
  { platform: 'apple', label: 'Apple' },
  { platform: 'windows', label: 'Windows' },
  { platform: 'linux', label: 'Linux' },
];

/** A Wi-Fi certificate in words: its name, platform and issue date (YYYY-MM-DD, UTC). */
export function deviceWords(d: NetworkDevice): string {
  const platform = PLATFORM_LABELS.find((p) => p.platform === d.platform)?.label ?? d.platform;
  const date = d.created > 0 ? new Date(d.created).toISOString().slice(0, 10) : '';
  return [d.name, platform, date].filter(Boolean).join(' · ');
}

/** A person's own network credentials, as Profile and "Your account" use them. */
export interface NetworkClient {
  getMine: () => Promise<SelfNetworkView>;
  setPassword: (password: string) => Promise<ChangeAnswer>;
  addCertificate: (req: { platform: CertificatePlatform; name: string; importPassword: string }) => Promise<ChangeAnswer>;
  revokeCertificate: (id: string) => Promise<ChangeAnswer>;
  download: (jobId: string) => Promise<DownloadedFile>;
}

/** The file name a Content-Disposition header names, or fallback. */
function dispositionName(header: string | null, fallback: string): string {
  const m = header ? /filename="?([^";]+)"?/i.exec(header) : null;
  return m ? m[1] : fallback;
}

/** The client over the api's /api/me/network routes. */
export const networkClient: NetworkClient = {
  getMine: () => jsonFetch<SelfNetworkView>('/api/me/network'),
  setPassword: (password) => postChange('/api/me/network/password', { password }),
  addCertificate: (req) => postChange('/api/me/network/certificates', { ...req }),
  revokeCertificate: (id) => postChange(`/api/me/network/certificates/${encodeURIComponent(id)}`, {}, 'DELETE'),
  download: async (jobId) => {
    const path = `/api/me/network/certificates/${encodeURIComponent(jobId)}/download`;
    const res = await apiFetch(path, { method: 'POST' });
    if (!res.ok) {
      let sentence: string | undefined;
      try {
        const b = (await res.json()) as { error?: unknown };
        sentence = typeof b?.error === 'string' && b.error ? b.error : undefined;
      } catch {
        // no JSON body: the fallback sentence is shown
      }
      throw new ApiError(`${path} → ${res.status}`, res.status, sentence);
    }
    return { blob: await res.blob(), fileName: dispositionName(res.headers.get('Content-Disposition'), 'wifi-certificate') };
  },
};

/** n random bytes from the platform's cryptographic source: the default. */
export type RandomBytes = (n: number) => Uint8Array;

export const cryptoRandomBytes: RandomBytes = (n) => crypto.getRandomValues(new Uint8Array(n));

const SECRET_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
const SECRET_LENGTH = 16;

/**
 * A device shared secret: 16 letters and digits drawn from rand. A byte is
 * kept only below the largest multiple of 62 that fits in a byte, so every
 * character is equally likely.
 */
export function generateSharedSecret(rand: RandomBytes = cryptoRandomBytes): string {
  const limit = 256 - (256 % SECRET_ALPHABET.length);
  let out = '';
  while (out.length < SECRET_LENGTH) {
    for (const b of rand(SECRET_LENGTH * 2)) {
      if (b < limit && out.length < SECRET_LENGTH) out += SECRET_ALPHABET[b % SECRET_ALPHABET.length];
    }
  }
  return out;
}

/** Saves a downloaded file through an object URL, which it revokes once the save has had time to start. */
export type SaveFile = (file: DownloadedFile) => void;

/**
 * How long the object URL outlives the click. A browser may start reading a
 * blob download after `click()` returns, and one whose URL is already revoked
 * drops it; the certificate file can be fetched only once, so the revoke waits
 * (geekdojo/geekdojo-brain#1047, F-1047-19).
 */
export const REVOKE_AFTER_MS = 40_000;

export const saveFile: SaveFile = ({ blob, fileName }) => {
  const url = URL.createObjectURL(blob);
  try {
    const a = document.createElement('a');
    a.href = url;
    a.download = fileName;
    document.body.appendChild(a);
    a.click();
    a.remove();
  } finally {
    setTimeout(() => URL.revokeObjectURL(url), REVOKE_AFTER_MS);
  }
};
