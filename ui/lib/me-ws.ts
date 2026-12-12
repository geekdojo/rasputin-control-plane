// /ws/me: the api's "your access changed, read me again" stream
// (geekdojo/geekdojo-brain#1022). Each frame is {"type":"me.changed"} and
// carries nothing else; the caller re-reads GET /api/auth/me.
//
// Temporary home: lib/api.ts is held by geekdojo/geekdojo-brain#1020 until it
// merges, so this is a small opener with openWS's contract (onOpen on every
// connect, so a frame missed while the socket was down is caught up by the
// re-read; reconnect with backoff capped at 30s) and wsURL's address rule.
// In this same PR, once #1020 merges, openMeWS becomes an export of
// lib/api.ts over openWS and this file is deleted.

const BASE = process.env.NEXT_PUBLIC_API_BASE ?? '';
const PATH = '/ws/me';

function meURL(): string {
  if (BASE.startsWith('http')) return BASE.replace(/^http/, 'ws') + PATH;
  const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
  return `${proto}//${location.host}${PATH}`;
}

/**
 * Opens /ws/me and calls onChange on each me.changed frame and on every
 * (re)connect. Returns the close, which stops reconnecting.
 */
export function openMeWS(onChange: () => void): () => void {
  let ws: WebSocket | null = null;
  let closed = false;
  let backoff = 1000;
  const url = meURL();

  const connect = () => {
    if (closed) return;
    ws = new WebSocket(url);
    ws.onopen = () => {
      backoff = 1000;
      onChange();
    };
    ws.onmessage = (m) => {
      try {
        if ((JSON.parse(m.data) as { type?: unknown })?.type === 'me.changed') onChange();
      } catch (err) {
        console.error(`ws parse ${PATH}`, err);
      }
    };
    ws.onerror = (e) => console.warn(`ws error ${PATH}`, e);
    ws.onclose = (e) => {
      if (closed) return;
      console.warn(`ws closed ${PATH} (code=${e.code} reason=${e.reason}); reconnecting in ${backoff}ms`);
      setTimeout(connect, backoff);
      backoff = Math.min(backoff * 2, 30_000);
    };
  };

  connect();

  return () => {
    closed = true;
    if (ws) ws.close();
  };
}
