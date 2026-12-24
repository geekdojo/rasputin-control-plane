// A browser document for the component tests, and the few helpers they share.
//
// Import this FIRST in a component test: react-dom decides at load time
// whether it has a DOM, so the globals (dom-globals.ts) must exist before
// anything requires it.
//
// happy-dom is the only package this adds (geekdojo/geekdojo-brain#781,
// Bryce 2026-10-30 "Add component tests"). The tests drive React directly
// through react-dom/client and act(), so no testing-library is needed.
import { win } from './dom-globals';
import { act, type ReactElement } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { describeHits, findForbidden } from '../lib/forbidden-words';
import { forbiddenList } from './forbidden-list';

// The attributes a person reads besides the text (ui.md §4.4).
const READ_ATTRIBUTES = ['title', 'aria-label', 'placeholder', 'alt'];

/**
 * Fails, naming each word and where it was read, when the rendered DOM under
 * root shows a forbidden word (ui/forbidden-words.json) in its text or in a
 * title, aria-label, placeholder or alt attribute. render() and click() call
 * it, so every DOM test asserts the scan (geekdojo/geekdojo-brain#988). The
 * text inside an element marked data-exempt-file is read on its own, under
 * that file's rendered exemptions only (lib/forbidden-words.ts); its
 * attributes, and all other text, are read under none.
 */
export function assertNoForbiddenWords(root: Node): void {
  const problems: string[] = [];
  const texts: string[] = [];
  const exempt: { file: string; text: string }[] = [];
  const walk = (n: Node, file?: string) => {
    if (n.nodeType === 3) {
      if (file === undefined) texts.push(n.nodeValue ?? '');
      else exempt.push({ file, text: n.nodeValue ?? '' });
    }
    if (n.nodeType === 1) {
      const el = n as Element;
      file = el.getAttribute('data-exempt-file') ?? file;
      for (const a of READ_ATTRIBUTES) {
        const v = el.getAttribute(a);
        if (v) {
          const hits = findForbidden(forbiddenList, v);
          if (hits.length) problems.push(describeHits(hits, `the ${a} attribute of <${el.tagName.toLowerCase()}>`));
        }
      }
    }
    n.childNodes.forEach((c) => walk(c, file));
  };
  walk(root);
  const hits = findForbidden(forbiddenList, texts.join(' '));
  if (hits.length) problems.push(describeHits(hits, 'the text'));
  for (const e of exempt) {
    const h = findForbidden(forbiddenList, e.text, e.file, true);
    if (h.length) problems.push(describeHits(h, `the text marked ${e.file}`));
  }
  if (problems.length) throw new Error(`a page shows a forbidden word: ${problems.join('; ')}`);
}

export interface Rendered {
  container: HTMLElement;
  unmount: () => Promise<void>;
}

/** Renders `ui` into a fresh container and lets its mount effects settle. */
export async function render(ui: ReactElement): Promise<Rendered> {
  const container = document.createElement('div');
  document.body.appendChild(container);
  let root: Root | undefined;
  await act(async () => {
    root = createRoot(container);
    root.render(ui);
  });
  await settle();
  try {
    assertNoForbiddenWords(container);
  } catch (e) {
    // Leave nothing behind for the next test's scan of document.body.
    await act(async () => root?.unmount());
    container.remove();
    throw e;
  }
  return {
    container,
    unmount: async () => {
      await act(async () => root?.unmount());
      container.remove();
    },
  };
}

/** Lets pending promises (stubbed fetches) resolve and React commit. */
export async function settle(): Promise<void> {
  for (let i = 0; i < 5; i++) {
    await act(async () => {
      await new Promise((r) => setTimeout(r, 0));
    });
  }
}

/** Types into an input the way a user does, so React's onChange fires. */
export async function type(input: HTMLInputElement, value: string): Promise<void> {
  await act(async () => {
    const setter = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(input), 'value')?.set;
    setter?.call(input, value);
    input.dispatchEvent(new win.Event('input', { bubbles: true }) as unknown as Event);
  });
}

/** Clicks an element and lets what it starts settle. */
export async function click(el: Element): Promise<void> {
  await act(async () => {
    (el as HTMLElement).click();
  });
  await settle();
  assertNoForbiddenWords(document.body);
}

/** The button whose visible text or aria-label is exactly `name`. */
export function button(root: ParentNode, name: string): HTMLButtonElement {
  const found = Array.from(root.querySelectorAll('button')).find(
    (b) => b.getAttribute('aria-label') === name || (b.textContent ?? '').trim() === name,
  );
  if (!found) throw new Error(`no button named ${name}`);
  return found as HTMLButtonElement;
}

export interface Call {
  method: string;
  url: string;
  body?: string;
}

/**
 * Answers a recorded call. A promise lets a test decide when, and in what
 * order, answers arrive; undefined leaves the call to the 404 default.
 */
export type Route = (call: Call) => Response | Promise<Response> | undefined;

export function json(status: number, body?: unknown): Response {
  return new Response(status === 204 || body === undefined ? null : JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

/**
 * Stubs fetch with `route`, recording every call. A request no route answers
 * gets 404, so a page's unrelated reads fail quietly the way they would
 * against an api that has nothing for them. Returns the call log and a restore.
 */
export function stubFetch(route: Route): { calls: Call[]; restore: () => void } {
  const real = globalThis.fetch;
  const calls: Call[] = [];
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const call: Call = {
      method: (init?.method ?? 'GET').toUpperCase(),
      url: String(input),
      body: typeof init?.body === 'string' ? init.body : undefined,
    };
    calls.push(call);
    return route(call) ?? json(404, { error: 'not found' });
  }) as typeof fetch;
  return { calls, restore: () => (globalThis.fetch = real) };
}

/**
 * A WebSocket the test drives: it records its url and every close() call,
 * and never connects by itself. open(), message() and drop() fire the
 * handlers the code under test set, inside act().
 */
export class StubSocket {
  readonly url: string;
  closeCalls = 0;
  onopen: ((e: Event) => void) | null = null;
  onmessage: ((e: MessageEvent) => void) | null = null;
  onclose: ((e: CloseEvent) => void) | null = null;
  onerror: ((e: Event) => void) | null = null;

  constructor(url: string | URL) {
    this.url = String(url);
  }

  close(): void {
    this.closeCalls++;
  }

  /** Fires onopen and lets what it starts settle. */
  async open(): Promise<void> {
    await act(async () => this.onopen?.(new Event('open')));
    await settle();
  }

  /** Delivers body as one JSON frame and lets what it starts settle. */
  async message(body: unknown): Promise<void> {
    await act(async () => this.onmessage?.({ data: JSON.stringify(body) } as MessageEvent));
    await settle();
  }

  /** Fires onclose, as a dropped connection does. */
  drop(): void {
    this.onclose?.({ code: 1006, reason: '' } as CloseEvent);
  }
}

/**
 * Replaces the global WebSocket with StubSocket, recording every socket
 * created, in order. Returns the list, a lookup of the sockets on a path,
 * and a restore.
 */
export function stubWebSocket(): {
  sockets: StubSocket[];
  on: (path: string) => StubSocket[];
  restore: () => void;
} {
  const g = globalThis as unknown as { WebSocket: unknown };
  const real = g.WebSocket;
  const sockets: StubSocket[] = [];
  g.WebSocket = class extends StubSocket {
    constructor(url: string | URL) {
      super(url);
      sockets.push(this);
    }
  };
  return {
    sockets,
    on: (path) => sockets.filter((s) => new URL(s.url).pathname === path),
    restore: () => {
      g.WebSocket = real;
    },
  };
}
