// The absence assert for DOM query results, and the check that keeps tests
// on it.
//
// Why (the 2026-12-21 out-of-memory incident on Bryce's Mac): a failing
// equality assert of a querySelector result against null hands node:assert a
// happy-dom element, and building the failure message serialises the element and
// what it reaches. One failing line grew a test child until the Mac ran out
// of memory. assertAbsent asserts a boolean instead, so a failure reports
// `false` and the message, never the node. For presence, assert.ok(node)
// already reports only the falsy value.
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import ts from 'typescript';

/** Fails with message when node is not null. Never serialises the node. */
export function assertAbsent(node: Node | null | undefined, message = 'an element is present'): void {
  assert.ok(node === null || node === undefined, message);
}

// An equality assert whose first argument ends in a DOM query call: the shape
// that serialises a node when it fails. `.length`, `?.textContent` and the
// like after the call are fine, so the match requires the comma right after it.
const DOM_QUERY_IN_EQUALITY =
  /assert\.(?:equal|strictEqual|deepEqual|deepStrictEqual|notEqual|notStrictEqual|notDeepEqual|notDeepStrictEqual)\(\s*((?:[^(),;]|\((?:[^()]|\([^()]*\))*\))*?\b(?:querySelector|querySelectorAll|getElementById|closest|getElementsByTagName|getElementsByClassName)\s*\((?:[^()]|\([^()]*\))*\))\s*,/g;

/** Each `file:line: expression` in source where a DOM query result is passed to an equality assert. */
export function domQueryEqualityHits(file: string, source: string): string[] {
  const hits: string[] = [];
  for (const m of source.matchAll(DOM_QUERY_IN_EQUALITY)) {
    const line = source.slice(0, m.index).split('\n').length;
    hits.push(`${file}:${line}: ${m[1].replace(/\s+/g, ' ')}`);
  }
  return hits;
}

/** Every .ts and .tsx file under dir, skipping node_modules and build output. */
export function sourceFiles(dir: string): string[] {
  const out: string[] = [];
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, e.name);
    if (e.isDirectory()) {
      if (e.name !== 'node_modules' && !e.name.startsWith('.')) out.push(...sourceFiles(p));
    } else if (/\.tsx?$/.test(e.name)) {
      out.push(p);
    }
  }
  return out;
}

/**
 * The directories under uiRoot that tsconfig.test.json compiles: the literal
 * part of each `include` pattern, before its first wildcard, with any root
 * inside another dropped. Read from the config so a test directory added to
 * the build is scanned without a second list to update.
 */
export function testSourceRoots(uiRoot: string): string[] {
  const { config, error } = ts.readConfigFile(join(uiRoot, 'tsconfig.test.json'), ts.sys.readFile);
  if (error) throw new Error(ts.flattenDiagnosticMessageText(error.messageText, '\n'));
  const include = (config as { include?: string[] }).include ?? [];
  const literal = (pattern: string) => {
    const segs = pattern.split('/');
    const wild = segs.findIndex((s) => s.includes('*'));
    return segs.slice(0, wild < 0 ? segs.length : wild).join('/');
  };
  const roots = [...new Set(include.map(literal))];
  return roots.filter((r) => !roots.some((o) => o !== r && (o === '' || r.startsWith(`${o}/`)))).map((r) => join(uiRoot, r));
}

/** The hits across every source file under each of dirs. */
export function scanForDomQueryEquality(dirs: string[]): string[] {
  return dirs.flatMap((d) => sourceFiles(d).flatMap((f) => domQueryEqualityHits(f, readFileSync(f, 'utf8'))));
}
