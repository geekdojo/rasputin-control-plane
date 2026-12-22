// The check that no test passes a DOM query result to an equality assert
// (test/dom-assert.ts says why: the 2026-12-21 out-of-memory incident). It
// runs in `npm test`, so a new call of that shape fails the suite and names
// the line; use assertAbsent, or assert.ok for presence.
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { join } from 'node:path';
import { domQueryEqualityHits, scanForDomQueryEquality } from './dom-assert';

// The compiled file runs from .test-out/test, so ui/ is two levels up.
const UI = join(__dirname, '..', '..');

// Built by concatenation so this file's own source holds no hit.
const A = 'assert.';

describe('DOM query results are never passed to an equality assert', () => {
  it('no test source under ui/ does it', () => {
    const hits = scanForDomQueryEquality(['test', 'components', 'app', 'lib'].map((d) => join(UI, d)));
    assert.deepEqual(hits, [], `use assertAbsent from test/dom-assert.ts, or assert.ok(node) for presence:\n${hits.join('\n')}`);
  });

  it('the scan catches the shape that ran out of memory, and passes .length and ?.textContent', () => {
    const src = [
      `${A}equal(d.querySelector('[data-confirm]'), null, 'a confirm line');`,
      `${A}deepEqual(\n  r.container.querySelector(\`[data-x="\${id}"]\`),\n  null,\n);`,
      `${A}equal(document.getElementById('x'), el);`,
      `${A}equal(d.querySelectorAll('li').length, 0);`,
      `${A}equal(d.querySelector('p')?.textContent, 'x');`,
      `${A}equal((d.querySelector('p')?.textContent ?? '').trim(), 'x');`,
    ].join('\n');
    assert.deepEqual(
      domQueryEqualityHits('f', src).map((h) => h.split(':')[1]),
      ['1', '2', '6'],
    );
  });
});
