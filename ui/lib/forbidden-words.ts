// The one matcher for ui/forbidden-words.json (geekdojo/geekdojo-brain#988,
// ui.md §4.4). Every TypeScript scan uses it: the sign-in theme's tests, the
// console source scan and the DOM test hook. Go has its own copy of the rule
// over the same file, because it is another language: api/internal/forbiddenwords,
// which the CI walk and the api's sentence tests read.
//
// A word hits case-insensitively from a word start: not preceded by a letter,
// a digit or `_`, so "realms" and "tailscaled" hit and "RASPUTIN_HEADSCALE"
// does not. A multi-word entry matches across any run of white space, a line
// break included. An exemption removes its one exact string, in its one file,
// before matching.
//
// A rendered exemption (`rendered: true`) is for a value the api sends that a
// person must copy exactly (D23's rule, applied by geekdojo/geekdojo-brain#1032
// to the identity service's address path). It covers its exact string only
// in the text the DOM scan reads inside an element marked
// `data-exempt-file="<its file>"`, never in that file's source and never in
// any other text on the page. A source exemption never applies to the DOM.

export interface Exemption {
  file: string;
  text: string;
  reason: string;
  rendered?: boolean;
}

export interface ForbiddenList {
  words: string[];
  exemptions: Exemption[];
}

export interface Hit {
  /** The list entry that matched. */
  word: string;
  /** The text as written where it matched. */
  match: string;
  /** Its offset in the text. */
  index: number;
}

function escape(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/** The pattern for one list entry. */
export function wordPattern(word: string): RegExp {
  const body = word.trim().split(/\s+/).map(escape).join('\\s+');
  return new RegExp(`(?<![\\p{L}\\p{N}_])${body}`, 'giu');
}

/**
 * The hits in text. `file`, when given, is the path (relative to ui/) whose
 * exemptions apply: its source exemptions, or with `rendered` its rendered
 * ones, for the text of an element marked with that file.
 */
export function findForbidden(list: ForbiddenList, text: string, file?: string, rendered = false): Hit[] {
  let t = text;
  if (file !== undefined) {
    for (const ex of list.exemptions) {
      if (ex.file === file && ex.text !== '' && (ex.rendered === true) === rendered) {
        t = t.split(ex.text).join(' '.repeat(ex.text.length));
      }
    }
  }
  const hits: Hit[] = [];
  for (const word of list.words) {
    for (const m of t.matchAll(wordPattern(word))) {
      hits.push({ word, match: m[0], index: m.index ?? 0 });
    }
  }
  return hits.sort((a, b) => a.index - b.index);
}

/** One sentence naming each hit, for a failing assertion. */
export function describeHits(hits: Hit[], where: string): string {
  return hits.map((h) => `${where} reads "${h.match}" (forbidden: ${h.word})`).join('; ');
}
