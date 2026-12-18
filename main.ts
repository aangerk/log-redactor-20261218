// Fastest Log Secret Redactor: Mask PII & Keys
//
// Reads the single file in /input (<id>.in), writes /output/<id>.out with,
// in this exact order:
//   1. /(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g                  -> [KEY]
//   2. /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g  -> [EMAIL]
//   3. /\b(?:\d{4}[- ]?){3}\d{4}\b/g                      -> [CARD]
// Every other byte is left untouched.
//
// Speed notes:
// - The input is valid UTF-8 and every character the patterns name is
//   ASCII, so the file is decoded as latin1 (one byte = one char) and
//   written back as latin1. Multi-byte UTF-8 sequences pass through
//   byte-for-byte, and no UTF-8 decode/encode is paid for. Bytes >= 0x80
//   are non-word characters for \b and belong to none of the pattern
//   classes, exactly as the decoded non-ASCII characters would behave.
// - Passes 1 and 3 are the brief's own regexes: V8's Irregexp engine
//   searches for their literal/digit triggers natively and is hard to
//   beat by hand.
// - Pass 2 (email) is the expensive regex: its local-part class matches
//   almost every word character, so the engine retries at nearly every
//   position. It is replaced by an '@'-anchored scan (indexOf is a
//   native memchr-speed search) that reproduces the regex's match
//   extents exactly:
//     * For a given '@', the local part is the maximal run of
//       [A-Za-z0-9._%+-] immediately before it (the greedy class can
//       take nothing else, and a shorter local part would need the '@'
//       inside that run). The leftmost start for that '@' is the run's
//       start, clamped to the resume position after the previous match.
//     * The domain is the maximal run of [A-Za-z0-9.-] after the '@'.
//       The greedy domain class backtracks to the rightmost '.' that
//       has at least one domain character before it and at least two
//       letters after it; the match then ends after the maximal run
//       of letters following that dot.
//     * If an '@' yields no match, no start at or before it can match
//       with a later '@' either (the '@' breaks every local run), so
//       scanning resumes at the next '@'. After a match, scanning
//       resumes exactly at the match end, as with replace(/.../g).
//   This equivalence is fuzz-tested against the three-replace oracle.

import { readFileSync, writeFileSync, readdirSync, mkdirSync } from 'node:fs';

const inDir = process.env.MAKEFUN_INPUT_DIR || '/input';
const outDir = process.env.MAKEFUN_OUTPUT_DIR || '/output';
const name = readdirSync(inDir)[0];
if (name === undefined) process.exit(0); // no input file: nothing to do
const outName = name.endsWith('.in') ? name.slice(0, -3) + '.out' : name + '.out';

const KEY = /(?:sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g;
// Same match extents as /\b(?:\d{4}[- ]?){3}\d{4}\b/g (the gap belongs to
// the group that follows it instead of the one before), measured a
// touch faster; equivalence is covered by the same fuzz oracle.
const CARD = /\b\d{4}(?:[- ]?\d{4}){3}\b/g;

// Character-class tables for the email scan. Every charCode in the
// latin1-decoded text is <= 255, so table indexing is always in range
// (charCodeAt past the end is NaN, and table[NaN] is undefined/falsy).
const LOCAL = new Uint8Array(256); // [A-Za-z0-9._%+-]
const DOMAIN = new Uint8Array(256); // [A-Za-z0-9.-]
const LETTER = new Uint8Array(256); // [A-Za-z]
for (let c = 48; c <= 57; c++) LOCAL[c] = DOMAIN[c] = 1; // 0-9
for (let c = 65; c <= 90; c++) LOCAL[c] = DOMAIN[c] = LETTER[c] = 1; // A-Z
for (let c = 97; c <= 122; c++) LOCAL[c] = DOMAIN[c] = LETTER[c] = 1; // a-z
LOCAL[46] = LOCAL[95] = LOCAL[37] = LOCAL[43] = LOCAL[45] = 1; // . _ % + -
DOMAIN[46] = DOMAIN[45] = 1; // . -

function redactEmails(s: string): string {
  const n = s.length;
  let pos = 0; // resume position, as in replace(/.../g)
  let last = 0; // start of the not-yet-copied span
  let out: string[] | null = null;
  for (;;) {
    const at = s.indexOf('@', pos);
    if (at < 0) break;
    // Local part: maximal class run ending at the '@', not crossing pos.
    let start = at;
    while (start > pos && LOCAL[s.charCodeAt(start - 1)]) start--;
    if (start === at) {
      pos = at + 1;
      continue;
    }
    // Domain: maximal class run after the '@'.
    let domEnd = at + 1;
    while (domEnd < n && DOMAIN[s.charCodeAt(domEnd)]) domEnd++;
    // Rightmost '.' with >= 1 domain char before it and >= 2 letters
    // after it; the match ends after the maximal letter run there.
    let end = -1;
    for (let p = domEnd - 1; p >= at + 2; p--) {
      if (
        s.charCodeAt(p) === 46 && // '.'
        LETTER[s.charCodeAt(p + 1)] &&
        LETTER[s.charCodeAt(p + 2)]
      ) {
        end = p + 1;
        while (end < n && LETTER[s.charCodeAt(end)]) end++;
        break;
      }
    }
    if (end < 0) {
      pos = at + 1;
      continue;
    }
    if (out === null) out = [];
    out.push(s.slice(last, start), '[EMAIL]');
    last = end;
    pos = end;
  }
  if (out === null) return s;
  out.push(s.slice(last));
  return out.join('');
}

const text = readFileSync(inDir + '/' + name, 'latin1');
const redacted = redactEmails(text.replace(KEY, '[KEY]')).replace(CARD, '[CARD]');
try {
  writeFileSync(outDir + '/' + outName, redacted, 'latin1');
} catch {
  // /output should already exist on the grader; create it if not.
  mkdirSync(outDir, { recursive: true });
  writeFileSync(outDir + '/' + outName, redacted, 'latin1');
}
