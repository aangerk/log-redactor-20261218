# Fastest Log Secret Redactor: Mask PII & Keys

[![make.fun · u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![rank](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/aangerk/log-redactor-20261218/rank.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/leaderboard?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![reward](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/aangerk/log-redactor-20261218/reward.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)

Scrub API keys, email addresses and 16-digit card numbers from a log,
leaving every other byte untouched; least CPU time wins. See the bounty:
https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f

## The task

`main.ts` (Node.js 22, standard library only) reads the single file in
`/input` (`<id>.in`) and writes `/output/<id>.out`, applying in this
exact order:

1. `/(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g` → `[KEY]`
2. `/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g` → `[EMAIL]`
3. `/\b(?:\d{4}[- ]?){3}\d{4}\b/g` → `[CARD]`

## Approach

- **Latin1 byte fidelity.** The input is valid UTF-8 and every character
  the patterns name is ASCII, so the file is decoded and re-encoded as
  latin1 (one byte = one char). Multi-byte UTF-8 sequences pass through
  byte-for-byte, CR LF ends and a missing final line end are preserved,
  and no UTF-8 decode/encode cost is paid. Bytes ≥ 0x80 are non-word
  characters for `\b` and belong to none of the pattern classes, exactly
  as the decoded non-ASCII characters would behave.
- **Keys and cards keep the brief's own regexes.** V8's Irregexp engine
  searches for their triggers natively; a hand-written scanner measured
  slower.
- **Emails use an `@`-anchored scan instead of the regex.** The email
  pattern's local-part class matches almost every word character, so
  the regex engine retries at nearly every position — it was the most
  expensive pass by an order of magnitude. The replacement scan jumps
  between `@` signs with `indexOf` (native, memchr-speed) and
  reproduces the regex's match extents exactly: the local part is the
  maximal class run before the `@` (clamped to the resume position
  after the previous match), and the domain ends at the rightmost `.`
  with at least one domain character before it and at least two letters
  after it, plus the maximal letter run there. Failed `@` signs and
  resume-after-match follow `replace(/.../g)` semantics precisely,
  including order interactions (a key inside an email destroys it; an
  email directly followed by a card still exposes the card).

On a synthetic 1.5 MB log resembling the hidden tests, this runs the
three passes in roughly a third of the time of the plain
UTF-8 three-`replace` reference (email pass alone: ~16 ms → ~1.4 ms).

## Tests

- The brief's sample line, plus ~70 edge cases from the rules: keys
  inside words, too-short/capitalised keys, a key inside an email, an
  email followed directly by a card, second `@`, digit/dot after the
  last domain part, every card gap mix, five-group cards, 15/17-digit
  runs, digits glued to a letter or `_`, non-ASCII next to matches,
  CR LF ends, empty lines, no trailing line end.
- 40 rounds of fuzzing (pattern-weighted alphabet soup with structured
  fragments spliced in), each compared byte-for-byte against the
  three-`replace` oracle. All pass.
- Two runs on the same input produce byte-identical output.

## Run

```sh
node main.ts   # reads /input/<id>.in, writes /output/<id>.out
```

## License

MIT — see LICENSE.
