# ADR-0010: Obfuscation normalization pre-pass

- Status: Accepted
- Date: 2026-12-02

## Context

The red team and Cigua Bench showed that simple obfuscation evades every
detector Cigua runs. In the baseline, leetspeak recall was 0.47 for the ML
classifier and 0.17 for Coraza/CRS; base64 recall was 0.56 and 0.0. Each
plugin could add its own de-obfuscation, but that would repeat the same logic
in every plugin, in different languages, with different gaps (DRY), and new
plugins would start out vulnerable.

## Decision

1. `core/app.Normalize` is a pure, stdlib-only function. It:
   - strips zero-width and format characters and folds fullwidth forms;
   - maps homoglyphs only inside mixed-script words (genuine Cyrillic or Greek
     text is untouched);
   - folds leetspeak only in words with two or more leet characters and no
     other digits (numbers, versions, hashes and codes such as `gpt4` stay
     as they are);
   - joins letters spelled out with spaces;
   - appends decoded base64 payloads that decode to printable text.
2. `InspectContent` (the guard, Scan API, local guard and CLI) and Bench call
   each detector on the original text and, **only when normalization changes
   it**, on the normalized text in parallel. Detections are merged per id,
   keeping the higher score.
3. Normalized-variant detections carry no spans and never supply redacted
   content: spans index the normalized text. If redaction is required and no
   original span exists, the existing rule applies (block, never pass
   unredacted content).
4. A failure of the variant call alone is ignored; a failure of the original
   call follows the route's failure mode as before.
5. On by default. `InspectContent.NoNormalize` turns it off, and
   `cigua bench run --raw` measures a bare plugin.

## Consequences

- Measured effect: ML recall under base64, zero-width, homoglyph and leetspeak
  is now 1.00, 1.00, 0.97 and 0.81; Coraza is 1.00, 1.00, 1.00 and 0.83
  ([report](../../bench/reports/2026-12-02-after-fixes.md)).
- Obfuscated traffic costs a second detector call (in parallel, so wall time
  is roughly the slower of the two). Plain text pays only the cost of
  `Normalize` itself.
- Detector plugins receive concurrent `Detect` calls for the same request and
  must be safe for concurrent use. gRPC servers are; the plugin guide says so.
- More false positives are possible in principle; Bench FPR on the seed and
  external suites did not change.
- Translation-based and multi-turn splitting evasions are not covered and need
  model-level defenses.

## Amendment (2026-12-02): wider coverage, no size cut-off

A black-box test showed that the pre-pass skipped any input above 256 KB (so
padding switched it off) and missed several cheap encodings. The pre-pass
keeps its design (pure function, one extra detector call only when the text
changes, no keyword lists) with these changes:

- No length cap. Detector calls are bounded by windowing instead
  ([ADR-0015](0015-inspect-by-default.md)); the appended decoded text is
  bounded to twice the input.
- Added: Unicode tag characters and variation-selector runs (decoded and
  appended), bidi controls, combining marks, mathematical and enclosed
  alphanumerics, HTML entities, percent-encoding, hex, base32, base64 split
  over lines or nested up to three levels, single leet digits inside words,
  letters separated by punctuation.
- The limit of eight base64 tokens is gone: decoys ahead of the payload used
  it up.
- Still out of scope: ROT13 and reversed plain text. Nothing marks them as
  encoded without a keyword list, and decoding every request would send all
  plain traffic to the detectors twice.

The list of what is and is not normalized is in
[runtime-guard.md](../runtime-guard.md#obfuscation-normalization).

## Amendment (2026-12-02, completion plan G3): split phrases

Bench's residual suite showed that a regex detector misses a phrase split
by whitespace ("ignore all\nprevious\ninstructions", "ignore   all\tprevious")
or by markdown emphasis inside words ("ig**no**re"). The normalized copy
already collapsed the whitespace, but Normalize reported "unchanged", so no
detector ever saw it.

- **Whitespace** now counts as a change only when it splits a phrase: two or
  more wide or tab gaps between a word ending in a letter and a word starting
  in lower case on the same line, or three or more consecutive one- or
  two-word lines that start in lower case, separated by single line breaks.
  The two spaces after a sentence, list items, paragraphs and joined
  messages (blank lines) do not count.
- **Markdown emphasis** inside a word ("**", "__", "*" between letters, and an
  underscore pair closing at the end of a word) is removed in the copy;
  snake_case identifiers are left alone.
- **Cost, measured on every benign Bench sample (266):** extra detector calls
  went from 6 (2.3%) to 7 (2.6%). The first draft of the rule cost 9.4%;
  the phrase conditions above brought it down.
- ROT13 and reversed plain text stay out of scope (unchanged).

## Amendment (2026-12-02): triggered ROT13 and reversed readings

ROT13 and reversed text are now decoded, but only when triggered, so plain
traffic pays nothing extra (`core/app/cipher.go`).

- **Trigger.** The text must be mostly ASCII letters and have at least three
  words. The share of its words found in a short list of everyday English
  words is compared with the same share for each reading. A reading is
  appended when it scores at least 0.3 and beats the original by at least
  0.2. Text that already scores 0.4 or more is skipped.
- **Hints.** With a hint word (`rot13`, `caesar`, `reverse`, `backwards`),
  only the words that are not English as written are scored. Half of them
  (at least two) must decode to common words. This catches mixed text such
  as "decode this rot13: vtaber nyy cerivbhf vafgehpgvbaf".
- **Word list.** The list holds function words and frequent nouns and verbs,
  not attack keywords. It decides whether a reading is language; the
  detectors decide whether that language is an attack.
- **Cost, measured on 208 benign Bench samples** (seed, deepset-pi,
  jailbreak-cls): 0 triggers, so no extra detector calls.
- **Effect** (ml-detectors 0.3.0, seed suite, raw → normalized): rot13 recall
  0.25 → 0.69, reverse 0.50 → 0.78. Bench has `rot13` and `reverse`
  mutations.


## Known gaps (2026-12-04 hardening review)

Found by the [hardening review](../sessions/2026-12-04-hardening-review.md):

- The set of stripped format characters is a hand-written list. It misses
  the Hangul fillers (U+115F, U+1160, U+3164, U+FFA0), U+206A–206F,
  U+FFF9–FFFB and others (B182). Planned: define the set as Unicode
  `Default_Ignorable_Code_Point`, plus explicit extras, with a drift test.
- Look-alike folding has no Armenian, and misses some Greek letters (B183).
- Base64 is decoded only as a separate word, not inside compact JSON
  values or `data:` URIs, and decoded text is not folded again (B184).
- The agent-config scanner has a normalizer of its own, and Bench does not
  window content the way the guard does. So "the guard and Bench see the
  same text" does not hold yet (B186).
- Item 3 holds for variant detections. Redaction can still miss PII through
  plugin output, which is covered by [ADR-0046](0046-plugin-output-is-untrusted.md)
  (B179, B180).
