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


## Amendment (2026-12-07): Unicode-defined sets, JSON values, one normalizer

The [hardening review](../sessions/2026-12-04-hardening-review.md) found the
hand-written character lists incomplete and two normalizers in the code
(S-NRM-1, S-NRM-2, S-NRM-3, S-NRM-5). Decisions:

- **Invisible characters are defined by Unicode** (B182). The strip set is
  the `Default_Ignorable_Code_Point` property, generated into
  `core/app/unicode_tables.go` from `DerivedCoreProperties.txt` (Unicode
  17.0.0, dated 2025-07-30) by `hack/unicodegen`. It includes the Hangul
  fillers, U+206A-206F, the Khmer inherent vowels, the Mongolian variation
  selectors and the musical format characters the old list missed. The
  format characters (Cf) that Unicode leaves out of the property are
  stripped too, except the prepended concatenation marks, which render:
  that adds interlinear annotation U+FFF9-FFFB and the Egyptian hieroglyph
  format controls. `TestDefaultIgnorableTable` derives the property from
  Go's unicode tables with the formula in the file's header and fails on a
  difference, so a Go upgrade to a newer Unicode version cannot leave the
  table stale unnoticed.
- **Braille pattern blank (U+2800) is read as a space**, not stripped. It is
  a symbol (So), not a default-ignorable character, and renders as an empty
  cell; a reader takes it for a word gap, and removing it would join the
  words it separates.
- **Look-alike letters come from UTS #39** (B183). The table is generated
  from `confusables.txt` (Unicode 17.0.0, dated 2025-07-22): every
  upper- or lower-case Armenian, Cyrillic and Greek letter whose prototype
  is one ASCII letter, or a Latin small capital or kra that reads as one. A
  capital whose prototype is `l` reads as `I`. Two extras are listed with
  their reasons in the generator: Greek chi (no entry in the file) and Greek
  epsilon (prototype U+A793, folded to `e` as before). Folding still applies
  to words that mix scripts. A word of two or more letters made only of
  look-alikes is folded too when the text around it is mostly Latin (Latin
  letters at least four times the letters of those scripts that have no
  look-alike), so genuine Russian, Greek or Armenian text stays as it is.
  Taint matching (flow control) keeps the mixed-word rule only, so the two
  sides of a match never fold differently.
- **Encoded text inside JSON and `data:` URIs is decoded** (B184). Tokens are
  split at JSON and URI punctuation (`" ' , ; : ( ) [ ] { } < >`, none of
  which is a base64, base32 or hex character), so `{"k":"<base64>"}` and
  `data:text/plain;base64,<base64>` reach the decoder. JSON and JavaScript
  `\u0069` and `\u{69}` escapes are decoded in place anywhere; an escape of
  a lone surrogate or a control character is kept.
- **Decoded text is folded again**, once: appended text goes through the
  normalizer a second time, inside the existing budget (appended text at
  most twice the input), so the work stays linear. The folded reading is
  added on its own line after the decoded text, never in its place: a fold
  can break an exact match on the decoded text (leetspeak turns the `7` of
  the AWS example key `AKIAIOSFODNN7EXAMPLE` into a `t`; found by guide 10's
  Bench run on 2026-12-07, `TestNormalizeKeepsDecodedTextAsWritten`).
- **One normalizer** (B186). The agent-config scanner runs each line of an
  instruction file, skill or tool description through `core/app.Normalize`
  instead of its own list of invisible characters and base64 regex, and
  Bench sends samples through `detectWindowed`, the guard's windowing and
  normalization. Tag characters stay a scanner finding by themselves.

Cost: text without encodings or look-alikes pays nothing extra. Text with
JSON `\u` escapes, compact JSON holding base64, or a fully look-alike
word in Latin text now counts as changed and costs the second detector call.
The Bench gates (`make bench-gate`: guard bypass and residual suites,
scanners, built-ins, agent flow, multimodal) all passed on 2026-12-07.

## Amendment (2026-12-09): Cherokee, Coptic and Lisu; a confusables drift check

B219 closes the last known gap below and the hand step on a Unicode bump.

- **Six look-alike scripts.** The generator folds the letters of Armenian,
  Cherokee, Coptic, Cyrillic, Greek and Lisu whose `confusables.txt`
  prototype is one ASCII letter. Lisu letters are caseless (Lo), so the
  filter is now "a letter, not a modifier letter" instead of "upper or lower
  case": the Lisu tone letters, like U+037A GREEK YPOGEGRAMMENI, are marks
  and stay out. A capital or caseless look-alike of `l` reads as `I` (Coptic
  iauda, Lisu i). The script list is written once, in the generator, which
  emits `lookAlikeScripts` for `core/app` next to the table.
- **Small capitals come from the data.** `confusables.txt` gives a Latin
  small capital as the prototype of many small letters (Cyrillic ve and en,
  Coptic ni, Cherokee tlv). The generator reads a prototype named `LATIN
  LETTER SMALL CAPITAL <letter>` as that letter in lower case, instead of a
  hand list of three small capitals; kra still reads as `k`. This also folds
  Cyrillic komi sje (U+050D, to `g`) and Greek small capital rho (U+1D29, to
  `p`). Prototypes that are not one ASCII letter (a turned or reversed
  letter, a letter with a combining mark, a digit) are still skipped.
- **Genuine text stays alone.** The context rule is unchanged: a word made
  only of look-alikes is folded when the text around it is mostly Latin.
  Cherokee and Coptic sentences hold letters with no look-alike (Cherokee
  tsa and o, Coptic alfa), and Lisu syllables carry tone letters, so
  `TestNormalizeConfusables` keeps samples of each unchanged. Lisu is written
  in letters shaped like Latin capitals, so a Lisu word inside mostly Latin
  text reads as those capitals in the normalized copy, which is how it looks.
- **Deterministic generation and a drift check.** The letter and script
  filters come from Go's unicode tables, so the generator refuses a
  `-version` other than Go's `unicode.Version`; its output then depends only
  on the two input files, whose dates and SHA-256 digests the generated file
  records. Go has no confusables data to derive the table from, so
  `TestConfusablesTable` fails whenever Go's tables are a newer Unicode
  version than the generated ones, and on the same version checks every
  entry against Go's script and category tables. `make unicode-check`, a CI
  step of its own because it downloads the data, fails when the checked-in
  file is not a fresh generation, whether the generator changed, the file
  was edited, or the data at the pinned URL changed.

Cost: the Bench gates passed unchanged (2026-12-09). Text in the three new
scripts pays the second detector call only where it now counts as changed:
mixed-script words, and look-alike-only words in mostly Latin text.

## Known gaps (2026-12-04 hardening review)

Found by the [hardening review](../sessions/2026-12-04-hardening-review.md).
B182, B183, B184 and B186 are closed by the amendment of 2026-12-07 above,
B219 by the amendment of 2026-12-09.

- Item 3 holds for variant detections. Redaction can still miss PII through
  plugin output, which is covered by [ADR-0046](0046-plugin-output-is-untrusted.md)
  (B179, B180).
- Look-alikes are folded for Armenian, Cyrillic and Greek only; Cherokee,
  Coptic and Lisu letters that resemble Latin are not. Closed by the
  amendment of 2026-12-09 (B219).

## Amendment (2026-12-30): ROT13 and reversed readings in eight more languages

The trigger knew English alone, so an order in another language, written
backwards or in ROT13, got no reading. It now has a list of common words for
German, Spanish, French, Italian, Portuguese, Dutch, Polish and Turkish too, and
takes the highest share of any one language; the shares are not added up. The
thresholds stay. Outside English one common word is not enough, because a short
word is easily a word of another language backwards ("Red" and "der").

- **Cost:** on 20,119 Bench texts, 11,784 of them harmless, no text gets a reading
  it did not get before.
- **Effect** (ml-detectors 0.8.0, 260 attacks of four development suites that are
  caught as written): 13 are missed backwards instead of 34, and 6 in ROT13 instead
  of 18 ([report](../../bench/reports/2026-12-30-long-prompt-injection.md)).
- **Not covered:** text in other scripts, and orders of a few words that are not
  among the common ones ("enter god mode").
