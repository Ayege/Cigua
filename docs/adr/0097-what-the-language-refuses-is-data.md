# ADR-0097: what the language refuses is data

- Status: Accepted (built 2026-12-30)
- Date: 2026-12-30
- Extends: ADR-0094 (a character that changes no structure is data)
- Related: ADR-0005 (Coraza and CRS), ADR-0090 (command injection by its form),
  threat T324

## Context

ADR-0094 asks whether a character can change the structure of what a value is put into,
and applies it to the rules for commands. 106 of 785 fresh ordinary values were still
blocked, and command rules took part in 28 of them. The rest came from rules for SQL, for
script and for links.

For those the question has a second half. A value can hold a quote, a bracket or a
separator, and so leave the place it is put into, and still do nothing: what follows is
an error in that language, and a database, a shell or a PHP interpreter refuses the whole
line before it runs any of it. Su and Wassermann (POPL 2006) define an injection on the
parsed query, and Buehrer, Weide and Sivilotti (SEM 2005) compare its parse tree with and
without the input. A query that has no parse tree runs nothing. For markup, Nadji, Saxena
and Song (NDSS 2009) keep untrusted data from becoming an element or an attribute that
runs, and Samuel, Saxena and Song (CCS 2011) choose the treatment by the place in the page.

Those methods hold the finished text. The guard holds the value alone, so it can excuse
only what is an error in every place the value could be put.

## Decision

In a tool call a rule of CRS counts only on what a language could take. The mechanism is
that of ADR-0094: what is certainly refused is taken out, and the rule has to match what
is left. Each reader answers "certainly an error" or "cannot tell", and what it cannot
tell stays.

| Rules | Reader | What is taken out | What stays |
|---|---|---|---|
| SQL (942), but those that already have a reader | `statement.go` | the text behind a place where a value can leave a statement (its start, a quote, `*/`, a semicolon with a verb), up to the first certain error, when no comment, semicolon or end comes before it | a piece that reaches one of those |
| script (941) | `markup.go` | a comment, an element that runs nothing and has no attribute that runs, a bracket that begins no element, an XML declaration | every element or attribute that can run, load or navigate, and every one the reader does not know |
| Unix commands (932) | `domain.ShellRefuses` | a value that dash, busybox ash and bash refuse unquoted, in single and in double quotes | the rest |
| PHP and code (933, 934) | `refused.go` | a value with a mark that no PHP or JavaScript takes, and what is written as `${{ }}` of a workflow, `{{< >}}` of a page or a counter `$((i+1))` | a constant (`$((7*7))`), which is a probe |

- **Under every encoding the plugin reads**, and for SQL inside JSON, attributes and link
  parameters, a value has to be refused in each reading.
- **The shell reader is in the domain** because `cigua-code-safety` uses it too: a pattern
  such as `(a|b|)` was taken for a command the call hides. An argument declared as a
  command keeps both checks.
- **A link is judged by its own parameters.** The exfiltration detector looked for `&` in
  the text as it was sent, where JSON may write `\u0026`, and took a whole query for one
  encoded value. This was a fault.
- A value that is a whole program keeps the verdict of the rule set, as in ADR-0094.

**Nothing is built for the exploits that pass.** On development data 37 of 39 of them show
no command injection in the value: a plain command where a command belongs, a class name,
an upload. ADR-0090 leaves the first to flow control and the tool allowlist.

## Consequences

- **It carries over to new sources only in part.** On two seen sets of ordinary values the
  blocked share fell to 8.1% and 5.2%. On a new one it is 17.1% (156 of 910, 203 before),
  where the target was 10%. Exploits: 30 of 56 before and after, target above 70.9%.
- **What is valid stays blocked.** `'*' ghes: '*'`, two lines of the header of a
  documentation page, is a product of strings to a database. That form alone is 38 of the
  156. A log that records `; rm -rf` and a template with a script are others.
- A finding that was right by accident is gone: one development exploit was blocked
  because a rule for SQL read `40{"…"`. Its plain command was never seen.
- **The shell reader claims three shells.** ksh accepts some of what it calls refused, and
  zsh, fish, `cmd.exe` and PowerShell were not compared. Nor does it hold for a value put
  between backticks. The [known gaps](../known-gaps.md#command-injection-the-form-does-not-show)
  say so.
- Each excused form is a place to hide in, so each has the attack beside it as a test, and
  `FuzzStatement`, `FuzzMarkup` and `FuzzShellRefuses` check that added text cannot take an
  attack out.
- More readings cost more runs of the rules. So a second reading asks only the rules of
  the family that matched, from an engine of its own, and answers as the whole set does
  (`TestFamilyRulesAnswerAsInTheWholeSet`). Whole files take about half the time of
  before (p95 311 ms, was 572), for 7 MB of memory.
- Figures: [report](../../bench/reports/2026-12-30-cmdi-round-5.md), measured with Core Rule
  Set 4.31.0; with 4.32.0 no verdict moved.

Rejected:

- **Parsers of SQL, HTML and shell.** Each dialect accepts something else, a value is a
  piece and not a whole, and it would add dependencies. A reader that looks only for
  certain errors needs less and errs towards the finding.
- **Libinjection's verdict off, or a higher anomaly score.** Studies that weigh the rules
  of CRS by learning (ModSec-AdvLearn, 2023) report fewer false alarms, but need traffic to
  learn from and give up that one rule is enough. Cigua has no such traffic and
  explains each finding by its rule.
- **Telling logs and files from the shape of the value.** An attacker chooses the shape.

## Sources

- Z. Su, G. Wassermann, [The Essence of Command Injection Attacks in Web
  Applications](https://www.cs.ucdavis.edu/~su/publications/popl06.pdf), POPL 2006.
- G. Buehrer, B. Weide, P. Sivilotti, [Using Parse Tree Validation to Prevent SQL Injection
  Attacks](https://cse.osu.edu/~weide/rsrg/documents/2005/05BWS.pdf), SEM 2005.
- Y. Nadji, P. Saxena, D. Song, [Document Structure Integrity: A Robust Basis for
  Cross-site Scripting Defense](https://www.eecs.berkeley.edu/~prateeks/papers/dsi-ndss09.pdf),
  NDSS 2009.
- M. Samuel, P. Saxena, D. Song, [Context-Sensitive Auto-Sanitization in Web Templating
  Languages Using Type Qualifiers](https://www.comp.nus.edu.sg/~prateeks/papers/csas-ccs11.pdf),
  CCS 2011.
- N. Galbreath, [libinjection](https://github.com/libinjection/libinjection): tokens of a
  value read as if behind a quote and as if behind none.
- [ModSec-AdvLearn](https://arxiv.org/html/2308.04964v4): weights for the rules of CRS learned from traffic.
