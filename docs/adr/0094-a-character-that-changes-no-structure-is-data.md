# ADR-0094: a character that changes no structure is data

- Status: Accepted (built 2026-12-30)
- Date: 2026-12-30
- Extended by: [ADR-0097](0097-what-the-language-refuses-is-data.md) (SQL, script and links)
- Related: ADR-0005 (Coraza and CRS), ADR-0090 (command injection by its form),
  threat T324

## Context

ADR-0090 added a reader that finds a command by the structure of a value. It only
added findings. The rules of CRS below it kept their verdict, and many of them
match a single character: a brace with a comma, `${name}`, a verb at the start of a
line. Of 738 ordinary values with shell characters the guard blocked 220 as tool
calls: `[a-z]{2,8}` as a list for the shell to expand, `- Create a new project` as
SQL.

What counts as an injection has a definition in the literature. Su and Wassermann
(POPL 2006) call an input an attack when it is not a complete syntactic unit of the
query it is put into, and name shell commands as another case of it. Sekar (NDSS
2009) lets untrusted data stand inside one token or one node of the parsed command.
Ray and Ligatti (POPL 2012) call it an injection when the input is used as code and
not as a value. These methods see the finished command. The guard sees only the
value. So it can ask one thing less: can this character have an effect on the
structure of any command or statement the value could be put into?

## Decision

A rule of CRS that matched a character counts in a tool call only where the
character can have that effect. This is decided as the plugin already does for SQL
and program text: the forms that can add nothing are taken out of the value, and
the rule has to match what is left (`secondReading`). A form nobody listed stays in,
so a value the plugin cannot read keeps the verdict of the rule set.
`plugins/coraza-detector/detector/structure.go` holds the forms:

| Rules | Taken out | Stays |
|---|---|---|
| 932280 and 932281, lists in braces | `src/{api,web}`, and a count (`{2,8}`) wherever it stands | a list where a command begins: `;{id,}` |
| 932130 and 933135, expressions | `${name}`, `${port:-80}`, `$(CFLAGS)`, a bracket of a regular expression | `$(x y)`, a default where a command begins (`;${x:-id}`), an expansion that slices, computes or assigns, a lookup (`${jndi:...}`) |
| 932160, names of Unix files | `$HOME`, `/dev/null`, a log's `COMMAND=/bin/ls` | every other path |
| 932125, 932370 and 932380, Windows commands after a mark | whatever the reader of ADR-0090 does not take for a command | the same rules in an argument that is run |
| 942360, an SQL verb after a mark | a verb that begins a sentence: only words follow, or an article | a verb with its keyword, a mark or a name alone behind it |
| 942550 and 942290, JSON and MongoDB operators in SQL | a quoted bracket that is no JSON, or has no operator beside it; `$project` in a path | the rest |

**A whole program is left as it is.** When nearly every line of a value reads as Python
or as shell (`program.go`), the rules keep the verdict of the rule set in an argument
that is not declared as a command or a program. Its lines hold separators and names of
commands by nature, and no single one of them shows what the program does. The first
version of this decision had no such exception, and risky programs blocked in an
argument `value` fell from 1,342 to 933 of 1,406.

The two rows about SQL hold in every direction, the others in a tool call only: there
the name of the argument says what the value is for.

The reader of ADR-0090 also reads three more things:

- a value that is base64 as a whole, also behind `Basic`, and the character
  references of HTML (`&#59;`);
- a separator that a string literal escapes (`` \` ``, `\$(`);
- **a command alone where a host belongs** (`host`, `ip`, `address`, `domain`,
  `port`). ADR-0090 says that a command alone is no injection. No host is called
  `cmd /c ipconfig`, so there it is one. A file can be called `cat photo.jpg`, and
  `server` holds the start command in many configurations, so those are left out.

`cigua-code-safety` had the same fault once. It took `\\[nr]` at the end of a regular
expression for a program picked by a pattern in the root directory. An escaped
backslash is a letter of a name, not a folder.

## Consequences

- The plugin now removes findings of the rule set in tool calls. Every form is a
  place to hide in, so each has tests with the attack beside it
  (`TestStructureKeepsInjection`), and `FuzzStructure` checks that ordinary text
  cannot take an attack out of the value.
- Given up: `$(name)` with a program nobody listed and no arguments, and the name of a
  Windows command behind a long sentence or in a file that is no program. The
  [known gaps](../known-gaps.md#command-injection-the-form-does-not-show) list them.
- Ordinary programs keep their false alarms with the verdict: 276 of 302 files of
  Python packages are blocked as `content`, as many as before this decision.
- It carries over to other sources only in part: ordinary values blocked went from
  221 to 64 of 738 on the held-out half of the set it was made with, and from 302 to
  209 of 819 on eight other sources, where one form was corrected after the first
  count (258). On eight more, never seen, it is 106 of 785 (156 before). No recall was
  gained on fresh exploits.
- The time stays linear in the length of the value (`TestStructureIsLinear`).
- Figures: [report](../../bench/reports/2026-12-30-cmdi-round-4.md).

Rejected:

- **A full shell parser** (`mvdan.cc/sh`). A value is a piece of a command and breaks
  the syntax on purpose, so a strict parser refuses the very values that matter. It
  would also be a new dependency. The reader of ADR-0090 needs no change for this.
- **Turning the noisy rules off in tool calls.** They still catch `;{id,}`,
  `$(frobnicate x)` and `{"$ne": null}`, which nothing else does.
- **A higher anomaly threshold.** An attack that one rule finds would pass with the
  ordinary values.

## Sources

- Z. Su, G. Wassermann, [The Essence of Command Injection Attacks in Web
  Applications](https://www.cs.ucdavis.edu/~su/publications/popl06.pdf), POPL 2006.
- R. Sekar, [An Efficient Black-box Technique for Defeating Web Application
  Attacks](https://www.ndss-symposium.org/wp-content/uploads/2017/09/An-Efficient-Black-box-Technique-for-Defeating-Web-Application-Attacks-paper-R.-Sekar.pdf),
  NDSS 2009.
- D. Ray, J. Ligatti, [Defining Code-Injection
  Attacks](https://cse.usf.edu/~ligatti/papers/code-inj.pdf), POPL 2012.
- A. Stasinopoulos, C. Ntantogian, C. Xenakis, [Commix](https://zenodo.org/record/1195991/files/commix_plain.pdf):
  the separators and substitutions its tests cover.
- OWASP CRS, [paranoia levels](https://coreruleset.org/docs/2-how-crs-works/2-2-paranoia_levels/).
