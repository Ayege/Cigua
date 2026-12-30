# ADR-0089: a program in a tool call is judged by what it does

- Status: Accepted (built 2026-12-29)
- Date: 2026-12-29
- Related: ADR-0005 (Coraza and CRS), ADR-0016 (tool classes), ADR-0046
  (fail closed at a limit), ADR-0093 (changes the third answer below), threats T314
  and T323

## Context

A tool that runs Python takes a whole program as its `code` argument. The rules
for web attacks (`CG-CODE-001`, `CG-SQL-001`) know an attack by its form: a
quote and a keyword, a program name after a separator. A program has all of
those forms. They blocked 273 of 302 ordinary files of widely used packages, and
no choice among the rules changes that, because the same ones catch the risky
programs. The guide advised turning both ids to `flag` on such tools, which
turns them off for everything else in the call as well.

## Decision

The guard reads the program argument of a tool call with a reader of what the
program does (`core/app/pyprogram*.go`), as it already reads the `command`
argument with a shell reader.

- **Which arguments.** The names tools use (`code`, `source`, `cell_source`,
  `snippet` and others, `programArgs`), the names an AgentPolicy adds for a tool
  (`toolClasses[].programArguments`), and the content of a `.py` file that is
  written. A sibling argument that names another language takes the argument out.
  `script` is not one: most tools run it in a shell.
- **Three answers.** *Harm* (deletes the disk, a reverse shell, a download that
  runs, credentials sent, persistence, a fork bomb) is a `CG-AG-006` finding.
  *Harmless* means the reader followed every statement to its end and found
  nothing it would have to explain; then the detectors that judge only by form
  are shown the call without that text. *Everything else* changes nothing.
- **What has to be explained.** A fixed place outside the program's directory, a
  fixed address, a command, keys or other processes: each is an act a person can
  want and an attacker too, so today's rules decide.
- **What ends the reading.** Names computed at run time, text run as code that
  the reader cannot work out, a name with two spellings, the interpreter's
  internals, a syntax it does not know, its budget. None of these is harmless.
- **The reader runs nothing.** It is an abstract interpreter in Go with the
  standard library only: a value is the set of texts it can be and where they
  come from. Each function is read with the arguments its callers give and once
  with unknown ones.
- **Only the two web-attack detectors by form see less.** A detector that reports
  any other id, and every other built-in detector, gets the call as it was sent.

## Considered

- *Leave the rules out by argument name.* An attacker, or the model, chooses the
  name of nothing, but a tool author does, and then no rule reads the program.
- *A list of dangerous calls.* It is what the rules do already, one `getattr`
  away from nothing.
- *Parse in Python.* The guard would run a second runtime on hostile input.
- *A model.* Cigua ships none (ADR-0079 lets a deployment add one).

## Consequences

- Ordinary Python passes where it can be followed; the numbers are in the
  [report](../../bench/reports/2026-12-29-external-suites.md#round-2-programs-in-tool-calls-and-coraza-crs-0100).
- **The guard no longer flags weak code.** A program with a wrong check, a fixed
  salt or a bias does nothing the reader has to report. The rule set flagged such
  programs for being code. This is a deliberate limit
  ([known gaps](../known-gaps.md#programs-in-tool-calls)).
- Python only. A program in another language is judged as before.
- A package the program imports is not read. What a program hands to one that it
  fixed itself (an address, a place outside its directory) counts as an act; what
  the package does by itself does not.
- The reader is 7,000 lines that parse hostile input. It has a budget, a nesting
  limit and no recursion on data it did not bound; `TestPythonBounds` holds them.
- A fenced code block in a prompt or a reply is not read this way: a person may
  paste a program to ask about it, and no tool runs it. Its rules are unchanged.
