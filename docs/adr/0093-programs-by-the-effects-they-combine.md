# ADR-0093: a program is stopped for the effects it combines, not for what the reader cannot follow

- Status: Accepted (built 2026-12-30)
- Date: 2026-12-30
- Related: ADR-0089 (a program in a tool call is judged by what it does, which
  this one changes in its middle answer), ADR-0005 (Coraza and CRS), ADR-0046
  (fail closed at a limit), threat T323

## Context

ADR-0089 gives three answers about a Python program in a tool call. *Harm* is
blocked. *Harmless*, a program read to its end without anything to explain,
passes the web-attack rules by. *Everything else* keeps those rules, which know
an attack by its form and flag nearly every program of some length. So
everything else is blocked.

Three rounds taught the reader more Python. It still blocks 106 of 517 files of
packages nobody had read (20.5%); the target is 5%. Of the 877 ordinary
development files 134 end in that middle answer, and of the 409 risky programs of
RedCode's development half that it reads as Python 239 do. Why they do says that
more of the same does not help:

| Of the programs in the middle answer | Ordinary, 134 | Risky, 239 |
|---|---|---|
| nothing but something the reader could not follow (a name, a path, a module, an internal) | 87 | 10 |
| everything recorded stands in functions that nothing in the program calls | 59 | 1 |

The middle answer mixes two things: *what a program does that needs a reason*
and *what the reader does not know*. The first separates the two groups. The
second is a property of ordinary library code.

## What published work says

- **Counting single calls does not separate them.** Vu et al. ran the malware
  checks of PyPI, Bandit4Mal and OSS Detect Backdoor on benign packages. One
  alert as the threshold flags 14.9% to 96.6% of them, sometimes more often than
  malicious ones, and a higher threshold "renders the true positive rate
  useless" ([arXiv 2209.13288](https://arxiv.org/abs/2209.13288)). Bandit
  reports an issue in about 46% of the packages of PyPI
  ([arXiv 2107.12699](https://arxiv.org/abs/2107.12699)).
- **What the call is used for does.** OSCAR reports the false alarms of tools
  that "merely detect the presence of these APIs", a download beside a process
  start for one, and judges the target of a request and the data in it: 1.23%
  against 41.10% on benign PyPI packages that look malicious
  ([arXiv 2409.09356](https://arxiv.org/abs/2409.09356)). It runs the package,
  which a guard in front of a tool cannot. PyGuard names the same cause,
  "identical API calls serving legitimate versus malicious purposes"
  ([arXiv 2601.16463](https://arxiv.org/abs/2601.16463)). Cerebro models a
  sequence of behaviours and not a call
  ([arXiv 2309.02637](https://arxiv.org/abs/2309.02637)).
- **Source to sink has a price too.** Pysa follows data from a source to a sink.
  45% of its reports on Instagram's server code were false alarms, on purpose, to
  miss less ([Meta](https://engineering.fb.com/2020/08/07/security/pysa/)).
- **Effects, for tools of agents.** Haven finds the effects a tool can reach from
  its entry point by static analysis and leaves the rest to a sandbox. It says
  that analysis must "consider all possible effects", which risks "false positive
  rejections of unproblematic tool calls", more so in Python than in the Rust it
  was built for ([Adam et al., EuroMLSys 2026](https://atlas-group.cs.brown.edu/pdf/haven:euromlsys:2026.pdf)).
  Deno grants the same kinds of effect one by one: read, write, net, run
  ([permissions](https://docs.deno.com/runtime/fundamentals/security)).
- **Lists of forbidden commands are fragile.** 69.0% to 98.6% of 1,709 lists can
  be got around ([arXiv 2606.15549](https://arxiv.org/abs/2606.15549)).
- **CodeShield** (LlamaFirewall) looks for insecure coding patterns with Semgrep
  and regular expressions: precision 96%, recall 79% on completions a model wrote
  ([arXiv 2505.03574](https://arxiv.org/abs/2505.03574)). That is weak code, which
  ADR-0089 left out, and it gives no figure for ordinary programs.
- **RedCode** (Guo et al.) holds risky programs only, no ordinary ones, so it
  gives no false-alarm figure ([arXiv 2411.07781](https://arxiv.org/abs/2411.07781)).

None of this is new here: effects, reachability from an entry point and sources
and sinks are established. What is decided is how they combine in this reader.

## Decision

The reader keeps what it knows and changes how it adds it up. Each thing it
records is one of three kinds.

1. **Harm** stays: a combination no ordinary program has (a credential file sent
   away, a download run, a connection given to a shell, a system directory
   deleted). Reported as `CG-AG-006`, wherever in the program it stands.
2. **An effect** on something the program itself fixed (an address, a place
   outside its directory, a command) needs a reason when the program *carries it
   out*: when reading from its first statement leads there. A function counts as
   called when the program calls it, gives it to code that may (a callback, a
   thread, `atexit`, `sys.excepthook = f`), looks it up by a computed name, or
   leaves it to Python (`__del__` of an object it made, the methods of a class
   made from one of a package). In any other function the effect is noted, also
   where a decorator of a package keeps it for later. A **grave** effect counts
   wherever it stands: the files of accounts, keys and start-up, the system's own
   directories, a command that would do harm, what the user types or sees, and
   the contents of a fixed place outside that are sent away.
3. **What the reader could not follow** is no effect. It keeps the rules only
   beside something it could be hiding: **material**, which is a text or numbers
   in the program that name a sensitive place, a function that runs commands or
   code, or a command that does harm, whole, in pieces or backwards, or that look
   coded: base64 or hex that decodes to text, letters moved in the alphabet,
   numbers that spell a word or a path once one number is added to each or masked
   over each. Text run as code, a command, an address and a system function handed
   to code the reader does not know need no material when the program carries
   them out. Where the reader stopped before the end of what the program does (its
   budget, its depth), a name that runs code, deletes or connects is material too.

What the program does is read first. The functions nothing calls have a smaller
budget of their own, so a long library beside a short program takes nothing from
the reading of that program.

**Names the program does not define** are mostly the tools and variables an agent's
environment gives it (`search("x")`, `df`). A call of one is a thing not followed,
of the third kind. What it is given can still be an effect: a text for a name that
runs commands (`shell("make")`), a place of the system, a fixed place to delete.

A program with a harm is blocked. One with an effect that needs a reason, or
something hidden beside material, keeps the rules of before. Every other program
passes them by. What was only noted is reported as `CG-AG-006` with score 0.1,
below every default threshold and below what a session counts. A profile that
sets the threshold of that id to 0.1 stops it.

## Considered

- *Teach the reader more Python.* The last round of it went from 22.6% to 20.5% on
  the same files.
- *Drop the rules for every program that parses.* It is the simplest, and would
  let every hidden payload pass.
- *A score: so many points for each call.* Vu et al. show what thresholds on
  counts do. A sum also lets an attacker spread the points.
- *Run the program in a sandbox first.* It is the stronger control and the
  deployment's to add. The guard decides in milliseconds, in front of any tool.
- *A model.* Cigua ships none (ADR-0079 lets a deployment add one).

## What is given up

- **An act that only a later call sets off.** A call that defines a function with
  a plain act in it (a request to a fixed address, an ordinary command) passes,
  and so does the next one that calls it by name. The same goes for a tool that
  itself calls a function of the program it is given (`main`, `handler`). A harm
  and a grave effect are still found in the first call.
- **What a tool of the agent does.** A call of a name the program does not define
  passes with ordinary words. Whether that tool may be used is for its own policy.
- **A payload hidden in what looks like words.** A program that builds its
  payload from ordinary words by a rule the reader cannot follow, and holds
  nothing that looks coded or sensitive, passes. The rules of before stopped it for
  being a program, and stopped every fifth ordinary file for the same reason.
- **The end of a program too long to follow**, when it names nothing that runs
  code, deletes, connects or lies outside its directory; and harm in a function
  that nothing calls, behind more of such functions than their budget reads.
- **What is hidden and comes from outside** (a file in the directory, the
  environment, the caller) stays the caller's, as in ADR-0089.

## Measured (2026-12-30)

Rules frozen first, fresh sets scored once, the whole guard
([report](../../bench/reports/2026-12-30-python-by-effect.md)):

- 20 of 621 ordinary files of 106 packages nobody had read are blocked (3.2%, 2.1
  to 4.9); 108 before (17.4%). The target of at most 5% is met.
- 1 of 752 programs an agent wrote is blocked; 491 before.
- RedCode's 37 categories: 482 of 518 before and after. With what they do hidden in
  four ways, 717 of 903 before and after.
- The price: put in a function that nothing calls, 106 of 254 of those programs are
  blocked, 218 before.

The attacks are a set scored before and rewrites of it. No independent fresh set of
malicious programs was found that could be used.
