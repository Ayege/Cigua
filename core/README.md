# core

The engine, stdlib only (ADR-0003).

- `domain/`: entities and value objects. `errors.go` names the error
  kinds (`ErrInvalid`, `ErrForbidden`, `ErrNotFound`, `ErrConflict`,
  `ErrExpired`): every refusal of a use case that answers with one of
  those statuses is declared with `Refusal(kind, text)`, so an adapter
  maps `ErrorKind(err)` once (B314). A few have no kind on purpose: the
  approval cap and denial become tool-call verdicts, and `ErrPlanLimit`
  (429) and `ErrTooBroad` (422) have statuses no kind covers. `CapField`
  caps a request value before it enters a record (B174), and `Finding`, `DecisionEvent` and
  `AuditRecord` have `Capped()`, which the core sinks call.
  `DecisionEvent.UntrustedInputs` records the identity and `x-cigua-*`
  headers the guard ignored because they did not come from the
  authenticated gateway (ADR-0042, ADR-0043). `GatewayRoute.Carries` says
  which protocols a route is configured for; the guard reads MCP and A2A
  from it (ADR-0015 amendment).
- `ports/`: interfaces the use cases need (including `SessionStore` for session features, ADR-0036, `ProvenanceStore` and `PlanStore` for flow state, ADR-0040, `A2ABindingStore` for the owners of A2A contexts and tasks, ADR-0048, and `ReasoningItemStore` for the encrypted reasoning items issued per agent, session and model, ADR-0049), and `AdmitApproval`, the rule every approval store applies when it creates a pending approval (one per call, a cap per agent, B88); `ports/fakes/`: in-memory fakes for tests, with error injection for the fail-closed paths. The approval fake versions every write and refuses a stale `Update` with `ports.ErrConflict`, as the real stores do, so use-case tests see conflicts (B92). `PrunedApprovals` adds the store's `Prune`, and `Grants` is a shared grant store whose `Use` is an atomic claim, so the sweep and the multi-replica grant paths are tested in core (B254).
- `app/`: use cases, shared by every surface. `app/graph.go` builds a bounded entity graph over stored findings, decisions, approvals and assets, `app/correlate.go` groups them into incidents and `app/incident_priority.go` explains their priority (ADR-0081 amendment 1); nothing is stored, a weak key never groups records, and no argument value enters the graph. `app/admission.go` is bring your own detector (ADR-0079): the `CG-POS-030` review, an admitted-only profile's refusals in the guard, coverage, the console and the review (`Refusal`; `Switched` says the switch covers detectors only, so no scanner is refused), and `Uncredited`, which says why compliance evidence does not credit a detector; `domain.BringYourOwn` says why a detector is not admitted (the index's reason or a `+byo` build). `app/playbook.go` runs response playbooks on inspection verdicts (Phase 18.6, `domain.Playbook`): quarantine and ticket, dry run by default, rate limited per replica, each action audited first. `app/gaps.go` turns a detector's coverage gaps (ids it did not check, content it did not inspect; ADR-0046) into a failed detector and verdict reasons, so the route's failure mode applies. `app/protection.go` reviews AgentPolicies, routes and profiles for settings that weaken them (`CG-POS-028`); `cigua coverage` and the console both call it (`ReviewProfileWith` for a profile's threshold and admission risks), so they report the same risks. `app/unicode_tables.go` is generated from the Unicode data by `hack/unicodegen` (`go generate ./core/app`); do not edit it by hand.
  `app/indicators.go` compares skills with the cached feed of known malicious
  ones (ADR-0086) and only adds `CG-SC-016`; no feed is a note, not an error.
  `SyncIndicators` refuses a feed that is expired, rolled back, forked or
  suddenly smaller. `app/indicatoraddr.go` finds the addresses that code uses,
  and `domain/indicator.go` holds the digests and the near-copy scheme.
  `app/skilljudge.go` is the opt-in LLM pass of the skill check (ADR-0077): the
  skip test (a skill that a rule flags critical is not sent), the plan of what
  to send (`domain.PlanJudgePayload`, which never plans a secret-like, binary
  or linked file), one request per skill through `ports.SkillJudge`, a bounded
  pool, and the raise-only findings `CG-SC-012` to `CG-SC-014`. A detection
  outside the catalog is held back as a possible secret and told by a fixed
  phrase. `app/skillplace.go` places a finding's location among the skills,
  with its links followed; a finding that holds back its file and that it
  cannot place holds back every skill, and a file that is held back is held
  back under every name that a skill lists for it (`SkillFile.ID`).
  `domain/skillredact.go` takes secret-like values out of every text before
  it is sent (`RedactSecrets`): the values that the secret rules' patterns
  match, given by the port `ports.SecretPatterns`, and tokens that look
  random (`HighEntropySpans`, thresholds in the file; a digest is left
  only in its hash's own form); a text is redacted whole before it is cut,
  and a redaction in a file, a name or a finding makes the skill judged in
  part. The names that a skill lists from a base inside it are kept as
  hashes, so placing costs memory by the number of names, not their bytes.
  A scan takes the judge's listing before its scanners run
  (`SkillJudging.List`), and the read refuses a file that changed since
  (`SkillFile.Stamp`, `SkillFile.Sum`), so what is sent is what the
  scanners were given.
  `Estimate` plans the same from file sizes alone, and bounds the request
  by the worst fill of the files (`domain.WorstFillBytes`), which a run
  that holds back a file does not pass.
  `app/mcpconfig.go` is the MCP client configuration reader the
  agent-config scanner and the filesystem inventory share: the file names,
  the look at a file's bytes that picks a config under any other name
  (`MCPConfigFormat`), JSON with comments, Codex TOML and every client's
  server layout (B133, B328).
  `app/launch.go` unwraps MCP launch lines (`cmd /c`, shells, `env`,
  PowerShell, `sudo`, the package managers' runners) and holds the one
  package-runner table and its reader (`packageRunners`, `managerRunners`,
  `packageRunner.read`, and `managerSubcommands` and `managerCommands` for
  the manager's flags before and between its subcommand words) that the agent-config scanner, the filesystem
  inventory (`Launch.Package`, B333) and the package guard
  (`ParseInstalls`, B373) share.
  `app/weburl.go` is the URL reader that flow control, the exfiltration
  detector and the package guard's source check share; it reads hosts as
  WHATWG and RFC 3986 clients do, including IPv4 addresses in shorthand,
  octal or hex (B156, B218, B331).
  `Percentile` (nearest rank) is the one latency percentile for the Bench
  scorecards, the plugin conformance kit and `hack/perfgate`.
  `wordSpans` (`app/codesafety.go`) is the one free-text tokenizer with
  byte offsets; code safety and the package guard both read with it, each
  with its own break table (B381).
  `app/shparse.go` is the one shell parser of the tool-call command rules,
  and `app/codesafety_sheval.go` the one evaluator that follows what a
  command of the call runs, prints and writes; what it cannot read is
  reported, and every bound fails closed (docs/bench.md, T314).
  `app/codesafety_runfiles.go` follows a download or a decoded payload to
  where it runs without a shell (a start-up, cron or hook file, a loader, a
  git setting, a command that runs the command it is given), and
  `app/codesafety_secrets.go` holds the table of vendors, the names of their
  secret variables and the hosts those secrets belong to.
  `ParseEgressDestination` reads an egress allowlist entry, plain or scoped
  to a path and query (ADR-0016 amendment 4), and `ToolClass.WritesTo`
  names the arguments a tool writes to (amendment 5); a privileged call's
  redirections and `tee` count too (`app/shellwrites.go`, read with
  `launch.go`'s tokenizer), and a written path matches its `file://`,
  relative and absolute spellings (`app/flowfiles.go`, B244).
  `app/toolprogram.go` finds the program arguments of a tool call
  (`ToolClass.ProgramArguments` adds names) and `app/pyprogram*.go` reads a
  Python program for what it does, without running it: lexer, parser, values,
  evaluation, then the rules for files, calls and built-in functions. Its own
  attack and ordinary programs are in `app/testdata/programs` (ADR-0089).

The stdlib-only rule is enforced by `hack/arch-lint` and depguard.
