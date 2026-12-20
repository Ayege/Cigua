# ADR-0076: Turning the CI gate on in an existing repository: a baseline, exceptions and new-only mode

- Status: Accepted
- Date: 2026-12-20

## Context

A team that turns on `cigua ci` in a repository that already has findings sees
every pull request fail on something it did not write, and removes the tool.
The one way to let a finding pass was a rule for its whole detection id in the
`SecurityProfile` (ADR-0075): it covers that id in every file, has no owner
and no end date, and cannot be limited to the finding that was there before.
`cigua ci` had no baseline and no mode that fails only on what a change adds.

The files that loosen a gate come from the change under review when they live
in the repository. A pull request that adds a malicious model can add, in the
same commit, an entry that accepts it. Any design has to answer that first.

## Decision

1. **One fingerprint.** `domain.Fingerprint` is the SHA-256 of the detection
   id, the file's name, the source and the message, each field
   length-prefixed, written as 32 hex digits (128 bits). It holds no line
   number, so a finding that moves in its file is the same finding. A scanner
   that rewords a message gives its findings new fingerprints, which count as
   new: the safe direction. **The name** (`domain.RepoPath`, forward slashes)
   is the file's path under the top folder of the git repository that holds
   the scanned folder, so `services/a/AGENTS.md` and `services/b/AGENTS.md`
   are two findings whether they are scanned as two roots
   (`cigua ci services/a services/b`), as one, or from inside `services/a`
   with `.`. A name relative to each root, which this ADR first used, gave the
   two files the same name: an exception written for one covered the other, and
   under `--new-since` a pull request that added the key to `services/b`
   passed on the base's exception for `services/a`. The command line wiring
   asks git where the scanned folder lies (`gitrev.Place`: the folder, or the
   file's folder for a file root such as `models/x.pkl`; where git fails, the
   folders above are asked in turn, and git runs with
   `safe.bareRepository=explicit`, so a scanned folder that the change lays
   out as a bare repository neither stops the search, which would name its
   files relative to it, nor gives git its configuration) and passes it as
   `ScanTarget.PathPrefix`, with the working directory (`ScanTarget.Cwd`),
   which a scan of a folder above it needs, since scanners name files below
   the working directory relative to it and the others absolutely; core runs no
   git. Outside a git work tree, and for a fetched registry reference (named
   by the reference), the name is relative to the scanned root, as before. The
   scan of the tree at the revision names its findings the same way, so
   `--new-since` still recognises them, with one root, several, or a file.
   Baselines and exceptions written with names relative to a root below the
   top of a repository must be written again; those written at the top are
   unchanged. The gate's lines name a finding by its location, and add `[path
   NAME]` when NAME differs, so an exception can be written from the output.
2. **A baseline accepts exact files.** `cigua baseline [PATH...] -o FILE`
   scans like `cigua ci` and writes every finding above info as sorted JSON
   (`version`, `findings[]` with `fingerprint`, `id`, `path`, `source`,
   `message`, `sha256`, `created`). A finding matches an entry only when the
   fingerprint **and** the SHA-256 of the file now are the same, counted per
   (fingerprint, digest): occurrences beyond the count are new. A file that
   changed is new again and the output says so and how to accept it again. An
   entry whose file cannot be read (a folder) never matches, and `cigua
   baseline` warns. A baseline is refused, not read in part, when it has an
   unknown field, a version other than 1 or a malformed digest. A scanner that
   failed stops `cigua baseline` from writing (a baseline of what the others
   found would pass for a clean report). `created` is the file's creation day
   where the platform reports one (macOS) and its last write day elsewhere; it
   is for people, never compared, and a baseline written again keeps the days
   of the entries it already had, so the file stays stable across checkouts.
3. **Exceptions are written by hand.** `--exceptions FILE` (YAML,
   `exceptions:` list). Each entry has `id` (in the catalog), `path` (exact,
   the file's name as in 1, clean, no `..`, no `*` or `?`, not absolute,
   forward slashes), an optional `fingerprint`, and `reason`, `owner` and
   `expires` (YYYY-MM-DD), all required. The file is refused (exit 2, the
   entry named) when an entry breaks a rule, has a key Cigua does not know,
   or `expires` is more than 366 days after the scan's day (UTC). An
   exception past its day does not apply; the gate fails as if it were
   absent and names the exception and its owner. An exception that matches no
   finding is listed as unused and does not fail the gate. An exception may
   cover a critical finding, and the output lists it with its owner and end
   date.
4. **New-only mode.** `--new-since REF` scans the tree at REF with the same
   engine, profile and plugins, and a current finding whose fingerprint
   occurred at REF, counted per fingerprint, is "existing". The file's bytes
   are not compared, so a pull request that edits a config file is not failed
   by that file's old findings. The tree is extracted with `git archive` into
   a temporary directory that is removed afterwards. A path that REF did not
   have scans as empty (all its findings are new); a symbolic link in the
   archive is not recreated.
5. **A change cannot loosen its own gate.** Under `--new-since`, every gate
   input inside the repository (`--baseline`, `--exceptions`, `--profile`,
   the plugins file given or found by default, each `--policy-dir` and
   `--policy-key`) is read as of REF with `git cat-file blob REF:path` (a
   policy folder with `git archive`), never from the working tree. A path is
   placed in the repository as written: a symbolic link in the working tree
   is the change's, so it does not move the read to another file of REF or
   out of the repository; a link that REF has is followed as REF has it. A file the change adds has no effect on that scan
   (a profile that REF lacks gives the default profile, a plugins file the
   built-in scanners, a policy folder or key is left out). The output says,
   one line each, when the change adds or edits one of them, and when it
   edits a program inside the repository that the plugins file runs: those
   programs run from the working tree. A file outside the repository is read
   as given. A REF name that git resolves to more than one ref is refused,
   since git would prefer a tag the change's author can push. Without
   `--new-since` or `--inputs-from`, files are read from the working tree.
   `--inputs-from REF` does the same reading, with the same notes, and
   subtracts no finding: it is for a gate that runs a baseline or exceptions
   file the base branch has and must judge every finding of the tree. Without
   it a pull request adds an entry for its own malicious file, or an exception,
   and passes. `--new-since REF` implies it; both given with revisions that
   name different commits is refused (exit 2). Not covered: on
   `pull_request` GitHub runs the workflow file as the pull request has it,
   so the workflow needs its own protection (CODEOWNERS, a required
   workflow).
6. **The decision stays in Rego.** `app.CIGateInput` carries `date`, `since`
   and `exceptions`, and each `FindingInput` its `fingerprint`, `path`, and
   `known` (`baseline` or `existing`) and `note` (`file_changed`,
   `over_count`) as the Go side computed them. `ci.rego` takes a finding out of
   `blocking` for, in this order, a rule of the profile, an exception, the
   baseline, existing at REF, and reports expired and unused exceptions.
   Admission and the worker call `ScanArtifact.Scan` with none of these set
   and are unchanged.
7. **Output.** SARIF gets `baselineState` (`unchanged` or `new`) when a
   baseline or `--new-since` is in use, an accepted `external` suppression
   carrying the reason for an exception, and the new fingerprint under
   `partialFingerprints["cigua/fingerprint/v1"]`. The existing `cigua/v1` value
   is not changed, because GitHub code scanning tracks alerts by it; a second
   key lets alerts keep their identity while the new fingerprint is available
   to those who want it.
8. **Surfaces.** `cigua ci` and `cigua scan` take the four flags
   (`--baseline`, `--exceptions`, `--new-since`, `--inputs-from`), so the
   pre-commit hook takes them as `args`. The GitHub Action has the inputs
   `baseline`, `exceptions`, `new-since`, `new-only` and `inputs-from-base`; on `pull_request`
   and `pull_request_target`,
   `new-only: true` fetches the base commit (`git fetch --no-tags --depth=1
   origin SHA`) and passes it as `new-since`. `inputs-from-base` (default
   `"true"`) passes the base commit as `--inputs-from` on those events when
   neither `new-since` nor `new-only` set a revision, so a workflow that sets
   only `baseline: .cigua/baseline.json` is not open to a pull request that
   adds its own entry; on other events it does nothing. `pull_request_target`
   counts as a pull request because it runs the base's workflow: a workflow
   there that checks out the pull request's code is the one the pull request
   cannot edit, and it would otherwise read the pull request's own baseline.
   Such a job holds the base's secrets and a token that can write, while a
   program inside the repository that the plugins file runs comes from the
   pull request, so the guide recommends `pull_request` and says what a
   `pull_request_target` job must leave out. Attestation and admission take
   none of them: a signed scan result stays a statement about the artifact,
   not about what a team chose to accept.

## Alternatives rejected

- **`git worktree add --detach` for the REF tree.** It writes into the
  repository's `.git` (worktree metadata), fails on a read-only checkout or
  beside another git process, and leaves an entry behind if the process is
  killed. `git archive` writes only to our temporary
  directory, and the archive honours `export-ignore`, which can only remove
  files from the REF scan, so more findings are new.
- **Line numbers in the fingerprint.** Any edit above a finding would make it
  new.
- **Comparing file digests in `--new-since`.** A pull request that touches a
  config file would fail on all of that file's old findings, and the tool would
  be turned off again. The residual risk is in the threat model (T291).
- **Globs in exception paths.** One line would accept every future finding of
  an id under a folder, which is the broad waiver this change exists to
  replace. Paths are exact in this version.
- **An exception that never expires.** Refused: a date more than 366 days
  away is not accepted.
- **Reading the baseline from the working tree under `--new-since`.** The
  attack in the context: the change brings its own way out.
- **A baseline keyed by path only.** A model file swapped for another payload
  with the same message would stay hidden.

## Consequences

- **Git LFS.** `git archive` runs the filters the repository sets up, so a
  file in Git LFS is read through git-lfs at REF where it is installed, and is
  a pointer file where it is not; then its findings at head count as new (the
  safe side). A required filter that fails (git-lfs marks its filter
  required) stops the scan. A baseline has no such
  problem, since it hashes the file as it is on disk.
- **Submodules.** `git archive` does not include a submodule's files, so
  under `--new-since` started in the superproject a finding in a checked-out
  submodule counts as new (the safe side). Accept such findings with a
  baseline, or start the scan inside the submodule, whose own revision is then
  compared. A submodule's files are named under the superproject's top
  (`libs/a/x.pkl`), whichever folder the scan starts from.
- **A reworded message makes findings new again.** After upgrading a scanner
  whose wording changed, write the baseline again.
- **The first pull request.** The change that adds the baseline file is
  judged without it: under `--new-since` or `--inputs-from` the file is not at
  REF. Under `--new-since` it passes when it adds no finding; under
  `--inputs-from` (the Action's default for a pull request) it fails on every
  finding the baseline was written for. Adopt the files with `new-only: true`,
  which passes because the old findings are in the base, or commit them to the
  default branch first.
- **A shallow clone** has to fetch REF (the Action does).
- **`--new-since` scans twice** (the tree at REF, then the working tree), so a
  scan takes about twice as long. A baseline scans once.
- **Residual risk:** under `--new-since`, a file that already had a finding at
  REF can be replaced by another payload with the same message (T291). Use a
  baseline, which compares the file's bytes, where that matters.
- A baseline, exceptions and `--new-since` apply to a scan of files (kind
  `path`). A scan of a live endpoint follows none of them, as it follows no
  profile rule (ADR-0075).
