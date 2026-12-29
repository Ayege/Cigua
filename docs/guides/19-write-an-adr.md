# Write an ADR

An architecture decision record (ADR) records one decision: the problem,
what was chosen, what it costs, and what was turned down. Cigua keeps them
in [`docs/adr/`](../adr/README.md), one numbered file per decision, and
never deletes one. Code cites them in comments, for example
`// Query language (ADR-0028).` in `core/app/query.go`, so a reader can find
out why the code is the way it is.

> **Time:** about 15 minutes to write it, plus at least 5 working days of
> review
>
> **You need:** a clone of the repository and `git`.
>
> **You'll learn:**
> - which changes need an ADR, and which do not;
> - how to number, write and index one, and check that you did;
> - how an ADR is approved, amended or superseded.

## 1. Decide whether you need one

[GOVERNANCE.md](../../GOVERNANCE.md) splits changes in two:

- **Day-to-day changes** need lazy consensus on the pull request and one
  maintainer approval. No ADR. A bug fix, a new detector inside the plugin
  contract, a new detection id ([guide 15](15-add-a-detection-id.md)) or a
  new posture rule ([guide 16](16-write-a-posture-rule.md)) is day-to-day.
- **Changes to a principle, the maturity gate, a contract or governance**
  need an ADR, approved by a majority of maintainers and open for at least
  5 working days.

In practice, write one when your change:

- breaks or bends a design rule, such as the layer rules of
  [ADR-0003](../adr/0003-clean-architecture.md);
- adds a dependency that is CNCF Incubating. The maturity gate allows it
  only on a line of tier `A-adr` in `hack/maturity-gate/allowlist.txt`,
  whose note names the approving ADR. The line for `github.com/nats-io/`,
  for example, has the note `# NATS (Incubating), approved in ADR-0001;
  first use ADR-0041: ...`;
- changes a contract in [`contracts/`](../../contracts/README.md) (the
  plugin protobuf, the OCSF profile, the pinned standards in `VERSIONS`), a
  CRD, the Scan API or the policy input and decision documents;
- picks one design over others that a later contributor would otherwise
  reopen, such as how state is shared between guard replicas
  ([ADR-0027](../adr/0027-shared-guard-state.md)).

If you are not sure, open the issue first and ask.

## 2. Open an issue

[CONTRIBUTING.md](../../CONTRIBUTING.md) asks for an issue before the ADR.
Describe the problem, not the solution, so others can suggest options you
will then list under *Alternatives considered*. Link the issue, and any
backlog row (`B221`) or threat (`T200`), from the ADR's context.

## 3. Take the next number

ADRs are numbered in order. Find the next free number:

```sh
ls docs/adr/ | tail -3
n=$(ls docs/adr | sed -n 's/^\([0-9]\{4\}\)-.*/\1/p' | tail -1)
n=$(printf '%04d' $((10#$n + 1)))
echo "$n"
```

You should see the last two ADRs, the index, and the next number. At the
time of writing:

```text
0050-pickle-scanner-licences.md
0051-campaign-images-and-namespaces.md
README.md
0052
```

The rules:

- A number is never reused and never changes after merge. Gaps are fine:
  0022 to 0024 were never used.
- A branch reserves the next number by landing the ADR file with its first
  reference: the file, its index row and the first `ADR-NNNN` that cites it
  go into the same commit, so no branch cites a number that has no file.
- Two open branches can still take the same number. Look at the open pull
  requests before you push. If two collide, the one that merges second
  takes a new number, and renames its file, its index row and every
  reference to it before it merges.

## 4. Write it

Copy the template under a name that says what was decided, in a few
lowercase words:

```sh
cp docs/adr/0000-template.md "docs/adr/$n-short-title.md"
cat "docs/adr/$n-short-title.md"
```

You should see the template:

```text
# ADR-NNNN: Title

- Status: Proposed | Accepted | Superseded by ADR-XXXX
- Date: YYYY-MM-DD

## Context

What problem are we solving? What constraints apply?

## Decision

What we will do.

## Consequences

What gets easier, what gets harder, what we must now maintain.

## Alternatives considered

Options rejected and why.
```

Fill it in:

| Field | What to write |
|---|---|
| Title | The decision, not the topic: "Plugin output is untrusted input" ([ADR-0046](../adr/0046-plugin-output-is-untrusted.md)), not "Plugins". |
| Status | `Proposed` while it is in review. |
| Date | The day you propose it. |
| Context | The problem and its constraints, with the facts that force a choice. Link the issue, backlog rows and threats. Cite outside sources for claims about other projects. |
| Decision | What will be done, concretely: the flags, chart values, CRD fields and contract messages it adds or changes. Number the parts when there are several, so later text can say "decision 3". |
| Consequences | What gets easier, what gets harder, and what the project must maintain from now on. |
| Alternatives considered | Each option you turned down and why. A reviewer's first question is usually "why not X?". |

[ADR-0051](../adr/0051-campaign-images-and-namespaces.md) is a short,
recent example of every field.

## 5. Add it to the index and check

Add a row at the end of the table in `docs/adr/README.md`:

```sh
printf '| [%s](%s-short-title.md) | Short title | Proposed |\n' "$n" "$n" >> docs/adr/README.md
```

Then check that every ADR is in the index and that every ADR number the
repository mentions has a file:

```sh
cat > /tmp/check-adrs.sh <<'EOF'
# Every ADR file has a row in the index, and every ADR number the
# repository mentions has a file. Prints what is wrong and exits 1.
cd "$(git rev-parse --show-toplevel)" || exit 1
bad=0
for f in docs/adr/[0-9][0-9][0-9][0-9]-*.md; do
  grep -qF "](${f#docs/adr/})" docs/adr/README.md || { echo "not in docs/adr/README.md: $f"; bad=1; }
done
for id in $(git grep --untracked -IohE 'ADR-[0-9]{4}' | sort -u); do
  ls docs/adr/"${id#ADR-}"-*.md >/dev/null 2>&1 || { echo "no file for $id: $(git grep --untracked -IlF "$id" | head -1)"; bad=1; }
done
[ "$bad" = 0 ] && echo "ADR index and references: ok"
exit "$bad"
EOF
bash /tmp/check-adrs.sh
```

You should see:

```text
ADR index and references: ok
```

Without the index row, the check names the file instead:

```text
not in docs/adr/README.md: docs/adr/0052-short-title.md
```

`make docs-test` runs the same check on every pull request.

## 6. Link it

An ADR nobody can find from the code does not get read:

- **Code.** Cite the ADR in a comment where the decision is implemented:
  `// Windowed detection (threat T129, ADR-0015).` in `core/app/window.go`.
- **Docs.** Link it from the document the decision changes:
  `architecture.md`, `threat-model.md`, a guide, or the `README.md` of the
  folder it affects. [CLAUDE.md](../../CLAUDE.md) asks for the doc update
  and a `CHANGELOG.md` entry in the same change.
- **Allowlist.** For a new `A-adr` dependency, name the ADR in the line's
  note. The maturity gate fails an `A-adr` line whose note names no
  `ADR-NNNN`, or names one with no file in `docs/adr`.

From `docs/`, link `adr/NNNN-short-title.md`; from `docs/adr/`, link
`NNNN-short-title.md`. `make docs-site` builds the site with strict links,
so a broken link fails the build.

## 7. Get it accepted

Open the pull request with the ADR, ideally before the code, or with it.
It stays open at least 5 working days, and a majority of the maintainers in
[MAINTAINERS.md](../../MAINTAINERS.md) must approve it. When they do, set
`Status: Accepted` in the file and in the index row. Some ADRs add who
decided and when: `Accepted (maintainer decision, 2026-12-07)`.

## 8. Change a decision later

An accepted ADR is not rewritten. Pick one of three ways:

- **Amend it** when the decision stands and a detail changes or is added.
  Append a section at the end, and update the index status:

  ```text
  ## Amendment (YYYY-MM-DD): what changed
  ```

  [ADR-0016](../adr/0016-agent-information-flow-control.md) has several,
  and its index row lists when each was made.
- **Amend it from a new ADR** when the change is a decision of its own. The
  old ADR's status says so:
  `Accepted; amended by [ADR-0025](0025-built-in-console.md)` in
  [ADR-0008](../adr/0008-backstage-console.md).
- **Supersede it** when the decision is reversed. Write a new ADR, set the
  old one's status to `Superseded by ADR-XXXX`, and update both index rows.
  No ADR has been superseded yet.

## Clean up

If you only tried the steps, remove the file and the row:

```sh
rm "docs/adr/$n-short-title.md" /tmp/check-adrs.sh
git restore docs/adr/README.md
```

## Troubleshooting

| Symptom | Fix |
|---|---|
| `not in docs/adr/README.md: docs/adr/NNNN-...md` | Add the index row. The link text in the row must be the file name. |
| `no file for ADR-NNNN: FILE` | `FILE` cites an ADR that does not exist: a typo, an ADR from a branch that has not merged, or a number that changed in a collision. |
| Two pull requests add the same number | The one that merges second renumbers: file name, `# ADR-NNNN` title, index row and every reference. |
| `make docs-site` fails on a link to the ADR | Use a path relative to the linking file (see step 6). |
| A reviewer asks "why not X?" | Add X to *Alternatives considered*, with the reason. |

## What you learned

- Principles, the maturity gate, contracts and governance change only
  through an ADR, approved by a majority of maintainers after at least 5
  working days.
- An ADR takes the next free number, has a row in the index, and is cited
  from the code and docs it shapes.
- Accepted ADRs are amended or superseded, never rewritten or deleted.

## Next steps

- All decisions so far: [the ADR index](../adr/README.md).
- The rule an ADR most often bends: [ADR-0001, the maturity
  gate](../adr/0001-maturity-gate.md).
- Ship what the ADR decided: [Cut a release](18-cut-a-release.md).
