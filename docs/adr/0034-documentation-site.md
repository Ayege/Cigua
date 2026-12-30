# ADR-0034: Documentation site built from docs/ with MkDocs

- Status: Accepted
- Date: 2026-12-02

## Context

Cigua's documentation lives as Markdown in `docs/`, written for GitHub. The
user guides (`docs/guides/`) need to reach people who will never browse the
repository, so they need a published page with navigation and search.

Constraints:

- One source. A page must not be written twice, once for GitHub and once
  for a site, and contributors must not learn a second Markdown dialect.
- Updating a page must stay a one-file change in a normal pull request.
- Build tools are never shipped, so the Tier A maturity gate (ADR-0001)
  does not apply. They must still be permissively licensed, widely adopted,
  and pinned (the project's supply-chain baseline, ADR-0012).
- No requests to third parties from the published page, such as web fonts.

## Decision

- Build the site with **MkDocs 1.6** and the **Material for MkDocs 9.8**
  theme (BSD-2 and MIT). `mkdocs.yml` at the repository root sets
  `docs_dir: docs`, so the site renders the existing files in place: no
  front matter, no moved files.
- A build hook (`hack/docs/site/hooks.py`) adapts GitHub Markdown at build
  time. It normalizes list spacing and nesting, points links to files
  outside `docs/` (or to pages left out of the site) at GitHub, and resolves
  folder links to the folder's `README.md`. Sources stay GitHub Markdown.
- Pin the tools with hashes in `hack/docs/site/requirements.txt`, compiled
  from `requirements.in` by `make docs-deps`, and run them in a throwaway
  environment with `uv` (already used in CI). Nothing is added to `go.mod`.
- Diagrams use a self-hosted Mermaid runtime. Material would otherwise load
  it from unpkg.com on every page with a diagram. `fetch-mermaid.sh`
  downloads a pinned release from the npm registry at build time, checks its
  SHA-256, and puts it in the git-ignored `docs/javascripts/vendor/`.
- `make docs-site` builds with `--strict`, so a broken link or anchor fails
  the build. `make docs-serve` previews with live reload.
- `.github/workflows/docs.yml` builds the site and runs `make docs-test` on
  every pull request. On `main` it publishes to GitHub Pages only when
  both pass, so a guide whose commands stopped working is never published.
- Planning documents and session records (`docs/sessions/`, the plan
  files) stay in the repository and are left out of the site. Since
  2026-12-30 so is `strategy.md`, a snapshot of 2026-12-02 that is older
  than the release scope.

## Consequences

- Editing a page is unchanged: edit the Markdown, open a pull request. Each
  site page has an "edit this page" link to the file on GitHub.
- Navigation order lives in one place, `nav` in `mkdocs.yml`. A new page
  shows on the site only once it is added there (the build reports pages
  missing from `nav`).
- The hook is a small parser we maintain. If a page renders differently on
  the site than on GitHub, fix the hook, not the page.
- Material for MkDocs reaches end of life on 2027-05-05 (critical fixes
  until then). Its successor from the same team, Zensical, reads
  `mkdocs.yml`. Before that date, move to Zensical or a maintained MkDocs
  theme, and check that it runs the build hook or has an equivalent.

## Alternatives considered

- **Hugo with Docsy** (common for CNCF projects): needs Hugo extended plus
  Node.js, and front matter on every page. Rejected for now: more tooling
  and a second format to maintain.
- **Docusaurus**: a Node.js toolchain and MDX, which is stricter than GitHub
  Markdown. Rejected for the same reasons.
- **GitHub Pages with Jekyll, no build step**: no search, weak navigation,
  and links between pages break unless rewritten.
- **Zensical now**: very young, and the build hook API is not settled.
  Revisit before the Material end-of-life date.
