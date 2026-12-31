# ADR-0101: The README and the user pages are translated; English is the source

- Status: Accepted
- Date: 2026-12-30
- Amends: [ADR-0034](0034-documentation-site.md) (one more site tool)

## Context

The owner asks for the README, the docs and the guides in Spanish, French,
German, Japanese and Chinese beside English.

- The docs are 149 pages and 3.4 MB, and most of them change every week.
  Five more copies of all of it could not be kept right.
- The rule that docs change in the same change as the code
  ([CONTRIBUTING.md](../../CONTRIBUTING.md)) cannot hold for five languages:
  a contributor who fixes a flag does not write Japanese.
- A translation that silently says something the English page no longer says
  is worse than no translation, most of all in a security tool.
- The guides are run end to end from their commands (`make docs-test`). The
  commands of a translated guide must be the tested ones.

## Decision

1. **Languages.** Spanish (`es`), French (`fr`), German (`de`), Japanese
   (`ja`) and Simplified Chinese (`zh`), beside English.
2. **What is translated.** The pages a new user reads: the README, the site
   home page, install, the FAQ, the scanner results, the guide index and the
   user guides (01 to 09, 11 to 13 and 21). The contributor guides, the
   reference pages, the other results pages, the ADRs and the changelog stay
   in English only, as do issues, pull requests and reviews. Inside a
   translated site such a page carries a note, in that language, that it is
   not translated yet.
3. **English is the source.** A change to a page is made in English. The
   rule that docs travel with code covers the English pages only; nobody has
   to touch a translation to merge a change.
4. **Where a translation lives.** Next to its source, with the language code
   before `.md`: `docs/install.es.md`, `README.ja.md`. Its first line names
   the source and the git blob id of the English text it was made from.
5. **A translation that is behind says so.** When the English page has
   changed since, the site puts a note at the top of the translated page
   that the English version is the current one. `make docs-i18n` lists every
   translation as current, behind or missing. Translations are brought up to
   date before each release, and at any other time by whoever wants to.
6. **What a current translation must keep,** checked by
   `hack/docs/site/i18n.py check` in `make docs-site`: the same headings in
   the same order, every fenced code block byte for byte, and the same
   links. Commands and their output are therefore never translated.
7. **Anchors.** On the site, each heading of a translated page gets the
   anchor of the same heading of the English page (the build hook does it),
   so a link with an anchor is written once and works in every language. The
   README is read on GitHub, where anchors come from the heading text; its
   in-page links use the translated anchors.
8. **Site.** The site is built once per language with `mkdocs-static-i18n`
   (MIT, a build tool pinned with hashes like the others, never shipped). A
   page with no translation is shown in English inside the translated site,
   and the header has a language switch.
9. **Who translates.** The first translations were written by a language
   model and checked by the script of point 6, not by native speakers. The
   README says so in each language, and corrections from native speakers
   are welcome as ordinary pull requests.

## Consequences

- A reader gets the first steps in their language, and English for the
  rest. The switch between the two is visible, not hidden.
- 95 more Markdown files, about 1.9 MB. `docs/` and `docs/guides/` hold six
  files per translated page.
- Translations go behind between releases. The note of point 5 is the
  price of not blocking changes on five languages.
- A machine translation can carry a wrong term or an awkward sentence that
  the checks of point 6 cannot see.
- The site build is about twice as long (six passes).

## Alternatives considered

- **Translate everything.** Refused: see Context.
- **A folder per language (`docs/es/`).** Refused: every relative link and
  image path of a page would differ from its source, and the check of
  point 6 could not compare them line for line. With the suffix form a
  translated page keeps the links of its source.
- **Fail the build when a translation is behind.** Refused: it would block
  every docs change on five translations.
- **A translation service (Crowdin, Weblate).** Not now: an account and a
  workflow to run for one maintainer. The file layout would fit one later.
