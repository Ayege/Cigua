# ADR-0092: the console's Palm canopy look, and one embedded font

- Status: Accepted (built 2026-12-29)
- Date: 2026-12-29
- Related: ADR-0025 (built-in console), ADR-0026 (the name and the brand),
  ADR-0052 (console information architecture), threat T147

## Context

The console looked like any dark security dashboard: near-black surfaces, the
Inter typeface, one box treatment for everything. It also showed "Rule-based"
in the same green as "Meets target", although only the second is measured, and
"Not measured" as a plain gray dash that reads like a small number.

The maintainer chose the Palm canopy direction from three drafted ones: a
royal-palm frame around a bright cream work area, which follows the brand
(`docs/brand.md`).

A typeface other than a system font has to be served by the console. Its
Content-Security-Policy was `default-src 'none'; style-src 'self'; img-src
'self'`, which blocks every font.

## Decision

1. **Look.** The navigation is royal palm; the work area is cream with white
   panels. The light theme is the default and the dark theme is the same place
   at night (palm greens, not gray-black), chosen by `prefers-color-scheme`.
   One motif: the shadow of a frond at the top of each page.
2. **Status color sits on the icon.** A severity or status is an icon, a word
   and a color; the word stays in the text color, so it keeps its contrast on
   every tint.
3. **Rule-based is not green.** A detection decided by a deterministic control
   gets its own tone (`rule`: teal, its own icon). Green means measured and
   passing, nothing else.
4. **Not measured has a pattern.** Meters and legends draw it as short slanted
   streaks, after the streaks of the palmchat's breast, so it can never be
   read as zero.
5. **One embedded font.** Plus Jakarta Sans (SIL Open Font License 1.1), a
   Latin subset of the variable font, 23 KB, embedded under
   `adapters/inbound/console/static/fonts/` with its license. The policy gains
   `font-src 'self'` and nothing else. The file is served as `font/woff2`.
   System fonts follow it in the stack, so a blocked font changes the letter
   shapes only.
6. **Type.** Five sizes (14, 16, 18, 26 and 40 px), none under 14 px, tabular
   figures for numbers, no uppercase labels. Body text is 16 px with a little
   extra letter and word spacing. Secondary text keeps at least 7:1 contrast
   with its background in both themes, and no text is dimmed by opacity.
7. **On an approval, the reason shows without a click.** "Why was this held?"
   is on the card, above the arguments.
8. **The Overview answers first.** Needs attention opens with one sentence
   (how many things need a person now and how many can wait) and numbers the
   items, so the page says where to start.
9. **Findings are grouped by detection, most severe first.** Without
   `?group=` the list has one heading per detection (severity, title, id,
   count) and each row says where the finding is. `?group=none` is the flat
   list. A location keeps its last part whole; the directories before it
   shorten.
10. **Six columns, one line.** Every table has at most six columns. Coverage
    drops Recall to the cell's title and the detail page; the route page shows
    F1 and FPR in one column; Inventory puts the namespace before the name;
    the audit log puts the hash beside the entry number. Where a row has
    a note that does not fit a cell (an audit entry's detail, a measurement's
    reason, "not normalized" on a scorecard), the note is one line under the
    row, across the table; no cell wraps and none is cut at 1280 px.
11. **Summary figures are one row.** The counts above a list are plain
    figures divided by hairlines, not a set of equal boxes.
12. **No dash for a missing measure.** A missing score is the streak mark with
    the words "Not measured" for assistive technology.

13. **Text that explains is a list, not a table cell.** Compliance shows its
    controls as a list: status, title and id on one line, then one line per
    missing piece of evidence. The risks of a policy or route show the level
    in its own column, the sentence beside it and the fix under it. Routes is
    a list too: a route's name, profile, protocols and coverage on one line,
    then each of its risks in full on its own line.
14. **Labels line up.** Label and value rows share one label column, and a
    label starts with a capital. A heading's note sits under the heading.
    A value in a table is plain text, not a pill.

15. **Dark panels are not green.** In the dark theme the navigation and page
    background keep the palm-night green; panels and tables are a near-neutral
    night tone, so long tables are not read on a field of green.

## Consequences

- The policy still forbids scripts, inline styles and anything from another
  origin. A font is parsed by the browser, so the embedded file is one more
  input to it; it is ours, fixed at build time and covered by the binary's
  signature, and no page can name another font.
- 23 KB more in the binary and one more request on the first page.
- Not a module dependency: `go.mod` and the maturity gate are unchanged.
- Contrast was computed for the main text and tint pairs of both themes, not
  for every pair in the stylesheet.
- Findings sorts the page of rows the store returned (the newest 50, then
  more on request), so "most severe first" is within those rows, not across
  everything stored.
- A link saved with an empty `group=` still gives the flat list.
- Supply chain and Compliance keep their sections; they take the new colors,
  type and summary row.
