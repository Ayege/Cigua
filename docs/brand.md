# Cigua brand: name, logo and color system

**Cigua** is named after the *cigua palmera* (palmchat), the national bird of
the Dominican Republic. Palmchats live in communities that build one shared
nest in the royal palm. Cigua does the same for AI security tools:
- guardrails, red teaming, and model and MCP scanning share one trusted home
  on Kubernetes;
- they speak one standard format: OCSF, SARIF, CycloneDX and OSCAL.

Personality: vigilant, trustworthy, vibrant, community-driven, technically
sharp.

## Logo

| File | Use |
|---|---|
| [`assets/logo.svg`](assets/logo.svg) | Light backgrounds |
| [`assets/logo-dark.svg`](assets/logo-dark.svg) | Dark backgrounds (dark-mode GitHub, slides) |
| [`assets/logo-animated.svg`](assets/logo-animated.svg), [`assets/logo-animated-dark.svg`](assets/logo-animated-dark.svg) | The README and the documentation home page: the leaflets come out one by one from the base, the palmchat flies in over the word and lands, and the frond sways on |
| [`assets/logo.gif`](assets/logo.gif), [`assets/logo-dark.gif`](assets/logo-dark.gif) | The same as a 9-second loop, for places that take no SVG (posts, slides, chat). A GIF has no partial transparency, so each has a solid ground: sand `#FAF7F0` and palm shadow `#0D1513` |
| [`assets/brand/mark.svg`](assets/brand/mark.svg) | The mark alone: avatars, favicons, stickers |

The animated files are made from the two still ones by `python3 hack/brand/animate.py --gif`
and are never edited by hand: change the still logo, then run it again. The
animation is CSS inside the SVG, it stops for a reader who asked the system
for reduced motion, and it ends on the still logo. Use the still files
wherever the logo is small (under about 120 px wide) or repeated on a page.

The mark is one arching royal-palm frond with a small palmchat perched
where the frond starts to bend. Frond and bird are one flat shape in one
color: royal palm on light backgrounds, plumage cream on dark ones. There is
no gradient, no outline and no shield. The logo follows the Palm canopy
direction chosen for the console, where a palm-green frame holds a bright
cream work area.

The wordmark is "cigua" in lowercase, set in Fraunces SemiBold with soft
corners (SIL Open Font License) and drawn as outlines, so the logo needs no
font where it is shown.

- Keep clear space of at least half the mark's width on every side.
- Minimum size: 24 px tall on screen, 10 mm in print.
- One color only. For merchandise the mark also works in ink, and in cream on
  a royal-palm square or circle.
- Never recolor the mark red, orange or yellow, and never set it in the
  success green: palm green is not a status color.

The console uses the logo at 28 px
(`adapters/inbound/console/static/logo.svg` and `logo-dark.svg`), and
`mark.svg`, the cream frond on a royal-palm square, as the favicon. Use the
full logo everywhere else.

## Console

The built-in console uses the Palm canopy look
([ADR-0092](adr/0092-console-palm-canopy-look-and-one-embedded-font.md)).

- **Frame and work area.** The navigation is royal palm (`#1B4A2D` to
  `#2A6540`) with cream text. The work area is paper (`#FAF7F0`) under a wash
  of plumage cream at the top, with white panels.
- **Night.** The dark theme is the same place at night: page `#123524`,
  panels `#1A4530`, navigation `#081A11` to `#0C2418`. It is not gray-black.
- **Motif.** One: the shadow of a frond at the top right of each page.
- **Type.** Plus Jakarta Sans, embedded (23 KB, SIL Open Font License), with
  system fonts behind it. Sizes 14, 16, 18, 26 and 40 px. Monospace only for
  ids, commands and arguments.
- **Status.** The color is on the icon; the word stays in the text color.
  Palm green is the frame and never a status. Success green appears only with
  its check mark. Rule-based is Caribe teal with its own icon. Not measured is
  a pattern of slanted streaks, after the streaks of the palmchat's breast.
- **Shape.** 8 px for controls, 14 px for panels.

## Summary

| Role | Light | Dark | Rationale |
|---|---|---|---|
| **Primary: Caribe** | `#0A6670` rgb(10,102,112) | `#3CC4C9` rgb(60,196,201) | Caribbean turquoise deepened by royal-palm shade. Calm and trustworthy, and far from navy-and-neon "hacker" looks. |
| Secondary: Cigua olive | `#6E5B2B` | `#CDB676` | The palmchat's olive-brown plumage. Earthy and distinct from every status hue. Use for secondary accents, tags, the bird in illustrations, and secondary buttons. |
| Secondary: Royal palm | `#245A37` | `#7FC79B` | The palm that holds the shared nest. Use for illustrations, chart series and booth graphics; never for status. |
| Accent: Plumage cream | `#F1E6CC` | `#F1E6CC` | The streaked breast. Use for highlights in illustration and print. |

Orange, red and bright yellow are deliberately not brand colors. They stay
reserved for warning, error and severity, so a brand element is never
mistaken for an alert.

## Neutrals

| Token | Light | Dark |
|---|---|---|
| `bg` (page) | `#FAF7F0` (sand) | `#0D1513` (palm shadow; not navy) |
| `surface` (cards) | `#FFFFFF` | `#141E1B` |
| `surface-2` (raised, table headers) | `#F1ECDF` | `#1B2824` |
| `border` (decorative dividers) | `#E2DACB` | `#26332F` |
| `border-strong` (inputs, focus boundaries) | `#857A63` | `#6F857E` |
| `text` | `#17211E` | `#E9EFEC` |
| `text-secondary` | `#4A5753` | `#A2B1AC` |
| `on-primary` (text on primary buttons) | `#FFFFFF` | `#0D1513` |

## Status colors

Every status color is always paired with an icon and a word. Color is never
the only signal, so the status reads the same for color-blind users.

| Status | Light | Dark | Icon |
|---|---|---|---|
| Success | `#1A7F37` | `#4CC26E` | ✓ check |
| Warning | `#8A5A00` | `#E0B341` | ▲ triangle |
| Error | `#C42330` | `#FF7B72` | ✕ cross / octagon |
| Info | `#0A5BC4` | `#5AA9FF` | ℹ circle |

## Severity scale

Severity is ordinal, so badges always show the word as well as an ordinal
mark (▮▮▮▮ critical … ▮ low). The hues are close to the status family, but
each is a distinct color:
- critical is magenta, error is red;
- high is red-orange;
- medium is goldenrod, warning is amber;
- low is indigo, info is blue.

| Severity | Light (text on white / white text on fill) | Dark (text on surface / dark text on fill) |
|---|---|---|
| Critical | `#8E1B4A` | `#FF6FA0` |
| High | `#B03A00` | `#FF8A4C` |
| Medium | `#7A6200` | `#D8C341` |
| Low | `#4E46B8` | `#A49CFF` |
| Informational | `#596469` | `#9AA7AC` |

Color distance (CIE ΔE76) between status and severity colors that look
alike:

| Pair | ΔE76 |
|---|---|
| Warning vs medium | 12.4 (light), 12.6 (dark) |
| Info vs low | 17.0 |
| Error vs high | 23.9 |
| Error vs critical | 36.7 |
| Success vs brand primary | 50.2 |

## Contrast (WCAG 2.2, computed)

Ratios are calculated with the WCAG relative-luminance formula; they are not
estimates. Grades: AAA is ≥ 7:1, AA is ≥ 4.5:1 for text, and non-text UI
needs ≥ 3:1.

**Light mode:**

| Pair | Ratio | Grade |
|---|---|---|
| `text` on `bg` / on `surface` | 15.42 / 16.50 | AAA / AAA |
| `text-secondary` on `bg` / on `surface-2` | 7.06 / 6.41 | AAA / AA |
| primary on `bg` / on `surface` (links) | 6.24 / 6.67 | AA / AA |
| white on primary (button) | 6.67 | AA |
| primary on `primary-subtle` / `text` on `primary-subtle` | 5.70 / 14.09 | AA / AAA |
| olive on `bg` / white on olive | 6.14 / 6.57 | AA / AA |
| palm on `bg` | 7.57 | AAA |
| success / warning / error / info on `surface` | 5.08 / 5.93 / 5.78 / 6.35 | AA (all) |
| critical / high / medium / low / info on `surface` (and white on the same fill) | 8.73 / 6.08 / 5.87 / 7.26 / 6.08 | AAA / AA / AA / AAA / AA |
| `border-strong` vs `surface` / vs `bg` (non-text) | 4.23 / 3.96 | ≥ 3:1 pass |

**Dark mode:**

| Pair | Ratio | Grade |
|---|---|---|
| `text` on `bg` / on `surface` | 15.90 / 14.64 | AAA / AAA |
| `text-secondary` on `bg` / on `surface-2` | 8.31 / 6.85 | AAA / AA |
| primary on `bg` / on `surface` | 8.76 / 8.07 | AAA / AAA |
| `on-primary` on primary (button) | 8.76 | AAA |
| primary on `primary-subtle` / `text` on `primary-subtle` | 5.87 / 10.66 | AA / AAA |
| olive on `bg` / palm on `bg` | 9.30 / 9.30 | AAA / AAA |
| success / warning / error / info on `surface` | 7.51 / 8.69 / 6.76 / 6.95 | AAA / AAA / AA / AA |
| critical / high / medium / low / info on `surface` | 6.52 / 7.30 / 9.59 / 7.13 / 6.90 | AA / AAA / AAA / AAA / AA |
| `bg` text on severity fills (badges) | 7.09 / 7.93 / 10.41 / 7.74 / 7.49 | AAA (all) |
| `border-strong` vs `surface` / vs `bg` (non-text) | 4.33 / 4.70 | ≥ 3:1 pass |

**Pairs that failed, and the fix:**
- Decorative `border` (1.83 light, 1.89 dark) is below 3:1. That is allowed
  for purely decorative dividers.
- Any boundary a user must see uses `border-strong` instead: inputs,
  checkboxes, focus rings and card edges that carry meaning.
- The first-draft severity medium reused the warning color. It was moved to
  goldenrod `#7A6200` / `#D8C341` so the two stay distinct.

## Terminal

Use truecolor where the terminal supports it, and fall back to the nearest
ANSI color. Bold and a symbol always accompany the color (✕ ▲ ✓ ›) so output
stays readable in monochrome logs and with `NO_COLOR`.

| Meaning | Dark terminal | Contrast on `#0D1513` | Light terminal | Contrast on `#FFFFFF` | ANSI fallback |
|---|---|---|---|---|---|
| Error / blocked | `#FF7B72` | 7.35 AAA | `#C42330` | 5.78 AA | red (31 / 91) |
| Warning / flagged | `#E0B341` | 9.43 AAA | `#8A5A00` | 5.93 AA | yellow (33) |
| Success / allowed | `#4CC26E` | 8.16 AAA | `#1A7F37` | 5.08 AA | green (32) |
| Highlight / ids / links | `#3CC4C9` | 8.76 AAA | `#0A6670` | 6.67 AA | cyan (36) |
| Secondary / dim | `#A2B1AC` | 8.31 AAA | `#4A5753` | 7.56 AAA | default + dim (2) |

### Recordings and charts

The terminal pictures of the README and the docs are recorded with one
theme, [`hack/demo/theme.tape`](../hack/demo/theme.tape), which every tape
loads: the console's night navigation green `#0C2418` as the background,
plumage cream `#F1E6CC` text, Caribe `#3CC4C9` for the prompt, the cursor and
ids, and the status colors of the table above for results. Nothing in it is
pink or purple: the terminal's magenta slots hold Cigua olive `#CDB676`. On
`#0C2418` the contrast is 13.2 for cream, 7.8 for Caribe, 6.5 for error red,
7.2 for success green and 8.4 for warning amber (WCAG, computed with
`hack/brand/palette.py`'s formula).

The README's result charts (`hack/benchcharts`) use the same palette: royal
palm for the bars (`#245A37` for Cigua and a lighter step for the other
tools on a white panel; plumage cream for Cigua and a mid green for the
others on the night green `#123524`). No bar takes a status color.

## Print

The CMYK values below are naive conversions from sRGB. They over-use black,
so ask the printer to match a physical proof or a Pantone bridge guide rather
than printing these numbers directly.

| Color | Approximate CMYK |
|---|---|
| Caribe teal `#0A6670` | C91 M9 Y0 K56 |
| Caribe tint `#3CC4C9` | C70 M2 Y0 K21 |
| Cigua olive `#6E5B2B` | C0 M17 Y61 K57 |
| Royal palm `#245A37` | C60 M0 Y39 K65 |
| Plumage cream `#F1E6CC` | C0 M5 Y15 K5 |

On stickers:
- Teal and palm print darker and slightly duller on uncoated vinyl. Use a
  gloss laminate to keep the turquoise lively.
- On dark laptop lids, the dark-mode logo (turquoise wordmark, cream bird)
  stands out better.
- Add a 2 mm white or cream outline, so the shield edge doesn't disappear on
  black.

## Tokens

- W3C Design Tokens:
  [`assets/brand/tokens.json`](assets/brand/tokens.json). Every token has a
  `light` and a `dark` value.
- CSS custom properties: [`assets/brand/cigua.css`](assets/brand/cigua.css),
  with `--cigua-brand-primary`, `--cigua-status-error`,
  `--cigua-severity-critical`, and so on. It switches by `data-theme` or
  `prefers-color-scheme`.

Both are generated from one table. Change a color there, regenerate, and
re-run the contrast check.
