#!/usr/bin/env python3
"""Animated Cigua logo: the leaflets come out one by one from the base, the palmchat flies in
and lands, and the frond sways on.

Reads docs/assets/logo.svg and logo-dark.svg and writes, beside them:

  logo-animated.svg, logo-animated-dark.svg   the bird arrives once, the fronds sway on
  logo.gif, logo-dark.gif (with --gif)        the same as a loop, for places that take no SVG

Run: python3 hack/brand/animate.py [--gif]

The GIFs are frames of the same SVG: every animation's delay is `--t` plus its own
offset, so a paused copy with `--t: -2s` is the picture two seconds in. --gif lays the
frames out on one page, takes one screenshot with a headless Chrome (CHROME names the
program) and cuts it with Pillow. A GIF has no partial transparency, so each one has a
solid ground: the page colors of docs/brand.md.
"""
import os, re, subprocess, sys, tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ASSETS = os.path.join(ROOT, "docs", "assets")
FIRST, BEAT = .45, .13                # the first leaflet, and the time from one pair to the next
GROWN = FIRST + BEAT * 13 + .42       # the last leaflet is out; the bird lands a moment later
LOOP = 9.0                            # seconds of the GIF
FPS = 10                              # a GIF counts in hundredths of a second
SCALE = 2
GROUND = {"logo": "#FAF7F0", "logo-dark": "#0D1513"}
WING = '<path class="wing" d="M38 50C40 28 52 12 70 8c-3 14-9 30-16 44Z"/>'

LEAF = re.compile(r'<path transform="(translate\([^)]*\) rotate\([^)]*\))" (d="[^"]*")/>')


def css(loop):
    d = lambda s: f"calc(var(--t, 0s) + {s:.2f}s)"
    # The bird comes over the word from the right, looking where it flies, and turns on the frond.
    left = lambda x, y, r=0: f"transform:translate({x}px,{y}px) scaleX(-1) rotate({r}deg)"
    fly, land = GROWN - .9, GROWN - .9 + .81 * 2.4
    again = ""
    if loop:      # the bird leaves and the frond fades, so the last frame meets the first
        again = f"""
.bird{{animation:fly 2.4s linear {d(fly)} both,leave 1.3s linear {d(LOOP - 2.3)} forwards}}
.wing{{animation:flap .16s ease-in-out {d(0)} infinite alternate,show 2.4s linear {d(fly)} both,shown .2s linear {d(LOOP - 2.3)} forwards}}
.dip{{animation:dip 1.4s linear {d(land)} both,dip 1s linear {d(LOOP - 2.3)}}}
.mark{{animation:fade .45s ease-in {d(LOOP - .7)} forwards}}
@keyframes leave{{0%{{transform:none}}14%{{transform:translate(8px,-12px) rotate(-14deg)}}40%{{transform:translate(90px,-29px) rotate(-4deg)}}100%{{transform:translate(334px,-25px)}}}}
@keyframes shown{{to{{opacity:1}}}}
@keyframes fade{{to{{opacity:0}}}}"""
    return f"""<style>
.spine{{stroke-dasharray:1 2;animation:draw .7s ease-out {d(.1)} both}}
.grow{{animation:grow .42s cubic-bezier(.34,1.56,.64,1) both}}
.leaf{{animation:leaf 1.8s ease-in-out infinite alternate}}
.sway{{transform-origin:16px 104px;animation:sway 1.8s ease-in-out {d(-.9)} infinite alternate}}
.dip{{transform-origin:16px 104px;animation:dip 1.4s linear {d(land)} both}}
.bird{{transform-origin:18px 39px;animation:fly 2.4s linear {d(fly)} both}}
.wing{{opacity:0;transform-origin:46px 50px;animation:flap .16s ease-in-out {d(0)} infinite alternate,show 2.4s linear {d(fly)} both}}
@keyframes draw{{from{{stroke-dashoffset:1}}to{{stroke-dashoffset:0}}}}
@keyframes grow{{from{{transform:scale(0)}}to{{transform:scale(1)}}}}
@keyframes leaf{{from{{transform:rotate(calc(var(--a)*-1))}}to{{transform:rotate(var(--a))}}}}
@keyframes sway{{from{{transform:rotate(-.7deg)}}to{{transform:rotate(.7deg)}}}}
@keyframes flap{{from{{transform:scaleY(1)}}to{{transform:scaleY(-.55)}}}}
@keyframes fly{{0%{{{left(334, -27)}}}30%{{{left(196, -23)}}}57%{{{left(92, -29)}}}72%{{{left(26, -22, -8)}}}81%{{{left(0, 1.5)}}}85.5%{{{left(0, 0)}}}92%{{transform:translate(0,-5px) scaleX(0)}}100%{{transform:none}}}}
@keyframes show{{0%,77%{{opacity:1}}83%,100%{{opacity:0}}}}
@keyframes dip{{0%{{transform:none}}22%{{transform:rotate(2.4deg)}}50%{{transform:rotate(-1deg)}}75%{{transform:rotate(.5deg)}}100%{{transform:none}}}}{again}
@media (prefers-reduced-motion:reduce){{*{{animation:none!important}}}}
</style>"""


def animated(svg, loop):
    """The logo with its animation; `loop` makes the bird leave and the frond start again."""
    leaves = LEAF.findall(svg)
    pairs = (len(leaves) + 1) // 2
    n = 0

    def leaf(m):
        nonlocal n
        pair, upper, n = n // 2, n % 2 == 0, n + 1
        angle = 1.6 + 2.6 * pair / max(pairs - 1, 1)          # the tip moves more than the base
        wave = -1.6 * pair / pairs                            # and later: a wave along the frond
        born = FIRST + BEAT * pair + (0 if upper else BEAT / 2)   # one leaflet on every half beat, from the base
        return (f'<g transform="{m.group(1)}"><g class="grow" style="animation-delay:calc(var(--t, 0s) + {born:.3f}s)">'
                f'<path class="leaf" style="--a:{angle:.1f}deg;animation-delay:calc(var(--t, 0s) + {wave:.2f}s)" '
                f'{m.group(2)}/></g></g>')

    out = LEAF.sub(leaf, svg)
    if n != len(leaves) or n != 26:
        sys.exit(f"the logo has {len(leaves)} leaflets where 26 are expected: its drawing changed")
    head, mark = out.split("><g ", 1)
    mark, word = mark.split("</g></g></g>", 1)
    fronds, bird = mark.split('<g transform="translate(2 22) scale(.36)">', 1)
    color, fronds = fronds.split(">", 1)
    if fronds.count('<path d="M16 104') != 1:
        sys.exit("the frond's spine is not where it was: the drawing changed")
    fronds = fronds.replace('<path d="M16 104', '<path class="spine" pathLength="1" d="M16 104')
    bird = bird.replace('<circle', WING + '<circle', 1)
    return (f'{head}>{css(loop)}<g class="mark" {color}><g class="sway"><g class="dip">{fronds}'
            f'<g class="bird"><g transform="translate(2 22) scale(.36)">{bird}</g></g></g></g></g></g>{word}')


def chrome():
    for c in (os.environ.get("CHROME"), "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
              "chromium", "google-chrome"):
        if c and (os.path.exists(c) or subprocess.run(["which", c], capture_output=True).returncode == 0):
            return c
    sys.exit("no Chrome found: set CHROME to a Chromium-based browser")


def gif(name, svg):
    from PIL import Image
    w, h = (int(re.search(rf'{k}="(\d+)"', svg).group(1)) * SCALE for k in ("width", "height"))
    frames, cols = round(LOOP * FPS), 5
    rows = -(-frames // cols)
    body = re.sub(r'(<svg [^>]*?) width="\d+" height="\d+"', rf'\1 width="{w}" height="{h}"', svg, count=1)
    cells = "".join(body.replace("<svg ", f'<svg style="--t:-{i / FPS:.3f}s" ', 1) for i in range(frames))
    page = (f'<!doctype html><style>html,body{{margin:0;background:{GROUND[name]}}}body{{width:{w * cols}px;'
            f'font-size:0;line-height:0}}svg{{display:inline-block;overflow:hidden}}svg *{{animation-play-state:paused!important}}'
            f'</style>{cells}')
    with tempfile.TemporaryDirectory() as tmp:
        html, shot = os.path.join(tmp, "frames.html"), os.path.join(tmp, "frames.png")
        open(html, "w").write(page)
        subprocess.run([chrome(), "--headless=new", "--disable-gpu", "--hide-scrollbars",
                        "--force-device-scale-factor=1", f"--window-size={w * cols},{h * rows}",
                        f"--screenshot={shot}", "file://" + html], check=True, capture_output=True)
        sheet = Image.open(shot).convert("RGB")
    cut = [sheet.crop((i % cols * w, i // cols * h, i % cols * w + w, i // cols * h + h)) for i in range(frames)]
    palette = cut[frames // 2].quantize(colors=16, method=Image.Quantize.MEDIANCUT)
    cut = [f.quantize(palette=palette, dither=Image.Dither.NONE) for f in cut]
    path = os.path.join(ASSETS, name + ".gif")
    cut[0].save(path, save_all=True, append_images=cut[1:], duration=round(1000 / FPS), loop=0, optimize=False)
    return path


def main():
    for name in ("logo", "logo-dark"):
        svg = open(os.path.join(ASSETS, name + ".svg")).read()
        out = os.path.join(ASSETS, name.replace("logo", "logo-animated") + ".svg")
        open(out, "w").write(animated(svg, loop=False))
        print(out)
        if "--gif" in sys.argv[1:]:
            print(gif(name, animated(svg, loop=True)))


if __name__ == "__main__":
    main()
