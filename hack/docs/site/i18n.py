#!/usr/bin/env python3
"""Translated pages of the README and the docs site (ADR-0101).

A translation sits next to its English source with the language code before
.md: docs/install.md -> docs/install.es.md, README.md -> README.es.md. English
is the source; a translation records on its first line which English text it
was made from:

    <!-- translated from docs/install.md at <git blob id> -->

(after the front matter, when the page starts with one: front matter must
stay first for MkDocs to read it).

Commands (run from anywhere in the repository):

    i18n.py check    every translation has its first line; one that is current
                     has the headings, code blocks and links of its source
                     (make docs-site runs this)
    i18n.py status   lists each translation as current, behind or missing
    i18n.py finish FILE...
                     after translating or refreshing FILE: points its links at
                     the translated pages that exist and writes the first line

A translation that is behind its source is not an error: the site shows a note
on it (hooks.py) and `status` lists it. Only the standard library is used.
"""
import hashlib
import os
import re
import sys
import unicodedata

LANGS = ("es", "fr", "de", "ja", "zh")
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
STAMP = re.compile(r"^<!-- translated from (\S+) at ([0-9a-f]{40}) -->$")
NAME = re.compile(r"^(.*)\.(%s)\.md$" % "|".join(LANGS))
FENCE = re.compile(r"^\s*(```|~~~)")
HEADING = re.compile(r"^(#{1,6})\s+(.*?)\s*$")
MD_LINK = re.compile(r"(\]\()([^)\s]+)")
HTML_LINK = re.compile(r"((?:src|href|srcset)=\")([^\"]+)")
# The README's language bar links to every language by name: a line with this
# marker is left alone by `finish` and by the link comparison.
BAR = "<!-- languages -->"


def blob_id(data):
    """The id git gives a file with these bytes."""
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def translations():
    """Every translated file, as a path relative to the repository root."""
    found = [f for f in os.listdir(ROOT) if NAME.match(f)]
    for base, dirs, files in os.walk(os.path.join(ROOT, "docs")):
        for f in files:
            if NAME.match(f):
                found.append(os.path.relpath(os.path.join(base, f), ROOT))
    return sorted(found)


def source_of(rel):
    m = NAME.match(rel)
    return m.group(1) + ".md", m.group(2)


def read(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as f:
        return f.read()


def parse(text):
    """Heading (level, text) pairs, fenced blocks and link targets of a page."""
    headings, blocks, links = [], [], []
    block = None
    for line in text.split("\n"):
        if block is not None:
            block.append(line)
            if FENCE.match(line):
                blocks.append("\n".join(block))
                block = None
            continue
        if FENCE.match(line):
            block = [line]
            continue
        m = HEADING.match(line)
        if m:
            headings.append((len(m.group(1)), m.group(2)))
        if BAR in line:
            continue
        links += [m.group(2) for m in MD_LINK.finditer(line)]
        links += [m.group(2) for m in HTML_LINK.finditer(line)]
    return headings, blocks, links


def github_anchor(heading):
    """The anchor GitHub gives a heading (for the README, read on GitHub)."""
    text = re.sub(r"`|\*|\[([^\]]*)\]\([^)]*\)", r"\1", heading).lower()
    keep = "".join(c for c in text if c in "-_ " or
                   unicodedata.category(c)[0] in "LNM")
    return keep.replace(" ", "-")


def canon(target, rel, lang):
    """A link target in a form equal for a page and its translation."""
    if re.match(r"^[a-z][a-z0-9+.-]*:", target):
        return target
    path, _, anchor = target.partition("#")
    if not path:
        return "#" + anchor
    full = os.path.normpath(os.path.join(os.path.dirname(rel), path))
    if os.path.isdir(os.path.join(ROOT, full)):
        full = os.path.join(full, "README.md")
    m = NAME.match(full)
    if m and m.group(2) == lang:
        full = m.group(1) + ".md"
    return full + ("#" + anchor if anchor else "")


def localize(target, rel, lang):
    """The target, pointed at the page's translation when there is one."""
    if re.match(r"^[a-z][a-z0-9+.-]*:", target):
        return target
    path, sep, anchor = target.partition("#")
    if not path:
        return target
    full = os.path.normpath(os.path.join(os.path.dirname(rel), path))
    if os.path.isdir(os.path.join(ROOT, full)):
        full, path = os.path.join(full, "README.md"), path.rstrip("/") + "/README.md"
    if not full.endswith(".md") or NAME.match(full):
        return target
    if not os.path.exists(os.path.join(ROOT, full[:-3] + "." + lang + ".md")):
        return target
    return path[:-3] + "." + lang + ".md" + sep + anchor


def stamp_at(lines):
    """The line number where the stamp belongs: 0, or after the front matter."""
    if lines and lines[0] == "---" and "---" in lines[1:]:
        return lines.index("---", 1) + 1
    return 0


def finish(rel):
    src, lang = source_of(rel)
    lines = [l for l in read(rel).split("\n") if not l.startswith("<!-- translated from ")]
    at = stamp_at(lines)
    out, fenced = [], False
    for line in lines:
        if FENCE.match(line):
            fenced = not fenced
        elif not fenced and BAR not in line:
            for pat in (MD_LINK, HTML_LINK):
                line = pat.sub(lambda m: m.group(1) + localize(m.group(2), rel, lang), line)
        out.append(line)
    stamp = "<!-- translated from %s at %s -->" % (src, blob_id(read(src).encode()))
    out.insert(at, stamp)
    with open(os.path.join(ROOT, rel), "w", encoding="utf-8") as f:
        f.write("\n".join(out))


def state(rel):
    """('current'|'behind'|'unstamped', source path)."""
    src, _ = source_of(rel)
    lines = read(rel).split("\n")
    m = STAMP.match(lines[stamp_at(lines)]) if stamp_at(lines) < len(lines) else None
    if not m or m.group(1) != src:
        return "unstamped", src
    return ("current" if m.group(2) == blob_id(read(src).encode()) else "behind"), src


def check_one(rel):
    """Problems of one translation that is current with its source."""
    src, lang = source_of(rel)
    sh, sb, sl = parse(read(src))
    th, tb, tl = parse(read(rel))
    problems = []
    if [h[0] for h in sh] != [h[0] for h in th]:
        problems.append("headings differ: %d in the source, %d here, or their levels differ"
                        % (len(sh), len(th)))
    if sb != tb:
        n = next((i for i, (a, b) in enumerate(zip(sb, tb)) if a != b), min(len(sb), len(tb)))
        problems.append("code block %d of %d differs from the source (%d here)"
                        % (n + 1, len(sb), len(tb)))
    in_page = rel.count(os.sep) == 0  # the README: its anchors are GitHub's
    want = sorted(canon(t, src, lang) for t in sl if not (in_page and t.startswith("#")))
    have = sorted(canon(t, rel, lang) for t in tl if not (in_page and t.startswith("#")))
    if want != have:
        gone = [t for t in want if t not in have][:3]
        new = [t for t in have if t not in want][:3]
        problems.append("links differ: missing %s, not in the source %s" % (gone, new))
    if in_page:
        anchors, seen = set(), {}
        for _, text in th:
            a = github_anchor(text)
            n = seen.get(a, 0)
            seen[a] = n + 1
            anchors.add(a if n == 0 else "%s-%d" % (a, n))
        for t in tl:
            if t.startswith("#") and t[1:] not in anchors:
                problems.append("in-page link %s matches no heading" % t)
    for t in tl:
        if localize(t, rel, lang) != t:
            problems.append("link %s has a translation: run i18n.py finish" % t)
            break
    return problems


def main(argv):
    cmd = argv[1] if len(argv) > 1 else "check"
    if cmd == "finish":
        for arg in argv[2:]:
            finish(os.path.relpath(os.path.abspath(arg), ROOT))
        return 0
    if cmd == "status":
        sources = sorted({source_of(r)[0] for r in translations()})
        for src in sources:
            row = []
            for lang in LANGS:
                rel = src[:-3] + "." + lang + ".md"
                row.append("%s %s" % (lang, state(rel)[0] if os.path.exists(
                    os.path.join(ROOT, rel)) else "missing"))
            print("%-50s %s" % (src, " · ".join(row)))
        return 0
    if cmd != "check":
        print(__doc__)
        return 2
    bad = 0
    for rel in translations():
        st, src = state(rel)
        if not os.path.exists(os.path.join(ROOT, src)):
            problems = ["its source %s does not exist" % src]
        elif st == "unstamped":
            problems = ["no first line naming its source: run i18n.py finish"]
        elif st == "behind":
            continue  # shown as behind on the site; listed by `status`
        else:
            problems = check_one(rel)
        for p in problems:
            print("FAIL %s: %s" % (rel, p))
            bad += 1
    if bad:
        return 1
    print("ok: %d translated pages" % len(translations()))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
