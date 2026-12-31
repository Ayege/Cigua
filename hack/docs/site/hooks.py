"""MkDocs build hook for the Cigua docs site (mkdocs.yml).

The pages in docs/ are written in GitHub Markdown, to read well on GitHub.
This hook adapts them at build time, so one source works in both places and
nobody edits pages for the site:

- Lists: GitHub allows a list right after a paragraph and nests lists by 2
  spaces; Python-Markdown needs a blank line before a list and 4 spaces per
  level. The hook adds the blank line and widens list indentation.
- Links to files outside docs/ (../../examples/, ../hack/) or to pages left
  out of the site (exclude_docs) point to the file on GitHub. Folder links
  (guides/) point to the folder's README.md, as GitHub shows it.
- Tables: GitHub splits a row at every pipe, so a pipe inside code is written
  \\| there; Python-Markdown keeps code whole and would show the backslash.
  The hook removes it.
- Translated pages (install.es.md, ADR-0101): each heading gets the anchor of
  the same heading in the English page, so a link with an anchor works in
  every language. A translation made from an older English text gets a note
  that says so.
- Images written as HTML (<img src>, <source srcset>): the path is relative
  to the Markdown file, as GitHub reads it. MkDocs moves the page to its own
  folder and rewrites only Markdown images, so the hook rewrites these.
"""
import logging
import os
import re
import sys

import markdown as md_lib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import i18n  # noqa: E402  (the module next to this file)

log = logging.getLogger("mkdocs.hooks.cigua")
ATX = re.compile(r"^#{1,6}\s+\S")
BEHIND = {
    "es": ("Traducción desactualizada", "La página en inglés ha cambiado "
           "después de esta traducción. La versión en inglés es la vigente; "
           "puede cambiar de idioma en la parte superior de la página."),
    "fr": ("Traduction en retard", "La page en anglais a changé depuis cette "
           "traduction. La version anglaise fait foi ; vous pouvez changer de "
           "langue en haut de la page."),
    "de": ("Übersetzung nicht aktuell", "Die englische Seite wurde nach "
           "dieser Übersetzung geändert. Maßgeblich ist die englische "
           "Fassung; die Sprache lässt sich oben auf der Seite umschalten."),
    "ja": ("翻訳が最新ではありません", "この翻訳の作成後に英語版が更新されています。"
           "最新の内容は英語版をご覧ください。言語はページ上部で切り替えられます。"),
    "zh": ("译文不是最新版本", "英文页面在本译文完成后有过修改。请以英文版为准，"
           "可在页面顶部切换语言。"),
}

LINK = re.compile(r"(\]\()([^)\s#]+)(#[^)\s]*)?((?:\s+\"[^\"]*\")?\))")
FENCE = re.compile(r"^(```|~~~)")
ITEM = re.compile(r"^(\s*)(?:[-*+]|\d+[.)])\s+\S")
QUOTED_ITEM = re.compile(r"^(>\s?)(?:[-*+]|\d+[.)])\s+\S")
# A code span: a run of backticks, up to the next run of the same length.
CODE = re.compile(r"(?<!`)(`+)(?!`)(.+?)(?<!`)\1(?!`)")


def _indent(line):
    return len(line) - len(line.lstrip(" "))


def normalize_lists(markdown):
    """Rewrite GitHub-style lists into the form Python-Markdown expects."""
    out = []
    in_list = False   # inside a GitHub-style top-level list (2-3 space body)
    fence = None      # (old indent, extra spaces) of an open fence, if any
    prev = ""
    for line in markdown.split("\n"):
        stripped = line.strip()
        if fence is not None:  # inside a fence: shift, never reformat
            old, extra = fence
            if FENCE.match(stripped) and _indent(line) <= old:
                fence = None
            out.append(" " * extra + line if stripped else line)
            prev = line
            continue
        ind = _indent(line)
        if stripped and ind == 0 and not ITEM.match(line):
            in_list = False
        if ITEM.match(line) and ind == 0:
            # Content column of the item: "- x" is 2, "1. x" is 3. A list
            # already written for Python-Markdown ("-   x", 4) is left as is.
            marker = re.match(r"^(?:[-*+]|\d+[.)])\s+", line).group(0)
            in_list = len(marker) < 4
        new = line
        if in_list and ind > 0 and stripped:
            new = " " * (ind * 2) + line.lstrip(" ")  # 2-space nesting -> 4
        if FENCE.match(stripped):
            extra = _indent(new) - ind
            fence = (ind, extra)
        # A list straight after a paragraph line needs a blank line first.
        p = prev.strip()
        if ITEM.match(line) and ind == 0 and p and not ITEM.match(prev) \
                and not p.startswith(("|", "#", ">")):
            out.append("")  # also ends a paragraph inside the previous item
        elif ITEM.match(line) and ind > 0 and in_list and p \
                and not ITEM.match(prev) and _indent(prev) > 0:
            out.append("")  # nested list after a paragraph inside an item
        elif QUOTED_ITEM.match(line) and p.startswith(">") and p != ">" \
                and not QUOTED_ITEM.match(prev):
            out.append(">")
        out.append(new)
        prev = line
    return "\n".join(out)


def unescape_table_code(line):
    """Turn \\| into | inside the code spans of a table row."""
    if not line.lstrip().startswith("|"):
        return line
    return CODE.sub(lambda m: m.group(0).replace("\\|", "|"), line)


def english_anchors(text, config):
    """The heading ids MkDocs gives the English page, in page order."""
    md = md_lib.Markdown(extensions=config["markdown_extensions"],
                         extension_configs=config["mdx_configs"])
    md.convert(normalize_lists(text))
    ids = []

    def walk(tokens):
        for t in tokens:
            ids.append(t["id"])
            walk(t["children"])
    walk(md.toc_tokens)
    return ids


ENGLISH_ONLY = {
    "es": ("Página sin traducir", "Esta página todavía no está traducida y "
           "se muestra en inglés."),
    "fr": ("Page non traduite", "Cette page n'est pas encore traduite et "
           "s'affiche en anglais."),
    "de": ("Seite nicht übersetzt", "Diese Seite ist noch nicht übersetzt "
           "und wird auf Englisch angezeigt."),
    "ja": ("未翻訳のページ", "このページはまだ翻訳されていないため、英語で表示しています。"),
    "zh": ("页面尚未翻译", "本页面尚未翻译，以英文显示。"),
}


def note_after_title(markdown, kind, title, body):
    """Put an admonition under the page's first heading."""
    lines, fenced = markdown.split("\n"), False
    for n, line in enumerate(lines):
        if FENCE.match(line.lstrip()):
            fenced = not fenced
        elif not fenced and ATX.match(line):
            lines[n + 1:n + 1] = ["", '!!! %s "%s"' % (kind, title), "", "    " + body, ""]
            break
    return "\n".join(lines)


def localize_page(markdown, page, config):
    """Give a translated page the English anchors, and a note if it is behind."""
    rel = os.path.relpath(page.file.abs_src_path, i18n.ROOT)
    m = i18n.NAME.match(rel)
    if not m:
        # An English page inside a translated site says that it is English.
        plugin = config["plugins"].get("i18n")
        lang = getattr(plugin, "current_language", None)
        if lang in ENGLISH_ONLY and rel.startswith("docs" + os.sep):
            return note_after_title(markdown, "info", *ENGLISH_ONLY[lang])
        return markdown
    lang = m.group(2)
    with open(os.path.join(i18n.ROOT, m.group(1) + ".md"), encoding="utf-8") as f:
        english = f.read()
    ids = english_anchors(english, config)
    lines, at, fenced = markdown.split("\n"), [], False
    for n, line in enumerate(lines):
        if FENCE.match(line.lstrip()):
            fenced = not fenced
        elif not fenced and ATX.match(line):
            at.append(n)
    if len(at) == len(ids):
        for n, anchor in zip(at, ids):
            lines[n] = "%s {#%s}" % (lines[n].rstrip(), anchor)
    else:
        log.warning("%s has %d headings and its English page %d: anchors not set",
                    rel, len(at), len(ids))
    if i18n.state(rel)[0] == "behind" and at:
        title, body = BEHIND[lang]
        lines[at[0] + 1:at[0] + 1] = ["", '!!! warning "%s"' % title, "", "    " + body, ""]
    return "\n".join(lines)


def on_page_markdown(markdown, page, config, files):
    markdown = localize_page(markdown, page, config)
    markdown = normalize_lists(markdown)
    docs_dir = os.path.abspath(config["docs_dir"])
    repo_root = os.path.dirname(docs_dir)
    repo = config["repo_url"].rstrip("/")
    page_dir = os.path.dirname(os.path.join(docs_dir, page.file.src_path))

    def rewrite(m):
        target = m.group(2)
        if re.match(r"^[a-z][a-z0-9+.-]*:", target) or target.startswith("/"):
            return m.group(0)
        path = os.path.normpath(os.path.join(page_dir, target))
        rel = os.path.relpath(path, repo_root)
        anchor, tail = m.group(3) or "", m.group(4)
        if path == docs_dir or path.startswith(docs_dir + os.sep):
            def on_site(p):
                f = files.get_file_from_path(
                    os.path.relpath(p, docs_dir).replace(os.sep, "/"))
                return f is not None and not f.inclusion.is_excluded()
            if not os.path.isdir(path):
                if on_site(path):
                    return m.group(0)  # a page or image: MkDocs resolves it
            elif on_site(os.path.join(path, "README.md")):
                # A folder link: GitHub shows its README.md; the site needs it.
                folder = target.rstrip("/")
                return f"{m.group(1)}{folder}/README.md{anchor}{tail}"
            # Left out of the site (exclude_docs): link to GitHub.
        if rel.startswith(".."):
            return m.group(0)
        kind = "tree" if os.path.isdir(path) else "blob"
        return f"{m.group(1)}{repo}/{kind}/main/{rel}{anchor}{tail}"

    out, in_fence = [], False
    for line in markdown.split("\n"):
        if FENCE.match(line.lstrip()):
            in_fence = not in_fence
        out.append(line if in_fence else
                   LINK.sub(rewrite, unescape_table_code(line)))
    return "\n".join(out)


HTML_SRC = re.compile(r'(<(?:img|source)\b[^>]*?\b(?:src|srcset)=")([^"]+)(")')


def on_page_content(html, page, config, files):
    """Point HTML image paths at the file's place on the site."""
    src_dir = os.path.dirname(page.file.src_uri)
    out_dir = os.path.dirname(page.file.dest_uri)

    def fix(m):
        target = m.group(2)
        if re.match(r"^[a-z][a-z0-9+.-]*:", target) or target.startswith("/"):
            return m.group(0)
        f = files.get_file_from_path(
            os.path.normpath(os.path.join(src_dir, target)).replace(os.sep, "/"))
        if f is None:
            return m.group(0)
        rel = os.path.relpath(f.dest_uri, out_dir or ".").replace(os.sep, "/")
        return m.group(1) + rel + m.group(3)
    return HTML_SRC.sub(fix, html)
