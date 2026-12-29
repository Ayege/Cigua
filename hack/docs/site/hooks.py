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
"""
import os
import re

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


def on_page_markdown(markdown, page, config, files):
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
