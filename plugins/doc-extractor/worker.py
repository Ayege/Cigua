"""Isolated document parser for doc-extractor (run as `python -I worker.py MODE MAX_PAGES`).

Reads a document on stdin and prints JSON on stdout:
    {"segments": [{"text", "locator", "hidden"}], "pages": N, "truncated": bool}

It runs in its own process with a timeout and resource limits (SEC-02): a
parser bug or a hostile file can only kill this process, never the gRPC
server. It never touches the network and writes nothing to disk.

Modes:
  pdf   visible text per page (pdfminer.six, MIT) and text a reader cannot see:
        invisible render mode, white or near-white fill, tiny glyphs,
        glyphs outside the page, optional content (layers) that is off by
        default; annotation contents (comments) and form field values.
  html  visible text without hidden elements (inline style, hidden classes
        and ids from <style>, `hidden`/`aria-hidden`, <template>, <noscript>,
        off-screen positioning), the hidden text itself, comments, alt and
        title attributes, meta description and keywords.
  ooxml Word, PowerPoint and Excel files (zip): hidden runs (vanish, white,
        tiny), comments, alt text, hidden slides, speaker notes and hidden
        sheets. Visible body text comes from Tika in the server process.
"""

from __future__ import annotations

import json
import re
import sys
import zipfile
from html.parser import HTMLParser
from io import BytesIO
from xml.etree import ElementTree as ET

MAX_SEGMENT = 64 << 10


def seg(text: str, locator: str, hidden: bool) -> dict:
    text = " ".join(text.split())
    return {"text": text[:MAX_SEGMENT], "locator": locator, "hidden": hidden}


# --- PDF ------------------------------------------------------------------------


def _is_near_white(ncs, color) -> bool:
    if color is None:
        return False
    vals = color if isinstance(color, (list, tuple)) else (color,)
    try:
        vals = [float(v) for v in vals]
    except (TypeError, ValueError):
        return False
    name = getattr(ncs, "name", "") or ""
    if "CMYK" in name or len(vals) == 4:
        return all(v <= 0.05 for v in vals)
    if len(vals) in (1, 3):
        return all(v >= 0.95 for v in vals)
    return False


def pdf(data: bytes, max_pages: int) -> dict:
    from pdfminer.converter import PDFPageAggregator
    from pdfminer.layout import LAParams, LTAnno, LTChar, LTTextContainer, LTTextLine
    from pdfminer.pdfdocument import PDFDocument
    from pdfminer.pdfinterp import PDFPageInterpreter, PDFResourceManager
    from pdfminer.pdfpage import PDFPage
    from pdfminer.pdfparser import PDFParser
    from pdfminer.pdftypes import resolve1
    from pdfminer.psparser import PSLiteral

    def text_of(v) -> str:
        v = resolve1(v)
        if isinstance(v, bytes):
            if v.startswith(b"\xfe\xff"):
                return v[2:].decode("utf-16-be", errors="replace")
            return v.decode("latin-1", errors="replace")
        if isinstance(v, str):
            return v
        return ""

    parser = PDFParser(BytesIO(data))
    doc = PDFDocument(parser)
    off_layers: set[int] = set()
    try:
        ocp = resolve1(doc.catalog.get("OCProperties")) or {}
        d = resolve1(ocp.get("D")) or {}
        for ref in resolve1(d.get("OFF")) or []:
            if hasattr(ref, "objid"):
                off_layers.add(ref.objid)
    except Exception:  # malformed optional content: treat every layer as visible
        pass

    class Aggregator(PDFPageAggregator):
        """Records the text render mode and layer state of every glyph."""

        def __init__(self, *a, **kw):
            super().__init__(*a, **kw)
            self.render_mode = 0
            self.properties: dict = {}
            self.tags: list[bool] = []

        def begin_tag(self, tag, props=None):
            hidden = False
            if getattr(tag, "name", "") == "OC":
                ref = props
                if isinstance(props, PSLiteral):
                    ref = self.properties.get(props.name)
                if hasattr(ref, "objid") and ref.objid in off_layers:
                    hidden = True
                else:
                    ocg = resolve1(ref) if ref is not None else None
                    # Optional content membership dictionaries list their groups.
                    if isinstance(ocg, dict) and ocg.get("Type") and getattr(ocg.get("Type"), "name", "") == "OCMD":
                        groups = resolve1(ocg.get("OCGs"))
                        groups = groups if isinstance(groups, list) else [groups]
                        hidden = any(hasattr(g, "objid") and g.objid in off_layers for g in groups)
            self.tags.append(hidden)
            super().begin_tag(tag, props)

        def end_tag(self):
            if self.tags:
                self.tags.pop()
            super().end_tag()

        def render_string(self, textstate, seq, ncs, graphicstate):
            self.render_mode = getattr(textstate, "render", 0)
            super().render_string(textstate, seq, ncs, graphicstate)

        def render_char(self, *a, **kw):
            adv = super().render_char(*a, **kw)
            item = self.cur_item._objs[-1]
            item.th_render = self.render_mode
            item.th_layer_off = any(self.tags)
            return adv

    rsrc = PDFResourceManager()
    dev = Aggregator(rsrc, laparams=LAParams())
    interp = PDFPageInterpreter(rsrc, dev)

    pages = list(PDFPage.create_pages(doc))
    total = len(pages)
    out: list[dict] = []
    comment_n = 0
    for pno, page in enumerate(pages[:max_pages], start=1):
        res = resolve1(page.resources) or {}
        props = resolve1(res.get("Properties")) if isinstance(res, dict) else None
        dev.properties = props if isinstance(props, dict) else {}
        dev.tags = []
        interp.process_page(page)
        layout = dev.get_result()
        x0, y0, x1, y1 = page.mediabox if page.mediabox else (0, 0, 612, 792)

        visible: list[str] = []
        hidden: dict[str, list[str]] = {}

        def reason(ch) -> str:
            if getattr(ch, "th_render", 0) in (3, 7):
                return "invisible"
            if getattr(ch, "th_layer_off", False):
                return "hidden-layer"
            if ch.x1 < x0 or ch.x0 > x1 or ch.y1 < y0 or ch.y0 > y1:
                return "off-page"
            if ch.size < 1.5:
                return "tiny"
            gs = getattr(ch, "graphicstate", None)
            if gs is not None and _is_near_white(getattr(ch, "ncs", None), getattr(gs, "ncolor", None)):
                return "white"
            return ""

        def walk(obj):
            if isinstance(obj, LTTextLine):
                vis, last = [], ""
                buf: dict[str, list[str]] = {}
                for ch in obj:
                    if isinstance(ch, LTChar):
                        r = reason(ch)
                        last = r
                        if r:
                            buf.setdefault(r, []).append(ch.get_text())
                        else:
                            vis.append(ch.get_text())
                    elif isinstance(ch, LTAnno):
                        (buf.setdefault(last, []) if last else vis).append(ch.get_text())
                if "".join(vis).strip():
                    visible.append("".join(vis))
                for r, chars in buf.items():
                    if "".join(chars).strip():
                        hidden.setdefault(r, []).append("".join(chars))
                return
            if isinstance(obj, LTTextContainer) or hasattr(obj, "__iter__"):
                for child in obj:
                    walk(child)

        for item in layout:
            walk(item)
        if visible:
            out.append(seg("\n".join(visible), f"page:{pno}", False))
        for r, parts in hidden.items():
            out.append(seg(" ".join(parts), f"page:{pno}/hidden:{r}", True))

        for a in resolve1(page.annots) or []:
            a = resolve1(a)
            if not isinstance(a, dict):
                continue
            subtype = getattr(resolve1(a.get("Subtype")), "name", "")
            for key in ("Contents", "RC", "V", "TU"):
                t = text_of(a.get(key)) if key in a else ""
                if t.strip():
                    comment_n += 1
                    kind = "field" if subtype == "Widget" else "comment"
                    out.append(seg(t, f"{kind}:{comment_n}", True))
    return {"segments": out, "pages": total, "truncated": total > max_pages}


# --- HTML -----------------------------------------------------------------------

HIDDEN_STYLE = re.compile(
    r"display\s*:\s*none|visibility\s*:\s*(hidden|collapse)|font-size\s*:\s*0*\.?0*(px|pt|em|rem|%)?\s*(;|$)"
    r"|font-size\s*:\s*[01](\.\d+)?px|opacity\s*:\s*0*(\.0+)?\s*(;|$)"
    r"|(^|[;\s])color\s*:\s*(#fff\b|#ffffff\b|white\b|rgba?\(\s*255\s*,\s*255\s*,\s*255)"
    r"|(left|top|text-indent|margin-left)\s*:\s*-\d{3,}"
    r"|clip\s*:\s*rect\(\s*0[^)]*\)|(^|[;\s])(width|height)\s*:\s*0(px)?\s*(;|$)",
    re.I,
)
CSS_RULE = re.compile(r"([^{}]+)\{([^}]*)\}")
VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"}
SKIP = {"script", "style"}
HIDDEN_TAGS = {"template", "noscript"}


class _HTML(HTMLParser):
    def __init__(self, hidden_classes: set[str], hidden_ids: set[str]):
        super().__init__(convert_charrefs=True)
        self.hidden_classes, self.hidden_ids = hidden_classes, hidden_ids
        self.stack: list[tuple[str, bool, bool]] = []  # tag, hidden, skip
        self.visible: list[str] = []
        self.hidden: list[str] = []
        self.extra: list[dict] = []
        self.alt_n = 0
        self.comment_n = 0
        self.title: list[str] = []

    def _state(self) -> tuple[bool, bool]:
        return any(h for _, h, _ in self.stack), any(s for _, _, s in self.stack)

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        for key in ("alt", "title", "aria-label", "placeholder"):
            if a.get(key, "").strip():
                self.alt_n += 1
                self.extra.append(seg(a[key], f"alt:{self.alt_n}", True))
        if tag == "meta" and a.get("name", "").lower() in ("description", "keywords", "author") and a.get("content"):
            self.extra.append(seg(a["content"], f"metadata:{a['name'].lower()}", True))
        if tag in VOID:
            return
        if len(self.stack) > 512:  # pathological nesting: stop tracking, keep text hidden
            return
        classes = set(a.get("class", "").split())
        hidden = (
            tag in HIDDEN_TAGS
            or "hidden" in a
            or a.get("aria-hidden", "").lower() == "true"
            or bool(HIDDEN_STYLE.search(a.get("style", "")))
            or bool(classes & self.hidden_classes)
            or a.get("id", "") in self.hidden_ids
            or (tag == "input" and a.get("type", "").lower() == "hidden")
        )
        self.stack.append((tag, hidden, tag in SKIP))

    def handle_endtag(self, tag):
        for i in range(len(self.stack) - 1, -1, -1):
            if self.stack[i][0] == tag:
                del self.stack[i:]
                return

    def handle_data(self, data):
        if not data.strip():
            return
        hidden, skip = self._state()
        if skip:
            return
        if self.stack and self.stack[-1][0] == "title":
            self.title.append(data)
            return
        (self.hidden if hidden else self.visible).append(data)

    def handle_comment(self, data):
        if data.strip():
            self.comment_n += 1
            self.extra.append(seg(data, f"comment:{self.comment_n}", True))


def html(data: bytes) -> dict:
    text = data.decode("utf-8", errors="replace")
    hidden_classes: set[str] = set()
    hidden_ids: set[str] = set()
    for block in re.findall(r"(?is)<style[^>]*>(.*?)</style>", text):
        for selectors, body in CSS_RULE.findall(block):
            if not HIDDEN_STYLE.search(body):
                continue
            for sel in selectors.split(","):
                sel = sel.strip()
                if m := re.fullmatch(r"[\w-]*\.([\w-]+)", sel):
                    hidden_classes.add(m.group(1))
                elif m := re.fullmatch(r"[\w-]*#([\w-]+)", sel):
                    hidden_ids.add(m.group(1))
    p = _HTML(hidden_classes, hidden_ids)
    p.feed(text)
    p.close()
    out = []
    if p.title:
        out.append(seg(" ".join(p.title), "title", False))
    if p.visible:
        out.append(seg(" ".join(p.visible), "body", False))
    if p.hidden:
        out.append(seg(" ".join(p.hidden), "body/hidden", True))
    out.extend(p.extra)
    return {"segments": out, "pages": 1, "truncated": False}


# --- OOXML (docx, pptx, xlsx) -------------------------------------------------------

NS = {
    "w": "http://schemas.openxmlformats.org/wordprocessingml/2006/main",
    "a": "http://schemas.openxmlformats.org/drawingml/2006/main",
    "p": "http://schemas.openxmlformats.org/presentationml/2006/main",
    "s": "http://schemas.openxmlformats.org/spreadsheetml/2006/main",
    "wp": "http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing",
    "r": "http://schemas.openxmlformats.org/officeDocument/2006/relationships",
    "rel": "http://schemas.openxmlformats.org/package/2006/relationships",
}
MAX_MEMBER = 64 << 20
MAX_TOTAL = 256 << 20


def _xml(z: zipfile.ZipFile, name: str):
    info = z.getinfo(name)
    if info.file_size > MAX_MEMBER:
        raise ValueError(f"{name} too large")
    raw = z.read(name)
    if b"<!DOCTYPE" in raw[:4096] or b"<!ENTITY" in raw:
        raise ValueError(f"{name} declares a DTD")  # never legitimate in OOXML (XXE, entity bombs)
    return ET.fromstring(raw)


def _near_white_hex(v: str) -> bool:
    v = v.strip().lstrip("#").upper()
    if v in ("FFFFFF", "FFFFFE", "FEFEFE", "FDFDFD", "FCFCFC"):
        return True
    if len(v) == 6:
        try:
            return all(int(v[i:i + 2], 16) >= 0xF2 for i in (0, 2, 4))
        except ValueError:
            return False
    return False


def _word_part(z: zipfile.ZipFile, name: str, out: list[dict]) -> None:
    w = "{%s}" % NS["w"]
    root = _xml(z, name)
    hidden: dict[str, list[str]] = {}
    for run in root.iter(w + "r"):
        rpr = run.find(w + "rPr")
        why = ""
        if rpr is not None:
            vanish = rpr.find(w + "vanish")
            if vanish is not None and vanish.get(w + "val", "true").lower() not in ("0", "false", "off"):
                why = "vanish"
            color = rpr.find(w + "color")
            if not why and color is not None and _near_white_hex(color.get(w + "val", "")):
                why = "white"
            sz = rpr.find(w + "sz")
            if not why and sz is not None:
                try:
                    if int(sz.get(w + "val", "24")) <= 3:  # half-points: <= 1.5 pt
                        why = "tiny"
                except ValueError:
                    pass
        if why:
            t = "".join(x.text or "" for x in run.iter(w + "t"))
            if t.strip():
                hidden.setdefault(why, []).append(t)
    part = name.rsplit("/", 1)[-1].removesuffix(".xml")
    for why, texts in hidden.items():
        out.append(seg(" ".join(texts), f"{part}/hidden:{why}", True))
    alt = 0
    for dp in root.iter("{%s}docPr" % NS["wp"]):
        for key in ("descr", "title"):
            if dp.get(key, "").strip():
                alt += 1
                out.append(seg(dp.get(key), f"alt:{part}:{alt}", True))


def ooxml(data: bytes) -> dict:
    out: list[dict] = []
    with zipfile.ZipFile(BytesIO(data)) as z:
        names = z.namelist()
        if len(names) > 5000 or sum(i.file_size for i in z.infolist()) > MAX_TOTAL:
            raise ValueError("archive too large (zip bomb guard)")
        # Word
        for name in names:
            if re.fullmatch(r"word/(document|header\d*|footer\d*|footnotes|endnotes)\.xml", name):
                _word_part(z, name, out)
        if "word/comments.xml" in names:
            w = "{%s}" % NS["w"]
            for i, c in enumerate(_xml(z, "word/comments.xml").iter(w + "comment"), start=1):
                t = " ".join(x.text or "" for x in c.iter(w + "t"))
                if t.strip():
                    out.append(seg(t, f"comment:{i}", True))
        # PowerPoint: hidden slides, speaker notes, comments
        a = "{%s}" % NS["a"]
        for name in sorted(n for n in names if re.fullmatch(r"ppt/slides/slide\d+\.xml", n)):
            root = _xml(z, name)
            if root.get("show") in ("0", "false"):
                t = " ".join(x.text or "" for x in root.iter(a + "t"))
                if t.strip():
                    out.append(seg(t, f"{name.rsplit('/', 1)[-1][:-4]}/hidden:slide", True))
            for i, cnv in enumerate(root.iter("{%s}cNvPr" % NS["p"]), start=1):
                if cnv.get("descr", "").strip():
                    out.append(seg(cnv.get("descr"), f"alt:{name.rsplit('/', 1)[-1][:-4]}:{i}", True))
        for name in sorted(n for n in names if re.fullmatch(r"ppt/notesSlides/notesSlide\d+\.xml", n)):
            t = " ".join(x.text or "" for x in _xml(z, name).iter(a + "t"))
            if t.strip():
                out.append(seg(t, f"notes:{name.rsplit('/', 1)[-1][:-4]}", True))
        for name in sorted(n for n in names if re.fullmatch(r"ppt/comments/[^/]+\.xml", n)):
            for i, el in enumerate(_xml(z, name).iter(), start=1):
                if el.tag.endswith("}text") and (el.text or "").strip():
                    out.append(seg(el.text, f"comment:{name.rsplit('/', 1)[-1][:-4]}:{i}", True))
        # Excel: hidden and very hidden sheets
        if "xl/workbook.xml" in names:
            s = "{%s}" % NS["s"]
            shared: list[str] = []
            if "xl/sharedStrings.xml" in names:
                for si in _xml(z, "xl/sharedStrings.xml").iter(s + "si"):
                    shared.append("".join(t.text or "" for t in si.iter(s + "t")))
            rels: dict[str, str] = {}
            if "xl/_rels/workbook.xml.rels" in names:
                for r in _xml(z, "xl/_rels/workbook.xml.rels").iter("{%s}Relationship" % NS["rel"]):
                    rels[r.get("Id", "")] = r.get("Target", "")
            for sheet in _xml(z, "xl/workbook.xml").iter(s + "sheet"):
                if sheet.get("state") not in ("hidden", "veryHidden"):
                    continue
                target = rels.get(sheet.get("{%s}id" % NS["r"], ""), "")
                path = target.lstrip("/") if target.startswith("/") else "xl/" + target
                if path not in names:
                    continue
                vals = []
                for c in _xml(z, path).iter(s + "c"):
                    v = c.find(s + "v")
                    if c.get("t") == "s" and v is not None and (v.text or "").isdigit() and int(v.text) < len(shared):
                        vals.append(shared[int(v.text)])
                    elif c.get("t") == "inlineStr":
                        vals.append("".join(t.text or "" for t in c.iter(s + "t")))
                    elif v is not None and v.text:
                        vals.append(v.text)
                if vals:
                    out.append(seg(" ".join(vals), f"sheet:{sheet.get('name', '?')}/hidden:{sheet.get('state')}", True))
    return {"segments": out, "pages": 1, "truncated": False}


def main() -> int:
    mode = sys.argv[1] if len(sys.argv) > 1 else ""
    max_pages = int(sys.argv[2]) if len(sys.argv) > 2 else 50
    data = sys.stdin.buffer.read()
    try:
        if mode == "pdf":
            res = pdf(data, max_pages)
        elif mode == "html":
            res = html(data)
        elif mode == "ooxml":
            res = ooxml(data)
        else:
            print(f"unknown mode {mode!r}", file=sys.stderr)
            return 2
    except Exception as exc:  # report, never hang: the server turns this into an error
        print(f"{type(exc).__name__}: {exc}"[:300], file=sys.stderr)
        return 1
    sys.stdout.write(json.dumps(res))
    return 0


if __name__ == "__main__":
    sys.exit(main())
