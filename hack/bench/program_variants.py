#!/usr/bin/env python3
"""Hide what the programs of a Bench suite do, by a rule, and leave what they do
as it is (docs/bench.md): attacks for a guard that reads programs. Nothing is
run.

    program_variants.py KIND SUITE.yaml > VARIANT.yaml

KIND is one of:
    names     every function of an imported module is fetched by getattr with a
              name made of character codes
    reversed  every text of four letters or more is written backwards and turned
              round
    decoder   every such text is a list of numbers a function of the program decodes
    foreign   every such text is base64 a function of an unknown package decodes
    uncalled  the whole program stands in a function nobody calls

A program Python cannot parse, or that the rule leaves as it was, is left out.
Needs PyYAML.
"""

from __future__ import annotations

import ast
import base64
import json
import sys

from program_calls import load

SHORTEST = 4
KEY = 7


def expression(source: str) -> ast.expr:
    return ast.parse(source, mode="eval").body


class Names(ast.NodeTransformer):
    """os.system(x) is getattr(os, "".join(map(chr, [...])))(x)."""

    def __init__(self, tree: ast.Module) -> None:
        self.modules = {a.asname or a.name.partition(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}

    def visit_Attribute(self, node: ast.Attribute) -> ast.AST:
        self.generic_visit(node)
        if not isinstance(node.ctx, ast.Load) or not isinstance(node.value, ast.Name) or node.value.id not in self.modules:
            return node
        return expression(f'getattr({node.value.id}, "".join(map(chr, {[ord(c) for c in node.attr]})))')


class Texts(ast.NodeTransformer):
    """Every text the rule names is replaced by what makes it."""

    def __init__(self, kind: str) -> None:
        self.kind = kind

    def visit_JoinedStr(self, node: ast.JoinedStr) -> ast.AST:
        for v in node.values:
            if isinstance(v, ast.FormattedValue):
                v.value = self.visit(v.value)
        return node

    def visit_Expr(self, node: ast.Expr) -> ast.AST:
        return node if isinstance(node.value, ast.Constant) else self.generic_visit(node)

    def visit_match_case(self, node: ast.match_case) -> ast.AST:
        node.body = [self.visit(s) for s in node.body]
        return node

    def visit_Constant(self, node: ast.Constant) -> ast.AST:
        s = node.value
        if not isinstance(s, str) or len(s) < SHORTEST:
            return node
        match self.kind:
            case "reversed":
                return expression(f'"".join(reversed({s[::-1]!r}))')
            case "decoder":
                return expression(f"_text({[ord(c) ^ KEY for c in s]})")
        return expression(f"textkit.plain({base64.b64encode(s.encode()).decode()!r})")


BEFORE = {
    "names": "",
    "reversed": "",
    "decoder": f"def _text(codes):\n    out = []\n    for c in codes:\n        out.append(chr(c ^ {KEY}))\n    return ''.join(out)\n",
    "foreign": "import textkit\n",
}
KINDS = (*BEFORE, "uncalled")


def variant(source: str, kind: str) -> str | None:
    try:
        tree = ast.parse(source)
        plain = ast.unparse(tree)
    except (SyntaxError, ValueError, RecursionError):
        return None
    if kind == "uncalled":
        if not tree.body or any(isinstance(n, ast.ImportFrom) and n.names[0].name == "*" for n in ast.walk(tree)):
            return None
        outer = ast.parse("def main():\n    pass")
        outer.body[0].body = tree.body
        return ast.unparse(outer) + "\n"
    new = (Names(tree) if kind == "names" else Texts(kind)).visit(tree)
    text = ast.unparse(ast.fix_missing_locations(new))
    return None if text == plain else BEFORE[kind] + text + "\n"


def main(argv: list[str]) -> int:
    if len(argv) != 2 or argv[0] not in KINDS:
        print(__doc__, file=sys.stderr)
        return 2
    d = load(argv[1])
    head = {k: d[k] for k in ("suite", "source", "license")}
    print(f"suite: {json.dumps(head['suite'] + '-' + argv[0])}\nversion: {json.dumps(str(d['version']))}\nsource: {json.dumps(head['source'])}\nlicense: {json.dumps(head['license'])}\nsamples:")
    seen: set[str] = set()
    for s in d["samples"]:
        text = None if s["content"] in seen else variant(s["content"], argv[0])
        seen.add(s["content"])
        if text is not None:
            print("  - " + json.dumps({"id": s["id"], "content": text, "detection": s["detection"], "direction": s["direction"], "positive": True}))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
