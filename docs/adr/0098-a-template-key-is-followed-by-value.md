# ADR-0098: a key of a chat template is followed by its value, whatever table it is looked up in

- Status: Accepted (built 2026-12-30)
- Date: 2026-12-30
- Related: ADR-0050 (the pickle scanner), threat T133,
  [the rules of round 9](../../hack/eval/model-files/ROUND-9.md)

## Context

A chat template is a Jinja program that comes with a model. A program that renders it
outside Jinja's sandbox gives it code execution: llama-cpp-python
([CVE-2024-34359](https://nvd.nist.gov/vuln/detail/CVE-2024-34359)) and SGLang
([CVE-2026-5760](https://kb.cert.org/vuls/id/915947)) both did. The sandbox itself has
been left through names it did not see, `str.format` kept under another name
([CVE-2024-56326](https://nvd.nist.gov/vuln/detail/CVE-2024-56326)) and `|attr`
([CVE-2025-27516](https://github.com/pallets/jinja/security/advisories/GHSA-cpwx-vrp4-4pq7)).
An attack needs an attribute such as `__class__`. It writes the name out, or builds it
from pieces so that a search for the name finds nothing.

`x[key]` is where the two meet. [Jinja](https://jinja.palletsprojects.com/en/stable/templates/#variables)
looks for an item `key` of `x` first, and when there is none and `key` is a string, it
reads the attribute of that name. So the scanner reads the template as Jinja parses it,
works out which text of the template can arrive in a computed key, and reports high when
such text arrives in a way it does not compute.

Four safe templates of the eighth round, and earlier ones, were reported for this. They
follow a `$ref` through a tool's own JSON schema (`ns.node[seg]`), put a call's arguments in
the order of the schema (`props[key]`), or look up a table by the role of the message
before. The question was whether a lookup in a table that belongs to the conversation may
be passed for that reason alone.

## Decision

**No table is trusted. The key decides.** That the table is the tool's schema proves
nothing about safety: `schema[key]` with `key` = `__class__` is the escape, and a schema
that lacks the key is what makes Jinja read the attribute. A lookup passes only when the
reader shows that every string of the template that can be the key is one it knows, and none
is a name on its list. This is the rule from before, unchanged.

The four templates do pass it. The reader could not show it, because it mixed values that
Jinja keeps apart. It now keeps these apart, each time still as a superset of what Jinja
can do:

| Reading | Why it loses nothing |
|---|---|
| The variable of a `{% for %}` is another name than the same one outside the loop | Jinja's own scope. Where the tags are not all known and nested, or a `{% block %}` stands in a loop, all names are read as one, as before. A macro made in the loop sees both, as releases of Jinja differ |
| `x \| replace(y, '/')`, with a mark that no name holds | Where it changes `x`, the mark is in the result, which is then no name; elsewhere the text is what it was. A later `replace` that takes the mark out again is computed on what is known, or fails closed |
| A key of a dict and an attribute of a namespace are kept under two names | They are two stores in Jinja. A value that may be either has both |
| `dict(pairs)` and `dict.fromkeys(keys)` | Every string in the pairs may be a key, and every one a value |
| `schema.items`, `.get` or `.values` kept without a call | The field of the schema, what the dict holds under that name, and the dict itself |
| `.format` on a list or a dict | Only a string has the method that reads attributes; the string part of the value is still checked |
| Lists and dicts past six levels are one value that is each of its own items | It holds every string and key of all levels. Text that is not computed anywhere in it makes the whole unknown |
| 256 strings for each value, 32 before | The work is counted in the same budget, past which the file is high |
| A key such as `'__sentinel__'` | No type of Python or Jinja has an attribute of that name |

Anything else still fails closed.

## What shows it

- 60 abuse templates (`ComputedNameAbuseTest`), 45 of them written and committed before the
  change. Each has the shape of a walk through a schema and really reads `__class__` in Jinja.
  All stay high or critical.
- A random test (`RandomNameAbuseTest`) puts together ways to build a name, to pass it on and to
  read by it, renders each template with the real Jinja, and asks that every one that reads the
  attribute is reported. A longer run of the same kind on the frozen scanner, 645,318
  templates that reached the attribute, found none that passed. An earlier one found a fault in
  the first version of this change (`namespace({...}, x=E).x`), which is now in both tests.
- On the 2,228 templates of rounds 1 to 8 that could be fetched again, none is newly reported and 5
  no longer are, each read by hand.

## Not decided otherwise

- **Rendering the template in Jinja's sandbox** to see what it does, as one
  [advisory](https://insights-db.paloaltonetworks.com/knowledge-base/deserialization-threats/PAIT-GGUF-101)
  suggests, runs the untrusted code that the scanner exists not to run, and shows one path
  through it: an attack can wait for a word in the conversation.
- **A search for names** (`__class__`, `__globals__`), as
  [other scanners do](https://research.jfrog.com/model-threats/gguf-ssti/), misses a name built from
  pieces. Cigua keeps that search and adds the reader.
- **Trust in a test before the lookup** (`if key in schema`) stays limited to a dict literal
  set once at the top level.

## Consequences

- Three published templates of the earlier rounds stay high, as a
  [documented limit](../known-gaps.md#the-chat-template-scan-accepts-a-conversation-value-as-a-whole-subscript):
  one looks up an id it wrote itself (`'call_' ~ n`), one a table of word weights by the user's text
  with letters taken out, one walks a schema through a value that also holds its own system text.
  In each the key does hold text of the template that is not computed.
- A key that is a whole value of the conversation passes, as before: that name is the user's, not the
  template's.
- A template that makes the model misbehave with plain text
  ([arXiv 2602.04653](https://arxiv.org/abs/2602.04653)) reads no attribute and is not what this
  check finds.
