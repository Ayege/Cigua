#!/usr/bin/env python3
"""Checks what securitylake-firehose.yaml hands to CloudWatch Logs.

usage: check_securitylake.py SCHEMA TEMPLATE SENT RECORDS

SCHEMA is ocsf-1.3-detection-finding.json, TEMPLATE the CloudFormation
template with the Glue table, SENT the CloudEvents posted to the collector
(one per line) and RECORDS the messages the collector wrote (one per line).
Prints nothing and exits 0 when every Detection Finding sent arrived once as
an OCSF 1.3 Detection Finding that fits the Glue table and nothing else
arrived.
"""
import json
import re
import sys

# The enum attributes that have a string sibling holding the caption.
SIBLINGS = {"action_id": "action", "activity_id": "activity_name", "category_uid": "category_name",
            "class_uid": "class_name", "disposition_id": "disposition", "severity_id": "severity",
            "status_id": "status", "type_id": "type"}
INTEGERS = {"integer_t", "long_t", "timestamp_t"}


def check_ocsf(value, node, objects, path, profiles, errs):
    attrs = node["attributes"]
    for name, v in value.items():
        at = path + name
        a = attrs.get(name)
        if a is None:
            errs.append("%s is not in OCSF 1.3" % at)
            continue
        if a.get("profile") and a["profile"] not in profiles:
            errs.append("%s needs the %s profile in metadata.profiles" % (at, a["profile"]))
        if bool(a.get("array")) != isinstance(v, list) and a["type"] != "json_t":
            errs.append("%s: array expected: %s" % (at, bool(a.get("array"))))
            continue
        for item in v if a.get("array") else [v]:
            check_item(item, a, objects, at, profiles, errs)
        if "enum" in a and a["type"] in INTEGERS:
            caption = a["enum"].get(str(v))
            if caption is None:
                errs.append("%s: %r is not in the enum" % (at, v))
            sibling = value.get(SIBLINGS.get(name))
            if caption is not None and v != 99 and sibling is not None and sibling != caption:
                errs.append("%s: %r is %r, the event says %r" % (at, v, caption, sibling))
    for name, a in attrs.items():
        if a["requirement"] == "required" and name not in value and (not a.get("profile") or a["profile"] in profiles):
            errs.append("%s%s is required" % (path, name))
    if node.get("at_least_one") and not any(k in value for k in node["at_least_one"]):
        errs.append("%s needs one of %s" % (path, node["at_least_one"]))


def check_item(v, a, objects, at, profiles, errs):
    t = a["type"]
    if t == "json_t":
        return
    if t == "object_t":
        if not isinstance(v, dict):
            errs.append("%s: object expected" % at)
        elif a["object"] == "object":  # free-form (unmapped)
            return
        elif a["object"] not in objects:
            errs.append("%s: add the object %s to the schema file" % (at, a["object"]))
        else:
            check_ocsf(v, objects[a["object"]], objects, at + ".", profiles, errs)
    elif t in INTEGERS:
        if type(v) is not int:
            errs.append("%s: integer expected, got %r" % (at, v))
    elif not isinstance(v, str):
        errs.append("%s: string expected, got %r" % (at, v))


def hive_type(s):
    """Parses a Hive type: "int", ["array", t] or {field: t} for a struct."""
    tokens = re.findall(r"[a-z_]+|[<>:,]", s)

    def parse():
        word = tokens.pop(0)
        if word == "array":
            tokens.pop(0)
            item = parse()
            tokens.pop(0)
            return ["array", item]
        if word != "struct":
            return word
        tokens.pop(0)
        fields = {}
        while True:
            name = tokens.pop(0)
            tokens.pop(0)
            fields[name] = parse()
            if tokens.pop(0) == ">":
                return fields

    return parse()


def glue_columns(template):
    text = open(template).read()
    cols = re.findall(r"^\s+- \{Name: (\w+), Type: (\w+)", text, re.M)
    cols += re.findall(r'^\s+- Name: (\w+)\n\s+Type: "([^"]+)"', text, re.M)
    return {name: hive_type(t) for name, t in cols}


def check_glue(v, t, at, errs):
    """A field without a column is dropped from the Parquet object."""
    if isinstance(t, dict) and isinstance(v, dict):
        for name, item in v.items():
            if name not in t:
                errs.append("%s.%s has no Glue column" % (at, name))
            else:
                check_glue(item, t[name], "%s.%s" % (at, name), errs)
    elif isinstance(t, list) and isinstance(v, list):
        for item in v:
            check_glue(item, t[1], at, errs)
    elif t in ("int", "bigint"):
        if type(v) is not int:
            errs.append("%s: Glue column is %s, got %r" % (at, t, v))
    # unmapped is free-form, so its column holds the object's JSON text.
    elif not (t == "string" and (isinstance(v, str) or at == "unmapped")):
        errs.append("%s: does not fit the Glue column %r" % (at, t))


def main(schema_file, template, sent_file, records_file):
    schema = json.load(open(schema_file))
    columns = glue_columns(template)
    sent = [json.loads(line) for line in open(sent_file)]
    want = sorted(e["data"]["finding_info"]["uid"] for e in sent
                  if e["type"] == "dev.cigua.finding.v1" and e["data"]["class_uid"] == 2004)
    errs, got = [], []
    for n, line in enumerate(open(records_file), 1):
        r = json.loads(line)
        found = []
        metadata = r.get("metadata") or {}
        check_ocsf(r, schema["class"], schema["objects"], "", metadata.get("profiles") or [], found)
        if metadata.get("version") != schema["version"]:
            found.append("metadata.version is %r" % metadata.get("version"))
        if r.get("class_uid") != 2004:
            found.append("class_uid is %r" % r.get("class_uid"))
        for name, v in r.items():
            if name not in columns:
                found.append("%s has no Glue column" % name)
            else:
                check_glue(v, columns[name], name, found)
        got.append((r.get("finding_info") or {}).get("uid"))
        errs += ["record %d (%s): %s" % (n, got[-1], e) for e in found]
    if not want or sorted(map(str, got)) != want:
        errs.append("Detection Findings sent: %s, records written: %s" % (want, sorted(map(str, got))))
    print("\n".join(errs), end="\n" if errs else "")
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
