# Source records of the skill indicator feed

One JSON file for each campaign and source. `go run ./hack/skill-feed build`
joins them into a feed (ADR-0086). **There are none yet, on purpose**: the first
ones wait until the wild-skill test is scored with rules only
([protocol](../../eval/wildskills/PROTOCOL.md)), and an empty folder makes the
build refuse.

```json
{
  "campaign": "example-campaign",
  "date": "2027-01-31",
  "source": {
    "name": "example/skills at 0123abc",
    "url": "https://github.com/example/skills",
    "licence": "computed-by-cigua"
  },
  "indicators": [
    { "kind": "skill-digest", "value": "sha256:..." },
    { "kind": "file-digest", "value": "sha256:..." },
    { "kind": "near-copy", "value": "256 hex digits" }
  ]
}
```

`skill-feed record` writes such a file from skill folders. A record holds no text
of a skill.

The maintainer reviews every record and approves every feed that is signed
([steps](../../../docs/threat-intel.md#publishing-the-projects-feed)).

What a reviewer checks before a record is merged:

- **The licence is of the data, not of the page about it.** `Apache-2.0`, `MIT` and
  `CC0-1.0` are taken, and `computed-by-cigua` for digests that this tool computed
  from a public repository. Nothing from vendor write-ups, MalSkillBench or
  abuse.ch.
- **Someone other than the author of the record can reproduce it** from the source
  and the commit that it names.
- **No genuine file is in it.** A campaign often copies a real skill and adds a few
  lines. `-own` is for text that the campaign wrote itself; build with `-benign`
  over a set of harmless skills, which leaves out and names what matches one.
- **An address belongs to the campaign**, not to a service that others use too.
- **The date is the day the source reported it**, since `build -before` cuts by it.

A record that is wrong is corrected or removed here, and the feed issued again
with a higher version: the next `cigua intel sync --indicators` takes it away.
