# hack/demo

`flow-control/demo.py` runs an agent, a scripted model and two tools with the local
guard between them: a clean call passes, a call that a page chose is held with its
reason, and an approval releases one call once. It needs `bin/cigua` and `python3`
and no network; `make docs-test` runs it
([guide 21](../../docs/guides/21-try-flow-control.md)). The rest of this folder
records pictures.

Scripts and `vhs` tapes that record the README visuals (`docs/assets/`)
from the real binaries and detector plugins.

```sh
make build && go build -o bin/mockllm ./hack/mockllm && go build -o bin/mockmcp ./hack/mockmcp
(cd plugins/coraza-detector && go build -o ../../bin/coraza-detector .)
hack/demo/start-stack.sh                 # detectors on :50071/:50072, guards on :8887/:8888
vhs hack/demo/tapes/guard.tape           # also: agents, scan, redteam, posture
```

The demo stack uses its own ports so it does not collide with the e2e suites.

How the tapes record:
- Every tape loads [`theme.tape`](theme.tape) with `Source`: the font, the
  shell and the colours, from the Palm canopy palette of
  [docs/brand.md](../../docs/brand.md#recordings-and-charts) (night green
  background, cream text, the prompt in Caribe). Change the look there, not
  in a tape; `demo-env.sh` sets the prompt.
- Each tape waits for the output it shows (`Wait+Screen`) before its
  screenshot, so a slow machine records late, never early. A `Screenshot`
  must not be a tape's last command (vhs drops it), so each ends with a
  `Sleep`.
- `scan.tape` copies `examples/vulnerable-agent-repo` to a temporary
  folder outside this repository and scans the copy: a scan that starts in
  a folder of a git repository adds ` [path …]` to each finding.
- `redteam.tape` runs one probe at a time (`--concurrency 1`). The ML
  detector runs on the CPU and the demo profile lets a prompt through when a
  detector takes longer than 3 seconds, so parallel probes on a busy laptop
  show breaches that are only timeouts.
- `scan.tape` and `redteam.tape` clean up after their screenshot, hidden, and
  end with a `Sleep` like the others.
- The pictures are the same bytes when the output is the same, so a tape
  whose picture git shows as unchanged was recorded again with no change.
- vhs also writes a GIF for each tape; the README and the docs home page use
  `guard.gif` and `scan.png`. Delete the other GIFs (`agents.gif`,
  `scan.gif`, `redteam.gif`, `posture.gif`) before you commit. `guard.png`,
  `agents.png`, `redteam.png` and `posture.png` are kept as each tape's
  still picture; no page shows them today.
- Stop the stack with
  `pkill -f 'detector.py 127.0.0.1:50072|coraza-detector|mockllm|mockmcp|cigua guard --local'`.

The console images (`docs/assets/console-*.png`, among them the Overview at
the top of the README, and `docs/assets/guides/07-*.png`) come from the
console guide instead: `hack/console-shots.sh` (see
[docs/console.md](../../docs/console.md)).
