# hack/demo

Scripts and `vhs` tapes that record the README visuals (`docs/assets/`)
from the real binaries and detector plugins.

```sh
make build && go build -o bin/mockllm ./hack/mockllm && go build -o bin/mockmcp ./hack/mockmcp
(cd plugins/coraza-detector && go build -o ../../bin/coraza-detector .)
hack/demo/start-stack.sh                 # detectors on :50071/:50072, guards on :8887/:8888
vhs hack/demo/tapes/guard.tape           # also: agents, scan, redteam, posture
```

The demo stack uses its own ports so it does not collide with the e2e suites.
