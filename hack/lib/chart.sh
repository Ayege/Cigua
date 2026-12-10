# Shared helpers for the hack/chart-*-test.sh scripts, which render the chart
# with helm template and match the output. Source it from the repository root;
# it sets C (the chart) and fail, and defines functions only. doc needs
# python3.
C=deploy/helm/cigua
fail=0

# check NAME EXPR: evaluates EXPR and prints PASS or FAIL; a FAIL sets fail=1.
check() { if eval "$2"; then echo "  PASS $1"; else echo "  FAIL $1"; fail=1; fi; }

# doc KIND NAME [helm args]: the first rendered object of KIND named NAME, or
# nothing. It renders in the namespace NS (default: default).
doc() {
  local kind=$1 name=$2
  shift 2
  helm template t "$C" -n "${NS:-default}" "$@" | python3 -I -c '
import sys
kind, name = sys.argv[1], sys.argv[2]
for d in sys.stdin.read().split("\n---\n"):
    if ("\nkind: %s\n" % kind) in ("\n" + d) and ("\n  name: %s\n" % name) in d:
        print(d)
        break' "$kind" "$name"
}

# refused WANT [helm args]: the render fails with WANT in the error.
refused() {
  local want=$1 out
  shift
  ! out=$(helm template t "$C" "$@" 2>&1) && [[ $out == *"$want"* ]]
}
