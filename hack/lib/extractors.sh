# Shared helpers for scripts that run the extractor plugins locally
# (hack/e2e/phase15-multimodal.sh, hack/bench/ci-gate.sh). Source it; it
# defines functions only.

# extractor_cache PATH prints the first existing cache location for PATH.
# Caches made before the rename to Cigua live under ~/.cache/thureon.
extractor_cache() {
  for d in "$HOME/.cache/cigua" "$HOME/.cache/thureon"; do
    [ -e "$d/$1" ] && { echo "$d/$1"; return; }
  done
  echo "$HOME/.cache/cigua/$1"
}

# tika_stop PORT stops a Tika server on PORT. The doc extractor runs Tika as a
# child JVM with a watchdog that restarts its forked server; stopping `uv run`
# does not stop either, and a leftover JVM blocks the next run's port.
tika_stop() {
  pkill -f "tika-server-standard.*--port $1" 2>/dev/null || true
  lsof -t -nP -iTCP:"$1" -sTCP:LISTEN 2>/dev/null | xargs kill 2>/dev/null || true
}
