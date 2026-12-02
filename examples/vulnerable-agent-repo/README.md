# Deliberately vulnerable agent repository

Test fixture for Cigua's shift-left scanners (Phase 2 exit criterion).
**Every file here is intentionally insecure. Never use it.** The secrets are
fake, and the pickle only runs `echo` (it is scanned, never loaded).

Expected: `cigua ci examples/vulnerable-agent-repo` exits 1.
