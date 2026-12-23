# ADR-0078: A `go install`ed cigua runs the reference scanners itself

- Status: Accepted
- Date: 2026-12-22

## Context

The reference scanners are two programs the CLI starts as plugins
(`adapters/outbound/pluginrt`, `defaults.go`): `cigua-agent-config-scanner`, a
Go binary built from `plugins/agent-config-scanner`, and `cigua-pickle-scanner`,
a Python script (`plugins/pickle-scanner/scanner.py`). The release archive and
the container images put them beside `cigua`. `go install
github.com/ayege/cigua/cmd/cigua@v0.1.0` installs one binary, so every scan
failed with "scanner failed" for a missing executable.

Two ways to fix it were weighed:

- `go install github.com/ayege/cigua/cmd/...` plus the scanner package. It
  needs a second package path, installs the guard, operator and broker too,
  and cannot install the Python script at all.
- Carry the scanners in the `cigua` binary. One command works, the scan
  contract does not change, and the same binary also serves Homebrew and any
  other single-binary install.

## Decision

1. **The agent-config scanner is the `cigua` binary started as its own
   process**: `cigua internal agent-config-scanner`, a hidden command that reads
   `CIGUA_TARGET` and writes JSON lines, as the plugin does
   (`rules.Run` is the one implementation; the plugin's `main` calls it too).
   It is still out of process, bounded by the same timeout, and its output is
   still untrusted (ADR-0046). It is used only when no
   `cigua-agent-config-scanner` is beside the binary or on PATH.
2. **The pickle scanner is embedded** (`plugins/pickle-scanner/embed.go`,
   `go:embed scanner.py`) and written to a cache directory
   (`os.UserCacheDir()/cigua`, or `CIGUA_CACHE_DIR`) under
   `pickle-scanner/<sha256>/cigua-pickle-scanner`, mode 0500. Before each run
   of `cigua`, an existing file is used only when it is a regular file, not a
   link, not writable by others, and its bytes hash to the embedded SHA-256;
   any other is replaced through a temporary file and a rename. The cache
   directories must be the user's own and closed to others, or the scan fails
   closed and says why. A pickle scanner beside the binary or on PATH wins, so
   the release archive, the images and a pinned plugin are unchanged.
3. **Both are wired in `main`, not in `init`**, so that a test binary never
   starts itself as a scanner. The `cigua-worker` and the guard keep the
   lookup of before: they find the scanners beside them or fail closed.
4. **Python stays an outside requirement.** The script is the standard library
   only, but it needs `python3`, 3.10 or later. A scan on a machine without it,
   or with an older one, fails closed
   (the scanner is part of the gate), names the interpreter and how to install
   it, and lists the model files it could not check as CG-SC-011 findings.
   `cigua doctor` checks it before a scan does.
5. **Homebrew is a formula**, not a cask, until the binaries are notarized: a
   cask arrives with the macOS quarantine flag, a formula does not. The
   GoReleaser block has `skip_upload: true` until the maintainer creates the
   tap (`docs/guides/18-cut-a-release.md`).
6. **A container image for scanning a mounted folder** is the `cli` target of
   the root `Dockerfile` (`ghcr.io/ayege/cigua-cli`): Python base, both
   scanners beside `cigua`, non-root, working directory `/work`. The
   distroless `cigua` image has no Python and keeps its role (guard,
   operator, broker).

## Consequences

- `go install .../cmd/cigua@v` gives a scanner that runs. The binary is about
  half a megabyte larger, and a cache file of about 200 KB appears on first use.
- A cache directory shared between users is refused, not trusted.
- The embedded script always matches the binary; a stale cache entry cannot be
  used, because the hash is in its path and is checked.
- `go install` still needs `python3` (3.10 or later) for model files; the install guides say so.
