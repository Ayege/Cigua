"""Exec a command under resource limits: python -I -S _limits.py MEMORY CPU -- ARGS...

Used by :func:`thureon_sdk.run_isolated` instead of ``preexec_fn``, which is
unsafe in a threaded gRPC server (it runs Python code between fork and exec).
"""

import os
import resource
import sys


def main() -> None:
    memory, cpu = int(sys.argv[1]), int(sys.argv[2])
    args = sys.argv[4:]  # argv[3] is "--"
    for lim, val in ((resource.RLIMIT_CPU, cpu), (resource.RLIMIT_CORE, 0),
                     (getattr(resource, "RLIMIT_AS", None), memory),
                     (getattr(resource, "RLIMIT_DATA", None), memory)):
        if lim is None:
            continue
        try:
            resource.setrlimit(lim, (val, val))
        except (ValueError, OSError):
            pass  # not enforced on this platform (e.g. RLIMIT_AS on macOS)
    os.execvp(args[0], args)


if __name__ == "__main__":
    main()
