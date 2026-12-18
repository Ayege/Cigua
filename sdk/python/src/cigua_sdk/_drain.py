"""Stop a plugin server without turning calls into errors (B555).

A Python process that gets SIGTERM ends at once, so a plugin rollout cut
every call in flight and refused the ones the guard still routed to the pod
while its endpoint was being removed; the route's failure mode then decided
(open for chat). :func:`run` keeps answering for ``delay`` seconds after the
signal, then refuses new calls and lets the calls in flight finish for up to
``grace`` seconds before it cuts them. The Go plugins do the same
(``sdk/go/pluginserve``: ``-drain-delay`` and ``-grace``; defaults 5 s and
10 s). Unlike them, a Python plugin reports no gRPC health status, so
nothing reads NOT_SERVING during the delay.
"""

from __future__ import annotations

import logging
import signal
import threading
import time

import grpc

log = logging.getLogger("cigua_sdk")

DRAIN_DELAY = 5.0
GRACE = 10.0
_SIGNALS = (signal.SIGTERM, signal.SIGINT)


def run(server: grpc.Server, name: str, delay: float = DRAIN_DELAY, grace: float = GRACE) -> None:
    """Block until SIGTERM or SIGINT, then drain ``server`` (already started).

    A second signal during the drain ends the process at once. Outside the
    main thread, where signal handlers cannot be installed, it waits for the
    server to end on its own.
    """
    if threading.current_thread() is not threading.main_thread():
        server.wait_for_termination()
        return
    stop = threading.Event()
    previous = {sig: signal.signal(sig, lambda *_: stop.set()) for sig in _SIGNALS}
    try:
        stop.wait()
        for sig in _SIGNALS:
            signal.signal(sig, signal.SIG_DFL)  # a second signal ends the process at once
        log.info("%s shutting down: answering calls for %gs, then draining for up to %gs", name, delay, grace)
        time.sleep(max(delay, 0))
        server.stop(max(grace, 0)).wait()
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)
