"""B555: a plugin that gets SIGTERM keeps answering for the drain delay and
lets the calls in flight finish, instead of ending at once."""

import os
import signal
import threading
import time

import grpc

from cigua.plugin.v1 import plugin_pb2 as pb
from cigua.plugin.v1 import plugin_pb2_grpc as pbg
from cigua_sdk import Detector, Result, _drain
from cigua_sdk.detector import build_server


def sigterm_when_handled(default) -> None:
    """Send SIGTERM once run has installed its handler: before it the default
    action would end the test process."""
    while signal.getsignal(signal.SIGTERM) == default:
        time.sleep(0.01)
    os.kill(os.getpid(), signal.SIGTERM)


class Slow(Detector):
    name = "slow"
    detection_ids = ["CG-PI-001"]

    def __init__(self):
        self.entered = threading.Event()
        self.release = threading.Event()

    def detect(self, request):
        if request.text == "hold":
            self.entered.set()
            self.release.wait(10)
        return Result()


def test_sigterm_drains_calls_in_flight_and_answers_during_the_delay():
    det = Slow()
    server, port = build_server(det, "127.0.0.1:0")
    server.start()
    before = {sig: signal.getsignal(sig) for sig in (signal.SIGTERM, signal.SIGINT)}
    results: dict[str, object] = {}

    def call(key: str, text: str, channel: grpc.Channel) -> None:
        try:
            results[key] = pbg.DetectorStub(channel).Detect(pb.DetectRequest(content=text.encode()), timeout=10)
        except grpc.RpcError as exc:
            results[key] = exc

    with grpc.insecure_channel(f"127.0.0.1:{port}") as ch, grpc.insecure_channel(f"127.0.0.1:{port}") as late:
        late_conn = pbg.DetectorStub(late)
        late_conn.Detect(pb.DetectRequest(content=b"warm"), timeout=5)  # connected before the signal
        held = threading.Thread(target=call, args=("held", "hold", ch))
        held.start()
        assert det.entered.wait(5)

        def term() -> None:
            sigterm_when_handled(before[signal.SIGTERM])
            time.sleep(0.2)  # inside the drain delay
            call("late", "fresh", late)
            det.release.set()

        threading.Thread(target=term).start()
        started = time.monotonic()
        _drain.run(server, det.name, delay=0.6, grace=10)
        held.join(5)
        assert time.monotonic() - started >= 0.6, "the server must keep serving for the drain delay"
    assert isinstance(results["held"], pb.DetectResponse), f"the call in flight must finish: {results['held']}"
    assert isinstance(results["late"], pb.DetectResponse), f"a call during the delay must be answered: {results['late']}"
    assert {sig: signal.getsignal(sig) for sig in before} == before, "the handlers are put back"


def test_a_call_that_outlives_the_grace_is_cut():
    det = Slow()
    server, port = build_server(det, "127.0.0.1:0")
    server.start()
    errs: list[grpc.RpcError] = []

    def call() -> None:
        with grpc.insecure_channel(f"127.0.0.1:{port}") as ch:
            try:
                pbg.DetectorStub(ch).Detect(pb.DetectRequest(content=b"hold"), timeout=10)
            except grpc.RpcError as exc:
                errs.append(exc)

    t = threading.Thread(target=call)
    t.start()
    assert det.entered.wait(5)
    threading.Thread(target=sigterm_when_handled, args=(signal.getsignal(signal.SIGTERM),)).start()
    started = time.monotonic()
    _drain.run(server, det.name, delay=0, grace=0.2)
    t.join(5)
    det.release.set()
    assert time.monotonic() - started < 5, "a call must not hold the shutdown past the grace"
    assert errs, "the call that outlived the grace cannot have succeeded"


# A plugin process whose call never ends: serve with the delay and grace in argv, the client in a thread, and
# SIGTERM to itself as many times as argv says, the first once the call is in flight.
_NEVER = r"""
import os, signal, sys, threading, time
import grpc
from cigua.plugin.v1 import plugin_pb2 as pb
from cigua.plugin.v1 import plugin_pb2_grpc as pbg
import cigua_sdk.detector as d

class Never(d.Detector):
    name = "never"
    detection_ids = ["CG-PI-001"]
    def detect(self, request):
        entered.set()
        threading.Event().wait()

entered, port = threading.Event(), []
build = d.build_server
def built(*a, **k):
    server, p = build(*a, **k)
    port.append(p)
    return server, p
d.build_server = built

def client():
    while not port:
        time.sleep(0.01)
    with grpc.insecure_channel(f"127.0.0.1:{port[0]}") as ch:
        try:
            pbg.DetectorStub(ch).Detect(pb.DetectRequest(content=b"x"), timeout=60)
        except grpc.RpcError:
            pass

def term(times):
    entered.wait()
    while signal.getsignal(signal.SIGTERM) is signal.SIG_DFL:  # run has not put its handler in yet
        time.sleep(0.01)
    os.kill(os.getpid(), signal.SIGTERM)
    if times > 1:
        while signal.getsignal(signal.SIGTERM) is not signal.SIG_DFL:  # the drain has not begun: a signal now adds nothing
            time.sleep(0.01)
        os.kill(os.getpid(), signal.SIGTERM)

threading.Thread(target=client, daemon=True).start()
threading.Thread(target=term, args=(int(sys.argv[3]),), daemon=True).start()
d.serve(Never(), "127.0.0.1:0", drain_delay=float(sys.argv[1]), grace=float(sys.argv[2]))
print("serve returned")
"""


def _never(tmp_path, delay: str, grace: str, signals: str):
    import subprocess
    import sys

    script = tmp_path / "never.py"
    script.write_text(_NEVER)
    started = time.monotonic()
    done = subprocess.run([sys.executable, str(script), delay, grace, signals], capture_output=True, text=True,
                          timeout=30, cwd=tmp_path)
    return done, time.monotonic() - started


def test_a_call_that_never_ends_does_not_hold_the_process_past_the_grace(tmp_path):
    # The server cuts the call at the grace, but its thread runs on and the interpreter waits for it at exit:
    # the process hung until the kubelet killed it. It exits 0, as a Go plugin does after its drain.
    done, took = _never(tmp_path, "0.1", "0.3", "1")
    assert done.returncode == 0 and took < 10, (done.returncode, took, done.stderr)
    assert "still running after the grace" in done.stderr and "serve returned" not in done.stdout


def test_a_second_signal_ends_the_drain_at_once(tmp_path):
    done, took = _never(tmp_path, "0", "60", "2")
    assert done.returncode == -signal.SIGTERM and took < 10, (done.returncode, took, done.stderr)
