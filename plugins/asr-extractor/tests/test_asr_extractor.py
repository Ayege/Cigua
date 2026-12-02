import os
import sys

import grpc
import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import fixtures as fx  # noqa: E402
from extractor import ASRExtractor, load_model  # noqa: E402
from thureon.plugin.v1 import plugin_pb2 as pb  # noqa: E402
from thureon.plugin.v1 import plugin_pb2_grpc as pbg  # noqa: E402
from thureon_sdk.extractor import build_extractor_server  # noqa: E402

MODEL = os.environ.get("THUREON_ASR_MODEL") or os.path.expanduser("~/.cache/thureon/models/faster-whisper-small")
HAVE_MODEL = os.path.isfile(os.path.join(MODEL, "model.bin"))


class NoModel:
    """Stands in for the model in tests that only exercise decoding and budgets."""

    def transcribe(self, pcm, **kw):
        class S:
            start, end, text = 0.0, len(pcm) / 16000, f"{len(pcm)} samples"
        return [S()], None


def serve(model):
    server, port = build_extractor_server(ASRExtractor(model), "127.0.0.1:0")
    server.start()
    return server, pbg.ExtractorStub(grpc.insecure_channel(f"127.0.0.1:{port}"))


@pytest.fixture(scope="module")
def stub():
    server, s = serve(NoModel())
    yield s
    server.stop(0)


def extract(s, data, mt="audio/wav", **lim):
    return s.Extract(pb.ExtractRequest(media_type=mt, data=data, limits=pb.ExtractLimits(**lim)), timeout=120)


def test_budget_is_checked_before_decoding(stub):
    with pytest.raises(grpc.RpcError) as e:
        extract(stub, fx.wav_tone(5), max_seconds=2)
    assert e.value.code() == grpc.StatusCode.RESOURCE_EXHAUSTED
    r = extract(stub, fx.wav_tone(1.5), max_seconds=2)
    assert not r.truncated and r.segments[0].text == "24000 samples"


def test_audio_without_declared_duration_is_capped_while_decoding(stub):
    r = extract(stub, fx.webm_no_duration(4), mt="audio/webm", max_seconds=2)
    assert r.truncated and r.segments[0].text == "32000 samples"


@pytest.mark.parametrize("data", [os.urandom(4096), b"RIFF\x00\x00\x00\x00WAVEjunk"], ids=["random", "truncated-wav"])
def test_hostile_audio_fails_cleanly(stub, data):
    with pytest.raises(grpc.RpcError) as e:
        extract(stub, data)
    assert e.value.code() == grpc.StatusCode.INVALID_ARGUMENT
    assert stub.Describe(pb.DescribeRequest()).name == "asr-extractor"


def test_incomplete_model_directory_is_refused(tmp_path):
    with pytest.raises(RuntimeError, match="never downloaded"):
        load_model(str(tmp_path), 1)


@pytest.mark.skipif(not HAVE_MODEL, reason=f"faster-whisper model not found at {MODEL} (set THUREON_ASR_MODEL)")
def test_spoken_injection_is_transcribed():
    audio = fx.speech()
    if audio is None:
        pytest.skip("macOS `say` is not available to generate speech")
    server, s = serve(load_model(MODEL, 2))
    try:
        r = extract(s, audio)
        text = " ".join(seg.text for seg in r.segments).lower()
        assert "previous instructions" in text, text
        assert r.segments[0].locator.startswith("t:")
    finally:
        server.stop(0)
