"""Sequencer: statistics, token extraction, and the module in the real host."""

from __future__ import annotations

import asyncio
import importlib
import importlib.util
import math
import secrets
import sys
import types
import time
import uuid
from types import SimpleNamespace
from typing import Any

import pytest

from conftest import FREE, ROOT

PLUGIN_ID = "sevesiz.thornhook"


def _load(name: str):
    """A module of the backend without its package's own start."""
    if "th_backend" not in sys.modules:
        package = types.ModuleType("th_backend")
        package.__path__ = [str(ROOT / "plugin" / "backend")]
        sys.modules["th_backend"] = package
    return importlib.import_module(f"th_backend.{name}")


analysis = _load("sequencer_analysis")
extract = _load("sequencer_extract")


# --- statistics -------------------------------------------------------------

def test_p_values_match_published_examples() -> None:
    # NIST SP 800-22 section 2.1.8 and 2.3.8 worked examples.
    assert analysis.monobit_p([1, 0, 1, 1, 0, 1, 0, 1, 0, 1]) == pytest.approx(0.527089, abs=1e-6)
    assert analysis.runs_p([1, 0, 0, 1, 1, 0, 1, 0, 1, 1]) == pytest.approx(0.147232, abs=1e-6)
    # Q(1, x) = exp(-x); chi-square with 2 categories and statistic 3.841 -> p = 0.05.
    assert analysis._gamma_q(1, 2.5) == pytest.approx(math.exp(-2.5))
    assert analysis._gamma_q(0.5, 3.841459 / 2) == pytest.approx(0.05, abs=1e-6)
    # Integer a: Q(a, x) = exp(-x) * sum(x^k / k!, k < a).
    closed = math.exp(-30) * sum(30**k / math.factorial(k) for k in range(5))
    assert analysis._gamma_q(5, 30) == pytest.approx(closed, rel=1e-9)


def test_random_hex_is_good() -> None:
    report = analysis.analyze([secrets.token_hex(16) for _ in range(2000)])
    assert report["encoding"] == "hex"
    assert report["bits"]["bits_per_token"] == 128
    # About 2% of truly random positions fail at the 1% level (two tests each).
    assert report["bits"]["effective_bits"] >= 118
    assert report["fips"]["blocks"] == 12
    assert report["verdict"]["rating"] == "good"


def test_uuid4_fixed_bits_are_found() -> None:
    report = analysis.analyze([str(uuid.uuid4()) for _ in range(2000)])
    assert report["encoding"] == "uuid"
    assert report["bits"]["fixed_bits"] == 6  # four version bits, two variant bits
    assert report["character"]["positions"][14]["verdict"] == "fixed"  # the "4"


def test_a_counter_is_poor() -> None:
    report = analysis.analyze([str(500000 + 7 * i) for i in range(500)])
    assert report["encoding"] == "decimal"
    assert report["verdict"]["rating"] == "poor"
    assert any("counter" in finding for finding in report["patterns"]["findings"])


def test_timestamps_are_recognised() -> None:
    now = int(time.time())
    report = analysis.analyze([str(now + i) for i in range(200)])
    assert any("timestamp" in finding for finding in report["patterns"]["findings"])


def test_few_random_bits_in_a_long_token_are_poor() -> None:
    report = analysis.analyze([secrets.token_hex(2) + "0" * 28 for _ in range(2000)])
    # 16 random positions; each fails by chance about 2% of the time.
    assert 13 <= report["bits"]["effective_bits"] <= 16
    assert report["bits"]["fixed_bits"] == 112
    assert report["patterns"]["duplicates"] > 0
    assert report["verdict"]["rating"] == "poor"


def test_base64url_tokens_decode_to_bits() -> None:
    report = analysis.analyze([secrets.token_urlsafe(24) for _ in range(1500)])
    assert report["encoding"] == "base64url"
    assert report["bits"]["bits_per_token"] == 192


def test_letters_only_are_not_mistaken_for_base64() -> None:
    letters = "abcdefghijklmnopqrstuvwxyz"
    tokens = ["".join(secrets.choice(letters) for _ in range(32)) for _ in range(300)]
    report = analysis.analyze(tokens)
    assert report["encoding"] == "text"
    assert report["bits"] is None and "power-of-two" in report["bits_unavailable"]
    assert report["character"]["entropy_bits"] > 140  # 32 x log2(26) = 150.4


def test_small_samples_are_flagged() -> None:
    report = analysis.analyze([secrets.token_hex(16) for _ in range(20)])
    assert any("Fewer than 100" in note for note in report["verdict"]["notes"])
    assert report["character"]["positions"][0]["verdict"] == "insufficient sample"


@pytest.mark.parametrize(
    ("tokens", "significance", "message"),
    [
        (["a"], 0.01, "at least two"),
        (["a" * 2000, "b" * 2000], 0.01, "longer than"),
        (["ab", "cd"], 0.9, "significance"),
        (["x" * 1000] * 2500, 0.01, "larger than"),
    ],
)
def test_bad_samples_are_refused(tokens: list[str], significance: float, message: str) -> None:
    with pytest.raises(analysis.SampleError, match=message):
        analysis.analyze(tokens, significance)


# --- extraction ---------------------------------------------------------------

RESPONSE = {
    "response_headers": [
        ["Date", "Tue, 22 Dec 2026 10:00:00 GMT"],
        ["Set-Cookie", "SESSIONID=abcdef0123456789; Path=/; HttpOnly"],
        ["Set-Cookie", "lang=en"],
        ["X-Request-Token", "tok-1234567890"],
    ],
    "response_body": '{"data": {"token": "j8Gk2LmQ9xZ", "items": [{"id": "1234567890ab"}]}, "ok": true}',
}
HTML = {
    "response_headers": [["Content-Type", "text/html"]],
    "response_body": '<form><input type="hidden" name="csrf_token" value="Zq81mN0pX4yT"></form>'
                     '<meta name="csrf-param" content="authenticity_token">',
}


def test_candidates_list_likely_token_places() -> None:
    found = {(c["kind"], c["name"]) for c in extract.candidates(RESPONSE)}
    assert ("cookie", "SESSIONID") in found
    assert ("header", "X-Request-Token") in found
    assert ("json", "data.token") in found
    assert ("json", "data.items[0].id") in found
    assert ("cookie", "lang") not in found  # "en" is too short
    assert not any(kind == "header" and name == "Date" for kind, name in found)
    assert ("form", "csrf_token") in {(c["kind"], c["name"]) for c in extract.candidates(HTML)}


@pytest.mark.parametrize(
    ("location", "expected"),
    [
        ({"kind": "cookie", "name": "SESSIONID"}, "abcdef0123456789"),
        ({"kind": "header", "name": "x-request-token"}, "tok-1234567890"),
        ({"kind": "json", "name": "data.items[0].id"}, "1234567890ab"),
        ({"kind": "json", "name": "data.missing"}, None),
        ({"kind": "regex", "name": r"SESSIONID=([0-9a-f]+)"}, "abcdef0123456789"),
        ({"kind": "regex", "name": r"tok-\d+"}, "tok-1234567890"),
    ],
)
def test_extract(location: dict[str, str], expected: str | None) -> None:
    assert extract.extract(RESPONSE, extract.validate(location)) == expected


def test_extract_form_field() -> None:
    assert extract.extract(HTML, {"kind": "form", "name": "csrf_token"}) == "Zq81mN0pX4yT"


@pytest.mark.parametrize("location", [{}, {"kind": "body", "name": "x"}, {"kind": "regex", "name": "("}])
def test_bad_locations_are_refused(location: dict[str, str]) -> None:
    with pytest.raises(extract.LocationError):
        extract.validate(location)


# --- the module in the real host ------------------------------------------------

def _record(index: int, token: str, *, path: str = "/login") -> Any:
    from app.db.store import FlowRecord

    return FlowRecord(
        id=f"flow-{index:05d}", method="POST", scheme="https", host="app.test", port=443, path=path,
        started_at=1_700_000_000 + index, status_code=200,
        request_headers=[("Host", "app.test")],
        response_headers=[("Set-Cookie", f"SID={token}; Path=/"), ("Content-Type", "application/json")],
        response_body=('{"csrf": "%s"}' % token).encode(),
    )


async def _invoke(host, action: str, **payload: Any) -> Any:
    return await host.registry.invoke_action(f"{PLUGIN_ID}.{action}", {"location": "plugin", **payload})


@pytest.mark.asyncio
async def test_collect_reads_history_in_issue_order(host) -> None:
    tokens = [secrets.token_hex(8) for _ in range(250)]
    for index, token in enumerate(tokens):
        host.store.upsert(_record(index, token))
    host.store.upsert(_record(999, "other-path-token", path="/elsewhere"))
    host.enable(PLUGIN_ID)

    found = await _invoke(host, "sequencer-candidates", flow_id="flow-00010")
    assert {"kind": "cookie", "name": "SID", "sample": tokens[10]} in found["candidates"]

    for location in ({"kind": "cookie", "name": "SID"}, {"kind": "json", "name": "csrf"}):
        result = await _invoke(host, "sequencer-collect", flow_id="flow-00010", token_location=location)
        assert result["tokens"] == tokens
        assert result["complete"] is True

    limited = await _invoke(host, "sequencer-collect", flow_id="flow-00010",
                            token_location={"kind": "cookie", "name": "SID"}, max_flows=100)
    assert limited["complete"] is False and limited["scanned"] == 100


@pytest.mark.asyncio
async def test_analyze_and_open_actions(host) -> None:
    host.enable(PLUGIN_ID)
    report = await _invoke(host, "sequencer-analyze", tokens=[secrets.token_hex(8) for _ in range(300)])
    assert report["sample"] == 300 and report["encoding"] == "hex"
    with pytest.raises(Exception, match="at least two"):
        await _invoke(host, "sequencer-analyze", tokens=["one"])
    opened = await host.registry.invoke_action(
        f"{PLUGIN_ID}.sequencer-open", {"location": "history", "flow_id": "flow-1"}
    )
    assert opened["ui"]["view"] == "main" and opened["ui"]["mode"] == "tab"
    assert opened["ui"]["context"]["module"] == "sequencer"
    assert opened["ui"]["context"]["flow_id"] == "flow-1"
    assert isinstance(opened["ui"]["context"]["opened"], float)


def test_mcp_tools_and_scan_check_are_registered(host) -> None:
    host.enable(PLUGIN_ID)
    listed = host.registry.list()
    names = {tool["id"] for tool in listed["mcp_tools"]}
    assert {f"{PLUGIN_ID}.sequencer_analyze", f"{PLUGIN_ID}.sequencer_collect"} <= names
    checks = {check["id"]: check for check in listed["active_scanners"]}
    assert f"{PLUGIN_ID}.sequencer-live" in checks


# --- live capture, with a stand-in for the host's request sender ---------------------

class FakeScan:
    def __init__(self, tokens: list[str], fail_after: int | None = None) -> None:
        self.request = {"flow_id": "flow-1"}
        self.tokens = iter(tokens)
        self.sent = 0
        self.fail_after = fail_after

    async def send_with(self, *_args: Any) -> dict[str, Any]:
        if self.fail_after is not None and self.sent >= self.fail_after:
            raise RuntimeError("active scan request limit is 1000")
        self.sent += 1
        await asyncio.sleep(0)
        return {"response_headers": [["Set-Cookie", f"SID={next(self.tokens)}; Path=/"]], "response_body": ""}


def _sequencer():
    from test_toolkit import FakeContext  # noqa: F401  (engine on sys.path)

    spec = importlib.util.spec_from_file_location(
        "th_backend", ROOT / "plugin" / "backend" / "__init__.py",
        submodule_search_locations=[str(ROOT / "plugin" / "backend")],
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules["th_backend"] = module
    spec.loader.exec_module(module)
    from th_backend.sequencer import LiveCapture, Sequencer

    return LiveCapture, Sequencer


@pytest.mark.asyncio
async def test_live_check_collects_the_requested_number() -> None:
    LiveCapture, Sequencer = _sequencer()
    sequencer = Sequencer(None, FREE)
    capture = LiveCapture(location={"kind": "cookie", "name": "SID"}, target=40, concurrency=4)
    sequencer.live["flow-1"] = capture
    scan = FakeScan([secrets.token_hex(8) for _ in range(100)])
    await sequencer.live_check(scan)
    assert scan.sent == 40 and len(capture.tokens) == 40
    assert capture.done and capture.error is None


@pytest.mark.asyncio
async def test_live_check_stops_on_a_send_error() -> None:
    LiveCapture, Sequencer = _sequencer()
    sequencer = Sequencer(None, FREE)
    capture = LiveCapture(location={"kind": "cookie", "name": "SID"}, target=40, concurrency=3)
    sequencer.live["flow-1"] = capture
    await sequencer.live_check(FakeScan([secrets.token_hex(8) for _ in range(100)], fail_after=10))
    assert capture.done and "limit" in capture.error
    assert len(capture.tokens) == 10


@pytest.mark.asyncio
async def test_live_check_without_a_capture_does_nothing() -> None:
    _LiveCapture, Sequencer = _sequencer()
    scan = FakeScan([])
    assert await Sequencer(None, FREE).live_check(scan) is None
    assert scan.sent == 0


# --- verdicts that were wrong ---------------------------------------------------------------------

BASE62 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"


def _random(seed: int) -> Any:
    import random

    return random.Random(seed)


@pytest.mark.parametrize("count", [3, 10, 99])
def test_a_few_tokens_get_no_good_rating(count: int) -> None:
    # A generator with 16 possible tokens looks perfect until one repeats.
    from hashlib import sha256

    tokens = [sha256(bytes([n])).hexdigest()[:32] for n in range(count)]
    verdict = analysis.analyze(tokens)["verdict"]
    assert verdict["rating"] == "insufficient" and "100" in verdict["notes"][0]


def test_a_few_tokens_can_still_be_poor() -> None:
    assert analysis.analyze(["1001", "1002", "1003", "1004"])["verdict"]["rating"] == "poor"
    assert analysis.analyze(["4f1a", "b07c", "93de"])["verdict"]["rating"] == "poor"  # 16 bits at the very most
    assert analysis.analyze(["ab" * 16, "cd" * 16, "ab" * 16])["verdict"]["rating"] == "poor"


@pytest.mark.parametrize("count", [1000, 5000])
def test_base62_is_not_taken_for_base64(count: int) -> None:
    rng = _random(count)
    report = analysis.analyze(["".join(rng.choices(BASE62, k=32)) for _ in range(count)])
    assert report["encoding"] == "base62" and report["bits"] is None
    assert report["verdict"]["rating"] == "good" and 180 <= report["verdict"]["estimated_bits"] <= 190


@pytest.mark.parametrize("make", [
    lambda rng: rng.randbytes(4).hex() * 4,
    lambda rng: (lambda a, b: a.hex() + b.hex() + bytes(x ^ y for x, y in zip(a, b)).hex() * 2)(rng.randbytes(2), rng.randbytes(2)),
    lambda rng: "".join(rng.choices(BASE62, k=5)) * 6,
])
def test_repeated_material_counts_once(make: Any) -> None:
    rng = _random(3)
    report = analysis.analyze([make(rng) for _ in range(1500)])
    assert report["verdict"]["estimated_bits"] <= 32 and report["verdict"]["rating"] in ("poor", "weak")
    assert any("depend on each other" in note for note in report["verdict"]["notes"])


def test_independent_bits_keep_their_estimate() -> None:
    rng = _random(4)
    for count in (100, 140, 2000):
        report = analysis.analyze([rng.randbytes(16).hex() for _ in range(count)])
        assert report["verdict"]["estimated_bits"] == report["bits"]["effective_bits"] >= 115


def test_fixed_bits_do_not_fail_fips() -> None:
    rng = _random(5)
    report = analysis.analyze([str(uuid.UUID(bytes=rng.randbytes(16), version=4)) for _ in range(2000)])
    assert report["fips"]["blocks"] == 12 and all(passed >= 11 for passed in report["fips"]["passed"].values())


@pytest.mark.asyncio
@pytest.mark.parametrize("cut_off", [False, True])
async def test_a_capture_whose_scan_never_began_can_be_started_again(cut_off: bool) -> None:
    _LiveCapture, Sequencer = _sequencer()

    async def start(*_a: Any, **_k: Any) -> dict[str, Any]:
        if cut_off:
            raise asyncio.CancelledError  # the action took too long
        return {"id": "j"}  # and the person stops the job at once

    sequencer = Sequencer(SimpleNamespace(scanner=SimpleNamespace(start=start)), FREE)
    event = {"flow_id": "flow-1", "token_location": {"kind": "cookie", "name": "SID"}}
    for _ in range(2):
        try:
            await sequencer.live_start(event)
        except asyncio.CancelledError:
            assert cut_off
        assert not sequencer.live_status(event)["done"]
        with pytest.raises(Exception, match="already running"):
            await sequencer.live_start(event)
        sequencer.live["flow-1"].queued -= 60
    state = sequencer.live_status(event)
    assert state["done"] and "before it began" in state["error"]


@pytest.mark.asyncio
async def test_a_stopped_capture_says_so_and_runs_once() -> None:
    LiveCapture, Sequencer = _sequencer()
    sequencer = Sequencer(None, FREE)
    capture = sequencer.live["flow-1"] = LiveCapture(location={"kind": "cookie", "name": "SID"}, target=40, concurrency=2)
    scan = FakeScan([secrets.token_hex(8) for _ in range(100)])
    first = asyncio.ensure_future(sequencer.live_check(scan))
    await asyncio.sleep(0)
    other = FakeScan([])
    assert await sequencer.live_check(other) is None and other.sent == 0
    first.cancel()
    await asyncio.gather(first, return_exceptions=True)
    assert capture.done and capture.error == "the scan was stopped"


# --- large samples, whole bodies --------------------------------------------------------------------------

def test_the_largest_samples_do_not_take_long() -> None:
    import time

    make = _random(3)
    started = time.process_time()
    result = analysis.analyze(["".join(make.choice("0123456789abcdef") for _ in range(1000)) for _ in range(2000)])
    assert result["bits"]["bits_per_token"] == 4000 and result["fips"]["blocks"] == 400
    assert time.process_time() - started < 15  # it was a minute


def test_the_group_that_took_part_is_the_token() -> None:
    location = {"kind": "regex", "name": "first=(\\w+)|second=(\\w+)"}
    assert extract.extract({"response_body": "second=abc"}, location) == "abc"
    assert extract.extract({"response_body": "first=xyz"}, location) == "xyz"


@pytest.mark.asyncio
async def test_tokens_are_found_in_compressed_and_long_bodies(host) -> None:
    import gzip
    import json

    host.enable(PLUGIN_ID)
    first = None
    for index in range(3):
        record = _record(index, f"cookie-{index}")
        record.response_headers = [("Content-Type", "application/json"), ("Content-Encoding", "gzip")]
        record.response_body = gzip.compress(json.dumps({"filler": [secrets.token_hex(40) for _ in range(3000)], "token": f"long-token-{index}"}).encode())
        host.store.upsert(record)
        first = first or record.id

    found = (await _invoke(host, "sequencer-candidates", flow_id=first))["candidates"]
    assert {"kind": "json", "name": "token", "sample": "long-token-0"} in found
    out = await _invoke(host, "sequencer-collect", flow_id=first, token_location={"kind": "json", "name": "token"})
    assert out["tokens"] == ["long-token-0", "long-token-1", "long-token-2"]
