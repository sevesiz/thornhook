"""The one request rate shared by every module."""

from __future__ import annotations

import asyncio
import base64
import importlib.util
import math
import sys
import time
from types import SimpleNamespace
from typing import Any

import pytest

from conftest import ROOT

PLUGIN_ID = "sevesiz.thornhook"


def _backend():
    spec = importlib.util.spec_from_file_location(
        "th_pace_backend", ROOT / "plugin" / "backend" / "__init__.py",
        submodule_search_locations=[str(ROOT / "plugin" / "backend")],
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules["th_pace_backend"] = module
    spec.loader.exec_module(module)
    from th_pace_backend import authz, checks, common_pace, sequencer, session

    return authz, checks, common_pace, sequencer, session


authz, checks, pace, sequencer, session = _backend()


def test_meaningless_rates_are_slow_never_fast() -> None:
    assert [pace.clamp(v) for v in (0, -3, math.nan, None, "9", True)] == [pace.MIN_RATE] * 6
    assert pace.clamp(1000) == pace.MAX_RATE and pace.clamp(2) == 2.0


@pytest.mark.asyncio
async def test_every_module_shares_one_rate() -> None:
    """All of them at once, and still no two requests closer than the limit."""
    sent: list[tuple[str, float]] = []
    stored = {"method": "GET", "scheme": "https", "host": "a.test", "port": 443, "path": "/x", "status_code": 200,
              "request_headers": [["Cookie", "s=1"]], "request_body_base64": "",
              "response_body_base64": base64.b64encode(b"ok").decode()}
    storage: dict[str, Any] = {}
    context = SimpleNamespace(
        flows=SimpleNamespace(get=lambda *_a, **_k: stored),
        storage=SimpleNamespace(get=lambda key, default=None, **_: storage.get(key, default),
                                set=lambda key, value, **_: storage.__setitem__(key, value)))

    def sender(who: str) -> Any:
        async def send(*_args: Any) -> Any:
            sent.append((who, time.monotonic()))
            return 200, [], b"ok", "f"
        return send

    async def job_send(*_args: Any) -> dict[str, Any]:
        sent.append(("job", time.monotonic()))
        return {"status_code": 200, "response_headers": [], "response_body": ""}

    pacer = pace.Pacer(lambda: 40)
    scan = SimpleNamespace(request={"flow_id": "f"}, send=job_send, send_with=job_send,
                           insertion_point=SimpleNamespace(kind="query", name="file", base_value="a"))
    check = checks.Checks(context, pacer, send=sender("checks"))
    auth = authz.Authz(context, pacer, send=sender("authz"))
    auth.save_config({"hosts": ["a.test"]})
    login = session.Session(context, pacer, send=sender("session"))
    login.save({"rules": [{"id": "r", "hosts": ["a.test"], "tools": ["replay"], "login": "f"}]})
    live = sequencer.Sequencer(None, pacer)
    live.live["f"] = sequencer.LiveCapture(location={"kind": "cookie", "name": "S"}, target=4, concurrency=4)
    await asyncio.gather(
        check.cors(scan), check.host_override(scan), check.traversal(scan), check.header_injection(scan),
        auth.report_check(scan), login.login({"rule": "r"}), live.live_check(scan))
    assert {who for who, _ in sent} == {"checks", "authz", "session", "job"}
    assert len(sent) == 4 + 5 + 6 + 3 + 1 + 1 + 4
    times = sorted(at for _, at in sent)
    assert min(b - a for a, b in zip(times, times[1:])) >= 0.9 / 40


@pytest.mark.asyncio
async def test_jitter_only_lengthens_gaps_and_spreads_them(monkeypatch) -> None:
    clock = [0.0]

    async def sleep(seconds: float) -> None:
        clock[0] += max(seconds, 1e-6)

    monkeypatch.setattr(pace, "time", SimpleNamespace(monotonic=lambda: clock[0]))
    monkeypatch.setattr(pace.asyncio, "sleep", sleep)
    # 0.5 per second: the wait takes several short sleeps, the draw must not be repeated in each.
    for rate in (10, 0.5):
        pacer = pace.Pacer(lambda: rate, lambda: 50)
        at = []
        for _ in range(600):
            await pacer.wait()
            at.append(clock[0])
        gaps = [(b - a) * rate for a, b in zip(at, at[1:])]
        assert min(gaps) >= 0.999 and max(gaps) <= 1.501
        assert 1.22 < sum(gaps) / len(gaps) < 1.28  # evenly drawn from 1 to 1.5
        assert min(gaps) < 1.05 and max(gaps) > 1.45


def test_jitter_values() -> None:
    assert [pace.clamp_jitter(v) for v in (-5, math.nan, None, "9", 30, 999)] == [0, 0, 0, 0, 30, 200]


@pytest.mark.asyncio
async def test_a_changed_rate_reaches_requests_already_waiting(monkeypatch) -> None:
    monkeypatch.setattr(pace, "REREAD_SECONDS", 0.05)
    rate = [0.1]  # one every ten seconds
    pacer = pace.Pacer(lambda: rate[0])
    await pacer.wait()
    waiting = asyncio.create_task(pacer.wait())
    await asyncio.sleep(0.1)
    assert not waiting.done()
    rate[0] = 50
    await asyncio.wait_for(waiting, 2)


@pytest.mark.asyncio
async def test_a_cancelled_wait_does_not_block_the_others() -> None:
    pacer = pace.Pacer(lambda: 20)
    await pacer.wait()
    cancelled = asyncio.create_task(pacer.wait())
    await asyncio.sleep(0.01)
    cancelled.cancel()
    await asyncio.wait_for(pacer.wait(), 2)


@pytest.mark.asyncio
async def test_the_rate_is_a_project_setting_in_the_real_host(host) -> None:
    host.enable(PLUGIN_ID)

    async def invoke(action: str, **payload: Any) -> Any:
        return await host.registry.invoke_action(f"{PLUGIN_ID}.{action}", {"location": "plugin", **payload})

    assert (await invoke("status"))["requests_per_second"] == 5.0
    await invoke("rate", requests_per_second=0.5)
    assert (await invoke("status"))["requests_per_second"] == 0.5
    assert host.registry.get_setting(PLUGIN_ID, pace.RATE_KEY) == 0.5
    assert (await invoke("status"))["jitter_percent"] == 50.0
    assert await invoke("rate", jitter_percent=0) == {"jitter_percent": 0.0}
    after = await invoke("status")
    assert (after["jitter_percent"], after["requests_per_second"]) == (0.0, 0.5)
    with pytest.raises(Exception, match="between 0 and 200"):
        await invoke("rate", jitter_percent=-1)
    for bad in (0, 51, None):
        with pytest.raises(Exception, match="between 0.1 and 50"):
            await invoke("rate", requests_per_second=bad)


# --- back-off --------------------------------------------------------------------------

class Clock:
    """Time that only moves when something sleeps."""

    def __init__(self, monkeypatch: Any) -> None:
        self.now = 1000.0
        monkeypatch.setattr(pace, "time", SimpleNamespace(monotonic=lambda: self.now, time=time.time))
        monkeypatch.setattr(pace.asyncio, "sleep", self.sleep)

    async def sleep(self, seconds: float) -> None:
        self.now += max(seconds, 1e-6)


def _server(clock: Clock, answers: list[Any]) -> tuple[Any, list[float]]:
    """Gives the listed (status, headers) in turn, then 200 for ever."""
    at: list[float] = []

    async def send() -> Any:
        at.append(clock.now)
        status, headers = answers.pop(0) if answers else (200, [])
        return status, headers, b"", "f"

    return send, at


def test_retry_after_seconds_date_or_nonsense() -> None:
    from email.utils import formatdate

    assert pace.retry_after([["Retry-After", "120"]]) == 120
    assert 55 < pace.retry_after([["retry-after", formatdate(time.time() + 60, usegmt=True)]]) <= 60
    assert pace.retry_after([["Retry-After", "Thu, 01 Jan 1970 00:00:00 GMT"]]) == 0
    assert pace.retry_after([["Retry-After", "soon"]]) is None and pace.retry_after([]) is None
    assert pace.retry_after([["Retry-After", "9" * 30]]) == pace.LONGEST_ASKED


@pytest.mark.asyncio
async def test_a_refused_request_waits_as_asked_and_is_sent_again(monkeypatch) -> None:
    clock = Clock(monkeypatch)
    pacer = pace.Pacer(lambda: 10)
    send, at = _server(clock, [(200, []), (429, [["Retry-After", "40"]])])
    assert [(await pacer.send(send))[0] for _ in range(4)] == [200] * 4
    gaps = [b - a for a, b in zip(at, at[1:])]
    assert gaps[0] == pytest.approx(0.1) and gaps[1] >= 39.99
    assert gaps[2] == pytest.approx(0.2)  # half the rate afterwards
    for _ in range(3 * pace.RECOVER_AFTER):
        await pacer.send(send)
    assert pacer.state()["speed_percent"] == 100
    assert at[-1] - at[-2] == pytest.approx(0.1)


@pytest.mark.asyncio
async def test_without_retry_after_the_pause_doubles_and_then_gives_up(monkeypatch) -> None:
    clock = Clock(monkeypatch)
    pacer = pace.Pacer(lambda: 10)
    send, at = _server(clock, [(429, [])] * 3)
    with pytest.raises(pace.Throttled, match="429"):
        await pacer.send(send)
    assert [round(b - a) for a, b in zip(at, at[1:])] == [30, 60]
    assert (await pacer.send(send))[0] == 200


@pytest.mark.asyncio
async def test_answers_already_under_way_count_as_one_event(monkeypatch) -> None:
    Clock(monkeypatch)
    pacer = pace.Pacer(lambda: 10)
    for _ in range(5):
        pacer.refused(429, [["Retry-After", "10"]])
    assert pacer.state()["speed_percent"] == 50


@pytest.mark.asyncio
async def test_a_single_503_is_an_answer_a_run_of_them_is_load(monkeypatch) -> None:
    clock = Clock(monkeypatch)
    pacer = pace.Pacer(lambda: 10)
    send, _ = _server(clock, [(503, []), (200, []), (503, []), (503, []), (503, [])])
    assert [(await pacer.send(send))[0] for _ in range(5)] == [503, 200, 503, 503, 200]
    assert clock.now > 1030
    send, _ = _server(clock, [(503, [["Retry-After", "5"]])])
    assert (await pacer.send(send))[0] == 200


@pytest.mark.asyncio
async def test_resume_ends_a_long_pause() -> None:
    pacer = pace.Pacer(lambda: 50)
    pacer.refused(429, [["Retry-After", "3600"]])
    waiting = asyncio.create_task(pacer.wait())
    await asyncio.sleep(0.05)
    assert not waiting.done() and pacer.state()["paused_for"] > 3500
    pacer.resume()
    await asyncio.wait_for(waiting, 3)


@pytest.mark.asyncio
async def test_too_busy_is_never_taken_for_a_verdict(monkeypatch) -> None:
    clock = Clock(monkeypatch)
    stored = {"method": "GET", "scheme": "https", "host": "a.test", "port": 443, "path": "/x", "status_code": 200,
              "request_headers": [["Cookie", "s=1"]], "request_body_base64": "",
              "response_body_base64": base64.b64encode(b"secret page of alice").decode()}
    warnings: list[Any] = []
    context = SimpleNamespace(
        flows=SimpleNamespace(get=lambda *_a, **_k: stored), log=SimpleNamespace(warning=lambda *a: warnings.append(a)),
        storage=SimpleNamespace(get=lambda _key, default=None, **_: default, set=lambda *_a, **_k: None))
    scan = SimpleNamespace(request={"flow_id": "f"})

    # Refused once: the finding is still made.
    refusals = [1]

    async def busy_once(*_args: Any) -> Any:
        if refusals.pop() if refusals else 0:
            return 429, [["Retry-After", "2"]], b"slow down", "f"
        return 200, [], b"secret page of alice", "f"

    auth = authz.Authz(context, pace.Pacer(lambda: 10), send=busy_once)
    assert [i.title for i in await auth.report_check(scan)] == ["Access without credentials"]

    # Refused every time: an error, not "enforced" and not "nothing found".
    async def busy(*_args: Any) -> Any:
        return 429, [], b"slow down", "f"

    auth = authz.Authz(context, pace.Pacer(lambda: 10), send=busy)
    (outcome,) = (await auth.test(auth._stored("f")))["results"]
    assert outcome["verdict"] == "error" and "too busy" in outcome["error"]
    check = checks.Checks(context, pace.Pacer(lambda: 10), send=busy)
    check.runs[("check-cors", "f")] = {"done": 0, "total": 1, "issues": [], "error": None}
    assert await check.tracked("check-cors", check.cors)(scan) == []
    assert "not tested" in check.runs[("check-cors", "f")]["error"] and warnings
    assert clock.now > 1000


@pytest.mark.asyncio
async def test_a_burst_is_paid_back(monkeypatch) -> None:
    clock = Clock(monkeypatch)
    pacer = pace.Pacer(lambda: 5)
    await pacer.wait()
    pacer.burst(20)
    before = clock.now
    await pacer.wait()
    assert clock.now - before == pytest.approx(4.0)  # 20 requests at 5 per second


@pytest.mark.parametrize(("value", "expected"), [("²", None), ("Thu, 01 Jan 1970 00:00:00 -0000", 0.0), ("5", 5.0), ("9" * 400, 86400.0), ("", None)])
def test_odd_retry_after_values(value: str, expected: float | None) -> None:
    assert pace.retry_after([["Retry-After", value]]) == expected


def test_no_answer_is_not_a_good_answer() -> None:
    pacer = pace.Pacer(lambda: 10)
    pacer.refused(429, [])
    slow = pacer._slow
    for _ in range(100):
        assert not pacer.refused(None, [])
    assert pacer._slow == slow and pacer._in_a_row == 1


def test_bursts_that_overlap_add_up(monkeypatch) -> None:
    clock = Clock(monkeypatch)
    pacer = pace.Pacer(lambda: 5)
    pacer._rate = 5
    pacer._last = clock.now
    pacer.burst(11)
    pacer.burst(11)
    assert pacer._last - clock.now == pytest.approx(4.0)
