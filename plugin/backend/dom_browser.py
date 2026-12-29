"""One headless Chromium that has no way to the network, driven over its DevTools protocol.

Whatever a page asks for is handed to a callback, which answers it or not; the browser
itself is started with a proxy that does not exist and resolves no name. It has a
profile of its own that is deleted afterwards. Knows nothing about what is tested.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import itertools
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Awaitable, Callable, Mapping, Sequence

from lanius_sdk import PluginApiError

START_WITHIN = 20.0
CALL_WITHIN = 15.0
_NOT_PASSED_ON = frozenset(("content-encoding", "content-length", "transfer-encoding", "connection", "keep-alive", "set-cookie", "clear-site-data"))


class BrowserProblem(PluginApiError):
    pass


def find_browser() -> str | None:
    """Chrome, Chromium, Edge or Brave on this computer."""
    if sys.platform == "win32":
        roots = [os.environ.get(name) for name in ("PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA")]
        places = [Path(root) / tail for tail in (
            "Google/Chrome/Application/chrome.exe", "Chromium/Application/chrome.exe", "Microsoft/Edge/Application/msedge.exe",
            "BraveSoftware/Brave-Browser/Application/brave.exe", "Google/Chrome Beta/Application/chrome.exe") for root in roots if root]
    elif sys.platform == "darwin":
        places = [Path(f"/Applications/{name}.app/Contents/MacOS/{name}") for name in (
            "Google Chrome", "Chromium", "Microsoft Edge", "Brave Browser", "Google Chrome Beta")]
    else:
        found = (shutil.which(name) for name in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "microsoft-edge", "brave-browser"))
        return next((path for path in found if path), None)
    return next((str(path) for path in places if path.is_file()), None)


class Browser:
    """async with Browser() as browser: page = await browser.page(on_event)"""

    def __init__(self) -> None:
        self._ids = itertools.count(1)
        self._waiting: dict[int, asyncio.Future[Any]] = {}
        self._pages: dict[str, Page] = {}
        self._process: subprocess.Popen[bytes] | None = None
        self._profile = ""
        self._socket: Any = None
        self._reader: asyncio.Task[None] | None = None

    async def __aenter__(self) -> "Browser":
        program = await asyncio.to_thread(find_browser)
        if program is None:
            raise BrowserProblem("no Chrome, Chromium, Edge or Brave was found on this computer")
        try:
            await self._start(program)
        except BaseException:
            await self.__aexit__()
            raise
        return self

    async def _start(self, program: str) -> None:
        import websockets

        self._profile = tempfile.mkdtemp(prefix="thornhook-browser-")
        flags = [
            "--headless=new", f"--user-data-dir={self._profile}", "--remote-debugging-port=0",
            # No way out: what is not answered by the callback goes nowhere.
            "--proxy-server=http://127.0.0.1:9", "--proxy-bypass-list=<-loopback>", "--host-resolver-rules=MAP * ~NOTFOUND",
            "--force-webrtc-ip-handling-policy=disable_non_proxied_udp", "--disable-quic",
            "--disable-background-networking", "--disable-component-update", "--disable-domain-reliability", "--disable-sync", "--disable-extensions",
            "--disable-default-apps", "--no-pings", "--no-first-run", "--no-default-browser-check", "--disable-gpu", "--mute-audio",
            # Several pages are open at once: those behind must not get their timers late.
            "--disable-background-timer-throttling", "--disable-renderer-backgrounding", "--disable-backgrounding-occluded-windows",
            "--password-store=basic", "--use-mock-keychain", "--disable-features=IsolateOrigins,site-per-process,HttpsUpgrades,Translate",
            "about:blank"]
        hidden = {"creationflags": subprocess.CREATE_NO_WINDOW} if sys.platform == "win32" else {}
        self._process = await asyncio.to_thread(lambda: subprocess.Popen(
            [program, *flags], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **hidden))
        told = Path(self._profile) / "DevToolsActivePort"
        end = time.monotonic() + START_WITHIN
        while True:
            with contextlib.suppress(OSError):
                lines = told.read_text(encoding="ascii").split()
                if len(lines) == 2:
                    break
            if self._process.poll() is not None:
                raise BrowserProblem(f"the browser ended at once (code {self._process.returncode}): {program}")
            if time.monotonic() > end:
                raise BrowserProblem("the browser did not start in time")
            await asyncio.sleep(0.05)
        self._socket = await websockets.connect(f"ws://127.0.0.1:{lines[0]}{lines[1]}", max_size=None, proxy=None, ping_interval=None)
        self._reader = asyncio.create_task(self._read())
        await self.call("Browser.setDownloadBehavior", {"behavior": "deny"})

    async def __aexit__(self, *_: Any) -> None:
        if self._socket is not None:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(self.call("Browser.close"), 3)
            with contextlib.suppress(Exception):
                await self._socket.close()
        if self._reader is not None:
            self._reader.cancel()
        await asyncio.to_thread(self._clean)

    def _clean(self) -> None:
        if self._process is not None:
            try:
                self._process.wait(5)
            except subprocess.TimeoutExpired:
                self._process.kill()
                with contextlib.suppress(subprocess.TimeoutExpired):  # a busy computer: no reason to lose what was found
                    self._process.wait(15)
        for _ in range(100):  # its other processes let go of the files a moment later
            if not self._profile or not os.path.isdir(self._profile):
                return
            shutil.rmtree(self._profile, ignore_errors=True)
            time.sleep(0.1)

    async def _read(self) -> None:
        try:
            async for text in self._socket:
                message = json.loads(text)
                if "id" in message:
                    waiting = self._waiting.pop(message["id"], None)
                    if waiting is not None and not waiting.done():
                        if "error" in message:
                            waiting.set_exception(BrowserProblem(str(message["error"].get("message"))))
                        else:
                            waiting.set_result(message.get("result") or {})
                elif (page := self._pages.get(message.get("sessionId", ""))) is not None:
                    page.on_event(message["method"], message.get("params") or {})
        except Exception:
            pass
        finally:
            for waiting in self._waiting.values():
                if not waiting.done():
                    waiting.set_exception(BrowserProblem("the browser has gone"))
            self._waiting.clear()

    async def call(self, method: str, params: Mapping[str, Any] = {}, session: str | None = None) -> dict[str, Any]:
        if self._reader is not None and self._reader.done():
            raise BrowserProblem("the browser has gone")
        number = next(self._ids)
        waiting = self._waiting[number] = asyncio.get_running_loop().create_future()
        try:
            await self._socket.send(json.dumps({"id": number, "method": method, "params": params, **({"sessionId": session} if session else {})}))
            return await asyncio.wait_for(waiting, CALL_WITHIN)
        except TimeoutError:
            raise BrowserProblem(f"the browser did not answer to {method}") from None
        finally:
            self._waiting.pop(number, None)

    async def page(self, on_event: Callable[[str, dict[str, Any]], None]) -> "Page":
        target = (await self.call("Target.createTarget", {"url": "about:blank"}))["targetId"]
        session = (await self.call("Target.attachToTarget", {"targetId": target, "flatten": True}))["sessionId"]
        page = self._pages[session] = Page(self, target, session, on_event)
        return page


class Page:
    def __init__(self, browser: Browser, target: str, session: str, on_event: Callable[[str, dict[str, Any]], None]) -> None:
        self.browser, self.target, self.session, self.on_event = browser, target, session, on_event

    def call(self, method: str, params: Mapping[str, Any] = {}) -> Awaitable[dict[str, Any]]:
        return self.browser.call(method, params, self.session)

    async def close(self) -> None:
        self.browser._pages.pop(self.session, None)
        with contextlib.suppress(BrowserProblem):
            await self.browser.call("Target.closeTarget", {"targetId": self.target})

    async def fulfill(self, request_id: str, status: int, headers: Sequence[Sequence[str]], body: bytes) -> None:
        with contextlib.suppress(BrowserProblem):  # the page went on without it
            await self.call("Fetch.fulfillRequest", {
                "requestId": request_id, "responseCode": status, "body": base64.b64encode(body).decode(),
                "responseHeaders": [{"name": str(k), "value": str(v)} for k, v in headers if str(k).lower() not in _NOT_PASSED_ON]})

    async def refuse(self, request_id: str) -> None:
        with contextlib.suppress(BrowserProblem):
            await self.call("Fetch.failRequest", {"requestId": request_id, "errorReason": "Aborted"})
