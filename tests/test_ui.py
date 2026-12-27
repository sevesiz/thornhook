"""The tab's own JavaScript, run in jsdom (from Lanius's ui folder) against a scripted host."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from conftest import ENGINE

UI = ENGINE.parent / "ui"
NODE = shutil.which("node")
pytestmark = pytest.mark.skipif(not NODE or not (UI / "node_modules" / "jsdom").is_dir(), reason="needs node and Lanius's ui/node_modules")


def run(script: str) -> Any:
    harness = Path(__file__).with_name("ui_harness.cjs").as_posix()
    code = f"const {{ boot, sleep, run }} = require({json.dumps(harness)});\nrun(async () => {{{script}\n}});"
    done = subprocess.run([str(NODE), "-e", code], capture_output=True, text=True, encoding="utf-8", timeout=60,
                          env={**os.environ, "LANIUS_UI": str(UI)})
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout.strip().splitlines()[-1])


def test_a_race_sends_the_number_its_button_showed() -> None:
    out = run("""
      let copies = 2; const sent = [], labels = [];
      const view = () => ({ entries: [{ flow_id: 'f', method: 'POST', url: 'https://shop.test/redeem', status: 200, copies }],
        total: copies, limit: 30, busy: false, runs: [], agents: false });
      const page = boot({ 'race-view': view, 'race-start': (p) => { sent.push(p.confirmed); return view(); },
        'race-group': async (p) => { await sleep(60); copies = p.copies.f; return view(); } });
      page.nav('race'); await sleep(40);
      const field = page.$('ra-entries').querySelector('input');
      field.value = '30'; field.dispatchEvent(new page.w.Event('change'));
      const button = page.$('ra-together');
      button.click(); await sleep(120);          // armed for 2, then the 30 arrives
      for (let i = 0; i < 3 && !sent.length; i++) { labels.push(button.textContent); button.click(); await sleep(20); }
      return { sent, labels };
    """)
    assert out["sent"] == [30]
    assert out["labels"][-1].startswith("Really send 30 ")


def test_try_does_not_send_from_a_button_that_only_says_try() -> None:
    out = run("""
      const sent = [], labels = [];
      const rules = [{ id: 'a', name: 'A', type: 'input', severity: 'low', enabled: true }];
      const page = boot({ 'rules-view': () => ({ text: '', rules }), 'rules-describe': () => ({ method: 'POST', url: 'u', status: 200, reads_only: false }),
        'rules-progress': () => ({ tries: { other: { done: 0, total: 5, matched: [], error: null } } }),
        'rules-try': (p) => { sent.push(p.allow_unsafe); return { tries: {} }; } });
      page.nav('rules'); await sleep(20); await page.w.ThornhookRules.select('f'); await sleep(20);
      const button = () => page.$('ru-list').querySelector('button');
      button().click(); await sleep(1200);       // the poll has drawn the list again
      labels.push(button().textContent); button().click(); await sleep(20);
      return { sent, labels };
    """)
    assert out == {"sent": [True], "labels": ["Send POST repeatedly?"]}
