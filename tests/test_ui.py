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


def test_authorization_settings_being_edited_are_kept_and_used() -> None:
    out = run("""
      const saves = [];
      let state = { hosts: ['old.test'], detector: '', anonymous: true, unsafe_methods: false, running: true, profiles: [],
        stats: { tested: 0, waiting: 0, skipped: 0, dropped: 0 } };
      const page = boot({ 'authz-state': () => state, 'authz-results': () => ({ results: [] }),
        'authz-save': (p) => { saves.push(p); state = { ...state, ...p }; return state; } });
      page.nav('authz'); await sleep(30);
      const type = (id, text) => { page.$(id).value = text; page.$(id).dispatchEvent(new page.w.Event('input', { bubbles: true })); };
      type('az-hosts', 'new.test');
      await page.w.ThornhookAuthz.refresh();
      const kept = page.$('az-hosts').value;
      page.$('az-run').click(); await sleep(20);                    // stop: settings are not part of it
      type('az-hosts', 'new.test'); page.$('az-run').click(); await sleep(20);   // start: with what is on the screen
      state = { ...state, hosts: ['later.test'] };
      await page.w.ThornhookAuthz.refresh();
      return { kept, saves, after: page.$('az-hosts').value };
    """)
    assert out["kept"] == "new.test"
    assert out["saves"][0]["running"] is False and "hosts" not in out["saves"][0]
    assert out["saves"][1]["running"] is True and out["saves"][1]["hosts"] == ["new.test"]
    assert out["after"] == "later.test"  # saved: shown from the server again


def test_session_rules_being_edited_are_kept() -> None:
    out = run("""
      const saves = [];
      let rules = [{ id: 'app', name: 'App', enabled: true, hosts: ['a.test'], tools: ['replay'], login: null }];
      const view = () => ({ rules, state: {}, events: [] });
      const page = boot({ 'session-view': view, 'session-save': (p) => { saves.push(p.rules); rules = p.rules; return view(); } });
      page.nav('session'); await sleep(30);
      const editor = page.$('se-rules');
      const type = (text) => { editor.value = text; editor.dispatchEvent(new page.w.Event('input', { bubbles: true })); };
      type(JSON.stringify([{ ...rules[0], name: 'Edited' }]));
      page.nav('authz'); page.nav('session'); await sleep(30);
      const kept = JSON.parse(editor.value)[0].name;
      page.w.ThornhookSession.pickLogin('f9'); await sleep(30);
      page.$('se-login-set').click(); await sleep(30);
      const now = JSON.parse(editor.value)[0];
      type('[{ broken'); page.w.ThornhookSession.pickLogin('f8'); await sleep(30);
      page.$('se-login-set').click(); await sleep(30);
      const refused = { saves: saves.length, text: editor.value, error: page.$('se-error').textContent };
      page.$('se-reload').click(); await sleep(30);
      return { kept, now, saved: saves[0][0], refused, reloaded: JSON.parse(editor.value)[0].name };
    """)
    assert out["kept"] == "Edited" and (out["now"]["name"], out["now"]["login"]) == ("Edited", "f9")
    assert (out["saved"]["name"], out["saved"]["login"]) == ("App", "f9")
    assert out["refused"]["saves"] == 1 and out["refused"]["text"] == "[{ broken" and "JSON" in out["refused"]["error"]
    assert out["reloaded"] == "App"


def test_failures_of_small_buttons_are_shown() -> None:
    out = run("""
      const no = () => { throw new Error('not now'); };
      const page = boot({ 'authz-state': () => ({ hosts: [], detector: '', anonymous: true, unsafe_methods: false, running: false, profiles: [], stats: {} }),
        'authz-results': () => ({ results: [] }), 'authz-clear': no, 'rules-view': () => ({ text: '', rules: [] }), 'rules-examples': no,
        'session-view': () => ({ rules: [{ id: 'a', name: 'A', enabled: true, hosts: ['h'], tools: ['replay'], login: null }], state: {}, events: [] }),
        'session-forget': no });
      for (const panel of ['authz', 'rules', 'session']) { page.nav(panel); await sleep(20); }
      page.$('az-clear').click(); page.$('az-clear').click(); page.$('ru-examples').click();
      [...page.$('se-state').querySelectorAll('button')].find((b) => b.textContent === 'Forget').click();
      await sleep(40);
      return ['az-error', 'ru-error', 'se-error'].map((id) => page.$(id).textContent);
    """)
    assert out == ["not now"] * 3


def test_a_sample_that_is_too_small_shows_no_estimate() -> None:
    out = run("""
      const page = boot({ 'sequencer-analyze': () => ({ sample: 3, unique: 3, encoding: 'hex', lengths: { min: 32, max: 32 }, fips: null, bits: null,
        patterns: { findings: [], common_prefix: '', common_suffix: '' }, bits_unavailable: 'x', significance: 0.01,
        character: { positions: [], entropy_bits: 1, max_entropy_bits: 1, alphabet_size: 16, positions_compared: 0 },
        verdict: { rating: 'insufficient', estimated_bits: 111, notes: ['n'] } }) });
      page.nav('sequencer'); page.$('seq-tokens').value = 'a\\nb\\nc'; page.$('seq-analyze').click(); await sleep(40);
      return page.$('sequencer').textContent;
    """)
    assert "NOT ENOUGH TOKENS" in out and "111 bits" not in out


def test_graphql_operations_are_searched_in_the_engine() -> None:
    out = run("""
      const asked = [];
      const all = Array.from({ length: 900 }, (_, i) => ({ kind: 'query', name: `op${i}`, signature: `op${i}: Int`, deprecated: false, notable: [] }));
      const page = boot({ 'graphql-describe': () => ({ flow_id: 'f', endpoint: 'http://a/graphql', graphql: true }),
        'graphql-view': async (c) => {
          asked.push(c.search);
          if (c.search === 'op8') await sleep(150);  // the older answer comes last
          const found = all.filter((r) => r.name.includes(c.search));
          return { endpoints: [], job: null, roots: found.slice(0, 400), matched: found.length, total: 900 };
        } });
      page.nav('graphql'); await page.w.ThornhookGraphql.select('f'); await sleep(20);
      const state = () => [page.$('gq-count').textContent, page.$('gq-roots').children.length];
      const type = (text) => { page.$('gq-filter').value = text; page.$('gq-filter').dispatchEvent(new page.w.Event('input')); };
      const first = state();
      type('op8'); await sleep(260); type('op899'); await sleep(450);
      return { first, last: state(), asked: asked.slice(-2) };
    """)
    assert out == {"first": ["900 of 900, the first 400 shown", 400], "last": ["1 of 900", 1], "asked": ["op8", "op899"]}


def test_a_request_without_an_answer_is_given_up() -> None:
    out = run("""
      const page = boot({ silent: () => new Promise(() => {}) }); await sleep(20);
      const wait = page.w.setTimeout; const asked = [];
      page.w.setTimeout = (fn, ms) => { asked.push(ms); return wait(fn, ms / 10000); };
      let error = null;
      await page.w.Thornhook.invoke('silent').catch((e) => { error = e.message; });
      return { asked, error };
    """)
    assert out["asked"] == [300000] and "did not answer within 5 minutes" in out["error"]


def test_a_page_is_tried_in_a_browser_and_the_result_shown() -> None:
    out = run("""
      const flow = { source: 'location.hash', sink: 'innerHTML', severity: 'high', confidence: 'firm', notes: [], from: { snippet: 'a' }, to: { snippet: 'b' }, url: 'https://a.test/app.js' };
      const base = { flow_id: 'f', url: 'https://a.test/', visits: 1, requests: 1, arrives: [], missing: ['https://b.test/x.js (another site, not captured)'], cut: false, error: null, step: 'opening the page', results: [], over: false };
      const done = { ...base, over: true, step: '', results: [{ result: 'runs', source: 'the fragment (#)', sink: 'innerHTML', proof: 'https://a.test/#<img/src/onerror=alert(origin)>' }] };
      const started = [];
      const page = boot({ 'scripts-hosts': () => ({ hosts: [{ host: 'a.test', scripts: 1, secrets: 0, flows: 1, advisories: 0, endpoints: 0 }] }),
        'scripts-host': () => ({ host: 'a.test', scripts: {}, flows: [flow], secrets: [], libraries: {}, advisories: [], maps: [], sinks: {}, sources: {}, listeners: [], endpoints: [] }),
        'dom-start': (p) => { started.push(p.url); return { flow_id: 'f', runs: [base] }; }, 'dom-status': () => ({ runs: started.length ? [done] : [] }) });
      page.nav('scripts'); await sleep(50);
      page.$('scr-hosts').querySelector('tr.clickable').click(); await sleep(50);
      [...page.$('scr-detail').querySelectorAll('button')].find((b) => b.textContent === 'Try in a browser').click(); await sleep(60);
      const first = page.$('scr-tried').textContent; await sleep(1200);
      return { started, first, then: page.$('scr-tried').textContent, images: page.$('scr-tried').querySelectorAll('img').length };
    """)
    assert out["started"] == ["https://a.test/app.js"] and "opening the page" in out["first"]
    assert "script runs" in out["then"] and "#<img/src/onerror=alert(origin)>" in out["then"] and out["images"] == 0
