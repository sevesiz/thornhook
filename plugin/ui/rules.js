(function () {
'use strict';
const { invoke } = window.Thornhook;
const $ = (id) => document.getElementById(id);
let saved = null;
let flow = null;
let timer = null;
let armed = null; // the rule whose button asks for a second click
let armedTimer = null;

function element(tag, props = {}, ...children) {
  const node = Object.assign(document.createElement(tag), props);
  node.append(...children.filter((child) => child !== null && child !== undefined && child !== false));
  return node;
}

function fail(reason) {
  $('ru-error').textContent = reason ? String(reason.message ?? reason) : '';
}

// An error on one input does not end the others.
const finished = (attempt) => attempt.over || attempt.done >= attempt.total;

function outcome(attempt) {
  if (!attempt) return element('td', {});
  if (attempt.error) return element('td', { className: 'ui-error snippet', textContent: attempt.error });
  if (attempt.matched.length) return element('td', { className: 'verdict-bypassed snippet', textContent: `matched: ${attempt.matched[0]}` });
  return element('td', { className: 'muted', textContent: finished(attempt) ? 'no match' : `${attempt.done} of ${attempt.total}` });
}

function showList(tries = {}) {
  $('ru-list').replaceChildren(saved.rules.length ? element('table', { className: 'grid' },
    element('thead', {}, element('tr', {}, ...['Rule', 'Type', 'Severity', '', 'Result'].map((h) => element('th', { textContent: h })))),
    element('tbody', {}, ...saved.rules.map((rule) => {
      const button = element('button', { type: 'button', textContent: armed === rule.id && flow ? `Send ${flow.method} repeatedly?` : 'Try', disabled: !flow });
      button.dataset.rule = rule.id;
      button.addEventListener('click', () => attempt(rule, button));
      return element('tr', {},
        element('td', {}, element('span', { textContent: rule.name }), element('div', { className: 'mono muted', textContent: rule.enabled ? rule.id : `${rule.id} (off)` })),
        element('td', { textContent: rule.type }), element('td', { textContent: rule.severity }),
        element('td', {}, button), outcome(tries[rule.id]));
    }))) : element('p', { className: 'muted', textContent: 'No rules yet.' }));
  clearInterval(timer);
  timer = Object.values(tries).every(finished) ? null : setInterval(progress, 1000);
}

async function progress() {
  try {
    showList(flow ? (await invoke('rules-progress', { flow_id: flow.id })).tries : {});
  } catch (reason) {
    clearInterval(timer);
    fail(reason);
  }
}

function arm(ruleId) {
  clearTimeout(armedTimer);
  armed = ruleId;
  for (const button of $('ru-list').querySelectorAll('button')) {
    button.textContent = button.dataset.rule === armed ? `Send ${flow.method} repeatedly?` : 'Try';
  }
  armedTimer = armed === null ? null : setTimeout(() => arm(null), 4000);
}

async function attempt(rule, button) {
  fail(null);
  // Two clicks before a request that can change data is sent many times.
  const unsafe = rule.type === 'input' && !flow.reads_only;
  if (unsafe && armed !== rule.id) {
    arm(rule.id);
    return;
  }
  arm(null);
  button.disabled = true;
  try {
    showList((await invoke('rules-try', { rule: rule.id, flow_id: flow.id, allow_unsafe: unsafe })).tries);
  } catch (reason) {
    fail(reason);
    button.disabled = false;
  }
}

async function refresh() {
  try {
    const first = saved === null;
    // Text being edited is kept; the first load fills the editor.
    const edited = !first && $('ru-text').value !== saved.text;
    saved = await invoke('rules-view');
    if (!edited) $('ru-text').value = saved.text;
    if (saved.refused?.length) fail(`Not used: ${saved.refused.join('; ')}`);
    await progress();
  } catch (reason) {
    fail(reason);
  }
}

async function select(id) {
  fail(null);
  arm(null);
  flow = null;
  try {
    flow = { id, ...(await invoke('rules-describe', { flow_id: id })) };
    $('ru-flow').textContent = `Try on: ${flow.method} ${flow.url} (${flow.status})`;
  } catch (reason) {
    fail(reason);
  }
  await refresh();
}

$('ru-save').addEventListener('click', async () => {
  fail(null);
  try {
    saved = await invoke('rules-save', { text: $('ru-text').value });
    await progress();
  } catch (reason) {
    fail(reason);
  }
});
$('ru-examples').addEventListener('click', async () => {
  fail(null);
  try {
    const examples = (await invoke('rules-examples')).text;
    const text = $('ru-text').value.trimEnd();
    $('ru-text').value = (text ? `${text}\n---\n` : '') + examples;
  } catch (reason) {
    fail(reason);
  }
});
$('ru-revert').addEventListener('click', () => {
  fail(null);
  if (saved) $('ru-text').value = saved.text;
});

window.ThornhookRules = { refresh, select };
})();
