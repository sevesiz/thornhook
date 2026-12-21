(function () {
'use strict';
const { invoke } = window.Thornhook;
const $ = (id) => document.getElementById(id);
let view = null;
let pendingLogin = null;
let editorLoaded = false;

const EXAMPLE = [{
  id: 'app',
  name: 'App session',
  enabled: true,
  hosts: ['app.example.com'],
  tools: ['replay', 'fuzzer'],
  jar: true,
  extract: [
    { name: 'csrf', pattern: 'name="csrf_token" value="([^"]+)"', from: 'body' },
  ],
  set: [
    { kind: 'header', name: 'X-CSRF-Token', value: '{{csrf}}' },
    { kind: 'form', name: 'csrf_token', value: '{{csrf}}' },
  ],
  expired: { status: [401], pattern: '(?i)session (has )?expired', login_redirect: true },
  login: null,
}];

function element(tag, props = {}, ...children) {
  const node = Object.assign(document.createElement(tag), props);
  node.append(...children.filter((child) => child !== null && child !== undefined && child !== false));
  return node;
}

function fail(reason) {
  $('se-error').textContent = reason ? String(reason.message ?? reason) : '';
}

function show(next, { keepEditor = false } = {}) {
  view = next;
  // Never leave the editor empty while rules exist: Save would delete them.
  if (!keepEditor || !editorLoaded) $('se-rules').value = JSON.stringify(view.rules, null, 2);
  editorLoaded = true;
  $('se-state').replaceChildren(...(view.rules.length ? view.rules.map((rule) => {
    const state = view.state[rule.id] ?? { jar: {}, values: {} };
    const login = element('button', { type: 'button', textContent: 'Log in now', disabled: !rule.login });
    login.addEventListener('click', async () => {
      fail(null);
      login.disabled = true;
      try {
        await invoke('session-login', { rule: rule.id });
      } catch (reason) {
        fail(reason);
      }
      await refresh({ keepEditor: true });
    });
    const forget = element('button', { type: 'button', textContent: 'Forget' });
    forget.addEventListener('click', async () => show(await invoke('session-forget', { rule: rule.id }), { keepEditor: true }));
    const pairs = (map) => Object.entries(map).map(([k, v]) => `${k} = ${v}`).join('\n') || '(none yet)';
    return element('details', { open: true },
      element('summary', { textContent: `${rule.name} (${rule.id})${rule.enabled ? '' : ', off'}: ${rule.hosts.join(', ')} for ${rule.tools.join(', ')}` }),
      element('p', { className: 'muted', textContent: rule.login ? `Login request: ${rule.login}` : 'No login request: pick one with "Use as Thornhook login request" in HTTP history.' }),
      element('div', { className: 'row' }, login, forget),
      element('pre', { className: 'mono', textContent: `Cookies\n${pairs(state.jar)}\n\nValues\n${pairs(state.values)}` }));
  }) : [element('p', { className: 'muted', textContent: 'No rules yet.' })]));
  $('se-events').replaceChildren(...view.events.slice(0, 50).map((event) => element('li', {
    textContent: `${new Date(event.at * 1000).toLocaleTimeString()} ${event.rule ?? ''} ${event.message}`,
  })));
  const select = $('se-login-rule');
  select.replaceChildren(...view.rules.map((rule) => element('option', { value: rule.id, textContent: rule.name })));
  $('se-login-pick').hidden = !pendingLogin || !view.rules.length;
}

async function refresh(options = {}) {
  try {
    show(await invoke('session-view'), options);
  } catch (reason) {
    fail(reason);
  }
}

async function save(rules) {
  fail(null);
  try {
    show(await invoke('session-save', { rules }));
  } catch (reason) {
    fail(reason);
  }
}

function pickLogin(flowId) {
  pendingLogin = flowId;
  $('se-login-flow').textContent = flowId;
  void refresh({ keepEditor: true }).then(() => {
    if (view && !view.rules.length) fail('Add a rule first, then use the login request again.');
  });
}

$('se-save').addEventListener('click', () => {
  let rules;
  try {
    rules = JSON.parse($('se-rules').value || '[]');
    if (!Array.isArray(rules)) throw new Error('the rules are a JSON list');
  } catch (reason) {
    fail(`Not valid JSON: ${reason.message}`);
    return;
  }
  void save(rules);
});
$('se-example').addEventListener('click', () => {
  $('se-rules').value = JSON.stringify(EXAMPLE, null, 2);
});
$('se-reload').addEventListener('click', () => refresh());
$('se-login-set').addEventListener('click', () => {
  const ruleId = $('se-login-rule').value;
  const rules = view.rules.map((rule) => (rule.id === ruleId ? { ...rule, login: pendingLogin } : rule));
  pendingLogin = null;
  void save(rules);
});

window.ThornhookSession = { refresh, pickLogin };
})();
