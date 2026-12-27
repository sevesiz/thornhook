(function () {
'use strict';
const { invoke } = window.Thornhook;
const $ = (id) => document.getElementById(id);
let view = null;
let pendingLogin = null;
let editorLoaded = false;
let edited = false; // typed but not saved: only Save and Reload replace it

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
  if (!editorLoaded || (!keepEditor && !edited)) $('se-rules').value = JSON.stringify(view.rules, null, 2);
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
    forget.addEventListener('click', async () => {
      fail(null);
      try {
        show(await invoke('session-forget', { rule: rule.id }), { keepEditor: true });
      } catch (reason) {
        fail(reason);
      }
    });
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
    return true;
  } catch (reason) {
    fail(reason);
    return false;
  }
}

function editorRules() {
  const rules = JSON.parse($('se-rules').value || '[]');
  if (!Array.isArray(rules)) throw new Error('the rules are a JSON list');
  return rules;
}

function pickLogin(flowId) {
  pendingLogin = flowId;
  $('se-login-flow').textContent = flowId;
  void refresh({ keepEditor: true }).then(() => {
    if (view && !view.rules.length) fail('Add a rule first, then use the login request again.');
  });
}

$('se-rules').addEventListener('input', () => { edited = true; });
$('se-save').addEventListener('click', async () => {
  let rules;
  try {
    rules = editorRules();
  } catch (reason) {
    fail(`Not valid JSON: ${reason.message}`);
    return;
  }
  const text = $('se-rules').value;
  if (!(await save(rules)) || $('se-rules').value !== text) return; // refused, or typed on meanwhile
  edited = false;
  show(view);
});
$('se-example').addEventListener('click', () => {
  $('se-rules').value = JSON.stringify(EXAMPLE, null, 2);
  edited = true;
});
$('se-reload').addEventListener('click', () => {
  fail(null);
  edited = false;
  void refresh();
});
$('se-login-set').addEventListener('click', async () => {
  const ruleId = $('se-login-rule').value;
  const withLogin = (rules, login) => rules.map((rule) => (rule.id === ruleId ? { ...rule, login } : rule));
  const login = pendingLogin;
  let text = null;
  if (edited) {
    try { // the text being edited gets the login too, or saving it later would remove it
      text = JSON.stringify(withLogin(editorRules(), login), null, 2);
    } catch (reason) {
      fail(`The text being edited is not valid JSON (${reason.message}). Correct or reload it first.`);
      return;
    }
  }
  if (!(await save(withLogin(view.rules, login)))) return;
  pendingLogin = null;
  $('se-login-pick').hidden = true;
  if (text !== null) $('se-rules').value = text;
});

window.ThornhookSession = { refresh, pickLogin };
})();
