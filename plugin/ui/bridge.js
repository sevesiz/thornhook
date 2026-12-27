(function () {
'use strict';
// Host bridge for a sandboxed Lanius view: requests, own actions, theme.
// The frame has an opaque origin and no network, so everything goes through
// postMessage to the host, which answers only for this plugin.

const PLUGIN = 'sevesiz.thornhook';

const LIMIT = 5 * 60 * 1000; // an engine that hangs would leave the page waiting for ever

let nextId = 1;
const pending = new Map();
const themeListeners = [];

window.addEventListener('message', (event) => {
  if (event.source !== parent) return;
  const message = event.data;
  if (!message || typeof message !== 'object') return;
  if (message.type === 'lanius.theme.changed') {
    applyTheme(message.theme);
    return;
  }
  if (message.type !== 'lanius.response') return;
  const handler = pending.get(message.id);
  if (!handler) return;
  pending.delete(message.id);
  clearTimeout(handler.timer);
  if (message.error) handler.reject(new Error(String(message.error)));
  else handler.resolve(message.result);
});

function request(method, params = {}) {
  const id = `thornhook-${nextId++}`;
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      pending.delete(id);
      reject(new Error('Lanius did not answer within 5 minutes. It may still be working on this: look again before you repeat it.'));
    }, LIMIT);
    pending.set(id, { resolve, reject, timer });
    parent.postMessage({ type: 'lanius.request', plugin: PLUGIN, id, method, params }, '*');
  });
}

function invoke(action, payload = {}) {
  return request('actions.invoke', {
    action: `${PLUGIN}.${action}`,
    context: { location: 'plugin', ...payload },
  });
}

function applyTheme(theme) {
  if (!theme || typeof theme !== 'object') return;
  const root = document.documentElement;
  let shared = document.getElementById('host-css');
  if (!shared) {
    shared = document.createElement('style');
    shared.id = 'host-css';
    document.head.prepend(shared);
  }
  shared.textContent = typeof theme.css === 'string' ? theme.css : '';
  for (const [name, value] of Object.entries(theme.variables ?? {})) {
    if (name.startsWith('--') && typeof value === 'string') root.style.setProperty(name, value);
  }
  if (typeof theme.colorScheme === 'string') root.style.colorScheme = theme.colorScheme;
  for (const listener of themeListeners) listener(theme);
}

async function loadTheme() {
  try {
    applyTheme(await request('theme.get'));
  } catch {
    // An older host without theme.get keeps the browser defaults.
  }
}

window.Thornhook = { PLUGIN, request, invoke, loadTheme, onTheme: (fn) => themeListeners.push(fn) };
})();
