// Loads the real plugin/ui page in jsdom, with a scripted host in place of Lanius.
const fs = require('fs'), path = require('path'), { createRequire } = require('module');
const { JSDOM } = createRequire(path.join(process.env.LANIUS_UI, 'package.json'))('jsdom');
const UI = path.join(__dirname, '..', 'plugin', 'ui');

exports.boot = function (handlers) { // handlers[action](payload) -> value or Promise
  const html = fs.readFileSync(path.join(UI, 'index.html'), 'utf8');
  const scripts = [...html.matchAll(/<script[^>]*src="([^"]+)"/g)].map((m) => m[1]);
  const w = new JSDOM(html.replace(/<script.*?<\/script>/g, ''), { runScripts: 'outside-only', pretendToBeVisual: true }).window;
  const answer = (data) => {
    const event = new w.MessageEvent('message', { data });
    Object.defineProperty(event, 'source', { value: host });
    w.dispatchEvent(event);
  };
  const quiet = { 'theme.get': {}, 'context.get': {}, status: { version: '0', sdk: '1.8', requests_per_second: 5, jitter_percent: 50, modules: [] },
    pace: { paused_for: 0, reason: '', speed_percent: 100 } };
  const host = { async postMessage(m) {
    const name = m.method === 'actions.invoke' ? m.params.action.split('.').pop() : m.method;
    try {
      const result = handlers[name] ? await handlers[name](m.params.context) : quiet[name];
      if (result === undefined) throw new Error(`no handler for ${name}`);
      answer({ type: 'lanius.response', id: m.id, result: JSON.parse(JSON.stringify(result)) });
    } catch (error) {
      answer({ type: 'lanius.response', id: m.id, error: error.message });
    }
  } };
  w.testHost = host;
  for (const name of scripts) w.eval(`(function (parent) {${fs.readFileSync(path.join(UI, name), 'utf8')}\n})(window.testHost)`);
  return { w, $: (id) => w.document.getElementById(id), nav: (p) => w.document.querySelector(`#nav [data-panel=${p}]`).click() };
};
exports.sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
exports.run = (main) => main().then((out) => { console.log(JSON.stringify(out)); process.exit(0); }, (error) => { console.error(error); process.exit(1); });
