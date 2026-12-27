(function () {
'use strict';
const { invoke } = window.Thornhook;
const $ = (id) => document.getElementById(id);
let view = null;
let timer = null;

function element(tag, props = {}, ...children) {
  const node = Object.assign(document.createElement(tag), props);
  node.append(...children.filter((child) => child !== null && child !== undefined && child !== false));
  return node;
}

function fail(reason) {
  $('ra-error').textContent = reason ? String(reason.message ?? reason) : '';
}

function runBlock(run, open) {
  const title = `${new Date(run.at * 1000).toLocaleTimeString()}: ${run.total} ${run.together ? 'at once' : 'one after another'}${run.version ? `, ${run.version}` : ''}`;
  const kinds = run.kinds.map((k) => element('div', {}, element('strong', { textContent: `${k.count} x ` }),
    k.error ?? `status ${k.status}, ${k.length} bytes`));
  return element('details', { open },
    element('summary', { textContent: `${title}${run.done ? '' : ', running'}` }),
    run.error ? element('p', { className: 'ui-error', textContent: run.error }) : null,
    ...kinds,
    run.answers.length ? element('table', { className: 'grid' },
      element('thead', {}, element('tr', {}, ...['Request', 'Status', 'Bytes', 'After', 'Response'].map((h) => element('th', { textContent: h })))),
      element('tbody', {}, ...run.answers.map((a) => element('tr', {},
        element('td', { className: 'mono', textContent: a.request }), element('td', { textContent: a.status ?? '-' }),
        element('td', { textContent: a.length }), element('td', { textContent: a.ms === null ? '-' : `${a.ms} ms` }),
        element('td', { className: a.error ? 'ui-error snippet' : 'mono muted snippet', textContent: a.error ?? a.text }))))) : null);
}

function show(next) {
  view = next;
  if (armed && armed.what !== summary()) { clearTimeout(armedTimer); armed = null; } // it asked about something else
  $('ra-entries').replaceChildren(view.entries.length ? element('table', { className: 'grid' },
    element('thead', {}, element('tr', {}, ...['Copies', 'Request', ''].map((h) => element('th', { textContent: h })))),
    element('tbody', {}, ...view.entries.map((entry) => {
      const copies = element('input', { type: 'number', min: 1, max: view.limit, value: entry.copies, className: 'pace-size' });
      copies.addEventListener('change', () => change(entry.flow_id, copies.valueAsNumber));
      const remove = element('button', { type: 'button', textContent: 'Remove' });
      remove.addEventListener('click', () => change(entry.flow_id, 0));
      return element('tr', {}, element('td', {}, copies),
        element('td', { className: 'mono snippet', textContent: `${entry.method} ${entry.url} (${entry.status})` }), element('td', {}, remove));
    }))) : element('p', { className: 'muted', textContent: 'none: use "Add to Thornhook race" in HTTP history' }));
  $('ra-agents').checked = view.agents;
  const ready = !view.busy && view.total >= 2 && view.total <= view.limit;
  for (const [id, words] of [['ra-together', 'at once'], ['ra-turn', 'one after another']]) {
    $(id).disabled = !ready;
    if (armed?.id !== id) $(id).textContent = `Send ${view.total} ${words}`;
  }
  $('ra-over').hidden = view.total <= view.limit;
  $('ra-over').textContent = `at most ${view.limit} requests`;
  $('ra-runs').replaceChildren(...(view.runs.length ? view.runs.map((run, i) => runBlock(run, i < 2)) : [element('p', { className: 'muted', textContent: 'No races yet.' })]));
  clearInterval(timer);
  timer = view.busy ? setInterval(refresh, 700) : null;
}

async function refresh() {
  try {
    show(await invoke('race-view'));
  } catch (reason) {
    clearInterval(timer);
    fail(reason);
  }
}

async function change(flowId, copies) {
  fail(null);
  disarm();
  try {
    show(await invoke('race-group', { copies: { [flowId]: copies } }));
  } catch (reason) {
    fail(reason);
    await refresh();
  }
}

// Every send takes a second click, on a button that says what will happen.
let armed = null;
let armedTimer = null;
const summary = () => JSON.stringify(view.entries.map((entry) => [entry.flow_id, entry.copies]));
function disarm() {
  clearTimeout(armedTimer);
  armed = null;
  if (view) show(view);
}
async function send(id, together) {
  fail(null);
  if (armed?.id !== id) {
    disarm();
    armed = { id, total: view.total, what: summary() };
    const methods = [...new Set(view.entries.map((entry) => entry.method))].join(', ');
    $(id).textContent = `Really send ${view.total} ${methods} requests to ${view.entries[0].url.split('/')[2]}?`;
    armedTimer = setTimeout(disarm, 5000);
    return;
  }
  const confirmed = armed.total;
  disarm();
  try {
    show(await invoke('race-start', { together, confirmed }));
  } catch (reason) {
    fail(reason);
  }
}
$('ra-together').addEventListener('click', () => send('ra-together', true));
$('ra-turn').addEventListener('click', () => send('ra-turn', false));

$('ra-agents').addEventListener('change', async () => {
  try { show(await invoke('race-agents', { allowed: $('ra-agents').checked })); fail(null); } catch (reason) { fail(reason); void refresh(); }
});
window.ThornhookRace = { refresh };
})();
