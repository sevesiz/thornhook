(function () {
'use strict';
const { invoke } = window.Thornhook;
const $ = (id) => document.getElementById(id);
let selected = null;

function element(tag, props = {}, ...children) {
  const node = Object.assign(document.createElement(tag), props);
  node.append(...children.filter((child) => child !== null && child !== undefined && child !== false));
  return node;
}

function fail(reason) {
  $('scr-error').textContent = reason ? String(reason.message ?? reason) : '';
}

function table(headers, rows) {
  return element('table', { className: 'grid' },
    element('thead', {}, element('tr', {}, ...headers.map((h) => element('th', { textContent: h })))),
    element('tbody', {}, ...rows.map((cells) => element('tr', {}, ...cells.map((cell) =>
      cell instanceof Node ? element('td', {}, cell) : element('td', { textContent: String(cell ?? '') }))))));
}

function section(title, count, ...content) {
  const details = element('details', { open: count > 0 && count < 50 },
    element('summary', { textContent: `${title} (${count})` }), ...content);
  return details;
}

function secretsBlock(secrets) {
  return section('Secrets', secrets.length, table(['Kind', 'Value', 'Where', 'Context'], secrets.map((s) => [
    element('span', { className: s.severity === 'high' ? 'ui-error' : '', textContent: `${s.kind} (${s.severity}, ${s.confidence})` }),
    element('span', { className: 'mono', textContent: s.value }),
    element('span', { className: 'mono muted snippet', textContent: s.url ?? '' }),
    element('span', { className: 'mono muted snippet', textContent: s.snippet }),
  ])));
}

function endpointsBlock(endpoints) {
  const area = element('textarea', { className: 'ui-input mono endpoints', rows: Math.min(20, Math.max(3, endpoints.length)), readOnly: true });
  area.value = endpoints.join('\n');
  return section('Endpoints', endpoints.length,
    element('p', { className: 'muted', textContent: 'Paths and URLs written in the code. Select and copy, or use them as a Fuzzer wordlist.' }), area);
}

function domBlock(sinks, sources, listeners) {
  const sinkRows = Object.entries(sinks).map(([name, s]) => [name, s.count ?? '', element('span', { className: 'mono muted snippet', textContent: s.example ?? (s.examples ?? [])[0] ?? '' })]);
  const unchecked = listeners.filter((l) => !l.checks_origin);
  return section('DOM sinks and sources', sinkRows.length + unchecked.length,
    table(['Sink', 'Count', 'Example'], sinkRows),
    element('p', { className: 'muted', textContent: `Sources read: ${Object.entries(sources).map(([k, v]) => `${k} (${v})`).join(', ') || 'none'}` }),
    listeners.length ? table(['postMessage listener', 'Checks origin'], listeners.map((l) => [
      element('span', { className: 'mono muted snippet', textContent: l.snippet }),
      element('span', { className: l.checks_origin ? '' : 'ui-error', textContent: l.checks_origin ? 'yes' : 'no' }),
    ])) : null);
}

const RESULTS = { runs: 'script runs', 'after a click': 'script runs after a click', redirect: 'open redirect', 'held back': 'held back by the Content-Security-Policy' };
let watching = null, mine = null;

// Opens the page in a headless browser: at url, or with the script at url, or captured as flow_id.
async function tryPage(button, what) {
  fail(null);
  button.disabled = true;
  try {
    const started = await invoke('dom-start', what);
    mine = started.flow_id;
    showTried(started.runs);
  } catch (reason) {
    fail(reason);
  } finally {
    button.disabled = false;
  }
}

function tryButton(what) {
  const button = element('button', { type: 'button', textContent: 'Try in a browser', title: 'Opens the page in a headless browser and tries whether script of an attacker runs. Sends GET requests at your request rate.' });
  button.addEventListener('click', () => tryPage(button, what));
  return button;
}

function triedBlock(run) {
  const mono = (text) => element('span', { className: 'mono snippet', textContent: text });
  const state = run.error ? `Stopped: ${run.error}` : !run.over ? `Working: ${run.step}` : run.results.length ? '' :
    `Nothing ran.${run.arrives.length ? ' What an attacker sets does arrive, but not in a form that runs.' : ''}${run.cut ? ' Not everything was tried: the page took too long.' : ''}`;
  return element('details', { open: run.flow_id === mine || run.results.length > 0 },
    element('summary', { textContent: `${run.url} (${run.over ? run.results.length ? [...new Set(run.results.map((r) => RESULTS[r.result]))].join(', ') : run.error ? 'stopped' : 'nothing ran' : 'working'})` }),
    element('p', { className: run.error ? 'ui-error' : 'muted', textContent: `${state} Opened ${run.visits} times, ${run.requests} requests sent.${run.views ? ` Looked through ${run.views} views.` : ''}${{ used: ' Opened with the newest login token in the history.', accepted: ' Signed in with the newest login token in the history.', refused: ' The newest login token in the history was refused: views that need a login may have been missed.' }[run.login] || ''}`.trim() }),
    run.results.length ? table(['Result', 'From', 'To', 'To repeat it'], run.results.map((r) => [
      element('span', { className: r.result === 'held back' ? '' : 'ui-error', textContent: RESULTS[r.result] ?? r.result }), r.source, r.sink, mono(r.proof)])) : null,
    !run.results.length && run.arrives.length ? table(['Arrives from', 'At'], run.arrives.map((a) => [a.source, a.sink])) : null,
    run.missing.length ? element('details', {}, element('summary', { textContent: `The page did without (${run.missing.length})` }), ...run.missing.map((m) => element('div', {}, mono(m)))) : null);
}

function showTried(runs) {
  $('scr-tried').replaceChildren(...(runs.length ? [element('h3', { textContent: 'Tried in a browser' }), ...runs.slice(0, 10).map(triedBlock)] : []));
  clearTimeout(watching);
  if (runs.some((r) => !r.over)) watching = setTimeout(async () => {
    try {
      showTried((await invoke('dom-status')).runs);
    } catch (reason) {
      fail(reason);
    }
  }, 1000);
}

function flowsBlock(flows, complete = true) {
  const place = (p) => element('span', { className: 'mono snippet', textContent: (p.line ? `${p.line}: ` : '') + p.snippet });
  return section('DOM XSS: from the attacker to a sink', flows.length,
    complete ? null : element('p', { className: 'muted', textContent: 'Not followed to the end: the script is too large or could not be read in full.' }),
    flows.length ? table(['From', 'To', 'Severity', 'Way', 'Keep in mind'], flows.map((f) => [
      f.source, element('span', { className: f.severity === 'high' ? 'ui-error' : '', textContent: f.sink }), `${f.severity}, ${f.confidence}`,
      element('div', {}, ...[f.from, ...(f.steps || []), f.to].map((p) => element('div', {}, place(p))),
        ...(f.url ? [element('div', { className: 'muted', textContent: f.url }), tryButton({ url: f.url })] : [])),
      f.notes.join(' ')])) : null);
}

function librariesBlock(libraries, advisories) {
  const list = Array.isArray(libraries) ? libraries : Object.entries(libraries).map(([name, version]) => ({ name, version }));
  return section('Libraries', list.length,
    table(['Library', 'Version'], list.map((l) => [l.name, l.version])),
    advisories.length ? table(['Advisory', 'Severity', 'Fixed in', 'Summary'], advisories.map((a) => [
      `${a.library} ${a.version}: ${a.id}`, a.severity, a.unfixed || a.id === 'EOL' ? '-' : a.below, a.summary])) : null);
}

function mapsBlock(maps) {
  return section('Source maps', maps.length, table(['URL', 'Files', 'Original source'], maps.map((m) => [
    element('span', { className: 'mono snippet', textContent: m.url }), m.sources, m.has_contents ? `yes, ${m.content_bytes} chars` : 'no'])));
}

async function showHost(host) {
  selected = host;
  for (const row of $('scr-hosts').querySelectorAll('tr.clickable')) row.classList.toggle('active', row.dataset.host === host);
  fail(null);
  try {
    const d = await invoke('scripts-host', { host });
    const scripts = Object.entries(d.scripts).map(([url, s]) => [
      element('span', { className: 'mono snippet', textContent: url }), s.bytes, s.secrets, s.endpoints, s.sinks,
      s.source_map ? element('span', { className: 'mono', textContent: s.source_map }) : '']);
    $('scr-detail').replaceChildren(
      element('h3', { textContent: d.host }),
      flowsBlock(d.flows),
      secretsBlock(d.secrets),
      librariesBlock(d.libraries, d.advisories),
      mapsBlock(d.maps),
      domBlock(d.sinks, d.sources, d.listeners),
      endpointsBlock(d.endpoints),
      ...(d.not_read_in_full ? [section('Only the first 1 MB was read', Object.keys(d.not_read_in_full).length,
        table(['URL'], Object.keys(d.not_read_in_full).map((url) => [element('span', { className: 'mono snippet', textContent: url })])))] : []),
      section('Scripts', scripts.length, table(['URL', 'Bytes', 'Secrets', 'Endpoints', 'Sinks', 'Source map'], scripts)),
    );
  } catch (reason) {
    fail(reason);
  }
}

async function refresh() {
  fail(null);
  try {
    const { hosts } = await invoke('scripts-hosts');
    const rows = hosts.map((h) => {
      const row = element('tr', { className: 'clickable' },
        element('td', { textContent: h.host }),
        element('td', { textContent: String(h.scripts) }),
        element('td', { className: h.secrets ? 'ui-error' : '', textContent: String(h.secrets) }),
        element('td', { className: h.flows ? 'ui-error' : '', textContent: String(h.flows) }),
        element('td', { className: h.advisories ? 'ui-error' : '', textContent: String(h.advisories) }),
        element('td', { textContent: String(h.endpoints) }));
      row.dataset.host = h.host;
      row.addEventListener('click', () => showHost(h.host));
      return row;
    });
    $('scr-hosts').replaceChildren(
      element('thead', {}, element('tr', {}, ...['Host', 'Scripts', 'Secrets', 'DOM XSS', 'Advisories', 'Endpoints'].map((h) => element('th', { textContent: h })))),
      element('tbody', {}, ...(rows.length ? rows : [element('tr', {}, element('td', { className: 'muted', colSpan: 6, textContent: 'Nothing yet. Browse an in-scope site through the proxy.' }))])));
    if (selected && hosts.some((h) => h.host === selected)) await showHost(selected);
    showTried((await invoke('dom-status').catch(() => ({ runs: [] }))).runs); // the module can be switched off
  } catch (reason) {
    fail(reason);
  }
}

async function analyzeFlow(flowId) {
  fail(null);
  $('scr-detail').replaceChildren(element('p', { className: 'muted', textContent: 'Analyzing...' }));
  try {
    const r = await invoke('scripts-analyze-flow', { flow_id: flowId });
    if (r.kind === 'source_map') {
      const m = r.source_map;
      $('scr-detail').replaceChildren(element('h3', { textContent: r.url }),
        mapsBlock([{ url: r.url, ...m }]), secretsBlock(m.secrets), endpointsBlock(m.endpoints),
        section('Files', m.sample_sources.length, element('ul', {}, ...m.sample_sources.map((s) => element('li', { className: 'mono', textContent: s })))));
      return;
    }
    $('scr-detail').replaceChildren(
      element('h3', { textContent: r.url }),
      element('p', { className: 'muted', textContent: `${r.kind}, ${r.bytes} characters${r.inline_scripts !== null ? `, ${r.inline_scripts} inline scripts` : ''}${r.source_map ? `, source map: ${r.source_map}` : ''}` }),
      tryButton(r.kind === 'html' ? { flow_id: flowId } : { url: r.url }),
      flowsBlock(r.dom.flows, r.dom.flows_complete),
      secretsBlock(r.secrets),
      librariesBlock(r.libraries, r.advisories),
      domBlock(r.dom.sinks, r.dom.sources, r.dom.message_listeners),
      endpointsBlock(r.endpoints),
    );
  } catch (reason) {
    $('scr-detail').replaceChildren();
    fail(reason);
  }
}

$('scr-refresh').addEventListener('click', refresh);
// Two clicks: the sandbox has no confirm() dialog, and this deletes the summary.
let armed = null;
$('scr-forget').addEventListener('click', async () => {
  const button = $('scr-forget');
  if (!armed) {
    button.textContent = 'Click again to clear';
    armed = setTimeout(() => { armed = null; button.textContent = 'Clear summary'; }, 4000);
    return;
  }
  clearTimeout(armed);
  armed = null;
  button.textContent = 'Clear summary';
  try {
    await invoke('scripts-forget');
  } catch (reason) {
    fail(reason);
    return;
  }
  selected = null;
  $('scr-detail').replaceChildren();
  await refresh();
});

window.ThornhookScripts = { refresh, analyzeFlow };
})();
