(function () {
'use strict';
const { invoke } = window.Thornhook;
const $ = (id) => document.getElementById(id);
let request = null; // the captured request in use
let roots = [];
let counts = { matched: 0, total: 0 };
let asked = 0; // the newest question; answers to older ones are dropped
let typing = null;
let timer = null;

function element(tag, props = {}, ...children) {
  const node = Object.assign(document.createElement(tag), props);
  node.append(...children.filter((child) => child !== null && child !== undefined && child !== false));
  return node;
}

function fail(reason) {
  $('gq-error').textContent = reason ? String(reason.message ?? reason) : '';
}

function showRoots() {
  $('gq-count').textContent = counts.total ? `${counts.matched} of ${counts.total}${roots.length < counts.matched ? `, the first ${roots.length} shown` : ''}` : '';
  $('gq-roots').replaceChildren(...roots.map((r) => {
    const button = element('button', { type: 'button', className: 'link mono', textContent: r.name });
    button.addEventListener('click', () => write(r));
    return element('li', { title: r.signature },
      element('span', { className: r.kind === 'mutation' ? 'verdict-unclear' : 'muted', textContent: `${r.kind} ` }), button,
      r.deprecated ? element('span', { className: 'muted', textContent: ' deprecated' }) : null,
      r.notable.length ? element('span', { className: 'ui-error', textContent: ` ${r.notable.join(', ')}` }) : null);
  }));
}

async function write(root) {
  fail(null);
  try {
    const made = await invoke('graphql-write', { endpoint: request.endpoint, kind: root.kind, name: root.name, depth: $('gq-depth').valueAsNumber || 2 });
    $('gq-query').value = made.query;
    $('gq-variables').value = JSON.stringify(made.variables, null, 2);
    $('gq-optional').textContent = made.optional.length ? `Optional: ${made.optional.join(', ')}` : '';
  } catch (reason) {
    fail(reason);
  }
}

function showJob(job) {
  const running = job && !job.done;
  for (const id of ['gq-load', 'gq-check', 'gq-send', 'gq-import']) $(id).disabled = running || !request;
  if (running && !timer) timer = setInterval(poll, 700);
  if (!running) {
    clearInterval(timer);
    timer = null;
  }
  if (!job) return;
  const names = { schema: 'Loading the schema', check: 'Checking', send: 'Sending' };
  if (running) {
    $('gq-result').replaceChildren(element('p', { className: 'muted', textContent: `${names[job.what]}...` }));
  } else if (job.error) {
    $('gq-result').replaceChildren(element('p', { className: 'ui-error', textContent: job.error }));
  } else if (job.what === 'send') {
    $('gq-result').replaceChildren(element('p', { className: 'muted', textContent: `Status ${job.result.status}, ${job.result.ms} ms` }),
      element('pre', { className: 'mono snippet', textContent: job.result.text }));
  } else if (job.what === 'schema') {
    $('gq-result').replaceChildren(element('p', { textContent: `Schema loaded: ${job.result.types} types${job.result.how ? `. The plain query was refused; it worked ${job.result.how}` : ''}.` }));
  } else {
    $('gq-result').replaceChildren(
      ...(job.result.found.length ? job.result.found.map((f) => element('div', {}, element('strong', { className: f.severity === 'medium' ? 'ui-error' : '', textContent: `${f.title} (${f.severity})` }), element('p', { className: 'muted', textContent: f.detail })))
        : [element('p', { textContent: 'Nothing found.' })]),
      ...job.result.notes.map((note) => element('p', { className: 'muted', textContent: `Note: ${note}` })));
  }
}

async function poll() {
  try {
    await refresh();
  } catch (reason) {
    clearInterval(timer);
    timer = null;
    fail(reason);
  }
}

async function refresh() {
  const turn = ++asked;
  const view = await invoke('graphql-view', { endpoint: request?.endpoint, search: $('gq-filter').value });
  if (turn !== asked) return;
  const select = $('gq-endpoints');
  select.replaceChildren(element('option', { value: '', textContent: view.endpoints.length ? 'Loaded schemas...' : 'No schemas yet' }),
    ...view.endpoints.map((e) => element('option', { value: e.flow_id, textContent: e.endpoint, selected: e.endpoint === request?.endpoint })));
  const before = JSON.stringify([roots, counts]);
  roots = view.roots;
  counts = { matched: view.matched, total: view.total };
  if (JSON.stringify([roots, counts]) !== before) showRoots();
  showJob(view.job);
}

async function select(flowId) {
  fail(null);
  try {
    request = await invoke('graphql-describe', { flow_id: flowId });
    $('gq-endpoint').textContent = request.endpoint + (request.graphql ? '' : ' (this request does not look like GraphQL)');
    roots = [];
    counts = { matched: 0, total: 0 };
    showRoots();
    await refresh();
  } catch (reason) {
    fail(reason);
  }
}

async function start(payload) {
  fail(null);
  try {
    showJob((await invoke('graphql-start', { flow_id: request.flow_id, ...payload })).job);
  } catch (reason) {
    fail(reason);
  }
}

let armed = null;
$('gq-send').addEventListener('click', () => {
  const button = $('gq-send');
  const query = $('gq-query').value;
  // The engine decides what is a mutation; this only asks before it has to refuse.
  if (/\bmutation\b/.test(query) && !armed) {
    button.textContent = 'This can change data. Send?';
    armed = setTimeout(() => { armed = null; button.textContent = 'Send'; }, 4000);
    return;
  }
  const confirmed = armed !== null;
  clearTimeout(armed);
  armed = null;
  button.textContent = 'Send';
  void start({ what: 'send', query, variables: $('gq-variables').value || '{}', confirmed });
});
$('gq-query').addEventListener('input', () => {
  clearTimeout(armed);
  armed = null;
  $('gq-send').textContent = 'Send';
});
$('gq-load').addEventListener('click', () => start({ what: 'schema' }));
$('gq-check').addEventListener('click', () => start({ what: 'check' }));
$('gq-filter').addEventListener('input', () => {
  clearTimeout(typing);
  typing = setTimeout(() => refresh().catch(fail), 200);
});
$('gq-endpoints').addEventListener('change', (event) => { if (event.target.value) void select(event.target.value); });
$('gq-import').addEventListener('click', async () => {
  fail(null);
  try {
    await invoke('graphql-import', { flow_id: request.flow_id, text: $('gq-paste').value });
    $('gq-paste').value = '';
    await refresh();
  } catch (reason) {
    fail(reason);
  }
});

window.ThornhookGraphql = { refresh: () => refresh().catch(fail), select };
})();
