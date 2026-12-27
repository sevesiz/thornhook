(function () {
'use strict';
const { invoke } = window.Thornhook;
const $ = (id) => document.getElementById(id);
let state = null;
let timer = null;
let edited = false; // settings typed but not saved yet: a refresh leaves them alone

function element(tag, props = {}, ...children) {
  const node = Object.assign(document.createElement(tag), props);
  node.append(...children.filter((child) => child !== null && child !== undefined && child !== false));
  return node;
}

function fail(reason) {
  $('az-error').textContent = reason ? String(reason.message ?? reason) : '';
}

function lines(id) {
  return $(id).value.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
}

function showState(next) {
  state = next;
  if (!edited) {
    $('az-hosts').value = state.hosts.join('\n');
    $('az-detector').value = state.detector;
    $('az-anon').checked = state.anonymous;
    $('az-unsafe').checked = state.unsafe_methods;
  }
  $('az-run').textContent = state.running ? 'Stop' : 'Start';
  const s = state.stats;
  $('az-stats').textContent = `${state.running ? 'Running' : 'Stopped'}: ${s.tested} tested, ${s.waiting} waiting, ${s.skipped} skipped, ${s.dropped} dropped (queue full)`;
  $('az-profiles').replaceChildren(...state.profiles.map((profile) => {
    const edit = element('button', { type: 'button', className: 'link', textContent: `${profile.name} (${profile.id})` });
    edit.addEventListener('click', () => editProfile(profile.id));
    const remove = element('button', { type: 'button', className: 'link', textContent: 'remove' });
    remove.addEventListener('click', () => save({ profiles: state.profiles.filter((p) => p.id !== profile.id) }));
    return element('li', {}, edit, element('span', { className: 'muted mono', textContent: ` ${profile.set.map(([k, v]) => `${k}: ${v}`).join('; ')} ` }), ' ', remove);
  }));
  clearInterval(timer);
  timer = state.running ? setInterval(() => { if (!$('authz').hidden) void refresh(); }, 3000) : null;
}

async function save(patch) {
  fail(null);
  try {
    showState(await invoke('authz-save', patch));
  } catch (reason) {
    fail(reason);
  }
}

const settings = () => ({
  hosts: lines('az-hosts'), detector: $('az-detector').value, anonymous: $('az-anon').checked, unsafe_methods: $('az-unsafe').checked,
});

async function saveSettings(patch = {}) {
  const sent = settings();
  fail(null);
  try {
    const next = await invoke('authz-save', { ...sent, ...patch });
    edited = JSON.stringify(settings()) !== JSON.stringify(sent); // typed on while it was saved
    showState(next);
  } catch (reason) {
    fail(reason);
  }
}

async function editProfile(id) {
  fail(null);
  try {
    const profile = await invoke('authz-profile', { id });
    $('az-pid').value = profile.id;
    $('az-pname').value = profile.name;
    $('az-pset').value = profile.set.map(([k, v]) => `${k}: ${v}`).join('\n');
    $('az-premove').value = profile.remove.join('\n');
  } catch (reason) {
    fail(reason);
  }
}

function profileFromForm() {
  const set = lines('az-pset').map((line) => {
    const at = line.indexOf(':');
    if (at < 1) throw new Error(`"${line}" is not "Name: value"`);
    return [line.slice(0, at).trim(), line.slice(at + 1).trim()];
  });
  return { id: $('az-pid').value.trim(), name: $('az-pname').value.trim(), set, remove: lines('az-premove') };
}

function cell(outcome) {
  const text = outcome.status === null ? `error: ${outcome.error ?? ''}` : `${outcome.status}, ${outcome.length} B, ${Math.round(outcome.similarity * 100)}%`;
  return element('td', { className: `verdict-${outcome.verdict}`, title: outcome.flow_id ? `replayed as ${outcome.flow_id}` : '' },
    `${outcome.verdict} `, element('span', { className: 'muted', textContent: text }));
}

function resultsTable(results) {
  if (!results.length) return element('p', { className: 'muted', textContent: 'No results yet.' });
  const profiles = [];
  for (const r of results) for (const o of r.results) if (!profiles.some((p) => p.id === o.profile)) profiles.push({ id: o.profile, name: o.name });
  return element('table', { className: 'grid' },
    element('thead', {}, element('tr', {}, ...['Request', 'Original', ...profiles.map((p) => p.name), ''].map((h) => element('th', { textContent: h })))),
    element('tbody', {}, ...results.map((r) => {
      const byProfile = Object.fromEntries(r.results.map((o) => [o.profile, o]));
      const report = r.results.some((o) => o.verdict === 'bypassed') ? element('button', { type: 'button', textContent: 'Report' }) : null;
      report?.addEventListener('click', async () => {
        report.disabled = true;
        try {
          const job = await invoke('authz-report', { flow_id: r.flow_id });
          report.textContent = `Scan ${job.status ?? 'started'}`;
        } catch (reason) {
          fail(reason);
          report.disabled = false;
        }
      });
      return element('tr', {},
        element('td', { className: 'mono snippet', textContent: `${r.method} ${r.url}` }),
        element('td', { textContent: `${r.status}, ${r.length} B` }),
        ...profiles.map((p) => (byProfile[p.id] ? cell(byProfile[p.id]) : element('td', { textContent: '-' }))),
        element('td', {}, report));
    })));
}

async function refresh() {
  try {
    showState(await invoke('authz-state'));
    const { results } = await invoke('authz-results', { verdict: $('az-filter').value });
    $('az-results').replaceChildren(resultsTable(results));
  } catch (reason) {
    fail(reason);
  }
}

for (const id of ['az-hosts', 'az-detector', 'az-anon', 'az-unsafe']) $(id).addEventListener('input', () => { edited = true; });
$('az-save').addEventListener('click', () => saveSettings());
// Starting uses the settings on the screen, saved or not.
$('az-run').addEventListener('click', () => (state?.running || !state ? save({ running: !state?.running }) : saveSettings({ running: true })));
$('az-padd').addEventListener('click', () => {
  let profile;
  try {
    profile = profileFromForm();
  } catch (reason) {
    fail(reason);
    return;
  }
  const others = (state?.profiles ?? []).filter((p) => p.id !== profile.id);
  void save({ profiles: [...others, profile] });
});
$('az-pnew').addEventListener('click', () => {
  for (const id of ['az-pid', 'az-pname', 'az-pset', 'az-premove']) $(id).value = '';
});
$('az-filter').addEventListener('change', refresh);
$('az-refresh').addEventListener('click', refresh);
let armed = null;
$('az-clear').addEventListener('click', async () => {
  const button = $('az-clear');
  if (!armed) {
    button.textContent = 'Click again to clear';
    armed = setTimeout(() => { armed = null; button.textContent = 'Clear results'; }, 4000);
    return;
  }
  clearTimeout(armed);
  armed = null;
  button.textContent = 'Clear results';
  try {
    await invoke('authz-clear');
  } catch (reason) {
    fail(reason);
    return;
  }
  await refresh();
});

window.ThornhookAuthz = { refresh };
})();
