(function () {
'use strict';
const { invoke, loadTheme, request } = window.Thornhook;

const list = document.getElementById('modules');

function show(panel) {
  for (const section of document.querySelectorAll('.panel')) section.hidden = section.id !== panel;
  for (const button of document.querySelectorAll('#nav button')) {
    button.classList.toggle('active', button.dataset.panel === panel);
  }
}

function moduleItem(module) {
  const item = document.createElement('li');
  item.className = 'ui-list-item';
  const title = document.createElement('strong');
  title.textContent = module.title;
  const state = document.createElement('span');
  state.className = module.enabled ? 'ui-accent' : 'muted';
  state.textContent = module.enabled ? ' on' : ' off';
  const summary = document.createElement('div');
  summary.className = 'muted';
  summary.textContent = module.summary;
  item.append(title, state, summary);
  return item;
}

async function refresh() {
  try {
    const status = await invoke('status');
    const version = document.getElementById('version');
    version.textContent = `${status.version} by Sihyeon Park`;
    version.title = `SDK ${status.sdk}`;
    document.getElementById('rate').value = status.requests_per_second;
    document.getElementById('jitter').value = status.jitter_percent;
    list.replaceChildren(...status.modules.map(moduleItem));
  } catch (reason) {
    list.replaceChildren(Object.assign(document.createElement('li'), { className: 'ui-error', textContent: String(reason) }));
  }
}

// An action that opens this tab passes a context, but a tab that is already
// open is not told: read it again now and then. "opened" changes on every
// open, so sending the same request twice still counts.
let lastOpened = null;
async function readContext() {
  let context;
  try {
    context = await request('context.get');
  } catch {
    return;
  }
  if (!context || context.opened === undefined || context.opened === lastOpened) return;
  lastOpened = context.opened;
  if (context.module === 'sequencer') {
    show('sequencer');
    window.ThornhookSequencer.select(context.flow_id);
  } else if (context.module === 'checks') {
    show('checks');
    window.ThornhookChecks.select(context.flow_id);
  } else if (context.module === 'rules') {
    show('rules');
    window.ThornhookRules.select(context.flow_id);
  } else if (context.module === 'race') {
    show('race');
    window.ThornhookRace.refresh();
  } else if (context.module === 'graphql') {
    show('graphql');
    window.ThornhookGraphql.select(context.flow_id);
  } else if (context.module === 'session') {
    show('session');
    window.ThornhookSession.pickLogin(context.login_flow);
  } else if (context.module === 'authz') {
    show('authz');
    window.ThornhookAuthz.refresh();
  } else if (context.module === 'scripts') {
    show('scripts');
    window.ThornhookScripts.analyzeFlow(context.flow_id);
  }
}

document.getElementById('nav').addEventListener('click', (event) => {
  const panel = event.target?.dataset?.panel;
  if (panel) show(panel);
  if (panel === 'scripts') window.ThornhookScripts.refresh();
  if (panel === 'authz') window.ThornhookAuthz.refresh();
  if (panel === 'session') window.ThornhookSession.refresh();
  if (panel === 'checks') window.ThornhookChecks.refresh();
  if (panel === 'rules') window.ThornhookRules.refresh();
  if (panel === 'race') window.ThornhookRace.refresh();
  if (panel === 'graphql') window.ThornhookGraphql.refresh();
});
document.getElementById('refresh').addEventListener('click', refresh);
for (const input of document.querySelectorAll('.pace')) input.addEventListener('change', async () => {
  const state = document.getElementById('rate-state');
  const key = input.dataset.key;
  try {
    input.value = (await invoke('rate', { [key]: input.valueAsNumber }))[key];
    state.className = 'muted';
    state.textContent = 'saved';
  } catch (reason) {
    state.className = 'ui-error';
    state.textContent = String(reason.message ?? reason);
  }
});
function showPace(pace) {
  document.getElementById('pause').hidden = !pace.paused_for;
  document.getElementById('pause-text').textContent = `Paused ${Math.ceil(pace.paused_for)} s: ${pace.reason}`;
  document.getElementById('slowed').hidden = Boolean(pace.paused_for) || pace.speed_percent === 100;
  document.getElementById('slowed').textContent = `slowed to ${pace.speed_percent}%`;
}
async function readPace() {
  if (document.hidden) return;
  try {
    showPace(await invoke('pace'));
  } catch {
    // The engine is restarting or the plugin reloading; the next poll tries again.
  }
}
document.getElementById('pause-resume').addEventListener('click', async () => showPace(await invoke('pace-resume')));
setInterval(readPace, 2000);
show('overview');
void loadTheme().then(refresh).then(readContext);
setInterval(readContext, 1000);
})();
