(function () {
'use strict';
const { invoke, loadTheme } = window.Thornhook;

const list = document.getElementById('modules');
const error = document.getElementById('error');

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
    document.getElementById('version').textContent = `${status.version} (SDK ${status.sdk})`;
    list.replaceChildren(...status.modules.map(moduleItem));
    if (status.modules.length === 0) {
      const empty = document.createElement('li');
      empty.className = 'muted';
      empty.textContent = 'No modules yet.';
      list.append(empty);
    }
    error.textContent = '';
  } catch (reason) {
    error.textContent = String(reason);
  }
}

document.getElementById('refresh').addEventListener('click', refresh);
void loadTheme().then(refresh);
})();
