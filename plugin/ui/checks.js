(function () {
'use strict';
const { invoke } = window.Thornhook;
const $ = (id) => document.getElementById(id);
let flowId = null;
let timer = null;

function element(tag, props = {}, ...children) {
  const node = Object.assign(document.createElement(tag), props);
  node.append(...children.filter((child) => child !== null && child !== undefined && child !== false));
  return node;
}

function fail(reason) {
  $('ch-error').textContent = reason ? String(reason.message ?? reason) : '';
}

function showRuns(runs) {
  const finished = (run) => run.error !== null || run.done >= run.total;
  $('ch-runs').replaceChildren(runs.length ? element('table', { className: 'grid' },
    element('thead', {}, element('tr', {}, ...['Check', 'Request', 'State', 'Found'].map((h) => element('th', { textContent: h })))),
    element('tbody', {}, ...runs.map((run) => element('tr', {},
      element('td', { textContent: run.title }),
      element('td', { className: 'mono snippet', textContent: run.url }),
      element('td', { className: run.error ? 'ui-error' : 'muted', textContent: run.error ?? (finished(run) ? 'done' : `${run.done} of ${run.total}`) }),
      element('td', { className: run.issues.length ? 'verdict-bypassed' : 'muted', textContent: run.issues.join('; ') || (finished(run) && !run.error ? 'nothing' : '') }),
    )))) : element('p', { className: 'muted', textContent: 'No scans yet.' }));
  clearInterval(timer);
  timer = runs.every(finished) ? null : setInterval(refresh, 1000);
}

async function refresh() {
  try {
    showRuns((await invoke('checks-status')).runs);
  } catch (reason) {
    clearInterval(timer);
    fail(reason);
  }
}

async function select(id) {
  fail(null);
  flowId = null;
  $('ch-start').disabled = true;
  try {
    const about = await invoke('checks-describe', { flow_id: id });
    flowId = id;
    $('ch-request').textContent = `${about.method} ${about.url} (${about.status})`;
    $('ch-unsafe-row').hidden = about.reads_only;
    $('ch-unsafe').checked = false;
    $('ch-list').replaceChildren(...about.checks.map((check) => {
      // Resending checks only read, and the bypass check needs a refusal to get around.
      const usable = !check.request_level || (about.reads_only && (check.id !== 'check-bypass' || [401, 403].includes(about.status)));
      const box = element('input', { type: 'checkbox', value: check.id, checked: usable, disabled: !usable });
      return element('li', {}, element('label', {}, box, ` ${check.title}`), element('div', { className: 'muted', textContent: check.about }));
    }));
    $('ch-start').disabled = false;
  } catch (reason) {
    fail(reason);
  }
  await refresh();
}

$('ch-start').addEventListener('click', async () => {
  fail(null);
  const checks = [...$('ch-list').querySelectorAll('input:checked')].map((box) => box.value);
  $('ch-start').disabled = true;
  try {
    showRuns((await invoke('checks-start', { flow_id: flowId, checks, allow_unsafe: $('ch-unsafe').checked })).runs);
  } catch (reason) {
    fail(reason);
  } finally {
    $('ch-start').disabled = !flowId;
  }
});

window.ThornhookChecks = { refresh, select };
})();
