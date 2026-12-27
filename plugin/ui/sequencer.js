(function () {
'use strict';
const { invoke } = window.Thornhook;
const $ = (id) => document.getElementById(id);

let flowId = null;
let liveTimer = null;

function element(tag, props = {}, ...children) {
  const node = Object.assign(document.createElement(tag), props);
  node.append(...children.filter((child) => child !== null && child !== undefined));
  return node;
}

function tokens() {
  return $('seq-tokens').value.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
}

function setTokens(values) {
  $('seq-tokens').value = values.join('\n');
  updateCount();
}

function updateCount() {
  const count = tokens().length;
  $('seq-count-label').textContent = ` (${count} token${count === 1 ? '' : 's'})`;
}

function location() {
  return { kind: $('seq-kind').value, name: $('seq-name').value.trim() };
}

function fail(reason) {
  $('seq-error').textContent = reason ? String(reason.message ?? reason) : '';
}

function select(id) {
  flowId = id;
  $('seq-request').textContent = id;
  for (const button of ['seq-find', 'seq-collect', 'seq-live']) $(button).disabled = !id;
  $('seq-candidates').replaceChildren();
  void findLocations();
}

async function findLocations() {
  if (!flowId) return;
  fail(null);
  try {
    const result = await invoke('sequencer-candidates', { flow_id: flowId });
    const r = result.request;
    $('seq-request').textContent = `${r.method} ${r.scheme}://${r.host}${r.port ? `:${r.port}` : ''}${r.path}`;
    const items = result.candidates.map((candidate) => {
      const button = element('button', { type: 'button', className: 'link' }, `${candidate.kind}: ${candidate.name}`);
      button.addEventListener('click', () => {
        $('seq-kind').value = candidate.kind;
        $('seq-name').value = candidate.name;
      });
      return element('li', {}, button, element('span', { className: 'mono muted sample', textContent: ` ${candidate.sample}` }));
    });
    $('seq-candidates').replaceChildren(...(items.length ? items : [element('li', { className: 'muted', textContent: 'No likely token in this response. Use a regex.' })]));
    if (result.candidates.length && !$('seq-name').value) {
      $('seq-kind').value = result.candidates[0].kind;
      $('seq-name').value = result.candidates[0].name;
    }
  } catch (reason) {
    fail(reason);
  }
}

async function collect() {
  fail(null);
  $('seq-collect').disabled = true;
  try {
    const result = await invoke('sequencer-collect', {
      flow_id: flowId, token_location: location(), max_flows: Number($('seq-max').value),
    });
    setTokens(result.tokens);
    $('seq-live-state').textContent = `Collected ${result.tokens.length} from ${result.scanned} flows${result.complete ? '' : ' (stopped early: raise the limit or narrow history)'}.`;
  } catch (reason) {
    fail(reason);
  } finally {
    $('seq-collect').disabled = !flowId;
  }
}

async function live() {
  fail(null);
  try {
    const state = await invoke('sequencer-live-start', {
      flow_id: flowId,
      token_location: location(),
      count: Number($('seq-count').value),
      concurrency: Number($('seq-conc').value),
      requests_per_second: Number($('seq-rate').value),
    });
    showLive(state);
    clearInterval(liveTimer);
    liveTimer = setInterval(pollLive, 1000);
  } catch (reason) {
    fail(reason);
  }
}

async function pollLive() {
  try {
    const state = await invoke('sequencer-live-status', { flow_id: flowId });
    showLive(state);
    setTokens(state.tokens);
    if (state.done) clearInterval(liveTimer);
  } catch (reason) {
    clearInterval(liveTimer);
    fail(reason);
  }
}

function showLive(state) {
  const parts = [`Live: ${state.collected} tokens from ${state.sent} of ${state.target} requests`];
  if (state.missing) parts.push(`${state.missing} responses without the token`);
  if (state.error) parts.push(`stopped: ${state.error}`);
  else if (state.done) parts.push('done');
  $('seq-live-state').textContent = parts.join(', ') + '.';
}

function verdictBlock(report) {
  const v = report.verdict;
  const tooFew = v.rating === 'insufficient';
  const rating = element('strong', { className: v.rating === 'poor' || v.rating === 'weak' ? 'ui-error' : 'ui-accent', textContent: tooFew ? 'NOT ENOUGH TOKENS for a rating' : v.rating.toUpperCase() });
  const lines = [
    element('p', {}, rating, tooFew ? null : ` about ${v.estimated_bits} bits of effective entropy`),
    element('p', { className: 'muted', textContent: `${report.sample} tokens, ${report.unique} unique, encoding ${report.encoding}, length ${report.lengths.min}${report.lengths.max !== report.lengths.min ? `-${report.lengths.max}` : ''}` }),
  ];
  for (const finding of report.patterns.findings) lines.push(element('p', { className: 'ui-error', textContent: finding }));
  if (report.patterns.common_prefix) lines.push(element('p', { className: 'muted', textContent: `Every token starts with "${report.patterns.common_prefix}"` }));
  for (const note of v.notes) lines.push(element('p', { className: 'muted', textContent: note }));
  return element('div', {}, ...lines);
}

function bitMap(bits) {
  if (!bits) return null;
  const cells = bits.positions.map((p) => element('span', {
    className: `cell ${p.verdict}`,
    title: `bit ${p.index}: ${p.verdict}, ones ${p.ones_ratio}, monobit p ${p.monobit_p}, runs p ${p.runs_p}`,
  }));
  return element('div', {},
    element('h4', { textContent: `Bit level: ${bits.effective_bits} of ${bits.bits_per_token} bits pass (${bits.fixed_bits} fixed, ${bits.failed_bits} fail)` }),
    element('div', { className: 'cells' }, ...cells),
  );
}

function charTable(character) {
  const rows = character.positions.map((p) => element('tr', {},
    element('td', { textContent: String(p.index) }),
    element('td', { textContent: String(p.distinct) }),
    element('td', { textContent: `${p.entropy_bits} / ${p.max_bits}` }),
    element('td', { textContent: p.p_value === null ? '-' : String(p.p_value) }),
    element('td', { className: p.verdict === 'pass' ? '' : 'ui-error', textContent: p.verdict }),
  ));
  return element('div', {},
    element('h4', { textContent: `Character level: ${character.entropy_bits} of ${character.max_entropy_bits} bits (alphabet ${character.alphabet_size})${character.variable_length ? ', lengths vary: first characters only' : ''}` }),
    element('table', { className: 'grid' },
      element('thead', {}, element('tr', {}, ...['Pos', 'Symbols', 'Entropy', 'p', 'Result'].map((h) => element('th', { textContent: h })))),
      element('tbody', {}, ...rows)),
  );
}

function fipsBlock(fips) {
  if (!fips) return null;
  if (!fips.blocks) return element('p', { className: 'muted', textContent: 'FIPS 140-2 needs at least 20,000 bits of tokens.' });
  const cells = Object.entries(fips.passed).map(([test, passed]) => element('tr', {},
    element('td', { textContent: test.replace('_', ' ') }),
    element('td', { className: passed === fips.blocks ? '' : 'ui-error', textContent: `${passed} / ${fips.blocks}` })));
  return element('div', {},
    element('h4', { textContent: 'FIPS 140-2 (20,000 bit blocks of the concatenated tokens, without fixed bits)' }),
    element('table', { className: 'grid' }, element('tbody', {}, ...cells)));
}

async function analyze() {
  fail(null);
  const report = $('seq-report');
  report.replaceChildren(element('p', { className: 'muted', textContent: 'Analyzing...' }));
  try {
    const result = await invoke('sequencer-analyze', { tokens: tokens(), significance: Number($('seq-alpha').value) });
    report.replaceChildren(
      element('h3', { textContent: 'Result' }),
      verdictBlock(result),
      bitMap(result.bits) ?? element('p', { className: 'muted', textContent: `No bit-level test: ${result.bits_unavailable}.` }),
      fipsBlock(result.fips),
      charTable(result.character),
    );
  } catch (reason) {
    report.replaceChildren();
    fail(reason);
  }
}

$('seq-find').addEventListener('click', findLocations);
$('seq-collect').addEventListener('click', collect);
$('seq-live').addEventListener('click', live);
$('seq-analyze').addEventListener('click', analyze);
$('seq-tokens').addEventListener('input', updateCount);
updateCount();

window.ThornhookSequencer = { select };
})();
