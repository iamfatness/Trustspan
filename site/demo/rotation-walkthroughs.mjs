// Rotation impact lookup and Trust coverage walkthroughs for the public demo workspace.
// Every result is replayed from signed fixture or Trustspan-owned staging evidence verified at build time.
// The coordinator answered each recorded query in milliseconds; this replay is paced so a reader can follow the
// steps, and it shows the recorded query time next to every result.

const byId = id => document.getElementById(id);
const reducedMotion = () => window.matchMedia('(prefers-reduced-motion: reduce)').matches;
const pause = ms => new Promise(resolve => setTimeout(resolve, reducedMotion() ? Math.min(ms, 120) : ms));
const short = digest => digest.length > 20 ? digest.slice(0, 10) + '…' + digest.slice(-6) : digest;
const time = value => value ? value.replace('T', ' ').replace(/\.\d+Z$|Z$/, ' UTC') : 'Unknown';
const clock = value => value ? value.slice(11, 19) + ' UTC' : 'Unknown';
const milliseconds = micros => (micros / 1000).toLocaleString('en', { maximumFractionDigits: 1 }) + ' ms';
const age = ms => ms < 60000 ? Math.round(ms / 1000) + ' s' : Math.floor(ms / 60000) + ' min ' + Math.round(ms % 60000 / 1000) + ' s';
const plural = (count, one, many = one + 's') => count + ' ' + (count === 1 ? one : many);
const codeLabels = {
  present: 'Present', unknown: 'Unknown', failed: 'Failed', passed: 'Passed', missing: 'Missing', matched: 'Accepted',
  'different-key': 'Accepted a different key', rejected: 'Rejected', 'still-accepted': 'Still accepted', yes: 'Yes', no: 'No',
};
const codeLabel = value => value === null || value === undefined ? 'Not recorded' : codeLabels[value] ??
  value.split(' · ').map(part => part.replaceAll('-', ' ')).map(part => part[0].toUpperCase() + part.slice(1)).join(' · ');


// Failed fixture loads offer an in-place Retry instead of asking the visitor to reopen the view.
export function offerRetry(status, message, again) {
  status.textContent = message + ' ';
  const button = document.createElement('button');
  button.type = 'button';
  button.className = 'plain retry';
  button.textContent = 'Retry';
  button.addEventListener('click', () => { status.textContent = 'Retrying…'; again(); }, { once: true });
  status.append(button);
}

function add(parent, tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (className) node.className = className;
  parent.append(node);
  return node;
}

function factList(container, pairs) {
  container.replaceChildren();
  for (const [label, value] of pairs) {
    add(container, 'dt', label);
    add(container, 'dd', String(value));
  }
}

function setBusy(button, busy) {
  if (busy) button.setAttribute('aria-disabled', 'true');
  else button.removeAttribute('aria-disabled');
}

const json = path => fetch(path).then(response => {
  if (!response.ok) throw new Error('Unable to load ' + path);
  return response.json();
});
let impactData;
const loadImpact = () => impactData ??= json('/demo/impact-lookup.json').catch(error => { impactData = undefined; throw error; });

// ---- What breaks if I rotate this? ----

let impactRun = 0;
let impactRunning = false;
let choicesReady = false;

function stage(list, label) {
  const item = add(list, 'li');
  item.dataset.state = 'queued';
  add(item, 'strong', label);
  const detail = add(item, 'span', 'Queued');
  return {
    run(text = 'Running…') { item.dataset.state = 'running'; item.setAttribute('aria-current', 'step'); detail.textContent = text; },
    done(text) { item.dataset.state = 'done'; item.removeAttribute('aria-current'); detail.textContent = text; },
  };
}

function workflowItem(list, row) {
  const item = add(list, 'li');
  const head = add(item, 'div', undefined, 'impact-item-head');
  add(head, 'strong', row.name);
  add(head, 'span', row.confidence, 'impact-badge').dataset.tone = row.confidence === 'Confirmed' ? 'blocked' : 'pending';
  const facts = add(item, 'dl', undefined, 'impact-item-facts');
  for (const [label, value] of [['Role of this key', row.role], ['Owner', row.owner], ['Dependency path', row.path.join(' → ') || 'Not recorded']]) {
    add(facts, 'dt', label);
    add(facts, 'dd', value);
  }
}

function unknownItem(list, gap) {
  const item = add(list, 'li', undefined, 'impact-unknown-item');
  const head = add(item, 'div', undefined, 'impact-item-head');
  add(head, 'strong', gap.name + (gap.observer ? ' · ' + gap.observer : ''));
  add(head, 'span', 'Unknown', 'impact-badge').dataset.tone = 'pending';
  const facts = add(item, 'dl', undefined, 'impact-item-facts');
  for (const [label, value] of [['Why', gap.reason], ...(gap.role ? [['Role checked', gap.role]] : []), ['Owner', gap.owner ?? 'Unknown']]) {
    add(facts, 'dt', label);
    add(facts, 'dd', value);
  }
}

function renderChoices(lookups) {
  if (choicesReady) return;
  const container = byId('impact-choices');
  container.replaceChildren();
  for (const [index, lookup] of lookups.entries()) {
    const label = add(container, 'label', undefined, 'impact-choice');
    const input = add(label, 'input');
    input.type = 'radio';
    input.name = 'impact-lookup';
    input.value = lookup.id;
    input.checked = index === 0;
    const text = add(label, 'span');
    add(text, 'strong', lookup.label);
    add(text, 'code', short(lookup.identifier));
  }
  choicesReady = true;
}

async function runImpact(lookup, note) {
  const token = ++impactRun;
  const live = () => token === impactRun;
  impactRunning = true;
  const button = byId('impact-run');
  setBusy(button, true);
  button.textContent = 'Lookup running…';
  const panel = byId('impact-run-panel');
  panel.hidden = false;
  const state = byId('impact-run-state');
  const status = byId('impact-live');
  byId('impact-run-title').textContent = lookup.change;
  byId('impact-run-kind').textContent = lookup.label;
  byId('impact-run-identifier').textContent = lookup.identifier;
  byId('impact-run-explain').textContent = (note ? note + ' ' : '') + lookup.explain;
  for (const id of ['impact-workflows', 'impact-unknown', 'impact-bindings']) byId(id).replaceChildren();
  byId('impact-bindings-section').hidden = byId('impact-next-section').hidden = true;
  byId('impact-report').open = false;
  const stages = byId('impact-stages');
  stages.replaceChildren();
  const [queued, search, roles, freshness, signing] = [
    'Queue the lookup', 'Search every workflow in the target', 'Resolve the role this key plays',
    'Check evidence freshness on each path', 'Sign the impact report',
  ].map(label => stage(stages, label));
  state.textContent = 'Queued';
  state.dataset.tone = 'pending';
  status.textContent = 'Lookup queued.';
  byId('impact-run-title').focus();
  try {
    await pause(350); if (!live()) return;
    queued.done('Accepted');
    state.textContent = 'Running';
    search.run('Searching ' + plural(lookup.query.scannedWorkflows, 'workflow') + '…');
    status.textContent = 'Searching ' + plural(lookup.query.scannedWorkflows, 'workflow') + ' in the ' + lookup.source.environment + ' fixture target.';
    await pause(650); if (!live()) return;
    search.done(lookup.scanned + ' scanned · ' + lookup.matched + ' matched · ' + lookup.query.includedNodes + ' graph nodes' +
      (lookup.truncated ? ' · search limit reached' : ''));
    roles.run();
    const affected = byId('impact-workflows');
    if (!lookup.workflows.length) add(affected, 'li', 'No workflow depends on this identifier in the current signed evidence.', 'notice');
    for (const [index, row] of lookup.workflows.entries()) {
      await pause(index ? 380 : 250); if (!live()) return;
      workflowItem(affected, row);
      status.textContent = 'Found ' + row.name + ' · ' + row.confidence.toLowerCase() + ' · ' + row.owner + '.';
    }
    roles.done(lookup.workflows.length ? [...new Set(lookup.workflows.map(row => row.role))].join(', ') : 'No matching role');
    freshness.run();
    await pause(450); if (!live()) return;
    const unknownList = byId('impact-unknown');
    if (!lookup.coverageReported) add(unknownList, 'li', 'This report type does not list observer coverage for this identifier.', 'notice');
    else if (!lookup.unknown.length) add(unknownList, 'li', 'None. Every enrolled path has current signed evidence for this identifier.', 'notice');
    for (const gap of lookup.unknown) {
      unknownItem(unknownList, gap);
      await pause(220); if (!live()) return;
    }
    const oldest = lookup.query.oldestSourceObservationMs;
    freshness.done((lookup.coverageReported ? plural(lookup.unknown.length, 'Unknown path') : 'Coverage not reported') +
      (oldest === null ? '' : ' · oldest graph source observation ' + age(oldest) + ' old'));
    signing.run();
    await pause(400); if (!live()) return;
    signing.done('Signed ' + time(lookup.at) + ' · recorded query ' + milliseconds(lookup.query.elapsedMicros));
    const bindings = byId('impact-bindings');
    for (const binding of lookup.bindings) {
      const card = add(bindings, 'div', undefined, 'impact-binding');
      add(card, 'strong', binding.workflow + (binding.servicePath ? ' · ' + binding.servicePath : ''));
      add(card, 'span', [binding.verifier, binding.observer, binding.owner].filter(Boolean).join(' · '), 'notice');
      const facts = add(card, 'dl', undefined, 'impact-item-facts');
      for (const [label, value] of binding.facts) {
        add(facts, 'dt', label);
        add(facts, 'dd', codeLabel(value));
      }
    }
    byId('impact-bindings-section').hidden = !lookup.bindings.length;
    byId('impact-next').textContent = lookup.next;
    // A hold is a warning, not a success: tone the box by the verdict.
    byId('impact-next-section').dataset.verdict = lookup.next.startsWith('Hold') ? 'hold' : 'proceed';
    byId('impact-next-section').hidden = false;
    factList(byId('impact-report-facts'), [
      ['Evidence class', 'Signed fixture · synthetic workflows'],
      ['Report signed', time(lookup.at)],
      ['Modeled change', codeLabel(lookup.action) + ' · ' + lookup.label],
      ['Workflows scanned', lookup.scanned + (lookup.truncated ? ' · search limit reached' : ' · no search limit reached')],
      ['Recorded coordinator query', milliseconds(lookup.query.elapsedMicros) + ' over ' + lookup.query.includedNodes + ' nodes and ' + lookup.query.includedEdges + ' edges'],
      ['Replay pacing', 'Slowed for reading. The real query finished in the recorded time above.'],
      ['Source', 'Trustspan 2.0 RC 26 release evidence · ' + lookup.source.file],
      ['Report field', lookup.source.path],
      ['Download key', 'lookups.' + lookup.id],
    ]);
    state.textContent = lookup.unknown.length ? 'Complete · Unknown paths' : 'Complete';
    state.dataset.tone = lookup.unknown.length ? 'pending' : 'verified';
    status.textContent = 'Lookup complete. ' + plural(lookup.workflows.length, 'affected workflow') + ', ' +
      plural(lookup.unknown.length, 'Unknown path') + '. Recorded coordinator query time ' + milliseconds(lookup.query.elapsedMicros) + '.';
  } finally {
    if (live()) {
      impactRunning = false;
      setBusy(button, false);
      button.textContent = 'Find affected workflows';
    }
  }
}

function pastedLookup(lookups, raw) {
  const value = raw.replace(/[\s:]/g, '').toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(value)) {
    return { error: 'Enter all 64 hexadecimal characters of a SHA-256 fingerprint. You entered ' + plural(value.length, 'character') + '.' };
  }
  const exact = lookups.find(lookup => lookup.identifier === value);
  if (exact) return { lookup: exact };
  return { lookup: lookups.find(lookup => lookup.id === 'unseen-certificate'),
    note: 'Fingerprint ' + short(value) + ' is not in the recorded fixtures, so this replays the recorded lookup for a certificate no workflow uses.' };
}

export async function showImpactLookup(params) {
  const status = byId('impact-live');
  let data;
  try {
    data = await loadImpact();
  } catch {
    byId('impact-run-panel').hidden = false;
    offerRetry(status, 'The signed lookups could not load.', () => showImpactLookup(params));
    return;
  }
  renderChoices(data.lookups);
  const requested = data.lookups.find(lookup => lookup.id === params.get('lookup'));
  if (requested) {
    byId('impact-choices').querySelector('input[value="' + requested.id + '"]').checked = true;
    if (!impactRunning) runImpact(requested);
  }
}

byId('impact-form').addEventListener('submit', async event => {
  event.preventDefault();
  if (impactRunning) return;
  const field = byId('impact-identifier');
  const error = byId('impact-identifier-error');
  const data = await loadImpact();
  let lookup;
  let note;
  if (field.value.trim()) {
    const result = pastedLookup(data.lookups, field.value);
    if (result.error) {
      error.textContent = result.error;
      error.hidden = false;
      field.setAttribute('aria-invalid', 'true');
      field.focus();
      return;
    }
    ({ lookup, note } = result);
  } else {
    const selected = byId('impact-choices').querySelector('input:checked')?.value;
    lookup = data.lookups.find(item => item.id === selected) ?? data.lookups[0];
  }
  error.hidden = true;
  field.removeAttribute('aria-invalid');
  runImpact(lookup, note);
});
byId('impact-identifier').addEventListener('input', () => {
  byId('impact-identifier-error').hidden = true;
  byId('impact-identifier').removeAttribute('aria-invalid');
});
byId('impact-choices').addEventListener('change', () => { byId('impact-identifier').value = ''; });

export function stopImpactLookup() {
  if (!impactRunning) return;
  impactRun++;
  impactRunning = false;
  setBusy(byId('impact-run'), false);
  byId('impact-run').textContent = 'Find affected workflows';
  byId('impact-run-state').textContent = 'Stopped';
  byId('impact-live').textContent = 'Lookup stopped when you left this view. Run it again to see the full result.';
}

// ---- Trust coverage walkthrough 1: declared CBOM versus observed ----

const cbomSteps = [
  ['earlyProbe', 'Replacement certificate goes live',
    'The live certificate is not the one the team declared, but it carries the declared key. The CBOM is out of date.'],
  ['differentLeaf', 'Declared certificate, different key',
    'The probe sees the declared certificate, but its key is not the declared key. Trustspan reports the mismatch instead of trusting the declaration.'],
  ['unknownPublicKey', 'Probe omits the key',
    'The probe recorded a certificate but not its key. Trustspan marks the key Unknown rather than assuming it matches.'],
  ['recovered', 'Reissued with the same key',
    'A reissued certificate carries the declared key. The same key now appears under a second certificate, which matters when you revoke it.'],
];
let cbomData;
let cbomIndex = 0;
let cbomToken = 0;

async function renderCbomStep(index, focusHeading) {
  const token = ++cbomToken;
  cbomIndex = index;
  const [name, title, summary] = cbomSteps[index];
  const checkpoint = cbomData.checkpoints[name];
  for (const [position, item] of [...byId('cbom-steps').children].entries()) {
    const button = item.querySelector('button');
    if (position === index) button.setAttribute('aria-current', 'step');
    else button.removeAttribute('aria-current');
  }
  const status = byId('cbom-walk-status');
  const results = byId('cbom-walk-results');
  results.setAttribute('aria-busy', 'true');
  results.classList.add('is-updating');
  status.textContent = 'Comparing 2 declared components with the signed probe from ' + clock(checkpoint.at) + '…';
  await pause(550);
  if (token !== cbomToken) return;
  const [certificate, publicKey] = cbomData.assets;
  const rows = byId('cbom-walk-rows');
  rows.replaceChildren();
  const observedKey = checkpoint.tlsServerKeyCoverage === 'observed' ? checkpoint.publicKeySha256 : null;
  for (const [asset, declared, observed] of [
    ['Server certificate', certificate.digest, checkpoint.certificateSha256],
    ['Server public key', publicKey.digest, observedKey],
  ]) {
    const row = add(rows, 'tr');
    add(row, 'th', asset).scope = 'row';
    add(add(row, 'td'), 'code', short(declared));
    const cell = add(row, 'td');
    if (observed) add(cell, 'code', short(observed)); else cell.textContent = 'Not reported by the probe';
    const result = !observed ? ['Unknown', 'pending'] : observed === declared ? ['Matches', 'verified'] : ['Differs', 'blocked'];
    const badge = add(add(row, 'td'), 'span', result[0], 'impact-badge');
    badge.dataset.tone = result[1];
  }
  byId('cbom-walk-heading').textContent = 'Checkpoint ' + (index + 1) + ' of 4 · ' + title;
  byId('cbom-walk-summary').textContent = summary;
  byId('cbom-walk-meta').textContent = 'Observer ' + cbomData.observer + ' · support group ' + cbomData.supportGroup +
    ' · signed probe ' + time(checkpoint.at) + ' · Trustspan-owned Kubernetes staging, source ' + cbomData.sourceRevision.slice(0, 7);
  byId('cbom-walk-previous').disabled = index === 0;
  byId('cbom-walk-next').disabled = index === cbomSteps.length - 1;
  results.hidden = false;
  results.removeAttribute('aria-busy');
  results.classList.remove('is-updating');
  status.textContent = 'Checkpoint ' + (index + 1) + ' of 4 compared.';
  if (focusHeading) byId('cbom-walk-heading').focus();
}

async function showCbomWalkthrough() {
  if (cbomData) return;
  const status = byId('cbom-walk-status');
  status.textContent = 'Loading the verified staging checkpoints…';
  try {
    cbomData = await json('/demo/cyclonedx-import.json');
  } catch {
    offerRetry(status, 'The staging checkpoints could not load.', showCbomWalkthrough);
    return;
  }
  const list = byId('cbom-steps');
  list.replaceChildren();
  for (const [index, [, title]] of cbomSteps.entries()) {
    const button = add(add(list, 'li'), 'button', undefined, 'plain');
    button.type = 'button';
    add(button, 'span', String(index + 1), 'step-number');
    add(button, 'span', title);
    button.addEventListener('click', () => renderCbomStep(index));
  }
  renderCbomStep(0);
}

byId('cbom-walk-heading').tabIndex = -1;
byId('cbom-walk-previous').addEventListener('click', () => renderCbomStep(Math.max(0, cbomIndex - 1), true));
byId('cbom-walk-next').addEventListener('click', () => renderCbomStep(Math.min(cbomSteps.length - 1, cbomIndex + 1), true));

// ---- Trust coverage walkthrough 2: algorithm migration progress ----

let migrationRunning = false;
byId('migration-run').addEventListener('click', async () => {
  if (migrationRunning) return;
  const button = byId('migration-run');
  const status = byId('migration-status');
  migrationRunning = true;
  setBusy(button, true);
  button.textContent = 'Lookups running…';
  status.textContent = 'Loading the signed algorithm lookups…';
  let data;
  try {
    data = await json('/demo/algorithm-migration.json');
  } catch {
    status.textContent = 'The signed lookups could not load. Try again.';
    migrationRunning = false;
    setBusy(button, false);
    button.textContent = 'Run 11 recorded lookups';
    return;
  }
  const rows = byId('migration-rows');
  rows.replaceChildren();
  byId('migration-table').hidden = false;
  const lookups = data.rows.flatMap(row => row.lookups.map(lookup => ({ ...lookup, purpose: row.purpose })));
  let totalMicros = 0;
  for (const [index, lookup] of lookups.entries()) {
    const row = add(rows, 'tr');
    row.dataset.state = 'running';
    add(row, 'th', lookup.purpose).scope = 'row';
    const algorithm = add(row, 'td');
    add(algorithm, 'span', lookup.label);
    add(algorithm, 'code', lookup.algorithm);
    add(row, 'td', lookup.stage + ' · ' + clock(lookup.at));
    const using = add(row, 'td', 'Running…');
    const unknown = add(row, 'td', 'Queued');
    const query = add(row, 'td', '…');
    status.textContent = 'Running lookup ' + (index + 1) + ' of ' + lookups.length + ': ' + lookup.purpose + ', ' + lookup.label + '.';
    await pause(360);
    const names = lookup.workflows.map(workflow => workflow.name).join(', ');
    using.textContent = lookup.matched + ' of ' + lookup.scanned + ' scanned' + (names ? ' · ' + names : '');
    unknown.textContent = lookup.unknown.length ? lookup.unknown.length + ' · ' +
      [...new Set(lookup.unknown.map(gap => gap.name + (gap.observer ? ' (' + gap.observer + ')' : '')))].join(', ') : 'None';
    unknown.dataset.tone = lookup.unknown.length ? 'pending' : 'verified';
    query.textContent = milliseconds(lookup.query.elapsedMicros);
    totalMicros += lookup.query.elapsedMicros;
    row.dataset.state = 'done';
  }
  byId('migration-note').hidden = false;
  status.textContent = lookups.length + ' lookups complete. The coordinator recorded ' + milliseconds(totalMicros) +
    ' of query time in total; this replay is paced so you can follow each lookup.';
  migrationRunning = false;
  setBusy(button, false);
  button.textContent = 'Run the lookups again';
});

// ---- Trust coverage walkthrough 3: portfolio report ----

let portfolioRunning = false;
let portfolioData;
async function runPortfolio() {
  if (portfolioRunning) return;
  portfolioRunning = true;
  const button = byId('portfolio-walk-run');
  const status = byId('portfolio-walk-status');
  const results = byId('portfolio-walk-results');
  setBusy(button, true);
  button.textContent = 'Generating…';
  results.setAttribute('aria-busy', 'true');
  results.classList.add('is-updating');
  try {
    portfolioData ??= await json('/demo/workflow-portfolio.json');
    const review = portfolioData.checkpoints[byId('portfolio-walk-cutoff').value];
    for (const step of ['Collecting signed workflow health for ' + plural(review.workflows.length, 'target') + '…',
      'Counting incidents already open when the window started…', 'Checking recoveries against the reporting cutoff…']) {
      status.textContent = step;
      await pause(520);
    }
    const metrics = byId('portfolio-walk-metrics');
    metrics.replaceChildren();
    for (const [label, value, detail] of [
      ['Monitored coverage', review.coveredPairs + ' of ' + review.requiredPairs, 'Path and observer pairs with signed checks'],
      ['Open at window start', review.carriedIn, 'Carried in from before the window'],
      ['Open at cutoff', review.unresolved, 'Incidents still unresolved'],
      ['Verified recoveries', review.recovered, 'Proven by the business outcome'],
    ]) {
      const card = add(metrics, 'div', undefined, 'workspace-metric');
      add(card, 'span', label);
      add(card, 'strong', String(value));
      add(card, 'span', detail, 'notice');
    }
    const list = byId('portfolio-walk-workflows');
    list.replaceChildren();
    for (const workflow of review.workflows) {
      const item = add(list, 'li');
      const content = add(item, 'div');
      add(content, 'strong', workflow.target);
      add(content, 'p', workflow.coveredPairs + ' of ' + workflow.requiredPairs + ' monitored pairs' +
        (workflow.carriedIn ? ' · incident open before the window' : '') +
        (workflow.ownerFallbacks ? ' · routed to the workflow fallback owner' : ''), 'notice');
      const badge = add(item, 'strong', workflow.recovered ? 'Recovery verified' : 'Incident open');
      badge.dataset.tone = workflow.recovered ? 'verified' : 'blocked';
    }
    byId('portfolio-walk-meta').textContent = 'Window ' + time(review.window.from) + ' to ' + time(review.window.to) +
      ' · report signed ' + time(review.signedAt) + ' · signed fixture, source ' + portfolioData.sourceRevision.slice(0, 7);
    results.hidden = false;
    status.textContent = 'Report generated for the ' + (byId('portfolio-walk-cutoff').value === 'open' ? 'first' : 'second') +
      ' cutoff. ' + plural(review.unresolved, 'incident') + ' open, ' + plural(review.recovered, 'verified recovery', 'verified recoveries') + '.';
  } catch {
    status.textContent = 'The signed portfolio could not load. Try again.';
  } finally {
    results.removeAttribute('aria-busy');
    results.classList.remove('is-updating');
    portfolioRunning = false;
    setBusy(button, false);
    button.textContent = 'Generate the report';
  }
}
byId('portfolio-walk-run').addEventListener('click', runPortfolio);
byId('portfolio-walk-cutoff').addEventListener('change', () => { if (!byId('portfolio-walk-results').hidden) runPortfolio(); });

export function showCoverageWalkthroughs(params) {
  showCbomWalkthrough();
  const walkthrough = { cbom: 'coverage-cbom-title', migration: 'coverage-migration-title', portfolio: 'coverage-portfolio-title' }[params.get('walkthrough')];
  if (params.get('review') === 'cyclonedx') {
    byId('coverage-cbom-evidence').open = true;
    byId('cyclonedx-fixture-title').focus();
    return true;
  }
  if (walkthrough) {
    byId(walkthrough).focus();
    return true;
  }
  return false;
}
