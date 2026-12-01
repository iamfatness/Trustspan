import { setProgress } from './workspace-data.mjs';

const run = document.getElementById('run-advisory');
const reset = document.getElementById('reset-advisory');
const download = document.getElementById('download-advisory');
const status = document.getElementById('advisory-status');
const assessment = document.getElementById('assessment');
const workflows = document.getElementById('advisory-workflows');
const heading = document.getElementById('recommendation-title');
const body = document.getElementById('recommendation-body');

const purpose = {
  'key-establishment': 'Key establishment',
  'certificate-signature': 'Certificate signature',
  'server-public-key': 'Server public key',
};
const confidence = {
  observed: 'Observed in signed evidence',
  declared: 'Declared dependency',
  stale: 'Stale evidence',
  'coverage-gap': 'Evidence gap',
};
const add = (parent, tag, text) => {
  const child = document.createElement(tag);
  if (text !== undefined) child.textContent = text;
  parent.append(child);
  return child;
};

function render(row, selected) {
  heading.textContent = row.name;
  for (const button of workflows.querySelectorAll('button')) {
    button.setAttribute('aria-pressed', String(button === selected));
  }
  body.replaceChildren();
  const details = add(body, 'dl');
  details.className = 'incident-facts';
  for (const [label, value] of [
    ['Business operation', row.operation],
    ['Responsible team', row.owner?.name ?? 'Unassigned'],
    ['Business criticality', row.priority.criticality],
    ['Evidence confidence', confidence[row.priority.confidence]],
  ]) {
    add(details, 'dt', label);
    add(details, 'dd', value);
  }

  const advice = add(body, 'section');
  advice.className = 'demo-recommendation';
  add(advice, 'h3', 'Recommended next action');
  add(advice, 'p', row.action);
  if (row.priority.confidence === 'declared') add(advice, 'p', 'Confirm this declared dependency with fresh runtime evidence.');

  add(body, 'h3', 'Why it matched');
  const evidence = add(body, 'ul');
  evidence.className = 'demo-evidence';
  for (const check of [...row.checks, ...row.declarations.map(check => ({ ...check, state: 'declared' }))]) {
    const item = add(evidence, 'li');
    const finding = add(item, 'div');
    add(finding, 'strong', check.algorithm + (check.parameter ? '-' + check.parameter : ''));
    add(finding, 'p', purpose[check.purpose] + (check.state === 'coverage-gap' ? ' / ' + check.detail : ''));
    const badge = add(item, 'span', confidence[check.state]);
    badge.dataset.tone = check.state === 'observed' ? 'verified' : 'pending';
  }

  add(body, 'h3', 'What to verify');
  const checks = add(body, 'ol');
  for (const item of row.verification) add(checks, 'li', item);
}

run.addEventListener('click', async () => {
  run.disabled = true;
  status.textContent = 'Loading the sample assessment...';
  try {
    const response = await fetch('/demo/cirg-report.json');
    if (!response.ok) throw new Error('Sample report unavailable');
    const report = await response.json();
    if (report.schemaVersion !== 1 || report.data !== 'synthetic' || report.advisory.source !== 'https://cirg.org/statements/1/' ||
        report.advisory.disposition !== 'monitor' || report.results.length < 1 ||
        report.results.some(row => row.canNotify || row.emergencyActive)) throw new Error('Unexpected advisory report');
    const buttons = report.results.map(row => {
      const button = add(add(workflows, 'li'), 'button');
      button.type = 'button';
      button.className = 'incident-choice';
      add(button, 'strong', row.name);
      add(button, 'span', confidence[row.priority.confidence]);
      button.addEventListener('click', () => render(row, button));
      return button;
    });
    render(report.results[0], buttons[0]);
    assessment.hidden = reset.hidden = download.hidden = false;
    run.hidden = true;
    setProgress('cirg', 1);
    buttons[0].focus();
    status.textContent = report.total + ' workflows surfaced for review. Emergency actions are inactive.';
  } catch {
    workflows.replaceChildren();
    status.textContent = 'The sample assessment could not be loaded. Try again.';
    run.disabled = false;
  }
});

reset.addEventListener('click', () => {
  assessment.hidden = reset.hidden = download.hidden = true;
  workflows.replaceChildren();
  heading.textContent = '';
  body.replaceChildren();
  status.textContent = 'Advisory demo reset.';
  setProgress('cirg', 0);
  run.disabled = run.hidden = false;
  run.focus();
});

run.disabled = false;
