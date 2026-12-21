import { discoveryStatusSummary, utcTime, validDate, mountTrustSettings } from './trust-settings.js';
import { mountCbomImport } from './cbom-import.js';

const byId = id => document.getElementById(id);
let token = '';
let selected = '';
let generation = 0;
let releases = [];
let role = '';
let approval = null;
let view = location.pathname === '/incidents' ? 'incidents' : 'releases';
let overviewGeneration = 0;
if (view === 'incidents') byId('welcome-title').textContent = 'Connect to view incidents';
let retirementGeneration = 0;
let retirementAnchor = null;
let targetAccess = new Map();
let incidentGeneration = 0;
let incidentDetailGeneration = 0;
let incidentSelection = readIncidentLink();
let incidentOffset = 0;
let incidentNext = null;
let incidentUpdateTimer;
let estateGeneration = 0;
let estatePage = { offset: 0, next: null, results: [] };
let estateCriteria = new URLSearchParams();
let estateCanExport = false;
let estateExporting = false;
const estateSelected = new Set();
const navigation = byId('console-views');
const menuButton = byId('mobile-navigation');
const narrowWorkspace = matchMedia('(max-width: 60rem)');

function showNavigation(open) {
  navigation.toggleAttribute('data-open', open);
  menuButton.setAttribute('aria-expanded', String(open));
  menuButton.querySelector('span').textContent = open ? 'Close menu' : 'Menu';
}

menuButton.addEventListener('click', () => {
  const opening = !navigation.hasAttribute('data-open');
  showNavigation(opening);
  if (opening) navigation.querySelector('button').focus();
});
narrowWorkspace.addEventListener('change', () => {
  const focused = navigation.contains(document.activeElement);
  showNavigation(false);
  if (focused && narrowWorkspace.matches) menuButton.focus();
});
document.addEventListener('keydown', event => {
  if (event.key !== 'Escape' || event.defaultPrevented) return;
  if (navigation.hasAttribute('data-open')) {
    showNavigation(false);
    menuButton.focus();
  } else if (view === 'incidents' && byId('incident-detail').contains(event.target) &&
      !event.target.closest('input, select, textarea, [contenteditable]')) {
    byId('incident-back').click();
  }
});

function focusView() {
  const heading = [...byId('console-main').querySelectorAll('h1')].find(node => node.getClientRects().length);
  if (!heading) return;
  heading.tabIndex = -1;
  heading.focus();
  window.scrollTo(0, 0);
}

async function request(path, credential = token, body, route = '/releases', signal) {
  const headers = { authorization: 'Bearer ' + credential };
  const options = { headers, signal };
  if (body !== undefined) {
    const key = new Uint8Array(32);
    crypto.getRandomValues(key);
    headers['idempotency-key'] = Array.from(key, byte => byte.toString(16).padStart(2, '0')).join('');
    headers['content-type'] = 'application/json';
    options.method = 'POST';
    options.body = JSON.stringify(body);
  }
  const response = await fetch('/api/v1' + route + path, options);
  const data = await response.json();
  if (!response.ok) throw new Error(data.error);
  return data;
}

const trustSettings = mountTrustSettings(request, downloadTrustRecord);

function label(value) {
  return value ? value.replaceAll('-', ' ') : '—';
}

const utcDate = value => validDate(value)?.toISOString().slice(0, 10) ?? 'Unknown date';

function put(parent, tag, text, className) {
  const node = document.createElement(tag);
  node.textContent = text;
  if (className) node.className = className;
  parent.append(node);
  return node;
}

function paintList() {
  const list = byId('releases');
  list.replaceChildren();
  for (const record of releases) {
    const row = document.createElement('li');
    const button = put(row, 'button', '');
    button.type = 'button';
    if (record.releaseId === selected) button.setAttribute('aria-current', 'true');
    put(button, 'strong', record.target);
    put(button, 'span', label(record.status) + ' · ' + record.releaseId.slice(0, 8), 'meta');
    button.addEventListener('click', () => show(record.releaseId, true).catch(displayError));
    list.append(row);
  }
}

function inventoryDetails(card, rows) {
  const data = put(card, 'dl', '');
  for (const [label, value] of rows) {
    put(data, 'dt', label);
    put(data, 'dd', value);
  }
}

function certificateText(value) {
  const algorithm = value.keyType ?? 'Unknown algorithm';
  return algorithm + (value.rsaBits ? ' ' + value.rsaBits + ' bits' : '') +
    (value.expiresAt ? ' · expires ' + utcDate(value.expiresAt) : '') +
    ' · ' + value.sha256;
}

function paintInventory(targets) {
  const list = byId('inventory-targets');
  list.replaceChildren();
  for (const row of targets) {
    const card = put(list, 'article', '', 'details');
    put(card, 'h3', row.target);
    const info = [['Environment', row.environment], ['Coverage', label(row.coverage)],
      ['Observed', row.observedAt ? utcTime(row.observedAt) : '—']];
    const report = row.report;
    if (report) {
      info.push(['Owner', report.owner], ['Issuance', label(report.issued?.status)], ['Issuance change', label(report.issuanceChange)]);
      if (report.issued?.certificate) info.push(['Issued certificate', certificateText(report.issued.certificate)]);
      info.push(['Published trust', label(report.trust?.status)]);
      for (const anchor of report.trust?.anchors ?? []) info.push(['Published anchor', certificateText(anchor)]);
      for (const [mode, path] of Object.entries(report.active)) {
        info.push([mode + ' transport', path.group ?? '—'], [mode + ' authentication', label(path.authentication.status)],
          [mode + ' served leaf', label(path.leafComparison)], [mode + ' serving anchor', label(path.anchorComparison)]);
        for (const cert of path.authentication.chain) info.push([mode + ' ' + cert.role, certificateText(cert)]);
      }
    }
    inventoryDetails(card, info);
  }
}

const estateNames = { domain: 'DNS zone', certificate: 'Certificate', windows: 'Windows host', kubernetes: 'Kubernetes' };

function syncEstateSelection() {
  const count = estateSelected.size;
  byId('estate-selection').textContent = count + (count === 1 ? ' asset selected' : ' assets selected');
  byId('estate-clear').disabled = !count;
  byId('estate-export').disabled = !count || estateExporting;
  byId('estate-export-results').disabled = !estateCanExport || estateExporting;
  byId('estate-select-page').disabled = !estatePage.results.some(row => !estateSelected.has(row.id)) ||
    count + estatePage.results.filter(row => !estateSelected.has(row.id)).length > 1000;
  for (const input of byId('estate-results').querySelectorAll('input[type=checkbox]')) {
    input.checked = estateSelected.has(input.value);
    input.disabled = count >= 1000 && !input.checked;
  }
}

async function searchEstatePage(offset = 0, applyFilters = true) {
  const version = ++estateGeneration;
  const notice = byId('estate-notice');
  const results = byId('estate-results');
  const pages = byId('estate-pages');
  if (applyFilters) estateCriteria = new URLSearchParams(new FormData(byId('estate-filters')));
  const params = new URLSearchParams(estateCriteria);
  params.set('offset', String(offset));
  notice.textContent = 'Searching enrolled inventory…';
  results.replaceChildren();
  pages.hidden = true;
  byId('estate-select-page').disabled = true;
  estateCanExport = false;
  byId('estate-export-results').disabled = true;
  try {
    const page = await request('?' + params, token, undefined, '/estate');
    if (version !== estateGeneration || view !== 'inventory') return;
    estatePage = page;
    estateCanExport = Boolean(page.results.length);
    notice.textContent = page.results.length ? 'Showing assets ' + (offset + 1) + '–' + (offset + page.results.length) : 'No assets match these filters.';
    for (const asset of page.results) {
      const item = put(results, 'li', '', 'trust-path');
      const title = put(item, 'label', '', 'trust-field');
      const choice = put(title, 'input', '');
      choice.type = 'checkbox';
      choice.value = asset.id;
      title.append(document.createTextNode(asset.name));
      choice.addEventListener('change', () => {
        if (choice.checked) estateSelected.add(asset.id);
        else estateSelected.delete(asset.id);
        syncEstateSelection();
      });
      const source = asset.kind === 'windows' || (asset.kind === 'kubernetes' && asset.observed) ? asset.source : '';
      put(item, 'p', [estateNames[asset.kind], asset.target, asset.provider, asset.coverage, asset.details, source]
        .filter(Boolean).join(' · '), 'meta');
      if (asset.fingerprint) put(item, 'p', asset.fingerprint, 'meta trust-fingerprint');
    }
    byId('estate-bulk').hidden = !page.results.length && !estateSelected.size;
    pages.hidden = !page.offset && page.next === null;
    byId('estate-previous').disabled = !page.offset;
    byId('estate-next').disabled = page.next === null;
    syncEstateSelection();
  } catch (error) {
    if (version === estateGeneration && view === 'inventory') notice.textContent = error.message;
  }
}

byId('estate-filters').addEventListener('submit', event => {
  event.preventDefault();
  void searchEstatePage();
});
byId('estate-previous').addEventListener('click', () => void searchEstatePage(Math.max(0, estatePage.offset - 25), false));
byId('estate-next').addEventListener('click', () => { if (estatePage.next !== null) void searchEstatePage(estatePage.next, false); });
byId('estate-select-page').addEventListener('click', () => {
  for (const row of estatePage.results) estateSelected.add(row.id);
  syncEstateSelection();
});
byId('estate-clear').addEventListener('click', () => {
  estateSelected.clear();
  syncEstateSelection();
});
async function exportEstateAssets(selection) {
  if (estateExporting || (selection ? !estateSelected.size : !estateCanExport)) return;
  const credential = token;
  const filters = estateCriteria.toString();
  const notice = byId('estate-notice');
  const stillViewing = () => view === 'inventory' && credential === token && (selection || filters === estateCriteria.toString());
  estateExporting = true;
  syncEstateSelection();
  notice.textContent = 'Preparing the inventory export…';
  try {
    const result = await request(selection ? '' : '?' + filters, credential,
      selection ? { ids: [...estateSelected] } : undefined, '/estate/export');
    if (!stillViewing()) return;
    downloadTrustRecord(selection ? 'trustspan-estate-selection' : 'trustspan-estate-results', result);
    notice.textContent = result.count + (selection ? ' selected' : ' matching') + (result.count === 1 ? ' asset exported.' : ' assets exported.');
  } catch (error) {
    if (stillViewing()) notice.textContent = error.message;
  } finally {
    estateExporting = false;
    syncEstateSelection();
  }
}
byId('estate-export').addEventListener('click', () => void exportEstateAssets(true));
byId('estate-export-results').addEventListener('click', () => void exportEstateAssets(false));

function showView(next, moveFocus = true) {
  overviewGeneration++;
  showNavigation(false);
  if (next !== 'retirement') retirementGeneration++;
  if (next !== 'trust-health') trustGeneration++;
  if (next !== 'incidents') {
    clearTimeout(incidentUpdateTimer);
    incidentGeneration++;
    incidentDetailGeneration++;
  }
  if (next !== 'inventory') estateGeneration++;
  view = next;
  for (const button of navigation.querySelectorAll('button')) {
    const name = button.id.slice('show-'.length);
    const active = name === next;
    const panel = byId(name === 'releases' ? 'release-view' : name);
    panel.hidden = !active;
    button.setAttribute('aria-pressed', String(active));
    if (active) button.setAttribute('aria-current', 'page');
    else button.removeAttribute('aria-current');
  }
  if (moveFocus) focusView();
}

const retirementLabel = { blocked: 'Uses this CA', 'needs-evidence': 'Needs evidence',
  'clear-in-samples': 'Clear in samples' };

function shortFingerprint(value) {
  return value.slice(0, 12);
}

function paintRetirement(data) {
  const select = byId('retirement-anchor');
  select.replaceChildren();
  for (const anchor of data.anchors) {
    const name = (anchor.keyType ?? 'CA').toUpperCase() + (anchor.rsaBits ? ' ' + anchor.rsaBits : '');
    put(select, 'option', name + ' · ' + shortFingerprint(anchor.sha256) + ' · ' + anchor.environments.join(', ')).value =
      anchor.sha256;
  }
  put(select, 'option', 'Enter a fingerprint').value = 'custom';
  const custom = !data.anchors.some(anchor => anchor.sha256 === data.selected);
  select.value = custom ? 'custom' : data.selected;
  byId('retirement-custom').hidden = !custom;
  byId('retirement-fingerprint').value = custom ? data.selected ?? '' : '';
  byId('retirement-fingerprint-details').hidden = !data.selected;
  byId('retirement-selected').textContent = data.selected ?? '';
  byId('retirement-results').hidden = !data.selected;
  if (!data.selected) {
    byId('retirement-notice').textContent = 'No CA has been observed yet. Enter a fingerprint to check the enrolled targets.';
    return;
  }
  byId('retirement-outcome').textContent = {
    blocked: 'Retirement is blocked', 'needs-evidence': 'More evidence is needed', 'clear-in-samples': 'Clear in sampled paths',
  }[data.outcome];
  byId('retirement-outcome').dataset.outcome = data.outcome;
  const count = outcome => data.targets.filter(row => row.outcome === outcome).length;
  byId('retirement-counts').textContent =
    count('blocked') + ' using this CA · ' + count('needs-evidence') + ' with missing evidence · ' +
    count('clear-in-samples') + ' clear in samples';
  const results = byId('retirement-targets');
  results.replaceChildren();
  const ordered = data.targets.toSorted((left, right) =>
    Number(right.outcome === 'blocked') - Number(left.outcome === 'blocked'));
  const environments = Map.groupBy(ordered, row => row.environment);
  for (const [environment, targets] of environments) {
    const section = put(results, 'section', '', 'retirement-environment');
    put(section, 'h3', environment);
    for (const row of targets) {
      const article = put(section, 'article', '', 'retirement-row');
      const identity = put(article, 'div', '', 'retirement-identity');
      put(identity, 'h4', row.target);
      if (row.owner) put(identity, 'p', row.owner);
      if (row.observedAt) put(identity, 'p', 'Observed ' + utcTime(row.observedAt));
      const evidence = put(article, 'div', '', 'retirement-evidence');
      if (row.coverage !== 'current') {
        put(evidence, 'p', { stale: 'Signed evidence is stale', unverified: 'Signature or enrollment could not be verified',
          unobserved: 'No signed observations' }[row.coverage]);
      } else {
        for (const path of row.paths) {
          const line = put(evidence, 'p', '');
          put(line, 'strong', path.mode === 'hybrid' ? 'Hybrid' : 'Classical');
          const detail = { 'uses-anchor': 'Uses the selected CA', 'other-anchor': 'Uses a different CA',
            unknown: 'Trust path unverified' }[path.state];
          put(line, 'span', detail);
          if (path.anchor && path.state === 'other-anchor') {
            const fingerprint = put(line, 'code', shortFingerprint(path.anchor));
            fingerprint.title = path.anchor;
          }
        }
        if (row.bundle === 'contains-anchor') put(evidence, 'p', 'Published bundle still contains this CA.');
      }
      const decision = put(article, 'p', retirementLabel[row.outcome], 'retirement-decision');
      decision.dataset.outcome = row.outcome;
    }
  }
}

async function refreshRetirement(fingerprint = retirementAnchor) {
  const version = ++retirementGeneration;
  const select = byId('retirement-anchor');
  const notice = byId('retirement-notice');
  byId('retirement-results').hidden = true;
  byId('retirement-fingerprint-details').hidden = true;
  notice.textContent = 'Checking signed observations…';
  try {
    const params = fingerprint ? '?' + new URLSearchParams({ anchor: fingerprint }) : '';
    const data = await request(params, token, undefined, '/retirement-preview');
    if (version !== retirementGeneration) return;
    retirementAnchor = data.selected;
    notice.textContent = '';
    paintRetirement(data);
  } catch (error) {
    if (version === retirementGeneration) notice.textContent = error.message;
  } finally {
    if (version === retirementGeneration) select.disabled = select.options.length === 0;
  }
}

async function show(id, focus = false) {
  const version = ++generation;
  const review = await request('/' + id);
  if (version !== generation) return;
  selected = id;
  paintList();
  byId('details').hidden = false;
  byId('approval').hidden = role !== 'approver' || review.status !== 'awaiting-approval';
  byId('approval-file').value = '';
  byId('approve').disabled = true;
  approval = null;
  byId('environment').textContent = review.environment + ' / ' + label(review.profile);
  byId('release-title').textContent = review.target;
  if (focus && view === 'releases') byId('release-title').focus();
  const summary = byId('summary');
  summary.replaceChildren();
  for (const [name, value] of [['Status', label(review.status)], ['Decision', label(review.verdict)],
    ['Blocking check', label(review.finding)], ['Candidate revision', review.proposal.candidateGit],
    ...(review.artifact ? [['Affected workflow', review.artifact.workflow.id], ['Candidate artifact', review.artifact.candidate.sha256],
      ['Artifact admission', label(review.artifact.candidate.reason)], ['Recovery artifact', review.artifact.recovery.sha256],
      ['Recovery admission', label(review.artifact.recovery.reason)],
      ...(review.deployedArtifact ? [['Deployed artifact', review.deployedArtifact.sha256], ['Artifact verification', label(review.deployedArtifact.status)]] : [])] : []),
    [review.proposal.recoveryGit ? 'Observed baseline' : 'Approved baseline', review.proposal.baselineGit],
    ...(review.proposal.recoveryGit ? [['Baseline policy verdict', review.proposal.baselineVerdict],
      ['Qualified recovery', review.proposal.recoveryGit],
      ...(review.proposal.policyEpoch ? [['Policy epoch', review.proposal.policyEpoch]] : [])] : []), ['Proposal digest', review.proposalSha256]]) {
    put(summary, 'dt', name);
    put(summary, 'dd', value);
  }
  const timeline = byId('timeline');
  timeline.replaceChildren();
  for (const event of review.timeline) {
    const row = document.createElement('li');
    put(row, 'strong', label(event.action) + ' · ' + label(event.status));
    put(row, 'span', event.actor + ' · ' + utcTime(event.at), 'meta');
    if (event.finding) put(row, 'span', label(event.finding));
    timeline.append(row);
  }
}

function displayError(error) {
  const id = view === 'inventory' ? 'inventory-notice' : 'notice';
  byId(token ? id : 'connection-notice').textContent = error.message;
}

async function refresh(credential) {
  const version = ++generation;
  if (credential !== token) {
    document.body.classList.remove('connected');
    byId('session-role').hidden = true;
    byId('connection-notice').textContent = 'Connecting…';
    overviewGeneration++;
    byId('overview').hidden = true;
    byId('overview-content').replaceChildren();
    byId('release-view').hidden = true;
    byId('notice').textContent = '';
    byId('workflow-choice').replaceChildren();
    byId('workflow-jump').hidden = true;
    targetAccess = new Map();
    trustSettings.clear();
    byId('trust-settings').hidden = true;
    trustGeneration++;
    byId('trust-health').hidden = true;
    byId('trust-health-targets').replaceChildren();
    clearTimeout(incidentUpdateTimer);
    incidentGeneration++;
    incidentDetailGeneration++;
    incidentOffset = 0;
    byId('incidents').hidden = true;
    byId('incident-filters').reset();
    byId('incident-list').replaceChildren();
    byId('incident-detail').replaceChildren();
    byId('trust-rollout-list').replaceChildren();
    byId('trust-rollouts').hidden = true;
    retirementGeneration++;
    retirementAnchor = null;
    byId('details').hidden = true;
    byId('workspace').hidden = true;
    byId('inventory').hidden = true;
    estateGeneration++;
    byId('estate-filters').reset();
    byId('estate-results').replaceChildren();
    byId('estate-bulk').hidden = true;
    byId('inventory-targets').replaceChildren();
    byId('retirement').hidden = true;
    byId('retirement-results').hidden = true;
    byId('retirement-fingerprint-details').hidden = true;
    byId('retirement-custom').hidden = true;
    byId('retirement-anchor').replaceChildren();
    byId('retirement-anchor').disabled = true;
    byId('console-views').hidden = true;
    menuButton.hidden = true;
    showNavigation(false);
    byId('refresh').disabled = true;
    selected = '';
    token = '';
    releases = [];
  }
  const firstVisit = !role && view !== 'incidents';
  const session = await request('', credential, undefined, '/session');
  if (version !== generation) return;
  const changedCredential = token !== credential;
  token = credential;
  role = session.role;
  const selectedView = firstVisit && role === 'operator' ? 'overview' : view;
  document.body.classList.add('connected');
  byId('connection-notice').textContent = '';
  byId('session-role').textContent = role;
  byId('session-role').hidden = false;
  targetAccess = new Map((session.targets ?? []).map(target => [target.id, target]));
  trustSettings.update(session.targets ?? []);
  const targetFilter = byId('incident-filters').elements.namedItem('target');
  const currentTarget = targetFilter.value;
  targetFilter.replaceChildren(new Option('All targets', ''), ...[...targetAccess.keys()].map(id => new Option(id, id)));
  if (targetAccess.has(currentTarget)) targetFilter.value = currentTarget;
  const estateTarget = byId('estate-filters').elements.namedItem('target');
  const currentEstateTarget = estateTarget.value;
  estateTarget.replaceChildren(new Option('All targets', ''), ...[...targetAccess.keys()].map(id => new Option(id, id)));
  if (targetAccess.has(currentEstateTarget) && !changedCredential) estateTarget.value = currentEstateTarget;
  if (changedCredential) estateSelected.clear();
  byId('console-views').hidden = false;
  menuButton.hidden = false;
  showView(selectedView, changedCredential);
  await loadConsoleView(selectedView);
}

async function loadConsoleView(next) {
  if (next === 'overview') return refreshOverview();
  if (next === 'incidents') return refreshIncidents(incidentOffset);
  if (next === 'retirement') return refreshRetirement();
  if (next === 'trust-health') return refreshTrustHealth();
  if (next === 'trust-settings') return trustSettings.render();
  const credential = token;
  const version = generation;
  if (next === 'inventory') {
    byId('inventory-notice').textContent = 'Loading certificate inventory…';
    const [inventory] = await Promise.all([request('', credential, undefined, '/inventory'), searchEstatePage()]);
    if (version === generation && view === next) {
      byId('inventory-notice').textContent = '';
      paintInventory(inventory.targets);
    }
    return;
  }
  const data = await request('', credential);
  if (version !== generation || view !== next) return;
  releases = data.releases;
  byId('refresh').disabled = false;
  byId('workspace').hidden = !releases.length;
  byId('notice').textContent = releases.length ? '' : 'No releases are available for this role.';
  paintList();
  if (releases.length) await show(releases.find(record => record.releaseId === selected)?.releaseId ?? releases[0].releaseId);
}

byId('connect').addEventListener('click', () => {
  const field = byId('token');
  const credential = field.value.trim();
  if (!credential) {
    byId('connection-notice').textContent = 'Enter a role token to connect.';
    field.focus();
    return;
  }
  field.value = '';
  refresh(credential).catch(displayError);
});
byId('token').addEventListener('keydown', event => {
  if (event.key === 'Enter') byId('connect').click();
});
byId('refresh').addEventListener('click', () => refresh(token).catch(displayError));
for (const button of navigation.querySelectorAll('button')) {
  button.addEventListener('click', () => {
    const next = button.id.slice('show-'.length);
    showView(next);
    loadConsoleView(next).catch(displayError);
  });
}
for (const name of ['incident', 'estate']) byId('reset-' + name).addEventListener('click', () => {
  const form = byId(name + '-filters');
  form.reset();
  form.requestSubmit();
  form.elements.namedItem('search').focus();
});
byId('refresh-inventory').addEventListener('click', () => refresh(token).catch(displayError));
byId('refresh-retirement').addEventListener('click', () => void refreshRetirement());
byId('retirement-anchor').addEventListener('change', event => {
  const value = event.target.value;
  if (value === 'custom') {
    byId('retirement-results').hidden = true;
    byId('retirement-fingerprint-details').hidden = true;
    byId('retirement-custom').hidden = false;
    byId('retirement-notice').textContent = '';
    byId('retirement-fingerprint').value = '';
    byId('retirement-fingerprint').focus();
  } else {
    byId('retirement-custom').hidden = true;
    void refreshRetirement(value);
  }
});
byId('retirement-custom').addEventListener('submit', event => {
  event.preventDefault();
  const value = byId('retirement-fingerprint').value.trim();
  if (value) void refreshRetirement(value);
});
byId('export').addEventListener('click', async () => {
  try {
    const id = selected;
    const data = await request('/' + id + '/export');
    download(data, 'trustspan-' + id + '.json');
  } catch (error) {
    displayError(error);
  }
});

function download(data, name) {
  const href = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2) + '\n'], { type: 'application/json' }));
  const link = document.createElement('a');
  link.href = href;
  link.download = name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(href), 1000);
}

byId('approval-request').addEventListener('click', async () => {
  try {
    const id = selected;
    download(await request('/' + id + '/approval-request'), 'trustspan-' + id + '-approval-request.json');
  } catch (error) {
    displayError(error);
  }
});
byId('approval-file').addEventListener('change', async event => {
  approval = null;
  byId('approve').disabled = true;
  const file = event.target.files[0];
  if (!file) return;
  const id = selected;
  try {
    if (file.size > 512 * 1024) throw new Error('The signed approval file is too large.');
    const data = JSON.parse(await file.text());
    if (id !== selected) return;
    if (!data?.approval) throw new Error('Choose a signed Trustspan approval.');
    approval = data;
    byId('approve').disabled = false;
  } catch (error) {
    displayError(error);
  }
});
byId('approve').addEventListener('click', async () => {
  if (!approval) return;
  byId('approve').disabled = true;
  try {
    await request('/' + selected + '/approve', token, approval);
    await refresh(token);
    byId('notice').textContent = 'Approval recorded.';
  } catch (error) {
    displayError(error);
    byId('approve').disabled = false;
  }
});


let trustGeneration = 0;

const healthLabels = { healthy: 'Healthy', broken: 'Broken', 'policy-violation': 'Policy violation', unverified: 'Unverified' };
const workflowRoute = '/trust-workflows';

function workflowStatus(parent, workflow) {
  const state = workflow.policy ? workflow.health.state : 'off';
  const status = put(parent, 'span', state === 'off' ? 'Monitoring off' : healthLabels[state] ?? 'Unknown', 'trust-status');
  status.dataset.health = state;
}

function overviewAction(parent, text, action) {
  const button = put(parent, 'button', text, 'plain');
  button.type = 'button';
  button.addEventListener('click', action);
  return button;
}

function investigate(target, workflow) {
  if (readIncidentLink()) history.replaceState(history.state, '', '/incidents');
  byId('incident-filters').reset();
  incidentSelection = { target, workflow: workflow.id, id: workflow.incident.id };
  showView('incidents');
  void refreshIncidents(0);
}

function paintOverview(root, targets) {
  const workflows = targets.flatMap(row => row.workflows);
  const open = workflows.filter(item => item.incident?.open).length;
  byId('overview-notice').textContent = !targets.length ?
    'No targets available. Ask your administrator to check your target access.' :
    open + (open === 1 ? ' open incident' : ' open incidents') + ' across ' +
    workflows.length + (workflows.length === 1 ? ' workflow' : ' workflows') +
    ' · Refreshed ' + utcTime(Date.now());
  for (const { target, discovery, workflows } of targets) {
    const section = put(root, 'section', '', 'overview-target');
    const heading = put(section, 'div', '', 'title-row');
    put(heading, 'h2', target);
    overviewAction(heading, 'Checks and rollouts', () => {
      showView('trust-health');
      void refreshTrustHealth({ target });
    });
    put(section, 'p', discoveryStatusSummary(discovery) || 'Discovery status unknown.', 'meta');
    if (workflows.length) {
      const list = put(section, 'ul', '', 'workflow-list');
      const rank = item => item.incident?.open ? 0 : item.policy && item.health.state === 'healthy' ? 2 : 1;
      for (const workflow of [...workflows].sort((a, b) => rank(a) - rank(b))) {
        const row = put(list, 'li', '');
        const identity = put(row, 'div', '');
        put(identity, 'h3', workflow.name);
        put(identity, 'span', workflow.entry.ci.support.name, 'meta');
        workflowStatus(row, workflow);
        const open = workflow.incident?.open;
        const action = open ? 'Investigate' : 'Review checks';
        const button = overviewAction(row, action, () => {
          if (open) return investigate(target, workflow);
          showView('trust-health');
          void refreshTrustHealth({ workflowKey: target + '/' + workflow.id });
        });
        button.setAttribute('aria-label', action + ' · ' + workflow.name + ' · ' + target);
      }
    } else {
      const setup = targetAccess.get(target)?.integrations ? 'Open Integrations to configure discovery.' :
        'Ask an integration administrator to configure discovery.';
      put(section, 'p', 'No workflows yet. ' + (discovery.configured ?
        'Review the service and certificate map, then open Checks and rollouts to review discovered paths.' : setup));
    }
    const tools = put(section, 'div', '', 'target-tools');
    const settings = [['topology', 'Service and certificate map'], ['impact', 'Workflow impact'], ['issuers', 'Issuer lifecycle']];
    if (targetAccess.get(target)?.integrations) settings.push(['integrations', 'Integrations']);
    for (const [openView, title] of settings) {
      overviewAction(tools, title, () => {
        showView('trust-settings');
        void trustSettings.render({ target, openView });
      });
    }
  }
}

async function refreshOverview() {
  const version = ++overviewGeneration;
  const root = byId('overview-content');
  const notice = byId('overview-notice');
  root.replaceChildren();
  notice.textContent = 'Loading workflows…';
  byId('refresh-overview').disabled = true;
  try {
    const { targets } = await request('', token, undefined, workflowRoute);
    if (version === overviewGeneration) paintOverview(root, targets);
  } catch (error) {
    if (version === overviewGeneration) notice.textContent = error.message;
  } finally {
    if (version === overviewGeneration) byId('refresh-overview').disabled = false;
  }
}
byId('refresh-overview').addEventListener('click', () => void refreshOverview());

function downloadTrustRecord(name, record) {
  const url = URL.createObjectURL(new Blob([JSON.stringify(record, null, 2) + '\n'], { type: 'application/json' }));
  const link = document.createElement('a');
  link.href = url;
  link.download = name + '.json';
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function field(parent, title, type, value) {
  const label = put(parent, 'label', title, 'trust-field');
  const input = put(label, 'input', '');
  input.type = type;
  input.value = value ?? '';
  input.required = true;
  return input;
}

function trustAction(form, title, run, refresh = true, afterRefresh) {
  const button = put(form, 'button', title);
  button.type = 'submit';
  const outcome = put(form, 'p', '', 'meta');
  outcome.setAttribute('role', 'status');
  form.addEventListener('submit', async event => {
    event.preventDefault();
    button.disabled = true;
    outcome.textContent = 'Working…';
    const version = trustGeneration;
    const credential = token;
    try {
      await run(credential);
      if (version !== trustGeneration) return;
      outcome.textContent = 'Done.';
      if (refresh && await refreshTrustHealth()) afterRefresh?.();
    } catch (error) {
      if (version === trustGeneration) outcome.textContent = error.message;
    } finally {
      button.disabled = false;
    }
  });
}

const incidentRestoreNotice = 'Coordinator restore in progress. Contact the responsible team and refresh after reconciliation to resume incident actions.';

function showAssignedTeamDelivery(parent, response) {
  const delivery = response.assignmentDelivery;
  if (!delivery) return;
  const message = delivery.acceptedAt ? 'Assigned team delivery confirmed · ' + utcTime(delivery.acceptedAt) :
    delivery.sharedOrBackupAccepted ? 'Assigned team delivery Unknown · Shared or backup destination accepted' : 'Assigned team delivery Unknown';
  put(parent, 'p', message, 'meta');
}

function paintIncident(parent, target, workflow, expanded = false, onReport, initialReport) {
  const incident = workflow.incident;
  const details = put(parent, 'details', '', 'trust-draft');
  put(details, 'summary', expanded ? 'Response and history' : incident.open ?
    'Open incident · ' + incident.findings.length + ' affected paths' : 'Recovered incident');
  const content = put(details, 'div', '');
  const base = '/' + target + '/' + workflow.id + '/incident';
  const query = '?id=' + incident.id;
  const credential = token;
  const time = item => utcTime(item.at);
  async function load() {
    content.replaceChildren();
    const message = put(content, 'p', 'Loading incident…', 'meta');
    message.setAttribute('role', 'status');
    let report;
    try {
      report = initialReport ?? await request(base + query, credential, undefined, workflowRoute);
      initialReport = undefined;
    } catch (error) {
      message.textContent = error.message + ' Reopen the incident to retry.';
      onReport?.(null);
      delete details.dataset.loaded;
      return;
    }
    if (!details.isConnected || credential !== token) return;
    message.remove();
    onReport?.(report);
    if (!expanded && report.response.reconcileOnly) {
      put(content, 'p', incidentRestoreNotice, 'meta').setAttribute('role', 'status');
    }
    const timeline = put(content, 'ol', '', 'trust-paths');
    const changes = report.events.map((event, index) => ({ ...event, label: !event.open ? 'Workflow recovered' : index ? 'Incident updated' : 'Monitoring incident opened' }));
    const actions = report.actions.map(action => ({ ...action,
      label: action.type === 'reassigned' ? 'Response assigned to ' + action.group.name + ' by ' + action.actor :
        action.type === 'acknowledged' ? 'Acknowledged by ' + action.actor : 'Mitigation by ' + action.actor }));
    const deployments = report.deploymentContext?.changes.map(change => ({ ...change,
      label: change.status === 'decision-linked' ? 'Deployment linked to artifact decision' : 'Candidate deployment',
      note: (change.direction === 'rollback' ? 'Rollback' : 'Promotion') + ' · Release ' + change.releaseId + ' · Artifact SHA-256 ' +
        change.artifactSha256 + (change.decision ? ' · Verifier result ' + change.decision : '') })) ?? [];
    for (const item of [...changes, ...actions, ...deployments].sort((a, b) => a.at.localeCompare(b.at))) {
      const line = put(timeline, 'li', '', 'trust-path');
      put(line, 'strong', item.label);
      put(line, 'p', time(item), 'meta');
      if (item.note) put(line, 'p', item.note);
      for (const finding of item.findings ?? []) put(line, 'p', [finding.from + ' → ' + finding.to,
        finding.vantage, finding.supportGroup.name, finding.detail ?? healthLabels[finding.status]].filter(Boolean).join(' · '), 'meta');
    }
    if (report.deploymentContext?.truncated) put(content, 'p', 'Deployment history is incomplete for this incident.', 'meta');
    const delivery = report.deliveries.at(-1);
    if (delivery && !expanded) put(content, 'p', delivery.deliveredAt ? 'Latest notification delivered ' + utcTime(delivery.deliveredAt) :
      'Latest notification pending · ' + delivery.attempts + ' attempts', 'meta');
    if (!expanded) showAssignedTeamDelivery(content, report.response);
    if (role === 'operator' && !report.response.reconcileOnly) {
      const response = put(content, 'div', '', 'incident-response');
      if (expanded) content.insertBefore(response, timeline);
      const respond = (type, note, extra) => request(base, credential,
        { incident: incident.id, request: crypto.randomUUID(), type, note, ...extra }, workflowRoute);
      const latest = report.events.at(-1);
      if (latest.open && !report.actions.some(item => item.type === 'acknowledged')) {
        trustAction(put(response, 'form', '', 'trust-form'), 'Acknowledge incident', async () => {
          await respond('acknowledged', '');
          await load();
        }, false);
      }
      const current = report.response.assignment;
      const currentGroup = current?.group.id ?? (latest.recipients.length === 1 ? latest.recipients[0] : null);
      const options = (report.response.assignmentOptions ?? []).filter(group => group.id !== currentGroup);
      if (latest.open && options.length) {
        const handoff = put(response, 'details', '', 'trust-draft');
        handoff.dataset.incidentAssignment = '';
        put(handoff, 'summary', 'Reassign response');
        const form = put(handoff, 'form', '', 'trust-form');
        const team = trustSelect(form, 'New response group', [['', 'Choose a support group'],
          ...options.map(group => [group.id, group.name])], '');
        team.required = true;
        const reason = put(put(form, 'label', 'Reason for reassignment', 'trust-field'), 'textarea', '');
        reason.required = true;
        reason.maxLength = 1600;
        trustAction(form, 'Notify new response group', async () => {
          await respond('reassigned', reason.value, { group: team.value, previousAssignment: current?.request ?? null });
          await load();
          content.querySelector('[data-incident-assignment] > summary')?.focus();
        }, false);
      }
      const mitigation = put(response, 'form', '', 'trust-form');
      const note = put(put(mitigation, 'label', 'Mitigation note', 'trust-field'), 'textarea', '');
      note.maxLength = 1600;
      note.required = true;
      trustAction(mitigation, 'Add mitigation note', async () => {
        await respond('mitigation', note.value);
        await load();
      }, false);
    }
    trustAction(put(content, 'form', '', 'trust-form'), 'Download signed incident', async () => {
      const evidence = await request(base + '-export' + query, credential, undefined, workflowRoute);
      if (credential === token && view === (expanded ? 'incidents' : 'trust-health')) downloadTrustRecord(workflow.id + '-incident', evidence);
    }, false);
  }
  details.addEventListener('toggle', () => {
    if (!details.open || details.dataset.loaded) return;
    details.dataset.loaded = 'true';
    void load();
  });
  details.open = expanded;
}

function incidentKind(incident) {
  return { failure: 'Trust failure', coverage: 'Coverage gap', recovered: 'Verified recovery' }[incident.priority];
}

const sharedCauseLabels = {
  revoked: 'Revoked credential',
  expired: 'Expired credential',
  'retired-credential': 'Retired credential',
};

function readIncidentLink() {
  if (location.pathname !== '/incidents') return null;
  const params = new URLSearchParams(location.search);
  const target = params.get('target');
  const workflow = params.get('workflow');
  const id = params.get('incident');
  const name = /^[a-z][a-z0-9-]{0,62}$/;
  return name.test(target ?? '') && name.test(workflow ?? '') && /^[a-f0-9]{64}$/.test(id ?? '') ? { target, workflow, id } : null;
}

function incidentLink({ target, workflow, id }) {
  return '/incidents?' + new URLSearchParams({ target, workflow, incident: id });
}

function selectIncidentRow(id) {
  const list = byId('incident-list');
  list.querySelector('[aria-pressed="true"]')?.setAttribute('aria-pressed', 'false');
  if (id) list.querySelector('[data-incident-id="' + id + '"]')?.setAttribute('aria-pressed', 'true');
}

async function openInboxIncident(reference, summary) {
  const version = ++incidentDetailGeneration;
  const credential = token;
  incidentSelection = { target: reference.target, workflow: reference.workflow, id: reference.id };
  selectIncidentRow(reference.id);
  if (summary) {
    paintInboxDetail(summary);
    return;
  }
  const pane = byId('incident-detail');
  pane.hidden = true;
  pane.replaceChildren();
  const notice = byId('incident-notice');
  const listNotice = notice.textContent;
  notice.textContent = 'Opening linked incident…';
  const stillSelected = () => version === incidentDetailGeneration && view === 'incidents' && credential === token;
  try {
    const { target, workflow, id } = reference;
    const report = await request('/' + target + '/' + workflow + '/incident?id=' + id, credential, undefined, workflowRoute);
    if (!stillSelected()) return;
    const latest = report.events.at(-1);
    notice.textContent = listNotice;
    paintInboxDetail({ ...latest, target, workflow, id, findingCount: latest.findings.length,
      priority: !latest.open ? 'recovered' : latest.findings.some(item => item.status !== 'unverified') ? 'failure' : 'coverage' }, report);
  } catch {
    if (stillSelected()) notice.textContent = 'Unable to open this incident. Check the link and your access, then refresh to retry.';
  }
}

function paintInboxDetail(incident, initialReport) {
  const pane = byId('incident-detail');
  pane.replaceChildren();
  pane.hidden = false;
  const navigation = put(pane, 'div', '', 'trust-heading incident-actions');
  const back = put(navigation, 'button', 'Back to incidents', 'plain');
  back.id = 'incident-back';
  back.type = 'button';
  back.addEventListener('click', () => {
    pane.hidden = true;
    incidentSelection = null;
    incidentDetailGeneration++;
    if (readIncidentLink()) history.replaceState(history.state, '', '/incidents');
    const chosen = byId('incident-list').querySelector('[aria-pressed="true"]');
    chosen?.setAttribute('aria-pressed', 'false');
    (chosen ?? byId('refresh-incidents')).focus();
  });
  const copy = put(navigation, 'button', 'Copy link', 'plain');
  copy.setAttribute('aria-label', 'Copy incident link');
  copy.type = 'button';
  const copyStatus = put(pane, 'p', '', 'meta');
  copyStatus.hidden = true;
  copyStatus.setAttribute('role', 'status');
  copy.addEventListener('click', async () => {
    const url = new URL(incidentLink(incident), location.origin).href;
    try {
      await navigator.clipboard.writeText(url);
      copyStatus.textContent = 'Incident link copied.';
    } catch {
      copyStatus.textContent = '';
      const input = put(put(copyStatus, 'label', 'Copy this incident link', 'trust-field'), 'input', '');
      input.readOnly = true;
      input.value = url;
      copyStatus.hidden = false;
      input.focus();
      input.select();
    }
    copyStatus.hidden = false;
  });
  const title = put(pane, 'h2', incident.name);
  title.id = 'incident-detail-title';
  title.tabIndex = -1;
  put(pane, 'p', incident.target + ' · ' + incidentKind(incident), 'incident-context');
  const facts = put(pane, 'dl', '', 'incident-facts');
  put(facts, 'dt', 'Business operation');
  const outcome = put(facts, 'dd', incident.successCriterion || 'No business outcome recorded');
  const groups = [...new Set(incident.findings.map(item => item.supportGroup?.name).filter(Boolean))];
  put(facts, 'dt', 'Business impact');
  const impact = put(facts, 'dd', 'Loading business impact…');
  put(facts, 'dt', 'Who to call');
  const owner = put(facts, 'dd', incident.assignee?.name || (groups.length ? groups : incident.recipients).join(', ') || 'Ownership needs review');
  put(facts, 'dt', 'Notification');
  const notification = put(facts, 'dd', 'Loading notification status…');
  put(facts, 'dt', 'Next safe action');
  const next = put(facts, 'dd', 'Loading response guidance…');
  next.tabIndex = -1;
  put(facts, 'dt', 'Recovery requires');
  const recovery = put(facts, 'dd', 'Loading recovery checks…');
  const rollbackUpdate = put(pane, 'div', '', 'incident-rollback-update');
  const rollbackNotice = put(rollbackUpdate, 'p', '', 'notice');
  rollbackNotice.setAttribute('role', 'status');
  const reviewRollback = put(rollbackUpdate, 'button', 'Review rollback update', 'plain');
  reviewRollback.type = 'button';
  reviewRollback.hidden = true;
  const requirements = put(pane, 'section', '');
  requirements.hidden = true;
  const related = put(pane, 'section', '');
  related.hidden = true;
  const changes = put(pane, 'section', '');
  changes.hidden = true;
  const findings = put(pane, 'section', '');
  findings.hidden = !incident.findings.length;
  if (incident.findings.length) {
    put(findings, 'h3', 'Affected checks');
    const list = put(findings, 'ul', '', 'trust-paths');
    for (const finding of incident.findings) {
      const row = put(list, 'li', '', 'trust-path');
      put(row, 'strong', finding.from + ' → ' + finding.to);
      put(row, 'p', [finding.vantage, finding.supportGroup?.name, finding.detail ?? healthLabels[finding.status]].filter(Boolean).join(' · '), 'meta');
    }
    if (incident.findingCount > incident.findings.length) put(findings, 'p',
      'See response and history for all ' + incident.findingCount + ' affected checks.', 'meta');
  }
  let stopRollbackWatch;
  paintIncident(pane, incident.target, { id: incident.workflow, incident }, true, report => {
    stopRollbackWatch?.();
    rollbackNotice.textContent = '';
    reviewRollback.hidden = true;
    const response = report?.response;
    if (!response) {
      impact.textContent = 'Business impact unavailable';
      notification.textContent = 'Notification status unavailable';
      next.textContent = 'Reopen response and history to load the current incident.';
      recovery.textContent = 'Recovery checks unavailable';
      requirements.hidden = true;
      related.hidden = true;
      changes.hidden = true;
      findings.hidden = !incident.findings.length;
      return;
    }
    const event = report.events.at(-1);
    outcome.textContent = response.successCriterion || incident.successCriterion || 'No business outcome recorded';
    const ownerEvidence = event.open ? event : report.events.findLast(item => item.open) ?? event;
    const ownerGroups = [...new Set(ownerEvidence.findings.map(item => item.supportGroup?.name).filter(Boolean))];
    owner.textContent = response.assignment?.group.name ||
      (ownerGroups.length ? ownerGroups : ownerEvidence.recipients ?? []).join(', ') || 'Ownership needs review';
    const delivery = response.notification;
    notification.textContent = {
      'not-recorded': 'No delivery recorded',
      delivered: delivery.deliveredAt && 'Delivered ' + utcTime(delivery.deliveredAt),
      queued: delivery.waitingForEarlierAlert ? 'Waiting for an earlier alert' : 'Waiting for delivery',
      retrying: 'Retry pending · ' + delivery.attempts + (delivery.attempts === 1 ? ' attempt' : ' attempts'),
      unrouted: 'No notification route for this team',
    }[delivery.status];
    showAssignedTeamDelivery(notification, response);
    if (delivery.events?.length) {
      const details = put(notification, 'details', '', 'trust-draft');
      put(details, 'summary', 'Delivery by destination');
      for (const event of delivery.events) {
        put(details, 'p', { 'trust-incident-opened': 'Opening alert', 'trust-incident-updated': 'Incident update', 'trust-incident-reassigned': 'Response reassignment',
          'trust-incident-recovered': 'Recovery alert' }[event.kind] ?? 'Alert', 'meta');
        if (event.supersededBy) put(details, 'p', 'Superseded by a response reassignment', 'meta');
        if (event.backup) put(details, 'p', 'Delivered to backup · ' + event.backup.route, 'meta');
        const routes = put(details, 'ul', '', 'trust-paths');
        for (const route of event.routes) {
          const destination = { webhook: 'Webhook', slack: 'Slack', teams: 'Microsoft Teams' }[route.kind] ?? 'Destination';
          const state = { delivered: 'Delivered', sending: 'Awaiting confirmation',
            'route-unavailable': 'Route unavailable',
            'confirmation-missing': 'Delivery unconfirmed',
            'destination-rejected': 'Rejected by destination',
            'route-removed': 'Removed from routing' }[route.status] ?? 'Delivery status unavailable';
          put(routes, 'li', [route.name ? destination + ' · ' + route.name : destination, state,
            route.deliveredAt && utcTime(route.deliveredAt),
            route.attempts ? route.attempts + (route.attempts === 1 ? ' attempt' : ' attempts') : ''].filter(Boolean).join(' · '));
        }
      }
    }
    let rollbacks = response.windowsRollbacks ?? [];
    let requests = response.rollbackRequests ?? [];
    let rollbackUpdateAction = '';
    function paintRollbackPanel() {
      changes.replaceChildren();
      const canRequest = !response.reconcileOnly && role === 'operator' && rollbacks.length > 0;
      changes.hidden = !canRequest && !requests.length;
      if (!changes.hidden) {
        const credential = token;
        const downloadApproval = (parent, proposal) => {
          const receipt = put(parent, 'button', 'Download rollback approval request', 'plain');
          receipt.type = 'button';
          receipt.addEventListener('click', () => downloadTrustRecord('iis-approval-' + proposal.id.slice(0, 12), proposal));
          return receipt;
        };
        const rollbackStatus = status => status === 'pending' ? 'Awaiting independent approval' :
          ({ approved: 'Approved', queued: 'Queued' })[status] ?? label(status);
        put(changes, 'h3', 'Windows rollback approval');
        for (const record of requests) {
          const { proposal } = record;
          const requestPanel = put(changes, 'details', '', 'trust-draft');
          const summary = put(requestPanel, 'summary', proposal.binding.hostname + ' · ' + rollbackStatus(record.status));
          put(requestPanel, 'p', proposal.reason, 'meta');
          if (record.canQueue) {
            put(requestPanel, 'p', 'Listener · ' + proposal.binding.hostname + ':' + proposal.binding.port, 'meta');
            put(requestPanel, 'p', 'Configured certificate · ' + proposal.before, 'meta trust-fingerprint');
            put(requestPanel, 'p', 'Rollback certificate · ' + proposal.after, 'meta trust-fingerprint');
            const queueForm = put(requestPanel, 'form', '', 'trust-form');
            trustAction(queueForm, 'Queue approved rollback', async () => {
              const queued = await request('/' + incident.target + '/' + incident.workflow + '/incident-rollback-queue',
                credential, { incident: incident.id, request: proposal.id }, workflowRoute);
              record.status = queued.status;
              record.canQueue = false;
              summary.textContent = proposal.binding.hostname + ' · ' + rollbackStatus(record.status);
              queueForm.replaceChildren();
              put(queueForm, 'p', 'Rollback queued for the pinned Windows runner', 'meta').setAttribute('role', 'status');
              updateNextAction();
              summary.focus();
            }, false);
          }
          const receipt = record.status === 'pending' ? downloadApproval(requestPanel, proposal) : null;
          if (response.reconcileOnly || role !== 'approver' || record.status !== 'pending') continue;
          const form = put(requestPanel, 'form', '', 'trust-form');
          const signed = put(put(form, 'label', 'Signed rollback approval', 'trust-field'), 'input', '');
          signed.type = 'file';
          signed.accept = '.json,application/json';
          signed.required = true;
          trustAction(form, 'Submit signed rollback approval', async () => {
            if (signed.files[0].size > 512 * 1024) throw new Error('The signed approval file is too large.');
            const approved = await request('/' + incident.target + '/iis-deployment?id=' + proposal.id + '&operation=approve',
              credential, JSON.parse(await signed.files[0].text()), '/trust-settings');
            record.status = approved.status;
            summary.textContent = proposal.binding.hostname + ' · ' + rollbackStatus(approved.status);
            receipt.remove();
            form.replaceChildren();
            put(form, 'p', 'Independent approval recorded', 'meta').setAttribute('role', 'status');
            updateNextAction();
            summary.focus();
          }, false);
        }
        if (canRequest) put(changes, 'p', 'Review the predecessor and request independent approval before any host change.', 'meta');
        for (const candidate of canRequest ? rollbacks : []) {
          const listener = { ldaps: 'AD DS', winrm: 'WinRM' }[candidate.listener] ?? 'IIS';
          const option = put(changes, 'details', '', 'trust-draft');
          put(option, 'summary', [listener, candidate.hostname, 'Port ' + candidate.port].join(' · '));
          put(option, 'p', 'Configured certificate · ' + candidate.replacing, 'meta trust-fingerprint');
          put(option, 'p', 'Rollback certificate · ' + candidate.restoring, 'meta trust-fingerprint');
          const form = put(option, 'form', '', 'trust-form');
          const reason = put(put(form, 'label', 'Rollback reason', 'trust-field'), 'textarea', '');
          reason.required = true;
          reason.minLength = 10;
          reason.maxLength = 1100;
          trustAction(form, 'Request rollback approval', async () => {
            const result = await request('/' + incident.target + '/' + incident.workflow + '/incident-rollback',
              credential, { incident: incident.id, deployment: candidate.id, reason: reason.value }, workflowRoute);
            requests.unshift(result);
            form.replaceChildren();
            put(form, 'p', 'Rollback requested · Awaiting independent approval', 'meta').setAttribute('role', 'status');
            downloadApproval(form, result.proposal);
            updateNextAction();
          }, false);
        }
      }
    }
    paintRollbackPanel();
    if (event.open && (role === 'operator' || role === 'approver' || requests.length)) {
      stopRollbackWatch = watchIncidentRollback(incident, rollbackNotice, reviewRollback,
        () => ({ open: event.open, reconcileOnly: response.reconcileOnly, requests: requests.map(({ proposal, status, canQueue }) =>
          ({ id: proposal.id, status, canQueue: Boolean(canQueue) })) }),
        updated => {
          rollbacks = updated.windowsRollbacks ?? [];
          requests = updated.rollbackRequests ?? [];
          paintRollbackPanel();
          updateNextAction();
          const heading = changes.querySelector('h3');
          if (heading) heading.tabIndex = -1;
          (heading ?? next).focus();
        }, action => {
          if (rollbackUpdateAction === action) return;
          rollbackUpdateAction = action;
          updateNextAction();
        });
    }
    related.replaceChildren();
    const relationships = response.relationships;
    related.hidden = !relationships?.matches.length;
    if (!related.hidden) {
      put(related, 'h3', 'Related open incidents');
      for (const confidence of ['confirmed', 'suspected']) {
        const matches = relationships.matches.filter(match => match.confidence === confidence);
        if (!matches.length) continue;
        put(related, 'h4', confidence === 'confirmed' ? 'Confirmed shared cause' : 'Suspected relationship');
        const list = put(related, 'ul', '', 'trust-paths');
        for (const match of matches) {
          const row = put(list, 'li', '', 'trust-path');
          const reference = { target: incident.target, workflow: match.workflow, id: match.incident };
          const choose = put(row, 'a', match.name);
          choose.href = incidentLink(reference);
          choose.addEventListener('click', event => {
            if (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
            event.preventDefault();
            void openInboxIncident(reference);
          });
          put(row, 'p', confidence === 'confirmed' ? sharedCauseLabels[match.reason] :
            'Shared credential observed · cause unverified', 'meta');
        }
      }
      if (relationships.more) put(related, 'p', 'More related incidents are open. Use the inbox filters to narrow the list.', 'meta');
    }
    const waiting = response.requirements.filter(item => item.status !== 'verified');
    const otherRequirements = response.otherRequirements ?? [];
    const otherWaiting = otherRequirements.filter(item => item.status !== 'healthy');
    const otherOwners = new Set(otherWaiting.map(item => item.supportGroup));
    const otherOwner = otherOwners.size === 1 ? otherWaiting[0]?.supportGroup : null;
    impact.textContent = !event.open ? 'Recovered with passing workflow evidence' :
      waiting.some(item => item.outcomeStatus === 'failed') ? 'A required business operation failed' :
      waiting.some(item => item.status === 'broken') ? 'A required path failed. Business outcome unverified.' :
      'Business impact unverified';
    const credentialDenied = waiting.some(item => ['revoked', 'expired', 'retired-credential'].includes(item.denialReason));
    function updateNextAction() {
      const rollbackSteps = [
        ['uncertain', 'Ask the Windows team for signed host read-back to confirm the rollback result.'],
        ['dispatching', 'Wait for signed host read-back from the pinned Windows runner.'],
        ['queued', 'Ask the Windows team to run the queued rollback on the pinned Windows host.'],
        ['approved', 'Ask the requesting operator to review the approved rollback and current host evidence.'],
        ['pending', role === 'approver' ? 'Review the rollback request and submit independent signed approval if it is safe.' :
          'Send the rollback request to the assigned approver for independent review.'],
        ['configured', 'Check the recovery checklist for fresh passing evidence after the rollback.'],
      ];
      const rollbackStep = requests.some(record => record.canQueue) && !requests.some(record => record.status === 'uncertain')
        ? 'Review and queue the approved rollback in this incident.'
        : rollbackSteps.find(([status]) => requests.some(record => record.status === status))?.[1];
      next.textContent = response.reconcileOnly ? incidentRestoreNotice :
        !event.open ? 'Review the passing checks and the actions that restored the operation.' :
        waiting.some(item => item.status === 'policy-violation') ? 'Keep the affected change on hold and review the policy violation with the support group.' :
        credentialDenied ? 'Ask the support group to verify the credential denial and prepare an approved replacement.' :
        rollbackUpdateAction || rollbackStep || (delivery.status === 'unrouted' ? 'Contact the support group directly and ask an integration admin to check its notification route.' :
          waiting.some(item => item.status === 'broken') ? 'Review the failing location with the support group before choosing a change or rollback.' :
          waiting.length ? 'Request a fresh signed check from each unverified location.' :
          otherOwner ? 'Ask ' + otherOwner + ' for fresh passing evidence at the other required locations.' :
          otherWaiting.length ? 'Check the other required locations below. Ask their support teams for fresh passing evidence.' :
          'Check the remaining required paths and refresh the incident to confirm recovery.');
    }
    updateNextAction();
    recovery.textContent = response.requirements.length
      ? (response.requirements.length - waiting.length) + ' of ' + response.requirements.length + ' affected checks verified. ' +
        (otherRequirements.length ? (otherRequirements.length - otherWaiting.length) + ' of ' + otherRequirements.length +
          ' other required checks passing.' : 'Every required workflow path must pass.')
      : 'No affected location checks were recorded.';
    requirements.replaceChildren();
    requirements.hidden = !response.requirements.length && !otherRequirements.length;
    findings.hidden = !requirements.hidden || !incident.findings.length;
    if (requirements.hidden) return;
    put(requirements, 'h3', 'Recovery checklist');
    function showChecks(rows) {
      const checks = put(requirements, 'ul', '', 'trust-paths');
      for (const check of rows) {
        const item = put(checks, 'li', '', 'trust-path');
        put(item, 'strong', [check.from, check.to].filter(Boolean).join(' → '));
        const label = { ...healthLabels, healthy: 'Passing', verified: 'Verified after the break', missing: 'Location or path missing',
          'needs-new-observation': 'Waiting for evidence after the break' }[check.status];
        put(item, 'p', [check.vantage, label, check.supportGroup].filter(Boolean).join(' · '), 'meta');
        if (check.detail && !['verified', 'healthy'].includes(check.status)) put(item, 'p', check.detail);
        const expected = ['Pass the enrolled client check',
          check.outcome && 'confirm the ' + check.outcome + ' business assertion',
          check.verifyDecision && 'verify the authorized operation',
          check.rejectRetired && 'prove the retired credential is rejected'].filter(Boolean);
        put(item, 'p', expected.join(' · '), 'meta');
      }
    }
    if (response.requirements.length) {
      if (otherRequirements.length) put(requirements, 'h4', 'Affected checks');
      showChecks(response.requirements);
    }
    if (otherRequirements.length) {
      put(requirements, 'h4', 'Other required checks');
      showChecks([...otherWaiting, ...otherRequirements.filter(item => item.status === 'healthy')]);
    }
  }, initialReport);
  title.focus();
  if (narrowWorkspace.matches) pane.scrollIntoView({ block: 'start' });
}

function watchIncidentRollback(incident, notice, review, current, render, setNextAction) {
  const version = incidentDetailGeneration;
  const credential = token;
  const base = '/' + incident.target + '/' + incident.workflow + '/incident';
  const query = '?id=' + incident.id;
  let stopped = false;
  let busy = false;
  const watching = () => !stopped && version === incidentDetailGeneration && credential === token && view === 'incidents';
  function show(message, canReview, action = canReview ? 'Review the updated rollback status.' : '') {
    review.hidden = !canReview;
    if (notice.textContent !== message) notice.textContent = message;
    setNextAction(action);
  }
  const stateChanged = (loaded, latest) => loaded.open !== latest.open || loaded.reconcileOnly !== latest.reconcileOnly;
  const refreshNotice = () => show('Incident state changed.', false, 'Refresh the incident to review its current response.');
  async function poll() {
    if (!watching()) return;
    if (!document.hidden && !busy) {
      const loaded = current();
      const baseline = JSON.stringify(loaded);
      try {
        const latest = await request(base + '-rollbacks' + query, credential, undefined, workflowRoute, AbortSignal.timeout(8_000));
        if (watching() && !document.hidden && !busy && JSON.stringify(current()) === baseline) {
          if (stateChanged(loaded, latest)) refreshNotice();
          else if (JSON.stringify(latest.requests) === JSON.stringify(loaded.requests)) show('', false);
          else {
            const ready = latest.requests.some(row => row.canQueue && !loaded.requests.some(prior => prior.id === row.id && prior.canQueue));
            show(ready ? 'Independent rollback approval received.' : 'Windows rollback status changed.', true);
          }
        }
      } catch {
        // A transient status check must leave the current incident and any drafts available.
      }
    }
    if (watching()) timer = setTimeout(poll, 10_000);
  }
  review.onclick = async () => {
    const loaded = current();
    busy = true;
    review.disabled = true;
    try {
      const report = await request(base + query, credential, undefined, workflowRoute, AbortSignal.timeout(8_000));
      if (!watching()) return;
      if (stateChanged(loaded, { open: report.events.at(-1).open, reconcileOnly: report.response.reconcileOnly })) refreshNotice();
      else if (JSON.stringify(current()) === JSON.stringify(loaded)) {
        render(report.response);
        show('', false);
      }
    } catch {
      if (watching()) show('Unable to load the rollback update. Try again.', true);
    } finally {
      if (watching()) review.disabled = false;
      busy = false;
    }
  };
  let timer = setTimeout(poll, 10_000);
  return () => {
    stopped = true;
    clearTimeout(timer);
    review.disabled = false;
    review.onclick = null;
  };
}

function incidentPageState({ offset, next, incidents }) {
  // Repeated observations can reorder rows without changing their visible incident facts.
  const rows = incidents.map(({ at, ...incident }) => incident).sort((left, right) => left.id.localeCompare(right.id));
  return JSON.stringify([offset, next, rows]);
}

function watchIncidentPage(query, result, credential, version) {
  const notice = byId('incident-notice');
  const summary = notice.textContent;
  const snapshot = incidentPageState(result);
  const watching = () => version === incidentGeneration && credential === token && view === 'incidents';
  function showUpdate(message) {
    const text = message ? summary + (summary.endsWith('.') ? ' ' : '. ') + message : summary;
    if (notice.textContent !== text) notice.textContent = text;
  }
  async function check() {
    if (!watching()) return;
    if (!document.hidden) {
      try {
        const latest = await request(query, credential, undefined, '/trust-incidents', AbortSignal.timeout(8_000));
        if (watching() && !document.hidden) showUpdate(incidentPageState(latest) === snapshot ? '' :
          'Incident list updates available. Refresh when ready.');
      } catch {
        if (watching() && !document.hidden) showUpdate('Unable to check for incident list updates.');
      }
    }
    if (watching()) incidentUpdateTimer = setTimeout(check, 10_000);
  }
  incidentUpdateTimer = setTimeout(check, 10_000);
}

async function refreshIncidents(offset = 0) {
  clearTimeout(incidentUpdateTimer);
  const version = ++incidentGeneration;
  const credential = token;
  const detailVersion = ++incidentDetailGeneration;
  const notice = byId('incident-notice');
  const refresh = byId('refresh-incidents');
  const list = byId('incident-list');
  const detail = byId('incident-detail');
  const pages = byId('incident-pages');
  const params = new URLSearchParams(new FormData(byId('incident-filters')));
  params.set('offset', String(offset));
  const query = '?' + params;
  refresh.disabled = true;
  pages.hidden = true;
  detail.hidden = true;
  detail.replaceChildren();
  list.replaceChildren();
  notice.textContent = 'Loading incidents…';
  try {
    const result = await request(query, credential, undefined, '/trust-incidents');
    if (version !== incidentGeneration) return;
    incidentOffset = result.offset;
    incidentNext = result.next;
    if (!result.incidents.length) notice.textContent = 'No incidents match these filters.';
    else if (result.offset === 0 && result.next === null) notice.textContent = result.incidents.length +
      (result.incidents.length === 1 ? ' incident' : ' incidents');
    else notice.textContent = 'Showing ' + (result.offset + 1) + '–' + (result.offset + result.incidents.length);
    const confirmedGroups = new Map();
    for (const incident of result.incidents) {
      let section = list;
      if (incident.sharedCause) {
        const key = incident.target + '/' + incident.sharedCause.cause;
        if (!confirmedGroups.has(key)) {
          const group = put(list, 'li', '', 'incident-confirmed-group');
          put(group, 'h2', 'Confirmed shared cause · ' + sharedCauseLabels[incident.sharedCause.reason]);
          confirmedGroups.set(key, put(group, 'ul', '', 'incident-list'));
        }
        section = confirmedGroups.get(key);
      }
      const row = put(section, 'li', '', '');
      const choose = put(row, 'button', '', 'incident-choice');
      choose.type = 'button';
      choose.dataset.priority = incident.priority;
      choose.dataset.incidentId = incident.id;
      choose.setAttribute('aria-pressed', 'false');
      put(choose, 'strong', incident.name);
      put(choose, 'span', incident.target + ' · ' + incidentKind(incident), 'incident-kind');
      const group = incident.assignee?.name ?? incident.findings[0]?.supportGroup?.name ?? incident.recipients[0];
      if (group) put(choose, 'span', group + (incident.acknowledged ? ' · Acknowledged' : ''));
      put(choose, 'time', 'Updated ' + utcTime(incident.at)).dateTime = incident.at;
      choose.addEventListener('click', () => {
        void openInboxIncident(incident, incident);
      });
    }
    pages.hidden = result.offset === 0 && result.next === null;
    byId('incident-previous').disabled = result.offset === 0;
    byId('incident-next').disabled = result.next === null;
    watchIncidentPage(query, result, credential, version);
    if (incidentSelection && detailVersion === incidentDetailGeneration) await openInboxIncident(incidentSelection);
  } catch (error) {
    if (version === incidentGeneration) notice.textContent = error.message;
  } finally {
    if (version === incidentGeneration) refresh.disabled = false;
  }
}

byId('incident-filters').addEventListener('submit', event => {
  event.preventDefault();
  incidentSelection = null;
  if (readIncidentLink()) history.replaceState(history.state, '', '/incidents');
  void refreshIncidents();
});
byId('refresh-incidents').addEventListener('click', () => void refreshIncidents(incidentOffset));
byId('incident-previous').addEventListener('click', () => void refreshIncidents(Math.max(0, incidentOffset - 25)));
byId('incident-next').addEventListener('click', () => {
  if (incidentNext !== null) void refreshIncidents(incidentNext);
});

function trustSelect(parent, title, choices, value) {
  const input = put(put(parent, 'label', title, 'trust-field'), 'select', '');
  input.setAttribute('aria-label', title);
  for (const [code, name] of choices) put(input, 'option', name).value = code;
  input.value = value;
  return input;
}

function consumerFields(parent, path, enrolled) {
  const details = put(parent, 'details', '', 'trust-draft');
  put(details, 'summary', 'Trust consumers for ' + path.to.name);
  put(details, 'p', 'Use one entry per store or instance. Sources without a signing key remain unverified.', 'meta');
  const entries = put(details, 'div', '');
  const add = put(details, 'button', 'Add trust consumer', 'plain');
  add.type = 'button';
  const fields = new Map();
  function append(rule) {
    const item = put(entries, 'fieldset', '', 'trust-path');
    put(item, 'legend', rule.id ?? 'Consumer');
    const id = field(item, 'Consumer ID', 'text', rule.id);
    id.pattern = '[a-z][a-z0-9-]{0,62}';
    const vantage = field(item, 'Enrolled observer location (optional)', 'text', rule.vantage);
    const store = trustSelect(item, 'Trust store', ['certificate-pin', 'public-key-pin', 'static-bundle', 'dynamic-source', 'unknown']
      .map(value => [value, label(value)]), rule.store ?? 'unknown');
    const refresh = trustSelect(item, 'Refresh method', ['automatic', 'manual', 'unknown'].map(value => [value, label(value)]), rule.refresh ?? 'unknown');
    const declaredDigest = field(item, 'Declared dependency SHA-256 (optional)', 'text', rule.declaredDigest);
    declaredDigest.required = false;
    declaredDigest.pattern = '[a-f0-9]{64}';
    const bundleFile = field(item, 'CA bundle PEM (optional)', 'file', '');
    bundleFile.required = false;
    bundleFile.accept = '.pem,.crt';
    let retainedBundle;
    if (rule.declaredBundle) {
      retainedBundle = field(item, 'Keep registered CA bundle', 'checkbox', '');
      retainedBundle.required = false;
      retainedBundle.checked = true;
      put(item, 'p', rule.declaredBundle.members.length + ' CA certificates registered', 'meta');
      put(item, 'code', rule.declaredBundle.digest, 'trust-fingerprint');
    }
    const updateBundle = () => {
      const supported = ['static-bundle', 'dynamic-source'].includes(store.value);
      bundleFile.disabled = !supported;
      if (retainedBundle) retainedBundle.disabled = !supported;
    };
    updateBundle();
    store.addEventListener('change', updateBundle);
    const keys = Object.fromEntries([['issuer', 'Issuer'], ['distribution', 'Distribution'], ['runtime', 'Runtime']].map(([key, title]) => {
      const input = field(item, title + ' signing key digest (optional)', 'text', rule[key]);
      input.required = false;
      input.pattern = '[a-f0-9]{64}';
      return [key, input];
    }));
    const remove = put(item, 'button', 'Remove consumer', 'plain');
    remove.type = 'button';
    remove.addEventListener('click', () => { fields.delete(item); item.remove(); add.focus(); });
    id.required = vantage.required = false;
    fields.set(item, { id, vantage, store, refresh, declaredDigest, bundleFile, retainedBundle, declaredBundle: rule.declaredBundle, keys });
    return id;
  }
  for (const rule of enrolled) append(rule);
  add.addEventListener('click', () => append({}).focus());
  return () => Promise.all([...fields.values()].map(async ({ id, vantage, store, refresh, declaredDigest,
    bundleFile, retainedBundle, declaredBundle, keys }) => {
    if (!id.value.trim()) { id.focus(); throw new Error('Enter an ID for each trust consumer, or remove its entry.'); }
    const bundle = bundleFile.disabled ? null : bundleFile.files[0];
    if (bundle && bundle.size > 32 * 1024) {
      bundleFile.focus();
      throw new Error('Choose a CA bundle no larger than 32 KiB.');
    }
    const bundlePem = bundle ? new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(await bundle.arrayBuffer()) : null;
    return { id: id.value.trim(), path: path.id, vantage: vantage.value.trim() || null, store: store.value, refresh: refresh.value,
      ...(declaredDigest.value.trim() && { declaredDigest: declaredDigest.value.trim() }),
      ...(bundlePem !== null ? { bundlePem } : retainedBundle?.checked && !retainedBundle.disabled ? { declaredBundle } : {}),
      ...Object.fromEntries(Object.entries(keys).map(([key, input]) => [key, input.value.trim() || null])) };
  }));
}

function telemetryFields(parent, path, enrolled) {
  const details = put(parent, 'details', '', 'trust-draft');
  put(details, 'summary', 'Runtime sources for ' + path.to.name);
  const list = put(details, 'div', '');
  const add = put(details, 'button', 'Add runtime source', 'plain');
  add.type = 'button';
  const rows = new Map();
  function append(rule) {
    const item = put(list, 'fieldset', '', 'trust-path');
    put(item, 'legend', rule.source ?? 'Runtime source');
    const source = field(item, 'Runtime source ID', 'text', rule.source);
    source.pattern = '[a-z][a-z0-9-]{0,62}';
    const vantage = field(item, 'Runtime observer location (optional)', 'text', rule.vantage);
    const profile = trustSelect(item, 'Runtime profile', [['tls', 'TLS'], ['token', 'Token verification'],
      ['artifact', 'Artifact verification'], ['federation', 'Federation'], ['webhook', 'Signed webhook']], rule.profile ?? 'tls');
    const signer = field(item, 'Runtime source signing key digest', 'text', rule.signer);
    signer.pattern = '[a-f0-9]{64}';
    source.required = vantage.required = signer.required = false;
    const numbers = [['heartbeatSeconds', 'Heartbeat freshness (seconds)', 60, 30, 3600], ['windowSeconds', 'Decision window (seconds)', 300, 30, 3600],
      ['minSamples', 'Minimum known results', 20, 1, 10000], ['maxFailurePercent', 'Maximum failed results (%)', 5, 0, 100],
      ['maxLifetimeSeconds', 'Maximum token lifetime (seconds, optional)', '', 1, 31536000]];
    const thresholds = Object.fromEntries(numbers.map(([key, title, fallback, min, max]) => {
      const input = field(item, title, 'number', rule[key] ?? fallback);
      input.min = min;
      input.max = max;
      input.required = false;
      return [key, input];
    }));
    const refreshProfile = () => {
      thresholds.maxLifetimeSeconds.closest('label').style.display = ['token', 'federation'].includes(profile.value) ? '' : 'none';
      thresholds.maxLifetimeSeconds.disabled = !['token', 'federation'].includes(profile.value);
    };
    profile.addEventListener('change', refreshProfile);
    refreshProfile();
    const allowed = field(item, 'Allowed protocols or algorithms (optional)', 'text', rule.allowedAlgorithms?.join(', '));
    allowed.required = false;
    const compromise = field(item, 'Accept signed compromise reports from this source', 'checkbox');
    compromise.checked = rule.allowCompromiseReports === true;
    compromise.required = false;
    const remove = put(item, 'button', 'Remove runtime source', 'plain');
    remove.type = 'button';
    remove.addEventListener('click', () => { rows.delete(item); item.remove(); add.focus(); });
    rows.set(item, { source, vantage, profile, signer, thresholds, allowed, compromise });
    return source;
  }
  for (const rule of enrolled) append(rule);
  add.addEventListener('click', () => append({}).focus());
  return () => [...rows.values()].map(({ source, vantage, profile, signer, thresholds, allowed, compromise }) => {
    for (const input of [source, signer]) {
      if (!input.value.trim()) { input.focus(); throw new Error('Enter a source ID and an enrolled signing key digest.'); }
    }
    return { source: source.value.trim(), path: path.id, vantage: vantage.value.trim() || null, profile: profile.value, signer: signer.value.trim(),
      ...(compromise.checked && { allowCompromiseReports: true }),
      allowedAlgorithms: allowed.value.toLowerCase().split(/[,\s]+/).filter(Boolean),
      ...Object.fromEntries(Object.entries(thresholds).map(([key, input]) =>
        [key, !input.disabled && input.value ? input.valueAsNumber : null])) };
  });
}

function paintConsumerTiming(parent, timing, applicationOutcome) {
  if (timing) {
    const duration = ms => ms === null ? 'Unknown' : ms.toLocaleString() + ' ms';
    put(parent, 'p', ['Distribution · ' + duration(timing.distributionMs), 'Reload · ' + duration(timing.reloadMs),
      'First observed use · ' + duration(timing.firstUseMs)].join(' · '), 'meta');
  }
  if (applicationOutcome) {
    const result = { passed: 'Verified', failed: 'Failed', unverified: 'Unknown' };
    put(parent, 'p', 'Same-operation application outcome · ' + result[applicationOutcome.status], 'meta');
    if (applicationOutcome.reason) put(parent, 'p', applicationOutcome.reason, 'meta');
    if (applicationOutcome.proof) {
      put(put(parent, 'p', 'Operation ', 'meta'), 'code', applicationOutcome.proof.operationSha256, 'trust-fingerprint');
    }
  }
}

function paintConsumer(parent, row) {
  const { rule, stages, status, expected, timing, applicationOutcome } = row;
  const details = put(parent, 'details', '', 'trust-draft');
  const progress = status === 'ready' ? (expected ? 'Replacement evidence ready' : 'Stage evidence current') : label(status);
  put(details, 'summary', [rule.id, rule.vantage, progress].filter(Boolean).join(' · '));
  put(details, 'p', label(rule.store) + ' · ' + label(rule.refresh) + ' refresh', 'meta');
  if (expected) put(put(details, 'p', 'Expected digest ', 'meta'), 'code', expected, 'trust-fingerprint');
  paintConsumerTiming(details, timing, applicationOutcome);
  const list = put(details, 'ul', '', 'trust-paths');
  for (const stage of ['issued', 'distributed', 'loaded', 'exercised']) {
    const record = stages[stage];
    const line = put(list, 'li', '', 'trust-path');
    put(line, 'strong', label(stage) + ' · ' + label(record.status));
    if (!record.event) continue;
    if (record.event.digest) put(line, 'code', record.event.digest, 'trust-fingerprint');
    put(line, 'p', ['Observed ' + utcTime(record.event.observedAt),
      record.event.stateAt && record.event.stateAt !== record.event.observedAt && 'Stage time ' + utcTime(record.event.stateAt),
      record.event.validUntil && 'Valid until ' + utcTime(record.event.validUntil)].filter(Boolean).join(' · '), 'meta');
  }
}

function paintDraft(parent, row, draft) {
  const edit = targetAccess.get(row.target)?.topology;
  const summary = put(parent, 'details', '', 'trust-draft');
  summary.id = 'draft:' + encodeURIComponent(row.target) + ':' + encodeURIComponent(draft.id);
  put(summary, 'summary', draft.name);
  put(summary, 'p', draft.entry.ci?.owner?.name ?
    'Business owner: ' + draft.entry.ci.owner.name : 'Business owner needs resolution', 'meta');
  if (draft.synthetic) put(summary, 'p', 'Dynatrace synthetic monitor · ' + draft.synthetic, 'meta');
  const form = put(summary, edit ? 'form' : 'div', '', 'trust-form');
  const required = [];
  const confirmed = row.workflows.find(workflow => workflow.id === draft.id);
  for (const edge of draft.edges) {
    const item = put(form, 'div', '', 'trust-path');
    const name = edit ? put(item, 'label', '') : put(item, 'p', '');
    if (edit) {
      const check = put(name, 'input', '');
      check.type = 'checkbox';
      check.checked = confirmed ? confirmed.paths.some(path => path.id === edge.id) : edge.from.id === 'entry:' + draft.id;
      const locations = put(item, 'details', '', 'trust-draft');
      put(locations, 'summary', 'Observer locations for ' + edge.to.name);
      const list = put(put(locations, 'label', 'Location and signing key digest, one pair per line', 'trust-field'), 'textarea', '');
      list.placeholder = 'location=observer-key-digest';
      list.value = (confirmed?.vantages?.[edge.id] ?? []).map(observer => observer.id + '=' + observer.signer).join('\n');
      const endpoint = confirmed?.vantages?.[edge.id]?.[0]?.endpoint;
      const enrolledHttps = endpoint?.requestTargetSha256 ? endpoint : null;
      const https = field(locations, 'HTTPS endpoint for ' + edge.to.name, 'url', '');
      https.placeholder = 'https://checkout.example/order-check';
      https.required = false;
      https.autocomplete = 'off';
      https.addEventListener('input', () => https.setCustomValidity(''));
      let keepHttps;
      if (enrolledHttps) {
        const hostname = enrolledHttps.hostname.includes(':') ? '[' + enrolledHttps.hostname + ']' : enrolledHttps.hostname;
        put(locations, 'p', 'Enrolled HTTPS endpoint · ' + hostname + ':' + enrolledHttps.port +
          ' · Request target ' + shortFingerprint(enrolledHttps.requestTargetSha256), 'meta');
        const label = put(locations, 'label', '', 'trust-field');
        keepHttps = put(label, 'input', '');
        keepHttps.type = 'checkbox';
        keepHttps.checked = true;
        label.append(document.createTextNode(' Keep enrolled HTTPS endpoint'));
      }
      const sshEnrolled = endpoint?.operation === 'ssh-user-certificate';
      const ldaps = field(locations, 'LDAPS endpoint for ' + edge.to.name, 'text',
        endpoint?.operation === 'ldaps-root-dse' ? 'ldaps://' + endpoint.hostname + ':' + endpoint.port : '');
      ldaps.placeholder = 'ldaps://dc.corp.example:636';
      const ssh = field(locations, 'SSH endpoint for ' + edge.to.name, 'text', sshEnrolled ? 'ssh://' + endpoint.hostname + ':' + endpoint.port : '');
      ssh.placeholder = 'ssh://gateway.corp.example:22';
      const hostKey = field(locations, 'SSH host key fingerprint', 'text', endpoint?.hostKeySha256);
      const hostCa = field(locations, 'SSH host CA fingerprint', 'text', endpoint?.hostCaSha256);
      const userCa = field(locations, 'SSH user CA fingerprint', 'text', endpoint?.userCaSha256);
      hostKey.placeholder = hostCa.placeholder = userCa.placeholder = 'SHA256:… or hexadecimal';
      ldaps.required = ssh.required = hostKey.required = hostCa.required = userCa.required = false;
      locations.open = Boolean(list.value);
      const outcomeDetails = put(item, 'details', '', 'trust-draft');
      put(outcomeDetails, 'summary', 'Application outcome for ' + edge.to.name);
      const enrolled = confirmed?.outcomes?.[edge.id];
      const assertion = field(outcomeDetails, 'Outcome assertion ID', 'text', enrolled?.assertion);
      const source = field(outcomeDetails, 'Outcome source ID', 'text', enrolled?.source);
      const signer = field(outcomeDetails, 'Outcome signing key digest', 'text', enrolled?.signer);
      assertion.required = source.required = signer.required = false;
      const provenance = put(put(outcomeDetails, 'label', 'Outcome provenance', 'trust-field'), 'select', '');
      put(provenance, 'option', 'Application').value = 'application';
      put(provenance, 'option', 'Synthetic').value = 'synthetic';
      provenance.value = enrolled?.provenance ?? 'application';
      outcomeDetails.open = Boolean(enrolled);
      const verifier = put(item, 'details', '', 'trust-draft');
      put(verifier, 'summary', 'Verifier decision for ' + edge.to.name);
      const decision = confirmed?.decisions?.[edge.id];
      const profile = put(put(verifier, 'label', 'Verifier profile', 'trust-field'), 'select', '');
      for (const [id, name] of [['', 'Optional'], ['delegated-action', 'Delegated action'], ['signed-webhook', 'Signed webhook'],
        ['federated-session', 'Federated session'], ['artifact-signature', 'Artifact signature']]) put(profile, 'option', name).value = id;
      profile.value = decision?.profile ?? '';
      const action = field(verifier, 'Verifier action ID', 'text', decision?.action);
      const verifierSource = field(verifier, 'Verifier source ID', 'text', decision?.source);
      const verifierKey = field(verifier, 'Verifier signing key digest', 'text', decision?.signer);
      const issuer = field(verifier, 'Expected issuer digest', 'text', decision?.issuerSha256);
      const audience = field(verifier, 'Expected audience digest', 'text', decision?.audienceSha256);
      const retired = field(verifier, 'Retired credential digest', 'text', decision?.retiredCredentialSha256);
      const actor = field(verifier, 'Expected acting agent digest', 'text', decision?.actorSha256);
      const principal = field(verifier, 'Expected represented principal digest', 'text', decision?.principalSha256);
      issuer.required = audience.required = retired.required = actor.required = principal.required = false;
      const setVerifier = () => {
        for (const input of [action, verifierSource, verifierKey, issuer, audience, retired]) input.disabled = !profile.value || !check.checked;
        for (const input of [actor, principal]) {
          input.parentElement.hidden = profile.value !== 'delegated-action';
          input.disabled = input.parentElement.hidden || !check.checked;
        }
      };
      setVerifier();
      profile.addEventListener('change', setVerifier);
      check.addEventListener('change', setVerifier);
      verifier.open = Boolean(decision);
      const consumers = consumerFields(item, edge, (confirmed?.consumers ?? []).filter(rule => rule.path === edge.id));
      const telemetry = telemetryFields(item, edge, (confirmed?.telemetry ?? []).filter(rule => rule.path === edge.id));
      required.push({ check, id: edge.id, name: edge.from.name + ' → ' + edge.to.name, destination: edge.to.name,
        list, https, enrolledHttps, keepHttps,
        ldaps, ssh, hostKey, hostCa, userCa, assertion, source, signer, provenance,
        profile, action, verifierSource, verifierKey, issuer, audience, retired, actor, principal, consumers, telemetry });
    }
    name.append(document.createTextNode(edge.from.name + ' → ' + edge.to.name));
    const sources = edge.sources.map(source =>
      ({ trace: 'Trace observed', 'trace-history': 'Trace coverage unknown', topology: 'Topology candidate', cmdb: 'CMDB declared',
        'configured-entry': 'Configured entry', synthetic: 'Dynatrace synthetic monitor', manual: 'Manual dependency' })[source]);
    put(item, 'p', sources.join(' · ') + ' · ' + (edge.to.ci?.support?.name || 'Support group unresolved') +
      (edge.lastSeen ? ' · ' + utcTime(edge.lastSeen) : ''), 'meta');
  }
  const graphReview = confirmed?.graphPathReview;
  const optionalPaths = [];
  const removedPaths = [];
  if (graphReview) {
    put(form, 'h4', 'Additional paths from the trust graph');
    for (const path of graphReview.paths) {
      const item = put(form, 'div', '', 'trust-path');
      const description = path.from && path.to ? path.from.name + ' → ' + path.to.name : 'Optional path ' + shortFingerprint(path.id);
      if (edit && path.removable) {
        const choice = put(item, 'label', '');
        const check = put(choice, 'input', '');
        check.type = 'checkbox';
        choice.append(document.createTextNode(' Remove from reviewed scope · ' + description));
        removedPaths.push({ check, id: path.id });
      } else if (edit && path.reviewable && (!path.reviewed || path.provenanceChanged)) {
        const choice = put(item, 'label', '');
        const check = put(choice, 'input', '');
        check.type = 'checkbox';
        const action = path.reviewed ? ' Review changed sources · ' : ' Review as optional · ';
        choice.append(document.createTextNode(action + description));
        optionalPaths.push({ check, id: path.id });
      } else {
        put(item, 'p', description + (path.reviewed ? ' · Reviewed as optional' : ' · Review pending'));
      }
      if (path.status === 'absent') put(item, 'p', 'Absent from current graph sources', 'meta');
      if (path.reviewed && path.status === 'unknown') put(item, 'p', 'Current relationship coverage is Unknown', 'meta');
      if (path.sources.length) {
        put(item, 'p', path.sources.map(source => source.id ? source.id + ' · ' + label(source.status) : 'Operator declaration').join(' · '), 'meta');
      }
    }
  }
  if (!edit) return;
  const criterion = field(form, 'Successful workflow outcome', 'text', confirmed?.successCriterion);
  criterion.maxLength = 240;
  const freshness = field(form, 'Check freshness (seconds)', 'number', confirmed?.maxAgeSeconds ?? 300);
  freshness.min = '60';
  freshness.max = '86400';
  const reviewCbom = mountCbomImport(form, required, confirmed, put);
  let savedCbom;
  trustAction(form, 'Confirm required paths', async credential => {
    const included = required.filter(item => item.check.checked);
    const requiredPaths = included.map(item => item.id);
    const cbomImportReview = reviewCbom(requiredPaths);
    if (included.some(item => (item.https.value.trim() || item.keepHttps?.checked || item.ldaps.value.trim() || item.ssh.value.trim()) &&
      !item.list.value.trim())) {
      throw new Error('Add at least one observer location for the endpoint.');
    }
    const vantages = Object.fromEntries(await Promise.all(included.filter(item => item.list.value.trim()).map(async item => {
      const web = item.https.value.trim();
      const directory = item.ldaps.value.trim();
      const shell = item.ssh.value.trim();
      if ([web, directory, shell].filter(Boolean).length > 1) throw new Error('Use a separate required path for each endpoint.');
      const hostKey = sshFingerprint(item.hostKey.value);
      const hostCa = sshFingerprint(item.hostCa.value);
      const userCa = sshFingerprint(item.userCa.value);
      if (!shell && (hostKey || hostCa || userCa)) throw new Error('Enter the endpoint for the pinned SSH keys.');
      if (shell && Boolean(hostKey) === Boolean(hostCa)) throw new Error('Pin either an SSH host key or an SSH host CA.');
      const url = (directory || shell) ? new URL(directory || shell) : null;
      if (url && (url.protocol !== (shell ? 'ssh:' : 'ldaps:') || url.username || url.password || url.search || url.hash ||
        !['', '/'].includes(url.pathname))) {
        throw new Error('Use a URL with only a hostname and optional port.');
      }
      const endpoint = url ? { hostname: url.hostname.toLowerCase(), port: Number(url.port || (shell ? 22 : 636)),
        operation: shell ? 'ssh-user-certificate' : 'ldaps-root-dse',
        ...(shell && { ...(hostCa ? { hostCaSha256: hostCa } : { hostKeySha256: hostKey }), userCaSha256: userCa }) } :
        web ? await httpsObserverEndpoint(item.https, item.enrolledHttps?.operation) : item.keepHttps?.checked ? item.enrolledHttps : null;
      const locations = item.list.value.split(/\r?\n/).map(line => line.trim()).filter(Boolean).map(line => {
        const [id, signer, ...extra] = line.split('=');
        if (!id || !signer || extra.length) throw new Error('Enter each observer as a location followed by = and its signing key digest.');
        return { id: id.trim(), signer: signer.trim(), ...(endpoint && { endpoint }) };
      });
      return [item.id, locations];
    })));
    const outcomes = Object.fromEntries(included.filter(item => [item.assertion, item.source, item.signer].some(field => field.value.trim()))
      .map(item => [item.id, { assertion: item.assertion.value.trim(), source: item.source.value.trim(),
        signer: item.signer.value.trim(), provenance: item.provenance.value }]));
    const decisions = Object.fromEntries(included.filter(item => item.profile.value).map(item => {
      const profile = item.profile.value;
      const actorSha256 = item.actor.value.trim();
      const principalSha256 = item.principal.value.trim();
      if (profile === 'delegated-action' && Boolean(actorSha256) !== Boolean(principalSha256)) {
        throw new Error('Enter both the acting agent and represented principal digests, or leave both empty.');
      }
      return [item.id, { profile, action: item.action.value.trim(), source: item.verifierSource.value.trim(), signer: item.verifierKey.value.trim(),
        issuerSha256: item.issuer.value.trim() || null, audienceSha256: item.audience.value.trim() || null,
        retiredCredentialSha256: item.retired.value.trim() || null,
        ...(profile === 'delegated-action' && actorSha256 && { actorSha256, principalSha256 }),
      }];
    }));
    const reviewed = optionalPaths.filter(path => path.check.checked).map(path => path.id);
    const remove = removedPaths.filter(path => path.check.checked).map(path => path.id);
    await request('/' + row.target + '/' + draft.id + '/confirm', credential,
      { snapshot: row.snapshotHash, requiredPaths, ...(cbomImportReview && { cbomImportReview }),
        ...(reviewed.length || remove.length ? { graphPathReview: { revision: graphReview.revision, paths: reviewed, ...(remove.length && { remove }) } } : {}),
        successCriterion: criterion.value, maxAgeSeconds: Number(freshness.value), vantages, outcomes, decisions,
        consumers: (await Promise.all(included.map(item => item.consumers()))).flat(),
        telemetry: included.flatMap(item => item.telemetry()) }, workflowRoute);
    savedCbom = Boolean(cbomImportReview);
  }, true, () => {
    if (!savedCbom) return;
    const updated = byId(summary.id);
    const panel = updated?.querySelector('.trust-cbom-import');
    if (!panel) return;
    updated.open = panel.open = true;
    panel.querySelector('[role="status"]').textContent = 'CycloneDX declarations saved.';
    panel.querySelector('summary').focus();
  });
}

async function httpsObserverEndpoint(input, operation) {
  let url;
  try { url = new URL(input.value.trim()); } catch {}
  if (!url || url.protocol !== 'https:' || url.username || url.password || url.hash) {
    const message = 'Enter an HTTPS URL without credentials or a fragment.';
    input.setCustomValidity(message);
    input.reportValidity();
    throw new Error(message);
  }
  if (!crypto.subtle) throw new Error('Open the console over HTTPS or loopback to enroll an HTTPS endpoint.');
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(url.pathname + url.search));
  return { hostname: url.hostname.replace(/^\[|\]$/g, ''), port: Number(url.port || 443),
    requestTargetSha256: Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, '0')).join(''),
    ...(operation && { operation }) };
}

function sshFingerprint(input) {
  const value = input.trim();
  const base64 = /^SHA256:([A-Za-z0-9+/]{43})$/.exec(value)?.[1];
  return base64 ? [...atob(base64)].map(byte => byte.charCodeAt(0).toString(16).padStart(2, '0')).join('') : value.toLowerCase();
}

function paintWavePlanner(parent, candidates, initial, workflowId, emergency = false) {
  const details = put(parent, 'details', '', 'trust-draft');
  put(details, 'summary', emergency ? 'Emergency rotation' : 'Planned rollout');
  const context = candidates.find(item => item.target === initial);
  if (!context || (emergency && candidates.length < 2)) {
    put(details, 'p', emergency ? 'Approve a release and confirm this workflow in at least two targets to plan an emergency rotation.' :
      'Approve a release in this target to plan a rollout.', 'meta');
    return;
  }
  const form = put(details, 'form', '', 'trust-form');
  const since = field(form, emergency ? 'Shadow checks started' : 'Rollout rehearsal started', 'datetime-local');
  const requireConsumerOutcomes = field(form, 'Require signed application outcomes for consumer use', 'checkbox');
  requireConsumerOutcomes.required = false;
  const requireCaControls = field(form, 'Require approved HTTPS CA controls', 'checkbox');
  requireCaControls.required = false;
  let plannedPolicy;
  let plannedRetirement;
  let requireLatestTransition;
  if (!emergency) {
    requireLatestTransition = field(form, 'Require approved latest cryptographic selections', 'checkbox');
    requireLatestTransition.required = false;
    plannedPolicy = field(form, 'Rollout policy SHA-256', 'text');
    plannedPolicy.pattern = '[a-f0-9]{64}';
    plannedRetirement = field(form, 'Retired identity SHA-256 (optional)', 'text');
    plannedRetirement.required = false;
    plannedRetirement.pattern = '[a-f0-9]{64}';
  }
  const waves = put(form, 'ol', '', 'trust-paths rollout-waves');
  const add = put(form, 'button', 'Add wave', 'plain');
  add.type = 'button';
  const configured = new Map();
  function replacementInputs() {
    return [...configured.values()].flatMap(item => item.replacements.map(([, input]) => input));
  }
  function updateRequiredDigests() {
    if (emergency) return;
    plannedRetirement.required = requireCaControls.checked;
    plannedRetirement.parentElement.firstChild.textContent = requireCaControls.checked ?
      'Retired CA SHA-256' : 'Retired identity SHA-256 (optional)';
    const inputs = replacementInputs();
    const required = Boolean(requireConsumerOutcomes.checked || plannedRetirement.value || inputs.some(input => input.value));
    for (const input of inputs) input.required = required;
  }
  function updateCaFields() {
    for (const { caFields, caControls } of configured.values()) {
      if (!caFields) continue;
      caFields.hidden = !requireCaControls.checked;
      for (const { endpoint, leaf } of caControls) endpoint.disabled = leaf.disabled = caFields.hidden;
    }
    updateRequiredDigests();
  }
  function updateOptions() {
    const used = [...configured.values()].map(item => item.select.value).filter(Boolean);
    for (const { select } of configured.values()) {
      for (const option of select.options) option.disabled = option.value !== select.value && used.includes(option.value);
    }
    add.disabled = configured.size >= Math.min(candidates.length, 20);
    updateRequiredDigests();
  }
  function append(first) {
    const item = put(waves, 'li', '', 'trust-path');
    const select = put(put(item, 'label', 'Wave release target', 'trust-field'), 'select', '');
    select.required = true;
    if (!first) put(select, 'option', 'Choose a target').value = '';
    for (const wave of first ? [context] : candidates.filter(wave => wave.target !== initial)) {
      put(select, 'option', wave.target + ' · ' + wave.release.releaseId.slice(0, 8)).value = wave.target;
    }
    const content = put(item, 'div', '');
    const configuration = { select, replacements: [] };
    configured.set(item, configuration);
    const configure = () => {
      content.replaceChildren();
      const wave = candidates.find(candidate => candidate.target === select.value);
      configuration.wave = wave;
      configuration.replacements = [];
      configuration.caFields = null;
      if (wave) {
        if (emergency) {
          configuration.policy = field(content, 'Candidate policy for ' + wave.target, 'text');
          configuration.retired = field(content, 'Retired identity for ' + wave.target, 'text');
          configuration.policy.pattern = configuration.retired.pattern = '[a-f0-9]{64}';
        }
        configuration.replacements = (wave.workflow.consumers ?? []).map(rule => {
          const input = field(content, 'Replacement digest for ' + rule.id + ' in ' + wave.target, 'text');
          input.pattern = '[a-f0-9]{64}';
          input.addEventListener('input', updateRequiredDigests);
          return [rule.id, input];
        });
        const caFields = put(content, 'section', '');
        put(caFields, 'strong', 'HTTPS CA controls for ' + wave.target);
        configuration.caFields = caFields;
        configuration.caControls = wave.workflow.paths.flatMap(path =>
          (wave.workflow.vantages?.[path.id] ?? [null]).map(observer => {
            const entry = put(caFields, 'div', '', 'trust-path');
            const name = path.from.name + ' → ' + path.to.name + ' · ' + (observer?.id ?? 'Default observer');
            entry.setAttribute('role', 'group');
            entry.setAttribute('aria-label', name);
            put(entry, 'p', name, 'meta');
            const endpoint = field(entry, 'Endpoint SHA-256', 'text');
            const leaf = field(entry, 'Served leaf SHA-256', 'text');
            endpoint.pattern = leaf.pattern = '[a-f0-9]{64}';
            endpoint.spellcheck = leaf.spellcheck = false;
            return { path: path.id, observer: observer?.id ?? null, endpoint, leaf };
          }));
      }
      updateOptions();
      updateCaFields();
    };
    if (!first) {
      const remove = put(item, 'button', 'Remove wave', 'plain');
      remove.type = 'button';
      remove.addEventListener('click', () => { item.remove(); configured.delete(item); updateOptions(); add.focus(); });
    }
    select.addEventListener('change', configure);
    configure();
    if (!first) select.focus();
  }
  append(true);
  add.addEventListener('click', () => append(false));
  plannedRetirement?.addEventListener('input', updateRequiredDigests);
  requireConsumerOutcomes.addEventListener('change', updateRequiredDigests);
  requireCaControls.addEventListener('change', updateCaFields);
  trustAction(form, emergency ? 'Create emergency rotation' : 'Create gated rollout', credential => {
    if (emergency && configured.size < 2) { add.focus(); throw new Error('Add at least one more release wave.'); }
    const order = [...configured.values()];
    const replacements = row => Object.fromEntries(row.replacements.map(([id, input]) => [id, input.value.trim()]));
    const input = { version: context.workflow.version, since: new Date(since.value).toISOString(),
      waves: order.map(({ wave }) => wave.release.releaseId),
      ...(requireConsumerOutcomes.checked && { requireConsumerOutcomes: true }),
      ...(requireLatestTransition?.checked && { requireLatestTransition: true }) };
    if (requireCaControls.checked) {
      input.waveRetiredCaControls = Object.fromEntries(order.map(({ wave, caControls }) => [wave.target,
        caControls.map(({ path, observer, endpoint, leaf }) => ({
          path, observer, endpointSha256: endpoint.value, leafSha256: leaf.value,
        }))]));
    }
    if (emergency) {
      input.emergency = order.map(row => ({
        version: row.wave.workflow.version, policy: row.policy.value.trim(), retiredIdentity: row.retired.value.trim(),
        consumerTargets: replacements(row),
      }));
      const [first] = input.emergency;
      input.policy = first.policy;
      input.retiredIdentity = first.retiredIdentity;
    } else {
      input.policy = plannedPolicy.value.trim();
      input.retiredIdentity = plannedRetirement.value.trim() || null;
      if (replacementInputs().some(input => input.value)) {
        if (order.length === 1) input.consumerTargets = replacements(order[0]);
        else input.waveConsumerTargets = Object.fromEntries(order.map(row => [row.wave.target, replacements(row)]));
      }
    }
    return request('/' + initial + '/' + workflowId + '/rollout', credential, input, workflowRoute);
  });
}

function paintRolloutHold(parent, hold, targets, workflowId) {
  const details = put(parent, 'details', '', 'trust-draft');
  put(details, 'summary', label(hold.gate) + ' · ' + hold.destination + ' · ' + utcTime(hold.at));
  put(details, 'p', 'Evidence target · ' + hold.target + ' · ' + label(hold.lane) + ' · ' + label(hold.criterion), 'meta');
  put(details, 'p', hold.reason);
  if (hold.actor) put(details, 'p', (hold.gate === 'promotion' ? 'Promotion' : 'Completion') + ' requested by · ' + hold.actor, 'meta');
  const workflow = targets.find(row => row.target === hold.target)?.workflows.find(row => row.id === workflowId);
  const paths = new Map((workflow?.paths ?? []).map(path => [path.id, path.from.name + ' → ' + path.to.name]));
  const list = put(details, 'ul', '', 'trust-paths');
  for (const pair of hold.pairs ?? []) {
    const item = put(list, 'li', '', 'trust-path');
    put(item, 'strong', (paths.get(pair.path) ?? pair.path) + ' · ' + (pair.observer ?? 'Default observer'), 'trust-fingerprint');
    put(item, 'p', 'Support group · ' + (pair.supportGroup?.name ?? pair.supportGroup?.id ?? 'Unknown') + ' · ' + label(pair.status), 'meta');
    if (Object.hasOwn(pair, 'probeReceivedAt')) put(item, 'p', 'Probe receipt · ' +
      (pair.probeReceivedAt ? utcTime(pair.probeReceivedAt) : 'Unknown'), 'meta');
  }
  for (const consumer of hold.unresolvedConsumers ?? []) {
    const item = put(list, 'li', '', 'trust-path');
    put(item, 'strong', [consumer.consumer, consumer.vantage ?? 'Default observer', label(consumer.status)].join(' · '));
    put(item, 'p', 'Support group · ' + (consumer.supportGroup?.name ?? consumer.supportGroup?.id ?? 'Unknown'), 'meta');
    if (consumer.applicationOutcome) put(item, 'p', 'Application outcome · ' +
      (consumer.applicationOutcome === 'unverified' ? 'Unknown' : label(consumer.applicationOutcome)), 'meta');
    if (consumer.reason) put(item, 'p', consumer.reason, 'meta');
    if (consumer.receiptHold) {
      const receipt = consumer.receiptHold;
      put(item, 'p', 'Probe receipt · ' + (receipt.probeReceivedAt ? utcTime(receipt.probeReceivedAt) : 'Unknown'), 'meta');
      if (receipt.operationSha256) put(put(item, 'p', 'Operation ', 'meta'), 'code', receipt.operationSha256, 'trust-fingerprint');
    }
  }
  return details;
}

function paintRolloutEvidence(output, review, targets, consumerTiming = []) {
  output.replaceChildren();
  put(output, 'p', 'Signed checkpoint · ' + label(review.status) + ' · ' + utcTime(review.at), 'meta');
  if (review.hold) paintRolloutHold(output, review.hold, targets, review.workflow).open = true;
  else if (review.blockedReason) put(output, 'p', review.blockedReason);
  if (consumerTiming.length) put(output, 'h4', 'Live consumer timing');
  for (const wave of consumerTiming) {
    const details = put(output, 'details', '', 'trust-draft');
    put(details, 'summary', wave.target + ' · ' + wave.consumers.length + (wave.consumers.length === 1 ? ' consumer' : ' consumers'));
    const list = put(details, 'ul', '', 'trust-paths');
    for (const consumer of wave.consumers) {
      const item = put(list, 'li', '', 'trust-path');
      put(item, 'strong', consumer.consumer + ' · ' + (consumer.observer ?? 'Default observer'));
      const support = consumer.supportGroup?.name ?? consumer.supportGroup?.id ?? 'Unknown';
      put(item, 'p', 'Support group · ' + support + ' · ' + label(consumer.refresh) + ' refresh · ' +
        (consumer.status === 'ready' ? 'Replacement evidence ready' : label(consumer.status)), 'meta');
      paintConsumerTiming(item, consumer.timing, consumer.applicationOutcome);
      const receipt = consumer.firstUse?.receivedAt;
      put(item, 'p', 'First-use receipt · ' + (receipt ? utcTime(receipt) : 'Unknown'), 'meta');
    }
  }
  if (review.completionHoldHistory?.length) {
    put(output, 'h4', 'Recorded completion holds');
    for (const entry of review.completionHoldHistory) paintRolloutHold(output, entry, targets, review.workflow);
  }
  for (const gate of ['promotion', 'dispatch']) {
    const history = review[gate + 'HoldHistory'];
    if (!history?.length) continue;
    put(output, 'h4', 'Recorded ' + gate + ' holds');
    for (const entry of history) {
      paintRolloutHold(output, { ...entry, gate, destination: entry.target, target: entry.affectedTarget }, targets, review.workflow);
    }
  }
}

function paintEmergencyReview(parent, rollout) {
  put(parent, 'p', rollout.status === 'complete' ? 'Retirement verified in every wave target' :
    rollout.orderApproved ? 'Emergency order approved' : 'Awaiting independent approval of the order', 'meta');
  for (const proof of [rollout.shadow, ...(rollout.rotationLive ?? [])].filter(Boolean)) {
    const details = put(parent, 'details', '', 'trust-draft');
    put(details, 'summary', proof.target + ' · ' + (proof.lane === 'rehearsal' ? 'Shadow checks' : 'Live checks') +
      ' · ' + healthLabels[proof.evidence.state]);
    for (const path of proof.evidence.paths) put(details, 'p', path.path.from.name + ' → ' + path.path.to.name + ' · ' + healthLabels[path.status], 'meta');
    for (const row of proof.consumerProof ?? []) paintConsumer(details, row);
  }
  for (const exception of rollout.usedExceptions ?? []) {
    const details = put(parent, 'details', '', 'trust-draft');
    put(details, 'summary', 'Exception used in ' + exception.target);
    put(details, 'p', exception.actor + ' · Expires ' + utcTime(exception.expiresAt), 'meta');
    put(details, 'p', exception.reason);
    const list = put(details, 'ul', '', 'trust-paths');
    for (const exposure of exception.exposures) put(list, 'li', exposure.consumer + ' · ' + label(exposure.status), 'trust-path');
  }
}

function waveCaControls(wave) {
  return (wave.rotation ?? wave.workflowBinding)?.retiredCaControls;
}

function paintWaveAuthorizations(parent, rollout, next) {
  if (!next || !['operator', 'approver'].includes(role)) return;
  const actions = [];
  if (rollout.emergency) {
    actions.push(['order', 'Download emergency order']);
    if (rollout.exposures?.length) actions.push(['exception', 'Download exception request']);
  }
  if (waveCaControls(next) && (next.status === 'approved' || rollout.queuedWithdrawal?.release === next.id)) {
    actions.push(['ca-control', 'Download HTTPS CA control request for ' + next.target]);
  }
  if (!actions.length) return;
  const route = '/' + rollout.id + '/rotation-authorization';
  for (const [type, title] of actions) {
    trustAction(put(parent, 'form', '', 'trust-form'), title, async credential => {
      const data = await request(route + '?type=' + type, credential, undefined, '/trust-rollouts');
      if (credential === token && view === 'trust-health') downloadTrustRecord('trustspan-rotation-' + type, data);
    }, false);
  }
  if (role === 'approver') {
    const form = put(parent, 'form', '', 'trust-form');
    const signed = field(form, 'Signed rotation authorization', 'file');
    signed.accept = '.json,application/json';
    trustAction(form, 'Submit rotation authorization', async credential => {
      if (signed.files[0].size > 512 * 1024) throw new Error('The signed approval file is too large.');
      const data = JSON.parse(await signed.files[0].text());
      return request(route, credential, data, '/trust-rollouts');
    });
  }
}

function paintRuntime(parent, target, workflow) {
  const details = put(parent, 'details', '', 'trust-draft');
  put(details, 'summary', 'Runtime telemetry');
  if (!workflow.policy) put(details, 'p', 'Enable live monitoring to evaluate enrolled sources.', 'meta');
  const sources = put(details, 'div', '');
  for (const item of workflow.runtimeStatus ?? []) {
    const row = put(sources, 'section', '', 'trust-path');
    put(row, 'strong', [item.rule.source, item.rule.vantage, label(item.status)].filter(Boolean).join(' · '));
    put(row, 'p', [item.path.from.name + ' → ' + item.path.to.name, item.rule.profile.toUpperCase(),
      item.lastHeartbeat ? 'Heartbeat ' + utcTime(item.lastHeartbeat) : 'Awaiting heartbeat'].join(' · '), 'meta');
    put(row, 'p', item.counts.passed + ' passed · ' + item.counts.failed + ' failed · ' + item.counts.unknown + ' unknown', 'meta');
    if (item.compromiseCount) put(row, 'p', item.compromiseCount + ' compromise reports from this source', 'meta');
    if (item.findings.length) put(row, 'p', item.findings.map(finding => label(finding.reason) + ' (' + finding.count + ')').join(' · '), 'meta');
  }
  if (!workflow.policy) return;
  const output = put(details, 'div', '');
  const route = '/' + target + '/' + workflow.id + '/runtime-report';
  trustAction(put(details, 'form', '', 'trust-form'), 'View recent runtime events', async credential => {
    const report = await request(route, credential, undefined, workflowRoute);
    if (credential !== token || view !== 'trust-health') return;
    output.replaceChildren();
    const eventTime = new Intl.DateTimeFormat(undefined, { year: 'numeric', month: 'numeric', day: 'numeric',
      hour: 'numeric', minute: '2-digit', second: '2-digit', fractionalSecondDigits: 3 });
    const collectionLabels = { 'grail-access-denied': 'Grail access denied', 'grail-sampled': 'Grail returned sampled results',
      'grail-partial': 'Grail returned incomplete results', 'grail-unavailable': 'Grail query unavailable',
      'grail-authentication-unavailable': 'Grail credential unavailable',
      'invalid-input-file': 'Invalid telemetry file', 'input-file-unavailable': 'Telemetry file unavailable',
      'invalid-projection': 'Invalid telemetry projection', 'record-limit': 'Telemetry record limit reached',
      'event-outside-window': 'Telemetry event outside collection window',
      'source-reported-unavailable': 'Collector reported source unavailable', 'source-reported-partial': 'Collector reported partial coverage' };
    for (const cohort of report.sources) {
      put(output, 'h4', cohort.rule.source);
      for (const issue of cohort.collectionIssues ?? []) {
        put(output, 'p', [collectionLabels[issue.reason], utcTime(issue.at)].filter(Boolean).join(' · '), 'meta');
      }
      const gap = cohort.coverageEvidence?.gap;
      if (gap) put(output, 'p', 'Missed heartbeat between ' + utcTime(gap.previousAt) +
        ' and ' + utcTime(gap.nextAt) + '.', 'meta');
      if (!cohort.recent.length) put(output, 'p', 'No telemetry results in the decision window.', 'meta');
      const list = put(output, 'ul', '', 'trust-paths');
      for (const item of cohort.recent) {
        const event = put(list, 'li', [label(item.result), label(item.reason)].join(' · '), 'trust-path');
        const timing = put(event, 'p', '', 'meta runtime-event-timing');
        const observed = put(timing, 'span', 'Observed ');
        put(observed, 'time', eventTime.format(new Date(item.event.at))).dateTime = item.event.at;
        const received = put(timing, 'span', 'Coordinator receipt ');
        if (item.batchReceivedAt) put(received, 'time', eventTime.format(new Date(item.batchReceivedAt))).dateTime = item.batchReceivedAt;
        else received.append('Unknown');
        if (item.correlated) put(event, 'p', [item.correlated.receivedAt?.probe === null ? 'Probe receipt time Unknown' :
          'Probe ' + label(item.correlated.probeResult),
          item.correlated.verifier && 'Verifier ' + label(item.correlated.verifier.policyStatus ?? item.correlated.verifier.result),
          item.correlated.outcome && (item.correlated.outcome.provenance === 'synthetic' ? 'Synthetic outcome ' : 'Application outcome ') +
            label(item.correlated.outcome.result)].filter(Boolean).join(' · '), 'meta');
        else if (item.event.operationSha256) put(event, 'p', 'No matching workflow operation observed.', 'meta');
      }
      if (cohort.compromises?.reports.length) {
        put(output, 'h5', 'Compromise reported by source');
        const reports = put(output, 'ul', '', 'trust-paths');
        for (const { event } of cohort.compromises.reports) {
          const { assessment, subjectKind, subjectSha256 } = event.compromise;
          const row = put(reports, 'li', [utcTime(event.at), label(assessment), label(subjectKind)].join(' · '), 'trust-path');
          put(row, 'code', subjectSha256, 'trust-fingerprint');
        }
        if (cohort.compromises.truncated) put(output, 'p', 'Showing the 20 most recent source reports.', 'meta');
      }
    }
  }, false);
  trustAction(put(details, 'form', '', 'trust-form'), 'Download signed runtime report', async credential => {
    const report = await request(route + '?includeWindowReceipts=true', credential, undefined, workflowRoute);
    if (credential === token && view === 'trust-health') downloadTrustRecord(workflow.id + '-runtime', report.evidence);
  }, false);
}

function paintFederatedCache(parent, target, workflow) {
  const section = put(parent, 'details', '', 'trust-draft');
  put(section, 'summary', 'Federated verifier caches');
  const output = put(section, 'div', '');
  const route = '/' + target + '/' + workflow.id + '/federated-cache';
  const paths = new Map(workflow.health.paths.map(({ path }) => [path.id, path]));
  trustAction(put(section, 'form', '', 'trust-form'), 'Review verifier cache evidence', async credential => {
    const report = await request(route, credential, undefined, workflowRoute);
    if (credential !== token || view !== 'trust-health') return;
    output.replaceChildren();
    for (const item of report.sources) {
      const path = paths.get(item.path);
      const row = put(output, 'section', '', 'trust-path');
      put(row, 'strong', [item.source, item.observer, path?.to.name].filter(Boolean).join(' · '));
      put(row, 'p', [item.status === 'observed' ? item.credentials.length + (item.credentials.length === 1 ? ' cached key observed' : ' cached keys observed') :
        item.status === 'stale' ? 'Cache evidence expired' : 'Cache evidence Unknown', item.supportGroup?.name,
      item.observedAt && 'Observed ' + utcTime(item.observedAt),
      item.receivedAt && 'Received ' + utcTime(item.receivedAt)].filter(Boolean).join(' · '), 'meta');
      if (item.retiredCredential) put(row, 'p', 'Retired key in cache · ' + label(item.retiredCredential.cache) +
        ' · ' + item.retiredCredential.digest.slice(0, 12), 'meta');
      put(row, 'p', ['Path ' + label(item.workflowCheck), item.verifierDecision && 'Verifier ' + label(item.verifierDecision),
        item.retirementDecision && 'Retirement check ' + label(item.retirementDecision),
        item.businessOutcome && 'Application outcome ' + label(item.businessOutcome)].filter(Boolean).join(' · '), 'meta');
    }
    const download = put(output, 'button', 'Download signed verifier cache report', 'plain');
    download.type = 'button';
    download.addEventListener('click', () => downloadTrustRecord(workflow.id + '-federated-cache', report.evidence));
  }, false);
}

function paintWorkflow(parent, row, workflow, rotationTargets) {
  const article = put(parent, 'article', '', 'details trust-workflow');
  article.dataset.workflow = row.target + '/' + workflow.id;
  byId('workflow-choice').add(new Option(row.target + ' · ' + workflow.name, article.dataset.workflow));
  const heading = put(article, 'div', '', 'title-row trust-heading');
  put(heading, 'h3', workflow.name);
  workflowStatus(heading, workflow);
  put(article, 'p', workflow.successCriterion, 'trust-criterion');
  put(article, 'p', 'Owner: ' + workflow.entry.ci.owner.name + ' · Support: ' + workflow.entry.ci.support.name, 'meta');
  if (workflow.unreviewedPaths) put(article, 'p', workflow.unreviewedPaths + ' new paths need review before rollout.', 'meta');
  if (workflow.incident) paintIncident(article, row.target, workflow);
  if (workflow.telemetry?.length) paintRuntime(article, row.target, workflow);
  if (workflow.policy && Object.values(workflow.decisions ?? {}).some(rule => rule.profile === 'federated-session')) {
    paintFederatedCache(article, row.target, workflow);
  }
  if (workflow.policy && workflow.consumerState?.length) {
    const consumerRoute = '/' + encodeURIComponent(row.target) + '/' + encodeURIComponent(workflow.id);
    trustAction(put(article, 'form', '', 'trust-form'), 'Download signed consumer report', async credential => {
      const report = await request(consumerRoute + '/consumer-report', credential, undefined, workflowRoute);
      if (credential === token && view === 'trust-health') downloadTrustRecord(workflow.id + '-consumers', report.evidence);
    }, false);
    trustAction(put(article, 'form', '', 'trust-form'), 'Download current consumer evidence', async credential => {
      const evidence = await request(consumerRoute + '/consumer-review', credential, undefined, workflowRoute);
      if (credential === token && view === 'trust-health') downloadTrustRecord(workflow.id + '-consumer-review', evidence);
    }, false);
  }
  const paths = put(article, 'ul', '', 'trust-paths');
  const coveragePairs = new Map((workflow.coverage?.pairs ?? []).map(pair => [pair.path + ':' + (pair.observer ?? ''), pair]));
  const expiredReceipts = (path, observer) => (coveragePairs.get(path + ':' + (observer ?? ''))?.receipts ?? [])
    .filter(receipt => receipt.freshness === 'stale');
  const paintExpiredReceipts = (parent, receipts) => {
    for (const receipt of receipts) {
      const name = receipt.kind === 'probe' ? 'Probe' : receipt.kind === 'application-outcome' ? 'Application outcome' :
        receipt.purpose === 'retirement' ? 'Retirement decision' : 'Verifier decision';
      const line = put(parent, 'p', name + ' expired · ', 'meta');
      put(line, 'time', utcTime(receipt.expiresAt)).dateTime = receipt.expiresAt;
    }
  };
  const paintReceiptTiming = (parent, source, observedAt, receivedAt) => {
    if (observedAt && receivedAt !== undefined && receivedAt !== observedAt) put(parent, 'p',
      receivedAt ? source + ' received · ' + utcTime(receivedAt) : source + ' receipt time · Unknown', 'meta');
  };
  const paintOverdueCoverage = (parent, source, record) => {
    const deadline = record.coverageExpiresAt;
    if (['missing', 'unverified'].includes(record.status) && deadline && deadline <= workflow.coverage?.at) {
      const line = put(parent, 'p', source + ' coverage overdue · ', 'meta');
      put(line, 'time', utcTime(deadline)).dateTime = deadline;
    }
  };
  for (const { path, status, observedAt, probeReceivedAt, owner, ownerSource, detail, detailSource, dns, locations, outcome, decisions } of workflow.health.paths) {
    const item = put(paths, 'li', '', 'trust-path');
    const line = put(item, 'div', '', 'trust-heading');
    put(line, 'strong', path.from.name + ' → ' + path.to.name);
    const statusNode = put(line, 'span', healthLabels[status], 'trust-status');
    statusNode.dataset.health = status;
    put(item, 'p', owner.name + (ownerSource === 'workflow-fallback' ? ' (workflow support)' : '') +
      (observedAt ? ' · ' + utcTime(observedAt) : ' · No current check'), 'meta');
    if (!locations) paintReceiptTiming(item, 'Probe', observedAt, probeReceivedAt);
    if (!locations) paintExpiredReceipts(item, expiredReceipts(path.id));
    if (detail && !['application', 'verifier'].includes(detailSource)) put(item, 'p', detail, 'meta');
    for (const consumer of workflow.consumerState ?? []) if (consumer.rule.path === path.id) paintConsumer(item, consumer);
    const paintOutcome = (parent, outcome) => {
      if (!outcome) return;
      put(parent, 'p', [outcome.provenance === 'synthetic' ? 'Synthetic outcome' : 'Application outcome', label(outcome.status),
        outcome.assertion, outcome.source, outcome.observedAt && utcTime(outcome.observedAt)].filter(Boolean).join(' · '), 'meta');
      paintReceiptTiming(parent, 'Application outcome', outcome.observedAt, outcome.receivedAt);
      paintOverdueCoverage(parent, 'Application', outcome);
    };
    const paintEffectiveCaa = (parent, audit) => {
      if (!audit) return;
      const details = put(parent, 'details', '', 'trust-draft');
      put(details, 'summary', 'Effective CAA · ' + label(audit.status));
      for (const step of audit.steps) {
        put(details, 'p', [step.name, step.owner !== step.name ? step.owner : null, label(step.status),
          step.records.length ? step.records.join(' | ') : '0 records'].filter(Boolean).join(' · '), 'meta');
      }
    };
    const paintDecisions = (parent, records) => {
      for (const record of records ?? []) {
        const decision = record.decision;
        const title = record.purpose === 'retirement' ? 'Retired credential check' : 'Verifier decision';
        paintOverdueCoverage(parent, title, record);
        const details = put(parent, 'details', '', 'trust-draft');
        put(details, 'summary', [title, label(record.status), decision?.source].filter(Boolean).join(' · '));
        if (!decision) {
          put(details, 'p', 'Awaiting a signed decision for this operation.', 'meta');
          continue;
        }
        put(details, 'p', [label(decision.profile), decision.action, label(decision.reason), utcTime(record.observedAt)].join(' · '), 'meta');
        paintReceiptTiming(details, title, record.observedAt, record.receivedAt);
        for (const [label, reference] of [['Credential', decision.credentialSha256], ['Agent', decision.actorSha256],
          ['Customer', decision.principalSha256], ['Artifact', decision.artifactSha256]]) {
          if (!reference) continue;
          const line = put(details, 'p', label + ' ', 'meta');
          put(line, 'code', reference, 'trust-fingerprint');
        }
      }
    };
    if (!locations) paintOutcome(item, outcome);
    if (!locations) paintDecisions(item, decisions);
    if (locations) {
      const list = put(item, 'ul', '', 'trust-paths');
      for (const check of locations) {
        const freshness = check.observedAt ? 'Last check ' + utcTime(check.observedAt) : 'Awaiting first check';
        const expired = expiredReceipts(path.id, check.vantage);
        const expiry = check.expiresAt && !expired.some(receipt => receipt.kind === 'probe') ?
          'Freshness deadline ' + utcTime(check.expiresAt) : null;
        const location = put(list, 'li', [check.vantage, healthLabels[check.status], freshness, expiry].filter(Boolean).join(' · '), 'meta');
        paintReceiptTiming(location, 'Probe', check.observedAt, check.probeReceivedAt);
        paintExpiredReceipts(location, expired);
        paintOutcome(location, check.outcome);
        paintDecisions(location, check.decisions);
        paintEffectiveCaa(location, check.dns?.effectiveCaa);
      }
    }
    if (dns) put(item, 'p', 'DNS · ' + dns.zone + ' · ' + label(dns.status) +
      ' · ' + (dns.authenticated ? 'DNSSEC reported by resolver' : 'DNSSEC not reported') +
      (dns.addresses.length ? ' · ' + dns.addresses.join(', ') : ''), 'meta');
    if (dns?.zoneAudit) {
      const zone = put(item, 'details', '', 'trust-draft');
      const audit = dns.zoneAudit;
      put(zone, 'summary', 'DNS zone records · ' + label(audit.status));
      if (audit.soa) put(zone, 'p', 'SOA · ' + audit.soa.primary + ' · Serial ' + audit.soa.serial, 'meta');
      put(zone, 'p', 'Nameservers · ' + (audit.nameservers.join(', ') || audit.queries.NS), 'meta');
      put(zone, 'p', 'CAA · ' + (audit.caa.join(' | ') || '0 records') + ' · ' + audit.queries.CAA, 'meta');
      put(zone, 'p', 'DNSSEC delegation · ' + audit.delegation.length + ' DS records · ' + audit.queries.DS, 'meta');
      if (audit.dnskey) {
        const signers = audit.dnskey.signers;
        if (!signers.length) put(zone, 'p', 'DNSKEY signing proof unverified', 'meta');
        else for (const { keyTag, digest } of signers) put(zone, 'p', 'Verified DNSKEY signer · Key tag ' + keyTag + ' · DS digest ' + digest, 'meta');
      }
      if (audit.answerSignatures) {
        const { algorithms } = audit.answerSignatures;
        put(zone, 'p', algorithms.length ? 'Verified address record signing algorithms · ' + algorithms.join(', ') :
          'Address record signing proof unavailable', 'meta');
      }
    }
    if (!locations) paintEffectiveCaa(item, dns?.effectiveCaa);
    if (workflow.policy) {
      const history = put(item, 'details', '', 'trust-draft');
      put(history, 'summary', 'Recent checks');
      const content = put(history, 'div', '');
      history.addEventListener('toggle', async () => {
        if (!history.open || history.dataset.loaded) return;
        history.dataset.loaded = 'true';
        content.replaceChildren();
        const result = put(content, 'p', 'Loading checks…', 'meta');
        try {
          const data = await request('/' + row.target + '/' + workflow.id + '/history?path=' + path.id,
            token, undefined, workflowRoute);
          result.textContent = data.checks.length ? '' : 'No live checks recorded.';
          const list = put(content, 'ol', '');
          for (const check of data.checks) {
            put(list, 'li', [utcTime(check.observedAt), check.vantage, check.trust, check.operation, check.detail]
              .filter(Boolean).join(' · '), 'meta');
          }
        } catch (error) {
          result.textContent = error.message;
          delete history.dataset.loaded;
        }
      });
    }
  }
  if (workflow.policy) {
    const exportForm = put(article, 'form', '', 'trust-form');
    trustAction(exportForm, 'Download live workflow evidence', async credential => {
      const evidence = await request('/' + row.target + '/' + workflow.id + '/health-export', credential, undefined, workflowRoute);
      if (credential === token && view === 'trust-health') downloadTrustRecord(workflow.id + '-live-health', evidence);
    }, false);
    const cbomForm = put(article, 'form', '', 'trust-form');
    trustAction(cbomForm, 'Download workflow CBOM evidence', async credential => {
      const query = new URLSearchParams({ format: 'evidence', workflow: workflow.id });
      const inventory = await request('/' + row.target + '/cbom?' + query, credential, undefined, '/trust-settings');
      if (credential === token && view === 'trust-health') downloadTrustRecord(workflow.id + '-cbom-evidence', inventory);
    }, false);
  }
  if (role !== 'operator') return;
  const settings = put(article, 'details', '', 'trust-draft');
  put(settings, 'summary', 'Monitoring and rehearsal');
  const monitor = put(settings, 'form', '', 'trust-form');
  const policy = field(monitor, 'Live policy SHA-256', 'text', workflow.policy);
  policy.pattern = '[a-f0-9]{64}';
  trustAction(monitor, 'Save live policy', credential => request('/' + row.target + '/' + workflow.id + '/monitor', credential,
    { version: workflow.version, policy: policy.value }, workflowRoute));
  const rehearsal = put(settings, 'form', '', 'trust-form');
  const candidate = field(rehearsal, 'Rehearsal policy SHA-256', 'text');
  candidate.pattern = '[a-f0-9]{64}';
  const since = field(rehearsal, 'Rehearsal started', 'datetime-local');
  trustAction(rehearsal, 'Download rehearsal evidence', async credential => {
    const evidence = await request('/' + row.target + '/' + workflow.id + '/rehearse', credential,
      { policy: candidate.value, since: new Date(since.value).toISOString() }, workflowRoute);
    if (credential === token && view === 'trust-health') downloadTrustRecord(workflow.id + '-rehearsal', evidence);
  }, false);
  paintWavePlanner(article, rotationTargets, row.target, workflow.id);
  paintWavePlanner(article, rotationTargets, row.target, workflow.id, true);
}

function paintTrustHealth(targets, rollouts, availableReleases) {
  const list = byId('trust-health-targets');
  list.replaceChildren();
  byId('workflow-choice').replaceChildren(new Option('Choose a workflow', ''));
  byId('workflow-jump').hidden = !targets.some(row => row.workflows.length);
  for (const row of targets) {
    const section = put(list, 'section', '', 'trust-target');
    section.dataset.target = row.target;
    const heading = put(section, 'div', '', 'title-row trust-heading');
    put(heading, 'h2', row.target);
    if (role === 'operator' && row.discovery.configured && !row.discovery.credentialsUnavailable) {
      const discover = put(heading, 'form', '');
      trustAction(discover, 'Refresh discovery', credential => request('/' + row.target + '/discover', credential, {}, workflowRoute));
    }
    put(section, 'p', discoveryStatusSummary(row.discovery), 'meta');
    if (row.discovery.configured || row.discovery.snapshotAt) {
      const report = put(section, 'form', '', 'trust-form');
      trustAction(report, 'Download signed discovery health', async credential => {
        const evidence = await request('/' + row.target + '/discovery-health', credential, undefined, workflowRoute);
        if (credential === token && view === 'trust-health') downloadTrustRecord(row.target + '-discovery-health', evidence);
      }, false);
    }
    if (row.notificationHealth) {
      const { routing, backlog } = row.notificationHealth;
      const routingStatus = { configured: 'Routes configured', 'not-configured': 'No routes configured',
        'credentials-unavailable': 'Routing credentials unavailable', 'reconcile-only': 'Dispatch held for restore reconciliation' };
      put(section, 'p', 'Notification delivery · ' + routingStatus[routing] + ' · ' +
        (backlog.pending ? backlog.queued + ' queued · ' + backlog.retrying + ' retrying · ' +
          backlog.unrouted + ' without a matching route · ' + backlog.held + ' held' : 'No pending notifications'), 'meta');
      if (backlog.pending) {
        const oldest = put(section, 'p', 'Oldest pending notification · ', 'meta');
        if (backlog.oldestPendingAt) {
          put(oldest, 'time', utcTime(backlog.oldestPendingAt)).dateTime = backlog.oldestPendingAt;
        } else put(oldest, 'span', 'Unknown');
      }
      const report = put(section, 'form', '', 'trust-form');
      trustAction(report, 'Download signed notification health', async credential => {
        const evidence = await request('/' + row.target + '/notification-health', credential, undefined, workflowRoute);
        if (credential === token && view === 'trust-health') downloadTrustRecord(row.target + '-notification-health', evidence);
      }, false);
    }
    for (const workflow of row.workflows) {
      const rotationTargets = targets.flatMap(item => {
        const reviewed = item.workflows.find(candidate => candidate.id === workflow.id);
        const release = availableReleases.find(candidate => candidate.target === item.target && candidate.status === 'approved');
        return reviewed && release ? [{ target: item.target, workflow: reviewed, release }] : [];
      });
      paintWorkflow(section, row, workflow, rotationTargets);
    }
    if (row.snapshot?.workflows.length) {
      put(section, 'h3', 'Discovered paths');
      for (const draft of row.snapshot.workflows) paintDraft(section, row, draft);
    }
    if (row.snapshot?.unmatched.length) {
      const review = put(section, 'details', '', 'trust-draft');
      put(review, 'summary', 'Ownership to review · ' + row.snapshot.unmatched.length);
      const items = put(review, 'ul', '', 'trust-paths');
      for (const match of row.snapshot.unmatched) {
        const item = put(items, 'li', match.name + ' · ' + label(match.reason), 'trust-path');
        if (!targetAccess.get(row.target)?.topology || !row.discovery.configured || !row.snapshot.ciOptions?.length) continue;
        const form = put(item, 'form', '', 'trust-form');
        const choice = put(put(form, 'label', 'ServiceNow CI for ' + match.name, 'trust-field'), 'select', '');
        choice.required = true;
        put(choice, 'option', 'Choose a configuration item').value = '';
        for (const ci of row.snapshot.ciOptions) put(choice, 'option', ci.name + ' · ' + ci.id.slice(0, 8)).value = ci.id;
        trustAction(form, 'Link ServiceNow CI', credential => request('/' + row.target + '/bind-ci', credential,
          { snapshot: row.snapshotHash, entity: match.id, ci: choice.value }, workflowRoute));
      }
    }
  }
  byId('trust-rollouts').hidden = rollouts.length === 0;
  const listRollouts = byId('trust-rollout-list');
  listRollouts.replaceChildren();
  for (const rollout of rollouts) {
    const card = put(listRollouts, 'article', '', 'details trust-workflow');
    put(card, 'h3', rollout.workflowId + (rollout.emergency ? ' · Emergency rotation · ' : ' · ') + label(rollout.status));
    if (rollout.requireConsumerOutcomes) put(card, 'p', 'Signed application outcomes required for consumer use', 'meta');
    if (rollout.requireLatestTransition) put(card, 'p', 'Approved latest cryptographic selections required', 'meta');
    if (rollout.blockedReason) put(card, 'p', rollout.blockedReason, 'meta');
    for (const consumer of rollout.consumerReadiness ?? []) paintConsumer(card, consumer);
    const waves = put(card, 'ol', '');
    for (const wave of rollout.waves) {
      const row = put(waves, 'li', wave.target + ' · ' + label(wave.status));
      if (rollout.requireLatestTransition && wave.status === 'verified' && rollout.status !== 'complete') {
        const approval = rollout.transitionApprovals?.[wave.target];
        put(row, 'p', approval ? 'Transition approval enrolled' : 'Transition approval required', 'meta');
        if (role === 'approver') {
          const form = put(row, 'form', '', 'trust-form');
          const file = field(form, 'Signed transition approval for ' + wave.target, 'file');
          file.accept = 'application/json,.json';
          trustAction(form, 'Enroll transition approval', async credential => {
            if (file.files[0].size > 512 * 1024) throw new Error('The signed approval file is too large.');
            return request('/' + rollout.id + '/transition-approval', credential,
              { target: wave.target, approval: JSON.parse(await file.files[0].text()) }, '/trust-rollouts');
          });
        }
      }
      const controls = waveCaControls(wave);
      if (!controls?.length) continue;
      const details = put(row, 'details', '', 'trust-draft');
      put(details, 'summary', 'HTTPS CA controls · ' + controls.length);
      const workflow = targets.find(target => target.target === wave.target)?.workflows.find(item => item.id === rollout.workflowId);
      const paths = new Map((workflow?.paths ?? []).map(path => [path.id, path.from.name + ' → ' + path.to.name]));
      for (const control of controls) {
        const item = put(details, 'section', '', 'trust-path');
        put(item, 'strong', (paths.get(control.path) ?? control.path) + ' · ' + (control.observer ?? 'Default observer'),
          'trust-fingerprint');
        put(item, 'p', 'Endpoint SHA-256 · ' + control.endpointSha256, 'meta trust-fingerprint');
        put(item, 'p', 'Served leaf SHA-256 · ' + control.leafSha256, 'meta trust-fingerprint');
      }
    }
    if (rollout.recoveries?.length) {
      const past = put(card, 'details', '', 'trust-draft');
      put(past, 'summary', 'Recovery history');
      const history = put(past, 'ul', '');
      for (const wave of rollout.recoveries) put(history, 'li', wave.target + ' · ' + label(wave.status) +
        ' · ' + utcTime(wave.recoveredAt));
    }
    const next = rollout.waves.find(wave => wave.status !== 'verified');
    if (rollout.emergency) paintEmergencyReview(card, rollout);
    paintWaveAuthorizations(card, rollout, next);
    if (role === 'operator' && next && rollout.status === 'approved') {
      trustAction(put(card, 'form', '', 'trust-form'), 'Promote ' + next.target,
        credential => request('/' + next.id + '/promote', credential, {}));
    }
    if (role === 'operator' && rollout.queuedWithdrawal) {
      trustAction(put(card, 'form', '', 'trust-form'), 'Withdraw queued wave',
        credential => request('/' + rollout.id + '/withdraw-wave', credential, rollout.queuedWithdrawal, '/trust-rollouts'));
    }
    if (role === 'operator' && next && ['rolled-back', 'expired'].includes(next.status)) {
      const replacement = put(card, 'form', '', 'trust-form');
      const release = field(replacement, 'Replacement approved release ID', 'text');
      release.pattern = '[a-f0-9]{32}';
      trustAction(replacement, 'Replace recovered wave', credential => request('/' + rollout.id + '/replace-wave', credential,
        { previous: next.id, replacement: release.value }, '/trust-rollouts'));
    }
    if (role === 'operator' && rollout.status === 'verified') {
      trustAction(put(card, 'form', '', 'trust-form'), 'Complete rollout', credential =>
        request('/' + rollout.id + '/complete', credential, {}, '/trust-rollouts'));
    }
    const route = '/' + rollout.id + '/export';
    const reviewOutput = put(card, 'div', '');
    let reviewedEvidence;
    trustAction(put(card, 'form', '', 'trust-form'), 'Review signed rollout evidence', async credential => {
      const { evidence, review, consumerTiming } = await request(route + '?format=review', credential, undefined, '/trust-rollouts');
      if (credential !== token || view !== 'trust-health') return;
      paintRolloutEvidence(reviewOutput, review, targets, consumerTiming);
      reviewedEvidence = evidence;
    }, false);
    const exportForm = put(card, 'form', '');
    trustAction(exportForm, 'Download rollout evidence', async credential => {
      const evidence = reviewedEvidence ?? await request(route, credential, undefined, '/trust-rollouts');
      if (credential === token && view === 'trust-health') downloadTrustRecord(rollout.workflowId + '-rollout', evidence);
    }, false);
  }
}

function focusWorkflow(key) {
  const article = [...document.querySelectorAll('.trust-workflow')].find(item => item.dataset.workflow === key);
  if (!article) return;
  const heading = article.querySelector('h3');
  heading.tabIndex = -1;
  heading.focus({ preventScroll: true });
  article.scrollIntoView({ block: 'start' });
  byId('workflow-choice').value = '';
}
byId('workflow-choice').addEventListener('change', event => focusWorkflow(event.target.value));

async function refreshTrustHealth({ workflowKey, target } = {}) {
  const version = ++trustGeneration;
  const notice = byId('trust-health-notice');
  const refresh = byId('refresh-trust-health');
  notice.textContent = 'Loading workflow and rollout evidence…';
  refresh.disabled = true;
  try {
    const [{ targets }, { rollouts }, available] = await Promise.all([
      request('', token, undefined, workflowRoute), request('', token, undefined, '/trust-rollouts'),
      role === 'operator' ? request('') : { releases: [] },
    ]);
    if (version !== trustGeneration) return;
    paintTrustHealth(targets, rollouts, available.releases);
    notice.textContent = '';
    if (workflowKey) focusWorkflow(workflowKey);
    if (target) {
      const section = [...byId('trust-health-targets').children].find(item => item.dataset.target === target);
      if (section) {
        const heading = section.querySelector('h2');
        heading.tabIndex = -1;
        heading.focus();
        section.scrollIntoView({ block: 'start' });
      }
    }
    return true;
  } catch (error) {
    if (version === trustGeneration) notice.textContent = error.message;
  } finally {
    if (version === trustGeneration) refresh.disabled = false;
  }
}

byId('refresh-trust-health').addEventListener('click', () => void refreshTrustHealth());
