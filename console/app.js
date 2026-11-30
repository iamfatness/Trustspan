const byId = id => document.getElementById(id);
let token = '';
let selected = '';
let generation = 0;
let releases = [];
let role = '';
let approval = null;
let view = 'releases';
let retirementGeneration = 0;
let retirementAnchor = null;

async function request(path, credential = token, body, route = '/releases') {
  const headers = { authorization: 'Bearer ' + credential };
  const options = { headers };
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

function label(value) {
  return value ? value.replaceAll('-', ' ') : '—';
}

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
    button.addEventListener('click', () => show(record.releaseId).catch(displayError));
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
    (value.expiresAt ? ' · expires ' + new Date(value.expiresAt).toLocaleDateString() : '') +
    ' · ' + value.sha256;
}

function paintInventory(targets) {
  const list = byId('inventory-targets');
  list.replaceChildren();
  for (const row of targets) {
    const card = put(list, 'article', '', 'details');
    put(card, 'h3', row.target);
    const info = [['Environment', row.environment], ['Coverage', label(row.coverage)],
      ['Observed', row.observedAt ? new Date(row.observedAt).toLocaleString() : '—']];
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

function showView(next) {
  if (next !== 'retirement') retirementGeneration++;
  view = next;
  byId('release-view').hidden = next !== 'releases';
  byId('inventory').hidden = next !== 'inventory';
  byId('retirement').hidden = next !== 'retirement';
  byId('show-releases').setAttribute('aria-pressed', String(next === 'releases'));
  byId('show-inventory').setAttribute('aria-pressed', String(next === 'inventory'));
  byId('show-retirement').setAttribute('aria-pressed', String(next === 'retirement'));
  byId('notice').hidden = next === 'retirement';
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
      if (row.observedAt) put(identity, 'p', 'Observed ' + new Date(row.observedAt).toLocaleString());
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

async function show(id) {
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
  const summary = byId('summary');
  summary.replaceChildren();
  for (const [name, value] of [['Status', label(review.status)], ['Decision', label(review.verdict)],
    ['Blocking check', label(review.finding)], ['Candidate revision', review.proposal.candidateGit],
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
    put(row, 'span', event.actor + ' · ' + new Date(event.at).toLocaleString(), 'meta');
    if (event.finding) put(row, 'span', label(event.finding));
    timeline.append(row);
  }
}

function displayError(error) {
  byId('notice').textContent = error.message;
}

async function refresh(credential) {
  const version = ++generation;
  if (credential !== token) {
    retirementGeneration++;
    retirementAnchor = null;
    byId('details').hidden = true;
    byId('workspace').hidden = true;
    byId('inventory').hidden = true;
    byId('retirement').hidden = true;
    byId('retirement-results').hidden = true;
    byId('retirement-fingerprint-details').hidden = true;
    byId('retirement-custom').hidden = true;
    byId('retirement-anchor').replaceChildren();
    byId('retirement-anchor').disabled = true;
    byId('console-views').hidden = true;
    byId('refresh').disabled = true;
    selected = '';
    token = '';
  }
  const [data, session, inventory] = await Promise.all([
    request('', credential), request('', credential, undefined, '/session'), request('', credential, undefined, '/inventory'),
  ]);
  if (version !== generation) return;
  token = credential;
  role = session.role;
  releases = data.releases;
  byId('refresh').disabled = false;
  byId('workspace').hidden = !releases.length;
  byId('notice').textContent = releases.length ? '' : 'No releases are available for this role.';
  paintList();
  paintInventory(inventory.targets);
  byId('console-views').hidden = false;
  showView(view);
  if (view === 'retirement') await refreshRetirement();
  if (releases.length) await show(releases.find(record => record.releaseId === selected)?.releaseId ?? releases[0].releaseId);
}

byId('connect').addEventListener('click', () => {
  const field = byId('token');
  const credential = field.value.trim();
  field.value = '';
  refresh(credential).catch(displayError);
});
byId('token').addEventListener('keydown', event => {
  if (event.key === 'Enter') byId('connect').click();
});
byId('refresh').addEventListener('click', () => refresh(token).catch(displayError));
byId('show-releases').addEventListener('click', () => showView('releases'));
byId('show-inventory').addEventListener('click', () => showView('inventory'));
byId('refresh-inventory').addEventListener('click', () => refresh(token).catch(displayError));
byId('show-retirement').addEventListener('click', () => {
  showView('retirement');
  void refreshRetirement();
});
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
