const byId = id => document.getElementById(id);
let token = '';
let selected = '';
let generation = 0;
let releases = [];

async function request(path, credential = token) {
  const response = await fetch('/api/v1/releases' + path, { headers: { authorization: 'Bearer ' + credential } });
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

async function show(id) {
  const version = ++generation;
  const review = await request('/' + id);
  if (version !== generation) return;
  selected = id;
  paintList();
  byId('details').hidden = false;
  byId('environment').textContent = review.environment + ' / ' + label(review.profile);
  byId('release-title').textContent = review.target;
  const summary = byId('summary');
  summary.replaceChildren();
  for (const [name, value] of [['Status', label(review.status)], ['Decision', label(review.verdict)],
    ['Blocking check', label(review.finding)], ['Candidate revision', review.proposal.candidateGit],
    ['Approved baseline', review.proposal.baselineGit], ['Proposal digest', review.proposalSha256]]) {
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
    byId('details').hidden = true;
    byId('workspace').hidden = true;
    byId('refresh').disabled = true;
    selected = '';
    token = '';
  }
  const data = await request('', credential);
  if (version !== generation) return;
  token = credential;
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
  field.value = '';
  refresh(credential).catch(displayError);
});
byId('token').addEventListener('keydown', event => {
  if (event.key === 'Enter') byId('connect').click();
});
byId('refresh').addEventListener('click', () => refresh(token).catch(displayError));
byId('export').addEventListener('click', async () => {
  try {
    const id = selected;
    const data = await request('/' + id + '/export');
    const href = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2) + '\n'], { type: 'application/json' }));
    const link = document.createElement('a');
    link.href = href;
    link.download = 'trustspan-' + id + '.json';
    link.click();
    setTimeout(() => URL.revokeObjectURL(href), 1000);
  } catch (error) {
    displayError(error);
  }
});
