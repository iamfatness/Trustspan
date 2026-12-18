// Public replay of the Trustspan operator console.
//
// The page runs the unmodified console (console/app.js and its modules). This module loads first
// and replaces window.fetch for /api/v1/* only. Responses come from recording.json, captured from
// the real coordinator in fixtures/enterprise-operator-demo.mjs by record.mjs in this directory.
// Nothing here is invented: an API call that was not recorded returns an error the console shows.
const base = '/demo/console/';
const storageKey = 'trustspan-console-replay';
const operator = 'replay-operator';
const realFetch = window.fetch.bind(window);
const recording = realFetch(base + 'recording.json').then(response => {
  if (!response.ok) throw new Error('The replay recording could not be loaded.');
  return response.json();
});

// Coordinator time was measured on loopback. Add a modeled network round trip and transfer time so
// the console's own loading states appear as they would against a remote coordinator.
const roundTripMs = 120;
const bytesPerMs = 500;
const latency = (exchange, bytes) => Math.min(3000, Math.max(150,
  exchange.durationMs + roundTripMs + bytes / bytesPerMs + Math.random() * 80));

function readState() {
  try {
    const saved = JSON.parse(sessionStorage.getItem(storageKey));
    if (Number.isInteger(saved?.step)) return { step: saved.step, note: typeof saved.note === 'string' ? saved.note : null };
  } catch {
    // Storage can be unavailable. The replay still works for this page view.
  }
  return { step: 0, note: null };
}
const state = readState();
function saveState() {
  try {
    sessionStorage.setItem(storageKey, JSON.stringify(state));
  } catch {
    // Progress is kept for this page view only.
  }
}

function wait(ms, signal) {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) return reject(signal.reason);
    const timer = setTimeout(resolve, ms);
    signal?.addEventListener('abort', () => {
      clearTimeout(timer);
      reject(signal.reason);
    }, { once: true });
  });
}

function json(status, value) {
  return new Response(JSON.stringify(value), { status, headers: { 'content-type': 'application/json' } });
}

const unavailable = 'This request is not available in the replay. The recording follows the Customer checkout incident through recovery.';

function recordedGet(exchanges, path) {
  const matches = exchanges.filter(item => item.method === 'GET' && item.path === path);
  return matches.filter(item => item.step <= state.step).at(-1) ?? matches.find(item => item.step > state.step);
}

// Incident filters the operator types are applied to the recorded unfiltered list for that state.
function filteredIncidents(exchanges, url) {
  if (url.pathname !== '/api/v1/trust-incidents') return null;
  const wanted = url.searchParams;
  const unfiltered = recordedGet(exchanges, '/trust-incidents?' + new URLSearchParams({
    search: '', target: '', owner: '', state: wanted.get('state') ?? 'open', offset: '0' }));
  if (!unfiltered || (wanted.get('offset') ?? '0') !== '0') return null;
  const search = (wanted.get('search') ?? '').trim().toLowerCase();
  const owner = (wanted.get('owner') ?? '').trim().toLowerCase();
  const target = wanted.get('target') ?? '';
  const incidents = unfiltered.response.incidents.filter(incident =>
    (!search || (incident.name + ' ' + incident.workflow).toLowerCase().includes(search)) &&
    (!target || incident.target === target) &&
    (!owner || JSON.stringify([incident.assignee, incident.recipients, incident.findings?.map(item => item.supportGroup)])
      .toLowerCase().includes(owner)));
  return { ...unfiltered, response: { ...unfiltered.response, incidents } };
}

// The operator's own mitigation note is shown in the incident timeline. Signed exports keep the
// recorded note, because changing them would break their signatures.
function withOperatorNote(exchanges, exchange) {
  if (!state.note || exchange.path.includes('-export') || !Array.isArray(exchange.response?.actions)) return exchange.response;
  const recorded = exchanges.find(item => item.method === 'POST' && item.request?.type === 'mitigation')?.request.note;
  return { ...exchange.response, actions: exchange.response.actions.map(action =>
    action.type === 'mitigation' && action.note === recorded ? { ...action, note: state.note } : action) };
}

async function replay(url, options) {
  const { exchanges } = await recording;
  const method = (options.method ?? 'GET').toUpperCase();
  const path = url.pathname.slice('/api/v1'.length) + url.search;
  if (method === 'POST') {
    const body = JSON.parse(options.body ?? '{}');
    const matches = exchanges.filter(item => item.method === 'POST' && item.path === path &&
      (item.request?.type === body.type) && (item.request?.incident === body.incident));
    const exchange = matches.find(item => item.step >= state.step) ?? matches.at(-1);
    if (!exchange) {
      await wait(latency({ durationMs: 0 }, 0), options.signal);
      return json(404, { error: unavailable });
    }
    await wait(latency(exchange, JSON.stringify(exchange.response).length), options.signal);
    state.step = Math.max(state.step, exchange.advancesTo ?? state.step);
    if (body.type === 'mitigation' && typeof body.note === 'string') state.note = body.note.slice(0, 1600);
    saveState();
    updateBanner();
    return json(exchange.status, exchange.response);
  }
  const exchange = recordedGet(exchanges, path) ?? filteredIncidents(exchanges, url);
  if (!exchange) {
    await wait(latency({ durationMs: 0 }, 0), options.signal);
    return json(404, { error: unavailable });
  }
  const response = withOperatorNote(exchanges, exchange);
  await wait(latency(exchange, JSON.stringify(response).length), options.signal);
  return json(exchange.status, response);
}

window.fetch = function replayFetch(input, options = {}) {
  const url = new URL(input instanceof Request ? input.url : input, location.href);
  if (url.origin !== location.origin || !url.pathname.startsWith('/api/v1/')) return realFetch(input, options);
  return replay(url, options);
};

// Incident links in the product point to /incidents. In the replay they open this page.
const replayLink = href => {
  const url = new URL(href, location.origin);
  return url.origin === location.origin && url.pathname === '/incidents' ? new URL(base + url.search, location.origin).href : href;
};
if (navigator.clipboard?.writeText) {
  const writeText = navigator.clipboard.writeText.bind(navigator.clipboard);
  navigator.clipboard.writeText = text => writeText(replayLink(text));
}
new MutationObserver(records => {
  for (const record of records) for (const node of record.addedNodes) {
    if (node.nodeType !== 1) continue;
    for (const link of node.matches('a[href^="/incidents"]') ? [node] : node.querySelectorAll('a[href^="/incidents"]')) {
      link.href = replayLink(link.getAttribute('href'));
    }
    for (const input of node.querySelectorAll?.('input[readonly]') ?? []) {
      if (input.value.includes('/incidents?')) input.value = replayLink(input.value);
    }
  }
}).observe(document.body, { childList: true, subtree: true });

const restoreButton = document.getElementById('replay-restore');
const status = document.getElementById('replay-status');
async function updateBanner(message) {
  const { steps } = await recording;
  const last = steps.at(-1).id;
  restoreButton.hidden = state.step >= last;
  status.textContent = message ?? (state.step >= last ? 'Authorization restored.' : '');
}

restoreButton.addEventListener('click', async () => {
  const { restore } = await recording;
  restoreButton.disabled = true;
  status.textContent = 'Restoring the shared authorization and rerunning signed checks…';
  await wait(Math.min(3000, Math.max(150, restore.durationMs)));
  state.step = Math.max(state.step, restore.toStep);
  saveState();
  restoreButton.disabled = false;
  await updateBanner('Authorization restored. The inbox reports updates on its next check.');
});
document.getElementById('replay-reset').addEventListener('click', () => {
  try {
    sessionStorage.removeItem(storageKey);
  } catch {
    // Nothing was saved.
  }
  location.assign(base);
});

// The console opens its incident inbox when served at /incidents. Present that path while the
// console module starts, then restore this page's address so reloads stay on the replay.
const address = location.pathname + location.search;
history.replaceState(history.state, '', '/incidents' + location.search);
try {
  await import('/demo/console/console.js');
} finally {
  history.replaceState(history.state, '', address);
}
void updateBanner();
recording.catch(error => {
  document.getElementById('notice').textContent = error.message;
});

// Connect with the replay credential so the visitor starts where an operator would.
const field = document.getElementById('token');
field.value = operator;
document.getElementById('connect').click();
