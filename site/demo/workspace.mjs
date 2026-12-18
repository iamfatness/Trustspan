import { assets, scenarios, demoState, resetWorkspace, scenarioStatus, setProgress } from './workspace-data.mjs?v=emergency-dispatch';

import { demoConnectors, integrationRecords, integrationFields } from './integration-data.mjs?v=cloudflare-custom-edge';
import { verifyPartnerFixture } from './partner-review.mjs';
import { dynatraceQueries, dynatraceTraces, renderDynatraceSafeguards, renderDynatraceSignals, renderScopes, renderTrace, traceLabel,
  runDiscoveryReplay } from './dynatrace-connector.mjs?v=critique';
import { offerRetry, showCoverageWalkthroughs, showImpactLookup, stopImpactLookup } from './rotation-walkthroughs.mjs?v=polish';

const byId = id => document.getElementById(id);
const views = ['dashboard', 'incidents', 'inventory', 'impact-lookup', 'coverage', 'transition', 'integrations', 'scenario'];
const titles = { dashboard: 'Trust dashboard', incidents: 'Work queue', inventory: 'Estate inventory',
  'impact-lookup': 'What breaks if I rotate this?', coverage: 'Trust coverage', transition: 'TLS transition', integrations: 'Integrations' };
const kinds = [...new Set(assets.map(row => row.kind))].sort();
const [search, kind, environment] = ['asset-search', 'asset-kind', 'asset-environment'].map(byId);
let filter = 'all';
let selectedAsset;
let currentCase;
let firstView = true;
let activeView;
const integrationWorkflow = byId('integration-workflow');
const integrationWorkflows = new Map(scenarios.map(item => [item.id, { name: item.workflow, title: item.title, href: item.href }]));
integrationWorkflows.set('directory', { name: 'Directory access', title: 'Directory certificate inventory', href: '#inventory?asset=Directory+gateway+TLS' });
let selectedConnector;
let selectedIntegration;
const transitionObserver = byId('transition-observer');
let transitionRequest;
let readinessRequest;
let manualReloadRequest;
let vaultRenewalRequest;
let plannedRolloutRequest;
const coverageRequests = new Map();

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
    add(container, 'dd', value);
  }
}

const toneRank = { blocked: 0, pending: 1, verified: 2 };
const typeRank = { Incident: 0, Change: 1, Advisory: 2 };
// One status vocabulary for pills, filters and metrics.
const toneLabel = { blocked: 'Blocked', pending: 'Action needed', verified: 'Verified' };
const generic = new Set(['Open incident', 'Response in progress']);
const workflowSources = new Map();
for (const record of integrationRecords) {
  const sources = workflowSources.get(record.workflow) ?? [];
  if (!sources.includes(record.source)) sources.push(record.source);
  workflowSources.set(record.workflow, sources);
}
const latestEvidence = integrationRecords.map(record => record.observedAt).sort().at(-1);

function prioritized(items, state) {
  return items.map(item => ({ item, ...scenarioStatus(item, state) }))
    .sort((a, b) => (toneRank[a.tone] ?? 1) - (toneRank[b.tone] ?? 1) || (typeRank[a.item.type] ?? 1) - (typeRank[b.item.type] ?? 1));
}

function queue(container, items, state, limit = Infinity) {
  container.replaceChildren();
  if (!items.length) add(add(container, 'tr'), 'td', 'No work matches these filters. Clear the search or choose All.', 'notice').colSpan = 4;
  for (const { item, status, tone } of prioritized(items, state).slice(0, limit)) {
    const row = add(container, 'tr');
    const statusCell = add(row, 'td', undefined, 'work-status');
    add(statusCell, 'span', toneLabel[tone] ?? 'Action needed', 'status-pill').dataset.tone = tone;
    add(statusCell, 'span', item.type ?? 'Change', 'work-type');
    const cell = add(row, 'td', undefined, 'work-case');
    const link = add(cell, 'a', item.title);
    link.href = item.href;
    if (!generic.has(status)) add(cell, 'span', status, 'work-state').dataset.tone = tone;
    add(cell, 'span', item.impact, 'work-impact');
    const owner = add(row, 'td', undefined, 'work-owner');
    add(owner, 'strong', item.owner);
    add(owner, 'span', item.workflow);
    const sources = workflowSources.get(item.id) ?? [];
    const evidence = add(row, 'td', undefined, 'work-sources');
    evidence.textContent = sources.length ? sources.join(', ') : 'Signed client checks';
  }
}

function dashboard() {
  const state = demoState();
  const checkoutRecovered = state.checkout === 5;
  const checkoutFeature = byId('checkout-feature');
  const checkoutSummary = byId('checkout-feature-summary');
  checkoutFeature.textContent = checkoutRecovered ? 'Shoppers can pay again in both regions.' : 'A shopper can’t pay. Find out why.';
  checkoutSummary.textContent = checkoutRecovered ?
    'Review how Harbor & Pine’s Payments support team verified recovery after a revoked credential and a regional DNS mismatch.' :
    'At fictional retailer Harbor & Pine, checkout is blocked. Follow Dynatrace and ServiceNow records to the workflow owner, then verify payment with signed client checks.';
  byId('checkout-feature-action').textContent = checkoutRecovered ? 'Review checkout recovery' :
    state.checkout > 0 ? 'Continue the checkout incident' : 'Work the checkout incident';
  const verified = scenarios.filter(item => scenarioStatus(item, state).tone === 'verified');
  const open = scenarios.filter(item => item.type !== 'Advisory' && !verified.includes(item));
  const metrics = byId('metrics');
  metrics.replaceChildren();
  const incidentsOpen = open.filter(item => item.type === 'Incident').length;
  const changesOpen = open.length - incidentsOpen;
  const held = open.filter(item => scenarioStatus(item, state).tone === 'blocked' && item.type !== 'Incident').length;
  // Color follows meaning: zero verified outcomes is not a success state.
  for (const [label, count, detail, href, tone] of [
    ['Open incidents', incidentsOpen, incidentsOpen ? 'Customer workflows impaired' : 'No customer workflow impaired',
      '#incidents?view=open&type=Incident', incidentsOpen ? 'blocked' : 'verified'],
    ['Changes in flight', changesOpen, held + ' held for review', '#incidents?view=open&type=Change', changesOpen ? 'pending' : undefined],
    ['Verified outcomes', verified.length, 'Proven by signed client checks', '#incidents?view=verified', verified.length ? 'verified' : undefined],
    ['Monitored assets', assets.length, 'Production and staging', '#inventory'],
  ]) {
    const card = add(metrics, 'a', undefined, 'workspace-metric');
    card.href = href;
    add(card, 'span', label, 'metric-label');
    const value = add(card, 'strong', String(count));
    if (tone) value.dataset.tone = tone;
    add(card, 'span', detail, 'notice');
  }
  const priority = [...open, scenarios.find(item => item.id === 'cirg')];
  const shown = Math.min(8, priority.length);
  byId('queue-count').textContent = shown + ' of ' + priority.length;
  queue(byId('dashboard-queue'), priority, state, 8);
  const sourceList = byId('signal-sources');
  sourceList.replaceChildren();
  const rank = source => ['Dynatrace', 'ServiceNow CMDB'].includes(source) ? ['Dynatrace', 'ServiceNow CMDB'].indexOf(source) : 2;
  for (const source of Object.keys(demoConnectors).sort((a, b) => rank(a) - rank(b))) {
    const records = integrationRecords.filter(record => record.source === source);
    const latest = records.map(record => record.observedAt).sort().at(-1);
    const row = add(sourceList, 'li');
    const link = add(row, 'a', source);
    link.href = '#integrations?source=' + encodeURIComponent(source);
    add(row, 'span', records.length + (records.length === 1 ? ' record' : ' records') + ' · ' + latest.slice(11, 16) + ' UTC', 'notice source-meta');
  }
  // Counts, not coverage: plain proportional bars labelled with the number.
  const breakdown = byId('estate-breakdown');
  breakdown.replaceChildren();
  const counts = kinds.map(type => [type, assets.filter(asset => asset.kind === type).length]);
  const max = Math.max(...counts.map(([, count]) => count));
  for (const [type, count] of counts) {
    const row = add(breakdown, 'li');
    const link = add(row, 'a', type);
    link.href = '#inventory?type=' + encodeURIComponent(type);
    add(row, 'strong', String(count));
    const bar = add(row, 'span', undefined, 'count-bar');
    bar.setAttribute('aria-hidden', 'true');
    add(bar, 'span').style.setProperty('--share', String(count / max));
  }
}

let queueType = '';
let focusSearchAfterRoute = false;
function incidents() {
  const state = demoState();
  const search = byId('queue-search').value.trim().toLowerCase();
  const owner = byId('queue-owner').value;
  byId('queue-type').value = queueType;
  const rows = scenarios.filter(item => {
    const verified = scenarioStatus(item, state).tone === 'verified';
    if (!(filter === 'all' || (filter === 'verified' ? verified : !verified && item.type !== 'Advisory'))) return false;
    if (queueType && item.type !== queueType) return false;
    if (owner && item.owner !== owner) return false;
    return !search || [item.title, item.workflow, item.owner, item.impact].some(text => text?.toLowerCase().includes(search));
  });
  queue(byId('full-queue'), rows, state);
  byId('queue-summary').textContent = rows.length + ' of ' + scenarios.length + ' cases';
  for (const button of byId('case-filters').querySelectorAll('button')) {
    button.setAttribute('aria-pressed', String(button.dataset.filter === filter));
  }
}

function queueHash() {
  const params = new URLSearchParams();
  if (filter !== 'all') params.set('view', filter);
  if (queueType) params.set('type', queueType);
  return '#incidents' + (params.size ? '?' + params : '');
}

const assetFinding = (row, state) => {
  const scenario = scenarios.find(item => item.id === row.scenario);
  return scenario && scenarioStatus(scenario, state).tone === 'verified' ? 'Verified after response' : row.finding;
};

const filteredAssets = () => {
  const query = search.value.trim().toLowerCase();
  const state = demoState();
  return assets.map(row => ({ ...row, finding: assetFinding(row, state) })).filter(row =>
    (!kind.value || kind.value === row.kind) && (!environment.value || environment.value === row.environment) &&
    [row.name, row.owner, row.finding].some(value => value.toLowerCase().includes(query)));
};

function showAsset(row, button) {
  selectedAsset = row.name;
  for (const item of byId('asset-list').querySelectorAll('button')) item.setAttribute('aria-pressed', String(item === button));
  byId('asset-title').textContent = row.name;
  factList(byId('asset-facts'), [['Asset type', row.kind], ['Environment', row.environment], ['Responsible team', row.owner], ['Finding', row.finding]]);
  const link = byId('asset-case');
  const scenario = scenarios.find(item => item.id === row.scenario);
  link.hidden = !scenario;
  if (scenario) link.href = scenario.href;
  byId('asset-details').hidden = false;
}

function inventory() {
  const rows = filteredAssets();
  const list = byId('asset-list');
  list.replaceChildren();
  byId('asset-count').textContent = rows.length + (rows.length === 1 ? ' asset found' : ' assets found');
  byId('asset-export').disabled = !rows.length;
  byId('asset-details').hidden = true;
  const buttons = rows.map(row => {
    const button = add(add(list, 'li'), 'button', undefined, 'incident-choice');
    button.type = 'button';
    add(button, 'strong', row.name);
    add(button, 'span', row.kind + ' / ' + row.environment);
    button.setAttribute('aria-pressed', 'false');
    button.addEventListener('click', () => showAsset(row, button));
    return button;
  });
  if (rows.length) {
    const index = Math.max(0, rows.findIndex(row => row.name === selectedAsset));
    showAsset(rows[index], buttons[index]);
  }
}

function signedPayload(envelope) {
  const bytes = Uint8Array.from(atob(envelope.payload.replace(/-/g, '+').replace(/_/g, '/')), character => character.charCodeAt(0));
  return JSON.parse(new TextDecoder().decode(bytes));
}

async function fetchEvidence(path) {
  const response = await fetch(path);
  if (!response.ok) throw new Error('Unable to load signed fixture');
  return response.json();
}

function renderGraphCheckpoint(fixture, checkpoint) {
  const record = signedPayload(fixture[checkpoint]);
  const { graph, input, result } = record;
  const match = result.matches.find(item => input.direction === 'dependencies'
    ? item.node.kind === 'credential' : item.node.ref === 'entry:checkout');
  const partner = result.matches.find(item => item.node.ref === 'partner-settlement');
  const names = new Map(graph.nodes.map(node => [node.id, node.name]));
  const edges = new Map(graph.edges.map(edge => [edge.id, edge]));
  let next = result.subject.id;
  const path = [names.get(next)];
  for (const edgeId of match.route) {
    const edge = edges.get(edgeId);
    next = edge.from === next ? edge.to : edge.from;
    path.push(names.get(next));
  }
  const confidence = { confirmed: 'Confirmed', potential: 'Potential', unknown: 'Unknown' };
  const source = graph.evidenceSources.find(item => item.id === 'mesh-east');
  const coverage = { current: 'Current', partial: 'Partial', stale: 'Expired' };
  factList(byId('graph-fixture-facts'), [
    ['Dependency path', path.join(' → ')], ['Path confidence', confidence[match.confidence]],
    ['Mesh source coverage', coverage[source.status]], ['Freshness window', source.maxAgeSeconds + ' seconds'],
    [partner.node.name, confidence[partner.confidence]], ['Workflow owner', graph.owner.name],
  ]);
}

function renderReloadCheckpoint(fixture, checkpoint) {
  const report = signedPayload(fixture.states[checkpoint]);
  const consumer = report.consumers.find(item => item.rule.id === fixture.consumer);
  const partner = report.consumers.find(item => item.rule.id === fixture.partner);
  const remainingImpact = signedPayload(fixture.impact.after).workflows.flatMap(item => item.matches);
  const partnerOwner = remainingImpact.find(item => item.path.id === partner.rule.path)?.owner?.name;
  const readiness = { 'loaded-different-digest': 'Predecessor still loaded', 'exercised-different-digest': 'Replacement use pending',
    ready: 'Ready', 'loaded-unknown': 'Unknown' };
  const stage = name => {
    const digest = consumer.stages[name].event?.digest;
    return digest === fixture.newDigest ? 'Replacement' : digest === fixture.oldDigest ? 'Predecessor' : 'Unknown';
  };
  factList(byId('reload-fixture-facts'), [
    ['Verifier readiness', readiness[consumer.status]], ['Issued', stage('issued')], ['Distributed', stage('distributed')],
    ['Loaded', stage('loaded')], ['Exercised', stage('exercised')], ['Observer', consumer.rule.vantage],
    ['External settlement', partner.stages.exercised.status === 'source-unenrolled' ? 'Unknown' : partner.stages.exercised.status],
    ['External owner', partnerOwner ?? 'Unknown'],
  ]);
}

function renderCbomCheckpoint(report, checkpoint) {
  const [moment, target] = checkpoint.split(':');
  const { bom } = signedPayload(report[moment].find(item => item.target === target).cbom);
  const properties = new Map(bom.services[0].properties.map(item => [item.name, item.value]));
  const byUse = use => bom.components.find(item => item.properties?.some(property =>
    property.name === 'trustspan:use' && property.value === use));
  const leaf = bom.components.find(item => item.cryptoProperties.assetType === 'certificate');
  const publicKey = byUse('server-public-key');
  const keyBits = publicKey.properties.find(item => item.name === 'trustspan:rsa-modulus-bits')?.value;
  factList(byId('cbom-fixture-facts'), [
    ['Certificate fingerprint', leaf.hashes[0].content.slice(0, 12)],
    ['Server public key', publicKey.name.toUpperCase() + (keyBits ? ' · ' + keyBits + ' bits' : '')],
    ['Certificate signature OID', byUse('certificate-signature').name], ['Key establishment', byUse('key-establishment').name],
    ['TLS coverage', properties.get('trustspan:tls-coverage')], ['Export format', bom.bomFormat + ' ' + bom.specVersion],
  ]);
}

function renderCyclonedxCheckpoint(rehearsal, checkpoint) {
  const observation = rehearsal.checkpoints[checkpoint];
  const [certificate, publicKey] = rehearsal.assets;
  const fingerprint = digest => digest.slice(0, 12);
  factList(byId('cyclonedx-fixture-facts'), [
    ['Declared certificate', fingerprint(certificate.digest)],
    ['Declared public key', fingerprint(publicKey.digest)],
    ['Observed certificate', fingerprint(observation.certificateSha256)],
    ['Observed public key', observation.tlsServerKeyCoverage === 'observed' ?
      fingerprint(observation.publicKeySha256) : 'Unknown · probe omitted the key'],
    ['Observer', rehearsal.observer],
    ['Support group', rehearsal.supportGroup],
    ['Evidence cutoff', observation.at],
  ]);
}

function renderCacheCheckpoint(fixture, checkpoint) {
  const report = signedPayload(fixture[checkpoint]);
  const paths = report.paths ?? report.checks.at(-1).paths;
  const affected = paths.find(path => path.path.id === fixture.affected);
  const control = paths.find(path => path.path.id === fixture.control);
  const cache = checkpoint === 'stale' ? fixture.staleCache : fixture.refreshedCache;
  const state = { failed: 'Failed', missing: 'Pending', passed: 'Passed', accepted: 'Accepted', unverified: 'Unverified', rejected: 'Rejected' };
  factList(byId('cache-fixture-facts'), [
    ['Successor key cached', cache.credentials.includes(fixture.successorCredentialSha256) ? 'Yes' : 'No'],
    ['Verifier decision', state[affected.decisions[0].status]], ['Affected checkout', state[affected.outcome.status]],
    ['Control checkout', state[control.outcome.status]], ['Retired key check', state[affected.decisions[1].status]],
    ['Incident', checkpoint === 'recovered' ? 'Recovery verified' : 'Open'],
  ]);
}

const partnerReviewLoad = byId('partner-review-load');
partnerReviewLoad.addEventListener('click', async () => {
  if (partnerReviewLoad.getAttribute('aria-disabled') === 'true') return;
  const status = byId('partner-review-status');
  const facts = byId('partner-review-facts');
  partnerReviewLoad.setAttribute('aria-disabled', 'true');
  status.textContent = 'Checking the fixture review signature and file digests…';
  try {
    const review = await verifyPartnerFixture(await fetchEvidence('/evidence/partner-order-review.json'));
    const { approvedRouting, cbomCoverage, certificateImpact, controlCoverage, coordinatorBuild, dependencyQueries, incidentMetrics,
      internalObserverGap, noticeSequence, orderAcknowledgedAt, pendingOrder, pendingTraceCoverage, recoveryVerifiedAt, routingPreflight } = review;
    const openingGroup = incidentMetrics.openingNoticeOwners[0].group.name;
    const discovery = dependencyQueries.pending.discovery;
    const time = value => value.replace('T', ' ').replace(/Z$/, ' UTC');
    const certificateRoles = { 'tls-server-certificate': 'TLS server certificate', 'trust-anchor': 'TLS trust anchor' };
    const certificateGaps = certificateImpact.tlsCertificateCoverageGaps.map(gap =>
      certificateRoles[gap.certificateRole] + ' coverage Unknown at ' + gap.vantage + ' · ' + gap.owner.name);
    factList(facts, [
      ['Evidence class', 'Fixture · synthetic partner and connector data'],
      ['Coordinator build', coordinatorBuild.version + ' · ' + coordinatorBuild.sourceRevision.slice(0, 7)],
      ['Routing before the failure', 'Primary, backup, and handoff matched · ' + time(routingPreflight.at)],
      ['Opening route', openingGroup + ' · ' + approvedRouting.opening.primary.status],
      ['Accountable team after handoff', approvedRouting.handoff.group.name + ' · accepted the handoff'],
      ['While the order was open', 'HTTPS restored and verifier accepted the credential · order acknowledgment ' + pendingOrder.acknowledgment],
      ['Pending connector discovery', 'Signed refresh verified at ' + time(discovery.snapshotAt)],
      ['Pending trace coverage', pendingTraceCoverage.status === 'unknown' ? 'Unknown · ' + pendingTraceCoverage.reason + ' traces' : pendingTraceCoverage.status],
      ['Business outcome', 'Application acknowledged the same order at ' + time(orderAcknowledgedAt) + ' · recovery verified at ' + time(recoveryVerifiedAt)],
      ['Recovery delivery', approvedRouting.handoff.group.name + ' · ' + approvedRouting.handoffRecovery.status],
      ['Signed notice sequence', 'Opening ' + noticeSequence.opening + ' · handoff through ' + noticeSequence.pendingThrough + ' · recovery ' + noticeSequence.recovery],
      ['Control partner', controlCoverage.applicationOutcomeVerified ? 'Application acknowledgment verified' : 'Unknown'],
      ['Internal path after recovery', 'Unknown observation · ' + internalObserverGap.status + ' · ' + dependencyQueries.recovery.paths.internal.confidence + ' dependency'],
      ['Certificate impact after recovery', certificateGaps.join(', ')],
      ['Workflow CBOM', cbomCoverage.observedPairs + ' observed path/observer pairs · ' + cbomCoverage.unknownPairs +
        ' Unknown · ' + cbomCoverage.unknownTrustAnchorPairs + ' with Unknown trust anchor'],
    ]);
    facts.hidden = false;
    status.textContent = 'Fixture review signature and file digests verified. Use the offline verifier to replay the underlying evidence.';
    partnerReviewLoad.textContent = 'Fixture loaded';
  } catch {
    facts.hidden = true;
    status.textContent = 'Unable to verify the signed fixture in this browser. Retry or download it for offline replay.';
    partnerReviewLoad.removeAttribute('aria-disabled');
  }
});

function showManualReload() {
  if (manualReloadRequest) return;
  const status = byId('manual-reload-status');
  const checkpoint = byId('manual-reload-checkpoint');
  status.textContent = 'Loading the verified staging checkpoints…';
  manualReloadRequest = fetch('/demo/manual-reload.json').then(response => {
    if (!response.ok) throw new Error('Unable to load manual reload evidence');
    return response.json();
  }).then(rehearsal => {
    const durations = ms => ms === null ? 'Unknown' : ms.toLocaleString() + ' ms';
    const render = () => {
      const review = rehearsal.checkpoints[checkpoint.value];
      factList(byId('manual-reload-facts'), [
        ['Evidence class', 'Trustspan-owned staging · synthetic orders'],
        ['Support group', review.supportGroup ?? 'Unknown'],
        ['Consumer state', review.stageStatus === 'ready' ? 'Replacement loaded and exercised' : 'Predecessor still loaded'],
        ['Distribution', durations(review.timing.distributionMs)],
        ['Reload', durations(review.timing.reloadMs)],
        ['First observed use', durations(review.timing.firstUseMs)],
        ['Same-operation outcome', review.outcome === 'passed' ? 'Verified' : 'Unknown'],
        ...(review.reason ? [['What is missing', review.reason]] : []),
        ['Evidence cutoff', review.at],
      ]);
    };
    checkpoint.addEventListener('change', render);
    render();
    byId('manual-reload-results').hidden = false;
    status.textContent = '';
  }).catch(() => {
    manualReloadRequest = undefined;
    offerRetry(status, 'The staging checkpoints could not load.', showManualReload);
  });
}

function renderPortfolioCheckpoint(fixture, checkpoint) {
  const review = fixture.checkpoints[checkpoint];
  const facts = [
    ['Evidence class', 'Fixture · two synthetic checkouts'],
    ['Monitored path and observer pairs', review.coveredPairs + ' of ' + review.requiredPairs],
    ['Incidents already open at start', review.carriedIn],
    ['Incidents open at cutoff', review.unresolved],
    ['Verified recoveries', review.recovered],
    ['Evidence cutoff', review.window.to],
  ];
  for (const workflow of review.workflows) {
    const state = workflow.recovered ? 'Verified recovery' : 'Incident open';
    facts.push([workflow.target, state + (workflow.ownerFallbacks ? ' · workflow fallback owner' : '')]);
  }
  factList(byId('portfolio-fixture-facts'), facts);
}

function showCoverage() {
  showManualReload();
  for (const [id, path, render] of [
    ['graph', '/evidence/graph-source-refresh.json', renderGraphCheckpoint],
    ['reload', '/evidence/process-reload-drill.json', renderReloadCheckpoint],
    ['cyclonedx', '/demo/cyclonedx-import.json', renderCyclonedxCheckpoint],
    ['cbom', '/evidence/emergency-rotation.json', renderCbomCheckpoint],
    ['cache', '/evidence/federated-verifier-refresh.json', renderCacheCheckpoint],
    ['portfolio', '/demo/workflow-portfolio.json', renderPortfolioCheckpoint],
  ]) {
    if (coverageRequests.has(id)) continue;
    const prefix = id + '-fixture-';
    const status = byId(prefix + 'status');
    const checkpoint = byId(prefix + 'checkpoint');
    const retry = byId(prefix + 'retry');
    retry?.setAttribute('aria-disabled', 'true');
    status.textContent = 'Loading the recorded checkpoints…';
    coverageRequests.set(id, fetchEvidence(path).then(evidence => {
      const fixture = evidence.evidence ? signedPayload(evidence.evidence) : evidence;
      const renderSelected = () => render(fixture, checkpoint.value);
      renderSelected();
      checkpoint.addEventListener('change', renderSelected);
      byId(prefix + 'results').hidden = false;
      status.textContent = '';
      if (retry) {
        if (document.activeElement === retry) checkpoint.focus();
        retry.hidden = true;
      }
    }).catch(() => {
      coverageRequests.delete(id);
      if (retry) {
        retry.removeAttribute('aria-disabled');
        retry.hidden = false;
        status.textContent = 'The recorded checkpoints could not load.';
      } else {
        offerRetry(status, 'The fixture could not load.', showCoverage);
      }
    }));
  }
}

byId('cyclonedx-fixture-retry').addEventListener('click', showCoverage);

function renderTransition(report) {
  const cohort = report.cohorts.find(item => item.vantage === transitionObserver.value);
  const counts = cohort?.counts ?? report.totals;
  factList(byId('transition-groups'), [
    ['Classical · X25519', counts.legacy], ['Post-quantum · ML-KEM-768', counts.successor],
    ['Hybrid · X25519 + ML-KEM-768', counts.hybrid], ['Unknown', counts.unknown],
  ]);
  factList(byId('transition-results-counts'), [
    ['Total attempts', counts.attempts], ['Checkout succeeded', counts.succeeded],
    ['Trust check rejected', counts.failed], ['Inconclusive', counts.inconclusive],
  ]);
}

function showTransitionReadiness() {
  if (readinessRequest) return;
  const status = byId('transition-readiness-status');
  const checkpoint = byId('transition-readiness-checkpoint');
  status.textContent = 'Loading the replayed fixture…';
  readinessRequest = fetch('/demo/transition-readiness.json').then(response => {
    if (!response.ok) throw new Error('Unable to load fixture readiness');
    return response.json();
  }).then(fixture => {
    const outcome = { failed: 'Failed', passed: 'Verified', unverified: 'Unknown' };
    const render = () => {
      const readiness = fixture.checkpoints[checkpoint.value];
      const { aggregate, criteria } = readiness;
      factList(byId('transition-readiness-facts'), [
        ['Evidence class', fixture.evidenceClass],
        ['Workflow', fixture.workflow],
        ['Rollout decision', readiness.status === 'meets-criteria' ? 'Meets approved criteria' : 'Held'],
        ['Hybrid TLS adoption', aggregate.adoptionPercent + '% · target ' + criteria.minimumAdoptionPercent + '%'],
        ...readiness.cohorts.map(cohort => [cohort.observer + ' application result', outcome[cohort.applicationOutcome]]),
        ['Approved cutoff', fixture.window.to],
        ['Assessed at', readiness.assessedAt],
      ]);
    };
    checkpoint.addEventListener('change', render);
    render();
    byId('transition-readiness-results').hidden = false;
    status.textContent = '';
  }).catch(() => {
    readinessRequest = undefined;
    offerRetry(status, 'The readiness fixture could not load.', showTransitionReadiness);
  });
}

function showTransition() {
  showTransitionReadiness();
  if (transitionRequest) return;
  const status = byId('transition-status');
  status.textContent = 'Loading the signed fixture…';
  transitionRequest = fetchEvidence('/evidence/negotiated-transition.json').then(({ evidence }) => {
    const fixture = signedPayload(evidence);
    const report = signedPayload(fixture.report);
    for (const cohort of report.cohorts) transitionObserver.add(new Option(cohort.vantage, cohort.vantage));
    factList(byId('transition-scope'), [
      ['Evidence class', fixture.evidenceClass], ['Workflow', report.workflow.id],
      ['Workflow revision', report.workflow.version.slice(0, 12)], ['Freshness window', report.maxAgeSeconds + ' seconds'],
    ]);
    transitionObserver.addEventListener('change', () => renderTransition(report));
    renderTransition(report);
    byId('transition-results').hidden = false;
    status.textContent = '';
  }).catch(() => {
    transitionRequest = undefined;
    offerRetry(status, 'The TLS fixture could not load.', showTransition);
  });
}

function caseProgress() {
  const step = demoState()[currentCase.id] ?? 0;
  const length = currentCase.steps.length;
  return Number.isInteger(step) && step >= 0 && step <= length ? step : 0;
}

function integrationLink(source, record) {
  const params = new URLSearchParams();
  if (source) params.set('source', source);
  if (integrationWorkflow.value) params.set('workflow', integrationWorkflow.value);
  if (record) params.set('record', record.id);
  return '#integrations' + (params.size ? '?' + params : '');
}

function showIntegrations(params) {
  integrationWorkflow.value = integrationWorkflows.has(params.get('workflow')) ? params.get('workflow') : '';
  const requestedRecord = integrationRecords.find(record => record.id === params.get('record'));
  const requestedSource = params.get('source');
  selectedConnector = Object.hasOwn(demoConnectors, requestedSource) ? requestedSource : requestedRecord?.source;
  const scopedRecords = integrationRecords.filter(record =>
    !integrationWorkflow.value || integrationWorkflow.value === record.workflow);
  const directory = byId('connector-directory');
  const profile = byId('connector-selected');
  const summary = byId('integration-count');
  directory.hidden = Boolean(selectedConnector);
  for (const id of ['integration-intro', 'integration-count']) byId(id).hidden = Boolean(selectedConnector);
  document.querySelector('.integration-filters').hidden = Boolean(selectedConnector);
  profile.hidden = !selectedConnector;
  directory.replaceChildren();
  if (!selectedConnector) {
    const sources = Object.keys(demoConnectors).filter(source => scopedRecords.some(record => record.source === source));
    summary.textContent = sources.length === 1 ? '1 connector' : sources.length + ' connectors';
    for (const source of sources) {
      const row = add(directory, 'li');
      const link = add(row, 'a');
      link.href = integrationLink(source);
      add(link, 'strong', source);
      add(link, 'span', demoConnectors[source].purpose, 'notice');
      const count = scopedRecords.filter(record => record.source === source).length;
      add(link, 'span', count === 1 ? '1 simulated record' : count + ' simulated records', 'connector-record-count');
    }
    return;
  }

  const connector = demoConnectors[selectedConnector];
  byId('connectors-back').href = integrationLink();
  byId('connector-title').textContent = selectedConnector;
  // On a connector page the connector is the page title; the breadcrumb carries the section.
  byId('workspace-title').textContent = selectedConnector;
  byId('connector-title').hidden = true;
  byId('connector-crumb').textContent = selectedConnector;
  byId('connector-purpose').textContent = connector.purpose;
  factList(byId('connector-facts'), [
    ['Connection', 'Simulated'], ['Access', connector.direction], ['Scope', connector.scope],
  ]);
  const records = scopedRecords.filter(record => record.source === selectedConnector);
  selectedIntegration = records.find(record => record.id === params.get('record')) ?? records[0];
  summary.textContent = records.length === 1 ? '1 simulated record' : records.length + ' simulated records';
  const isDynatrace = selectedConnector === 'Dynatrace';
  byId('dynatrace-profile').hidden = !isDynatrace;
  byId('generic-records').hidden = isDynatrace;
  byId('connector-facts').hidden = isDynatrace;
  if (isDynatrace) showDynatrace(records);
  const list = byId('integration-list');
  list.replaceChildren();
  for (const record of records) {
    const row = add(list, 'li');
    const link = add(row, 'a');
    link.href = integrationLink(selectedConnector, record);
    if (selectedIntegration === record) link.setAttribute('aria-current', 'true');
    add(link, 'strong', record.title);
    add(link, 'span', record.source, 'notice');
  }
  const detail = byId('integration-detail');
  detail.hidden = !selectedIntegration;
  if (!selectedIntegration) return;
  const record = selectedIntegration;
  const workflow = integrationWorkflows.get(record.workflow);
  byId('integration-meta').textContent = record.source + ' · ' + record.kind + ' · Simulated record';
  byId('integration-title').textContent = record.title;
  factList(byId('integration-facts'), [
    ['Workflow', workflow.name], ['Record time (UTC)', record.observedAt],
    ...Object.entries(integrationFields(record, demoState())),
  ]);
  byId('integration-contribution').textContent = record.contribution;
  const link = byId('integration-case');
  link.textContent = 'Open ' + workflow.title;
  link.href = workflow.href;
}

let dynatraceQuery = 'traces';
let dynatraceRun;
function showDynatraceQuery(focus = false) {
  const tabs = byId('dt-query-tabs');
  tabs.replaceChildren();
  for (const query of dynatraceQueries) {
    const tab = add(tabs, 'button', query.label, 'plain');
    tab.type = 'button';
    tab.id = 'dt-tab-' + query.id;
    tab.dataset.query = query.id;
    tab.setAttribute('role', 'tab');
    tab.setAttribute('aria-controls', 'dt-query');
    tab.setAttribute('aria-selected', String(query.id === dynatraceQuery));
    tab.tabIndex = query.id === dynatraceQuery ? 0 : -1;
  }
  const panel = byId('dt-query');
  panel.setAttribute('aria-labelledby', 'dt-tab-' + dynatraceQuery);
  panel.firstElementChild.textContent = dynatraceQueries.find(query => query.id === dynatraceQuery).dql;
  if (focus) byId('dt-tab-' + dynatraceQuery).focus();
}
byId('dt-query-tabs').addEventListener('click', event => {
  const tab = event.target.closest('[data-query]');
  if (!tab) return;
  dynatraceQuery = tab.dataset.query;
  showDynatraceQuery(true);
});
byId('dt-query-tabs').addEventListener('keydown', event => {
  if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) return;
  event.preventDefault();
  const index = dynatraceQueries.findIndex(query => query.id === dynatraceQuery);
  const last = dynatraceQueries.length - 1;
  const next = event.key === 'Home' ? 0 : event.key === 'End' ? last :
    (index + (event.key === 'ArrowRight' ? 1 : -1) + dynatraceQueries.length) % dynatraceQueries.length;
  dynatraceQuery = dynatraceQueries[next].id;
  showDynatraceQuery(true);
});

function showDynatrace(records) {
  renderScopes(byId('dt-scopes'), byId('dt-telemetry-scopes'));
  renderDynatraceSignals(byId('dt-signals'));
  renderDynatraceSafeguards(byId('dt-guards'));
  const nav = byId('dt-records');
  nav.replaceChildren();
  for (const record of records) {
    const link = add(nav, 'a', traceLabel(record.id));
    link.href = integrationLink('Dynatrace', record);
    link.title = record.title;
    if (record === selectedIntegration) link.setAttribute('aria-current', 'page');
  }
  const record = selectedIntegration;
  const workflow = record && integrationWorkflows.get(record.workflow);
  const scenario = record && scenarios.find(item => item.id === record.workflow);
  const recovered = Boolean(scenario) && scenarioStatus(scenario, demoState()).tone === 'verified';
  renderTrace(byId('dt-trace'), record?.id, recovered);
  byId('dt-case').hidden = !workflow;
  if (workflow) {
    byId('dt-case').textContent = 'Open ' + workflow.title;
    byId('dt-case').href = workflow.href;
  }
  showDynatraceQuery();
}
byId('dt-run').addEventListener('click', async () => {
  if (dynatraceRun) return;
  const button = byId('dt-run');
  button.setAttribute('aria-disabled', 'true');
  button.textContent = 'Replaying…';
  dynatraceRun = runDiscoveryReplay(byId('dt-stages'), byId('dt-summary'), selectedIntegration?.id);
  byId('dt-stages').scrollIntoView({ block: 'nearest', behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' });
  try {
    await dynatraceRun;
  } finally {
    dynatraceRun = undefined;
    button.removeAttribute('aria-disabled');
    button.textContent = 'Replay again';
  }
});
byId('dt-download').addEventListener('click', () => {
  const trace = dynatraceTraces[selectedIntegration?.id];
  if (!trace) return;
  download('trustspan-demo-' + selectedIntegration.id + '-trace.json', {
    data: 'synthetic', source: 'Dynatrace Grail (simulated)', trace: trace.trace, workflow: trace.workflow,
    spans: trace.spans.map(({ span, parent, entity, name, route }) => ({ trace: trace.trace, span, parent: parent ?? null, entity, name, route })),
  });
});

const vaultRenewal = byId('vault-renewal-rehearsal');
vaultRenewal.addEventListener('toggle', () => {
  if (!vaultRenewal.open || vaultRenewalRequest) return;
  const status = byId('vault-renewal-status');
  const checkpoint = byId('vault-renewal-checkpoint');
  status.textContent = 'Loading the verified staging checkpoints…';
  vaultRenewalRequest = fetch('/demo/vault-renewal.json').then(response => {
    if (!response.ok) throw new Error('Unable to load the Vault rehearsal');
    return response.json();
  }).then(rehearsal => {
    const hours = seconds => (seconds / 3600).toLocaleString(undefined, { maximumFractionDigits: 2 }) + ' hours';
    const stage = { 'issued-awaiting-client': 'Held on client verification', 'replacement-lifetime-exceeded': 'Held on lifetime',
      'client-verified': 'Ready to advance' };
    const blockers = { 'replacement-not-observed': 'Previous leaf observed', 'application-outcome-missing': 'Order acknowledgment pending' };
    const nativeStage = { held: 'Held on application verification', 'rollback-verified': 'Rollback verified', verified: 'Deployment verified' };
    const render = () => {
      const review = rehearsal.checkpoints[checkpoint.value];
      const native = rehearsal.native[checkpoint.value];
      const facts = [
        ['Evidence class', 'Trustspan-owned staging · synthetic checkout orders'],
        ['Certificate validity', 'Predecessor ' + hours(rehearsal.predecessorValiditySeconds) +
          ' · Replacement ' + hours(rehearsal.replacementValiditySeconds)],
      ];
      if (review) {
        facts.push(['Schedule', stage[review.status]], ['Enrolled lifetime limit', review.lifetimeLimit + ' hours']);
        for (const check of review.checks) facts.push([check.observer,
          (check.blocker ? [(check.replacementObserved ? 'Replacement observed' : null),
            blockers[check.blocker] ?? check.blocker.replaceAll('-', ' ')].filter(Boolean).join(' · ') : 'Replacement and order verified') +
          ' · ' + check.supportGroup]);
        facts.push(['Evidence cutoff', review.at]);
      } else if (native) {
        const leaf = native.status === 'rollback-verified' ? 'Predecessor verified' : 'Vault-issued leaf verified';
        facts.push(['Listener', native.server], ['Deployment', nativeStage[native.status]],
          ['Certificate served', native.served ? leaf : 'Unknown']);
        for (const check of native.checks) facts.push([check.id,
          { passed: 'Order lookup verified', failed: 'Order lookup held', missing: 'Unknown' }[check.outcome]]);
        facts.push(['Evidence cutoff', native.at]);
      } else {
        facts.push(['Schedule', rehearsal.deadlineMet ? 'Advanced before predecessor expiry' : 'Expired before advancement'],
          ['Owner reminder', rehearsal.ownerReminderVerified ? 'Signed delivery verified' : 'Unknown'],
          ['Advanced at', rehearsal.advancedAt]);
      }
      factList(byId('vault-renewal-facts'), facts);
    };
    checkpoint.addEventListener('change', render);
    render();
    byId('vault-renewal-results').hidden = false;
    status.textContent = '';
  }).catch(() => {
    vaultRenewalRequest = undefined;
    status.textContent = 'The staging checkpoints could not load. Reopen this panel to retry.';
  });
});

const plannedRollout = byId('planned-rollout-rehearsal');
plannedRollout.addEventListener('toggle', () => {
  if (!plannedRollout.open || plannedRolloutRequest) return;
  const status = byId('planned-rollout-status');
  const checkpoint = byId('planned-rollout-checkpoint');
  status.textContent = 'Loading the verified rollout checkpoints…';
  plannedRolloutRequest = fetch('/demo/planned-rollout.json').then(response => {
    if (!response.ok) throw new Error('Unable to load signed rollout checkpoints');
    return response.json();
  }).then(rehearsal => {
    const render = () => {
      const review = rehearsal.checkpoints[checkpoint.value];
      const { hold } = review;
      const facts = [['Evidence class', 'Fixture · synthetic checkout']];
      if (hold) {
        facts.push(['Rollout status', hold.gate === 'dispatch' ? 'Dispatch held' : 'Completion held'],
          ['Waiting destination', hold.destination],
          ['Evidence target', hold.target + ' · ' + hold.lane],
          ['Reason', hold.reason]);
        for (const consumer of hold.unresolvedConsumers) {
          facts.push(['Consumer', consumer.consumer], ['Support group', consumer.supportGroup?.name ?? 'Unknown'],
            ['Application outcome', consumer.applicationOutcome === 'failed' ? 'Failed' : 'Unknown']);
        }
      } else {
        facts.push(['Rollout status', 'Retirement verified'],
          ['Verified targets', review.waveTargetsVerified], ['Signed dispatch records', review.waveDispatchesVerified]);
      }
      facts.push(['Recorded dispatch holds', review.dispatchHoldHistory?.length ?? 0],
        ['Recorded completion holds', review.completionHoldHistory?.length ?? 0]);
      if (!hold) {
        for (const recorded of review.completionHoldHistory ?? []) {
          facts.push(['Earlier completion hold', recorded.reason], ['Requested by', recorded.actor], ['Attempt cutoff', recorded.at]);
        }
      }
      facts.push(['Evidence cutoff', review.at]);
      factList(byId('planned-rollout-facts'), facts);
    };
    checkpoint.addEventListener('change', render);
    render();
    byId('planned-rollout-results').hidden = false;
    status.textContent = '';
  }).catch(() => {
    plannedRolloutRequest = undefined;
    status.textContent = 'The signed rollout checkpoints could not load. Reopen this panel to retry.';
  });
});

function showCase(feedback = '') {
  plannedRollout.hidden = currentCase.id !== 'emergency-rotation';
  if (plannedRollout.hidden) plannedRollout.open = false;
  vaultRenewal.hidden = currentCase.id !== 'scheduled-renewal';
  if (vaultRenewal.hidden) vaultRenewal.open = false;
  const step = caseProgress();
  const complete = step === currentCase.steps.length;
  const { status, tone } = scenarioStatus(currentCase, { [currentCase.id]: step });
  byId('case-status').textContent = status;
  byId('case-status').dataset.tone = tone;
  const milestones = byId('case-milestones');
  milestones.replaceChildren();
  milestones.hidden = !currentCase.milestones;
  const currentStage = currentCase.milestones?.findIndex(([, end]) => step < end);
  for (const [index, [stage, end]] of (currentCase.milestones ?? []).entries()) {
    const item = add(milestones, 'li');
    add(item, 'strong', stage);
    add(item, 'span', step >= end ? 'Reviewed' : index === currentStage ? 'In progress' : 'Pending');
    if (index === currentStage) item.setAttribute('aria-current', 'step');
  }
  factList(byId('case-facts'), [
    ['Workflow', currentCase.workflow], ['Responsible team', currentCase.owner], ['Business impact', currentCase.impact],
    ...(currentCase.evidenceClass ? [['Evidence', currentCase.evidenceClass]] : []),
  ]);
  const investigation = byId('case-investigation');
  if (investigation.dataset.caseId !== currentCase.id) {
    investigation.open = false;
    investigation.dataset.caseId = currentCase.id;
    factList(byId('case-investigation-facts'), currentCase.investigation);
    const integrations = byId('case-integrations');
    integrations.hidden = !integrationRecords.some(record => record.workflow === currentCase.id);
    integrations.href = '#integrations?workflow=' + currentCase.id;
    const supporting = byId('case-supporting-evidence');
    supporting.open = false;
    supporting.hidden = !currentCase.supportingEvidence;
    const links = byId('case-supporting-links');
    links.replaceChildren();
    for (const [label, href] of currentCase.supportingEvidence ?? []) {
      const link = add(add(links, 'li'), 'a', label);
      link.href = href;
    }
  }
  byId('case-next').textContent = complete ? (currentCase.completion ?? 'Review the simulation report or return to the dashboard.') :
    step ? currentCase.steps[step - 1][1] : currentCase.firstAction;
  byId('case-check').textContent = currentCase.type === 'Change' ? 'Check change' : 'Check recovery';
  const action = byId('case-action');
  action.hidden = complete;
  if (!complete) action.textContent = currentCase.steps[step][0];
  byId('case-feedback').textContent = feedback;
  const evidence = byId('case-evidence');
  evidence.replaceChildren();
  for (const [name, required] of currentCase.checks) {
    const item = add(evidence, 'li');
    add(item, 'strong', name);
    const checked = step >= required;
    const state = add(item, 'span', checked ? 'Verified in simulation' : 'Pending');
    state.dataset.tone = checked ? 'verified' : 'pending';
  }
  if (currentCase.coverageGap) {
    const item = add(evidence, 'li');
    add(item, 'strong', currentCase.coverageGap);
    add(item, 'span', 'Unknown').dataset.tone = 'pending';
  }
  const fixtureLink = byId('case-signed-fixture');
  fixtureLink.closest('p').hidden = !currentCase.evidenceLink;
  if (currentCase.evidenceLink) {
    fixtureLink.href = currentCase.evidenceLink;
    fixtureLink.textContent = currentCase.evidenceLabel ?? 'Open the signed fixture';
  }
  byId('case-export').hidden = !complete;
  byId('case-history').hidden = !step;
  const timeline = byId('case-timeline');
  timeline.replaceChildren();
  for (const [action, result] of currentCase.steps.slice(0, step)) {
    const item = add(timeline, 'li');
    add(item, 'strong', action);
    add(item, 'p', result, 'notice');
  }
}

function download(filename, data) {
  const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' }));
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function route() {
  const [name, query] = location.hash.slice(1).split('?');
  const params = new URLSearchParams(query);
  currentCase = scenarios.find(item => item.id === name && item.steps);
  const view = currentCase ? 'scenario' : Object.hasOwn(titles, name) ? name : 'dashboard';
  for (const key of views) byId('workspace-' + key).hidden = key !== view;
  const status = byId('workspace-status');
  const unknownView = name && view === 'dashboard' && name !== 'dashboard';
  status.textContent = unknownView ? 'That demo link did not match a walkthrough. Choose one below.' : '';
  status.hidden = !unknownView;
  const title = byId('workspace-title');
  title.textContent = currentCase?.title ?? titles[view];
  const active = view === 'scenario' ? 'incidents' : view;
  for (const link of document.querySelectorAll('.demo-navigation a[href^="#"]')) {
    if (link.hash === '#' + active) link.setAttribute('aria-current', 'page');
    else link.removeAttribute('aria-current');
  }
  if (view === 'scenario') showCase();
  if (view === 'inventory') {
    kind.value = kinds.includes(params.get('type')) ? params.get('type') : '';
    const asset = assets.find(row => row.name === params.get('asset'));
    if (asset) {
      selectedAsset = asset.name;
      search.value = environment.value = '';
    }
    inventory();
  }
  if (view === 'incidents') {
    const requested = params.get('view');
    filter = ['open', 'verified'].includes(requested) ? requested : 'all';
    queueType = ['Incident', 'Change', 'Advisory'].includes(params.get('type')) ? params.get('type') : '';
    incidents();
  }
  if (view === 'dashboard') dashboard();
  if (view !== 'impact-lookup') stopImpactLookup();
  if (view === 'impact-lookup') showImpactLookup(params);
  let coverageFocus = false;
  if (view === 'coverage') {
    showCoverage();
    coverageFocus = showCoverageWalkthroughs(params);
  }
  if (view === 'transition') showTransition();
  if (view === 'integrations') showIntegrations(params);
  if (coverageFocus) {
    // The walkthrough or evidence panel named in the link already has focus.
  } else if (view === 'integrations' && params.has('record') && selectedIntegration) {
    byId(selectedConnector === 'Dynatrace' ? 'dt-trace-title' : 'integration-title').focus();
  } else if (!firstView && view === 'integrations' && document.activeElement !== integrationWorkflow) {
    title.focus();
  } else if (!firstView && (activeView !== view || view !== 'integrations')) {
    title.focus();
  }
  if (focusSearchAfterRoute && view === 'incidents') byId('queue-search').focus();
  focusSearchAfterRoute = false;
  activeView = view;
  firstView = false;
}

for (const id of new Set(integrationRecords.map(record => record.workflow))) {
  integrationWorkflow.add(new Option(integrationWorkflows.get(id).name, id));
}
integrationWorkflow.addEventListener('change', () => { location.hash = integrationLink(selectedConnector); });
byId('integration-download').addEventListener('click', () => {
  const { id, source, kind, title, workflow, observedAt } = selectedIntegration;
  download('trustspan-demo-' + id + '.json', {
    data: 'synthetic', id, source, kind, title, workflow, observedAt,
    fields: integrationFields(selectedIntegration, demoState()),
  });
});

for (const value of kinds) kind.add(new Option(value, value));
search.addEventListener('input', inventory);
environment.addEventListener('change', inventory);
kind.addEventListener('change', inventory);
byId('asset-export').addEventListener('click', () =>
  download('trustspan-demo-inventory.json', { data: 'synthetic', assets: filteredAssets() }));
byId('case-filters').addEventListener('click', event => {
  const selected = event.target.closest('button[data-filter]');
  if (selected) {
    filter = selected.dataset.filter;
    history.replaceState(null, '', queueHash());
    incidents();
  }
});
for (const owner of [...new Set(scenarios.map(item => item.owner))].sort()) byId('queue-owner').add(new Option(owner, owner));
byId('queue-type').addEventListener('change', event => {
  queueType = event.target.value;
  history.replaceState(null, '', queueHash());
  incidents();
});
byId('queue-owner').addEventListener('change', incidents);
byId('queue-search').addEventListener('input', incidents);
byId('evidence-asof').textContent = 'Evidence as of ' + latestEvidence.slice(11, 16) + ' UTC';
byId('case-action').addEventListener('click', () => {
  const step = caseProgress() + 1;
  if (step > currentCase.steps.length) return;
  const complete = step === currentCase.steps.length;
  setProgress(currentCase.id, step);
  showCase(complete ? currentCase.steps[step - 1][1] : '');
  if (complete) byId('case-check').focus();
});
byId('case-check').addEventListener('click', () => {
  const step = caseProgress();
  const missing = currentCase.checks.filter(([, required]) => step < required);
  const label = currentCase.type === 'Change' ? 'Change verification' : 'Recovery';
  byId('case-feedback').textContent = missing.length ?
    (currentCase.pendingFeedback?.[step] ?? label + ' blocked. Still waiting for ' + missing.map(([check]) => check.toLowerCase()).join(', ') + '.') :
    label + ' complete in the simulation. All required checks passed.';
});
byId('case-reset').addEventListener('click', () => {
  setProgress(currentCase.id, 0);
  showCase('Scenario reset.');
  byId('case-action').focus();
});
byId('case-export').addEventListener('click', event => {
  event.preventDefault();
  if (caseProgress() !== currentCase.steps.length) return;
  download('trustspan-demo-' + currentCase.id + '.json', {
    data: 'synthetic', scenario: currentCase.id, workflow: currentCase.workflow,
    evidence: currentCase.checks.map(([check]) => ({ check, status: 'passed-in-simulation' })),
    ...(currentCase.coverageGap && { coverageGap: { check: currentCase.coverageGap, status: 'unknown' } }),
    response: currentCase.steps.map(([action, result]) => ({ action, result })),
  });
});
byId('reset-workspace').addEventListener('click', () => {
  // Reset is reversible: keep the previous progress so the visitor can undo it.
  const previous = demoState();
  resetWorkspace();
  search.value = environment.value = '';
  selectedAsset = undefined;
  route();
  const status = byId('workspace-status');
  status.hidden = false;
  if (!Object.keys(previous).length) {
    status.textContent = 'Workspace reset. All scenarios are ready to replay.';
  } else {
    status.textContent = 'Workspace reset. All scenarios are ready to replay. ';
    const undo = document.createElement('button');
    undo.type = 'button';
    undo.className = 'plain';
    undo.textContent = 'Undo reset';
    undo.addEventListener('click', () => {
      for (const [id, step] of Object.entries(previous)) setProgress(id, step);
      route();
      status.textContent = 'Progress restored.';
      status.hidden = false;
      byId('reset-workspace').focus();
    }, { once: true });
    status.append(undo);
  }
  byId('reset-workspace').focus();
});
document.querySelector('.skip-link').addEventListener('click', event => {
  event.preventDefault();
  byId('main').focus();
});
byId('reset-workspace').disabled = false;
// Keyboard shortcuts: "/" search, j/k move through work, Esc back to the list.
document.addEventListener('keydown', event => {
  if (event.defaultPrevented || event.ctrlKey || event.metaKey || event.altKey) return;
  if (event.target.closest('input, textarea, select, [contenteditable="true"]')) {
    if (event.key === 'Escape' && event.target.matches('input[type="search"]')) event.target.blur();
    return;
  }
  const visible = element => element && element.offsetParent !== null;
  if (event.key === '/') {
    const field = [byId('queue-search'), byId('asset-search'), byId('impact-identifier')].find(visible);
    event.preventDefault();
    if (field) field.focus();
    else { focusSearchAfterRoute = true; location.hash = '#incidents'; }
  } else if (event.key === 'j' || event.key === 'k') {
    const links = [...document.querySelectorAll('#dashboard-queue .work-case a, #full-queue .work-case a')].filter(visible);
    if (!links.length) return;
    event.preventDefault();
    const index = links.indexOf(document.activeElement);
    const next = index < 0 ? 0 : Math.min(links.length - 1, Math.max(0, index + (event.key === 'j' ? 1 : -1)));
    links[next].focus();
  } else if (event.key === 'Escape') {
    const [name, query] = location.hash.slice(1).split('?');
    if (name === 'integrations' && query) location.hash = '#integrations';
    else if (currentCase) location.hash = '#incidents';
  }
});
window.addEventListener('hashchange', route);
window.addEventListener('pageshow', event => { if (event.persisted) route(); });
route();
