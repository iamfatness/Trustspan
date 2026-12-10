import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { createServer as createHttpsServer } from 'node:https';
import { caRetirementPreview } from './ca-retirement.mjs';
import { readCoordinatorBuild } from './coordinator-build.mjs';
import { evidenceKeyId, openSignedEnvelope, rsaRetirementProfile, seal } from './operator-evidence.mjs';
import { reconcileArgo } from './release-argo.mjs';
import { loadConfig } from './release-config.mjs';
import { accessSessionKind, identityVerifier } from './release-identity.mjs';
import { summary } from './release-journal.mjs';
import { getInventory, inventorySchema, saveInventory } from './release-inventory.mjs';
import { hash, identifier, releaseId, requireShape } from './release-state.mjs';
import { ReleaseStore } from './release-store.mjs';
import { discoveryWorker, loadTrustIntegrations } from './trust-integrations.mjs';
import { discoveryCredentialError } from './trust-discovery-health.mjs';
import { TrustOperations } from './trust-operations.mjs';
import { TrustRollouts } from './trust-rollouts.mjs';
import { TrustSetup } from './trust-setup.mjs';
import { TrustTopology } from './trust-topology.mjs';
import { TrustGraph } from './trust-graph.mjs';
import { IssuerLifecycle } from './trust-issuers.mjs';
import { IssuerActions } from './trust-issuer-actions.mjs';
import { CertificateRenewals } from './trust-certificate-renewals.mjs';
import { ManagedKeys } from './trust-managed-keys.mjs';
import { AwsKmsInventory } from './trust-aws-kms.mjs';
import { DnsProviders } from './trust-dns-providers.mjs';
import { DnsActions } from './trust-dns-actions.mjs';
import { Route53Dns } from './trust-route53.mjs';
import { AwsAcmInventory } from './trust-aws-acm.mjs';
import { AdcsActions } from './trust-adcs-actions.mjs';
import { WindowsFleet } from './trust-windows-fleet.mjs';
import { EstateWorkloads, exportEstate, exportEstateSelection, searchEstate } from './trust-estate.mjs';
import { IisDeployments } from './trust-iis-deployment.mjs';
import { ManagedKeyActions } from './trust-managed-key-actions.mjs';
import { currentImpactSubjects, impactReport } from './trust-impact.mjs';
import { captureWorkflowCbom, inventoryCbom, signCbom } from './trust-cbom.mjs';
import { transitionReport } from './trust-transitions.mjs';
import { verifyTrustExport } from './trust-verify.mjs';
import { openPilotEnrollment } from './trust-pilot-review.mjs';
import { signPilotRoutingPreflight } from './trust-pilot-routing.mjs';
import { cirgAdvisory, RiskRecommendations } from './trust-risk.mjs';

const permissions = {
  propose: 'operator', approve: 'approver', promote: 'operator', observe: 'operator', complete: 'operator',
  rollback: 'operator', expire: 'operator',
};
const consoleFiles = {
  '/': ['../console/index.html', 'text/html; charset=utf-8'],
  '/incidents': ['../console/index.html', 'text/html; charset=utf-8'],
  '/console.css': ['../console/style.css', 'text/css; charset=utf-8'],
  '/console.js': ['../console/app.js', 'text/javascript; charset=utf-8'],
  '/console-brand/trustspan-logo-dark.svg': ['../console/brand/trustspan-logo-dark.svg', 'image/svg+xml'],
  '/console-brand/mark.svg': ['../console/brand/mark.svg', 'image/svg+xml'],
  '/console-brand/dm-sans-latin.woff2': ['../console/brand/dm-sans-latin.woff2', 'font/woff2'],
  '/console-brand/space-grotesk-latin.woff2': ['../console/brand/space-grotesk-latin.woff2', 'font/woff2'],
  '/trust-settings.js': ['../console/trust-settings.js', 'text/javascript; charset=utf-8'],
  '/cbom-import.js': ['../console/cbom-import.js', 'text/javascript; charset=utf-8'],
};
const headers = { 'cache-control': 'no-store', 'x-content-type-options': 'nosniff',
  'content-security-policy': "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
  'referrer-policy': 'no-referrer' };

class RequestError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

const problem = (status, message) => { throw new RequestError(status, message); };

function allow(principal, target, role) {
  if (!principal.targets.includes(target) || (role && role !== principal.role)) problem(403, 'Role lacks access to this target or operation');
}

function json(res, code, body) {
  res.writeHead(code, { ...headers, 'content-type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(body) + '\n');
}

async function body(req) {
  if (req.headers['content-type'] !== 'application/json') problem(415, 'Expected application/json');
  const parts = [];
  let length = 0;
  for await (const part of req) {
    length += part.length;
    if (length > 512 * 1024) problem(413, 'Request exceeds the evidence limit');
    parts.push(part);
  }
  try {
    return JSON.parse(Buffer.concat(parts));
  } catch {
    problem(400, 'Invalid JSON request');
  }
}

const [configPath, dbPath] = process.argv.slice(2);
if (!configPath || !dbPath) throw new Error('Usage: node src/release-server.mjs config.json release.sqlite');
const { principals, targets, oidc } = loadConfig(configPath);
const authenticate = await identityVerifier(principals, oidc);
const host = process.env.TRUSTSPAN_HOST ?? '127.0.0.1';
assert.ok(['127.0.0.1', '0.0.0.0'].includes(host), 'Expected a loopback or IPv4 container listener');
const certFile = process.env.TRUSTSPAN_TLS_CERT;
const keyFile = process.env.TRUSTSPAN_TLS_KEY;
assert.equal(Boolean(certFile), Boolean(keyFile), 'Supply both TLS credential files');
assert.ok(host === '127.0.0.1' || (oidc && certFile), 'Container ingress requires an OIDC configuration and TLS');
const store = new ReleaseStore(dbPath, targets);
store.db.exec(inventorySchema);
const trust = new TrustOperations(store.db, targets, readCoordinatorBuild(), store);
const topology = new TrustTopology(trust, target => getInventory(store.db, targets.get(target)));
trust.topology = topology;
const rollouts = new TrustRollouts(store, trust);
store.checkWorkflowPromotion = (state, now, record) => rollouts.assertPromotion(state, now, record);
store.recordWorkflowDispatchHold = (state, now, error) => rollouts.recordDispatchHold(state, now, error);
store.recordWorkflowPromotionHold = (state, now, error, attempt) => rollouts.recordPromotionHold(state, now, error, attempt);
store.checkWorkflowWithdrawal = state => rollouts.assertWithdrawal(state);
store.checkArtifactWorkflow = (target, binding) => trust.assertArtifactWorkflow(target, binding);
const integrations = loadTrustIntegrations(process.env.TRUSTSPAN_INTEGRATIONS_CONFIG, targets);
const setup = new TrustSetup(store.db, targets, integrations, { storageKey: process.env.TRUSTSPAN_INTEGRATIONS_STORAGE_KEY,
  allowedOrigins: process.env.TRUSTSPAN_ALLOWED_INTEGRATION_ORIGINS });
function writable() {
  const guard = store.restoration();
  return !guard || Boolean(guard.reconciled_at);
}
const discovery = discoveryWorker(trust, () => targets.keys(), target => setup.effective(target), writable);
function refreshDiscovery(target) {
  const connection = setup.effective(target);
  if (!connection) problem(409, 'Configure the discovery connections first');
  if (connection.credentialsUnavailable) problem(409, discoveryCredentialError);
  discovery.reconfigure(target);
  return discovery.status(target);
}
const graph = new TrustGraph(trust, topology, store, discovery.health);
trust.graph = graph;
const acmInventory = new AwsAcmInventory(process.env.TRUSTSPAN_AWS_ACM_ROLES, undefined, process.env.TRUSTSPAN_AWS_ACM_WRITE_ROLES);
const issuerLifecycle = new IssuerLifecycle(trust, setup, target => topology.map(target), writable, acmInventory);
topology.issuerInventory = target => issuerLifecycle.snapshots(target);
const issuerActions = new IssuerActions(trust, issuerLifecycle, setup, topology, writable);
const certificateRenewals = new CertificateRenewals(trust, issuerLifecycle, issuerActions, setup, writable);
trust.certificateRenewals = certificateRenewals;
const adcsActions = new AdcsActions(trust, setup, issuerLifecycle, topology, writable);
const windowsFleet = new WindowsFleet(trust, setup, topology);
const estateWorkloads = new EstateWorkloads(store.db, targets);
const iisDeployments = new IisDeployments(trust, topology, windowsFleet, adcsActions, writable);
const managedKeys = new ManagedKeys(trust, setup, writable, fetch, new AwsKmsInventory(process.env.TRUSTSPAN_AWS_KMS_ROLES,
  undefined, process.env.TRUSTSPAN_AWS_KMS_WRITE_ROLES));
const keyActions = new ManagedKeyActions(trust, setup, managedKeys, writable);
const dnsProviders = new DnsProviders(trust, setup, topology, writable, fetch,
  new Route53Dns(process.env.TRUSTSPAN_ROUTE53_READ_ROLES, process.env.TRUSTSPAN_ROUTE53_WRITE_ROLES));
const dnsActions = new DnsActions(trust, setup, dnsProviders, writable);
const risk = new RiskRecommendations(trust, graph, (...args) => setup.audit(...args));
const port = Number(process.env.TRUSTSPAN_PORT ?? 8788);
assert.ok(Number.isInteger(port) && port >= 0 && port <= 65535, 'Invalid listener port');

async function handle(req, res) {
  const url = new URL(req.url, 'http://localhost');
  const path = url.pathname;
  if (req.method === 'GET' && Object.hasOwn(consoleFiles, path)) {
    const [file, type] = consoleFiles[path];
    res.writeHead(200, { ...headers, 'content-type': type });
    res.end(readFileSync(new URL(file, import.meta.url)));
    return;
  }
  if (path === '/health' && req.method === 'GET') {
    const guard = store.restoration();
    return json(res, 200, { status: guard && !guard.reconciled_at ? 'reconcile-only' : 'ready' });
  }
  if (!path.startsWith('/api/v1/')) problem(404, 'Unknown endpoint');
  const sessionEvidence = path === '/api/v1/session/evidence' && req.method === 'GET';
  const principal = await authenticate(req.headers.authorization, sessionEvidence);
  if (!principal) problem(401, 'Supply an enrolled access token');
  const workflowRoute = /^\/api\/v1\/trust-workflows\/([a-z][a-z0-9-]{0,62})(?:\/([a-z][a-z0-9-]{0,62})(?:\/([a-z-]+))?)?$/.exec(path);
  const adcsRunnerRoute = /^\/api\/v1\/trust-settings\/([a-z][a-z0-9-]{0,62})\/adcs-runner$/.exec(path);
  const iisRunnerRoute = /^\/api\/v1\/trust-settings\/([a-z][a-z0-9-]{0,62})\/iis-runner$/.exec(path);
  const windowsDnsRunnerRoute = /^\/api\/v1\/trust-settings\/([a-z][a-z0-9-]{0,62})\/windows-dns-runner$/.exec(path);
  const fleetReceipt = /^\/api\/v1\/trust-settings\/([a-z][a-z0-9-]{0,62})\/(windows-observation|windows-fleet-observation|windows-dns-observation)$/.exec(path);
  if (principal.role === 'collector' && !(req.method === 'POST' && (adcsRunnerRoute || iisRunnerRoute || windowsDnsRunnerRoute || fleetReceipt ||
    ['telemetry', 'graph-source', 'consumer-runtime', 'federated-cache'].includes(workflowRoute?.[3])))) {
    problem(403, 'Collector access is limited to signed source submissions');
  }
  if (windowsDnsRunnerRoute && req.method === 'POST') {
    const [, target] = windowsDnsRunnerRoute;
    allow(principal, target, 'collector');
    if (!writable()) problem(409, 'Restored coordinator is in reconcile-only mode');
    const operation = url.searchParams.get('operation');
    if (operation === 'result') return json(res, 200, dnsActions.windowsResult(target, await body(req)));
    if (['apply', 'inspect'].includes(operation)) return json(res, 200, dnsActions.windowsGrant(target, operation, await body(req)));
    problem(404, 'Unknown Windows DNS runner operation');
  }
  if (iisRunnerRoute && req.method === 'POST') {
    const [, target] = iisRunnerRoute;
    allow(principal, target, 'collector');
    if (!writable()) problem(409, 'Restored coordinator is in reconcile-only mode');
    const operation = url.searchParams.get('operation');
    const input = await body(req);
    if (operation === 'result') return json(res, 200, iisDeployments.observe(target, input));
    if (['apply', 'inspect'].includes(operation)) return json(res, 200, iisDeployments.grant(target, operation, input));
    problem(404, 'Unknown IIS runner operation');
  }
  if (fleetReceipt && req.method === 'POST') {
    const [, target, operation] = fleetReceipt;
    if (operation === 'windows-dns-observation') {
      allow(principal, target, 'collector');
      if (!writable()) problem(409, 'Restored coordinator is in reconcile-only mode');
      return json(res, 200, dnsProviders.publishWindows(target, await body(req)));
    }
    if (principal.role === 'collector') allow(principal, target, 'collector');
    else allow(principal, target, 'operator');
    if (!writable()) problem(409, 'Restored coordinator is in reconcile-only mode');
    const input = await body(req);
    return json(res, 200, operation === 'windows-fleet-observation' ? windowsFleet.publish(target, input) :
      topology.publishWindowsStores(target, input, Date.now(), principal.role === 'collector'));
  }
  if (path === '/api/v1/session' && req.method === 'GET') return json(res, 200, { role: principal.role,
    targets: principal.targets.map(target => ({ id: target, integrations: setup.can(principal, target, 'integrations'),
      topology: setup.can(principal, target, 'topology'), access: principal.role === 'admin',
      issuerActions: ['operator', 'approver'].includes(principal.role) ? principal.role : null,
      dnsActions: ['operator', 'approver'].includes(principal.role) ? principal.role : null,
      keyActions: ['operator', 'approver'].includes(principal.role) ? principal.role : null, principal: principal.id })) });
  if (sessionEvidence) {
    const target = url.searchParams.get('target');
    if (!target) problem(400, 'Select an enrolled target');
    allow(principal, target);
    if (!principal.sessionEvidence) problem(409, 'Signed session evidence requires an OIDC access token');
    const scope = targets.get(target);
    return json(res, 200, seal({ schemaVersion: 1, kind: accessSessionKind, at: new Date().toISOString(),
      targetSha256: scope.selected.targetSha256, principal: principal.id, role: principal.role, credential: principal.sessionEvidence,
      ...(trust.coordinatorBuild && { coordinatorBuild: trust.coordinatorBuild }) }, scope.privateKey));
  }
  if (path === '/api/v1/releases' && req.method === 'GET') {
    return json(res, 200, { releases: store.list(principal.targets) });
  }
  if (adcsRunnerRoute && req.method === 'POST') {
    const [, target] = adcsRunnerRoute;
    allow(principal, target, 'collector');
    if (!writable()) problem(409, 'Restored coordinator is in reconcile-only mode');
    const operation = url.searchParams.get('operation');
    const input = await body(req);
    if (operation === 'result') {
      const record = adcsActions.observe(target, input);
      return json(res, 200, { status: record.status, requestId: record.requestId });
    }
    if (['submit', 'retrieve'].includes(operation)) return json(res, 200, adcsActions.grant(target, operation, input));
    problem(404, 'Unknown AD CS runner operation');
  }
  const estateSelection = path === '/api/v1/estate/export' && req.method === 'POST';
  if (((path === '/api/v1/estate' || path === '/api/v1/estate/export') && req.method === 'GET') || estateSelection) {
    if (estateSelection && url.search) problem(400, 'Selection exports use asset IDs without filters');
    const selection = estateSelection ? await body(req) : null;
    if (estateSelection) requireShape(selection, ['ids']);
    const target = url.searchParams.get('target') ?? '';
    if (target) allow(principal, target);
    const offset = url.searchParams.get('offset') ?? '0';
    if (!/^\d{1,8}$/.test(offset)) problem(400, 'Invalid inventory page');
    if (path.endsWith('/export') && url.searchParams.has('offset')) problem(400, 'Exports use filters without a page offset');
    const kind = url.searchParams.get('kind') ?? '';
    if (!kind || kind === 'windows') {
      for (const scopedTarget of target ? [target] : principal.targets) windowsFleet.ensureDirectoryIndex(scopedTarget);
    }
    const authorized = principal.targets.map(target => {
      const { selected, argo, deploymentBinding } = targets.get(target);
      return { target, scope: selected.targetSha256,
        ...(argo && { kubernetes: { application: argo.application, namespace: argo.destinationNamespace, binding: deploymentBinding } }) };
    });
    if (estateSelection) return json(res, 200, exportEstateSelection(store.db, authorized, selection.ids));
    const filters = { target, kind, coverage: url.searchParams.get('coverage') ?? '',
      search: url.searchParams.get('search') ?? '' };
    if (path.endsWith('/export')) return json(res, 200, exportEstate(store.db, authorized, filters));
    return json(res, 200, searchEstate(store.db, authorized, { ...filters, offset: Number(offset) }));
  }
  if (path === '/api/v1/inventory' && req.method === 'GET') {
    return json(res, 200, { targets: principal.targets.map(target => getInventory(store.db, targets.get(target))) });
  }
  if (path === '/api/v1/retirement-preview' && req.method === 'GET') {
    const fingerprints = url.searchParams.getAll('anchor');
    if (fingerprints.length > 1) problem(400, 'Choose one CA fingerprint');
    const inventory = principal.targets.map(target => getInventory(store.db, targets.get(target)));
    return json(res, 200, caRetirementPreview(inventory, fingerprints[0]));
  }
  if (path === '/api/v1/trust-workflows' && req.method === 'GET') {
    return json(res, 200, { targets: principal.targets.map(target => ({ target,
      discovery: discovery.status(target), notificationHealth: discovery.notificationHealth(target), ...trust.view(target) })) });
  }
  if (path === '/api/v1/trust-incidents' && req.method === 'GET') {
    const target = url.searchParams.get('target') ?? '';
    if (target) allow(principal, target);
    const offset = url.searchParams.get('offset') ?? '0';
    if (!/^\d{1,8}$/.test(offset)) problem(400, 'Invalid incident page');
    return json(res, 200, trust.incidentInbox(principal.targets, { target, offset: Number(offset),
      state: url.searchParams.get('state') ?? 'open', owner: (url.searchParams.get('owner') ?? '').trim(),
      search: (url.searchParams.get('search') ?? '').trim() }));
  }
  const impactTarget = /^\/api\/v1\/trust-settings\/([a-z][a-z0-9-]{0,62})\/impact$/.exec(path)?.[1];
  if (impactTarget && (req.method === 'GET' || req.method === 'POST')) {
    allow(principal, impactTarget);
    if (req.method === 'GET') return json(res, 200, { subjects: currentImpactSubjects(trust, topology, impactTarget) });
    return json(res, 200, impactReport(trust, topology, impactTarget, await body(req)));
  }
  const graphRoute = /^\/api\/v1\/trust-settings\/([a-z][a-z0-9-]{0,62})\/(graph|graph-impact)$/.exec(path);
  if (graphRoute) {
    const [, target, action] = graphRoute;
    allow(principal, target);
    const id = url.searchParams.get('workflow');
    if (req.method === 'GET' && action === 'graph') {
      if (!id) return json(res, 200, { workflows: trust.list(target).map(({ id, name }) => ({ id, name })) });
      return json(res, 200, graph.view(target, id));
    }
    if (req.method === 'POST' && action === 'graph-impact') return json(res, 200, graph.report(target, id, await body(req)));
    if (req.method === 'POST' && action === 'graph') {
      if (!writable()) problem(409, 'Restored coordinator is in reconcile-only mode');
      if (!setup.can(principal, target, 'topology')) problem(403, 'Topology editing access is required');
      return json(res, 200, graph.configure(target, id, principal.id, await body(req)));
    }
    problem(404, 'Unknown trust graph endpoint');
  }
  const transitionsTarget = /^\/api\/v1\/trust-settings\/([a-z][a-z0-9-]{0,62})\/transitions$/.exec(path)?.[1];
  if (transitionsTarget && (req.method === 'GET' || req.method === 'POST')) {
    allow(principal, transitionsTarget);
    if (req.method === 'GET') return json(res, 200, { workflows: trust.list(transitionsTarget).map(({ id, name, policy }) => ({ id, name, policy })) });
    return json(res, 200, transitionReport(trust, transitionsTarget, await body(req)));
  }
  const settingsRoute = /^\/api\/v1\/trust-settings\/([a-z][a-z0-9-]{0,62})\/(integrations|integration-history|access|topology|discover|issuers|refresh-issuer|certificate-transparency-report|google-ca-report|acm-discovery|issuer-action|issuer-renewal|issuer-write-access|adcs-observation|adcs-action|adcs-action-access|windows-fleet|windows-fleet-search|windows-fleet-enroll|windows-fleet-report|windows-dns-report|iis-deployments|iis-deployment|cbom|managed-keys|refresh-key|managed-key-access|managed-key-action|managed-key-discovery|dns-providers|dns-provider-discovery|dns-provider-refresh|dns-provider-association|dns-write-access|dns-action|risk-advisories)$/.exec(path);
  if (settingsRoute) {
    const [, target, action] = settingsRoute;
    allow(principal, target);
    if (action === 'risk-advisories') {
      if (principal.role === 'collector') problem(403, 'Review access is required');
      const advisory = url.searchParams.get('advisory');
      const mayReview = writable() && principal.role === 'operator' && setup.can(principal, target, 'topology');
      if (req.method === 'GET') {
        if (url.searchParams.has('notification')) return json(res, 200, risk.notificationEvidence(target, url.searchParams.get('notification')));
        if (advisory) return json(res, 200, risk.report(target, advisory, Number(url.searchParams.get('offset') ?? 0)));
        return json(res, 200, { reviewed: risk.list(target), ...(mayReview && { reviewTemplate: cirgAdvisory(), notify: true }) });
      }
      if (req.method === 'POST') {
        if (!mayReview) problem(403, 'Operator and topology review access are required');
        const operation = url.searchParams.get('operation');
        if (operation === 'review') return json(res, 201, risk.review(target, principal.id, await body(req)));
        if (operation === 'notify') return json(res, 200, risk.notify(target, principal.id, await body(req)));
      }
      problem(404, 'Unknown risk advisory operation');
    }
    if (action === 'access' && principal.role !== 'admin') problem(403, 'Target admin access is required');
    if (['integrations', 'integration-history', 'discover'].includes(action) && !setup.can(principal, target, 'integrations')) {
      problem(403, 'Integration management access is required');
    }
    if (req.method === 'GET') {
      if (action === 'integrations') return json(res, 200, { ...setup.view(target), discovery: discovery.status(target) });
      if (action === 'integration-history') return json(res, 200, setup.integrationHistory(target));
      if (action === 'access') return json(res, 200, { principals: setup.access(target, principals) });
      if (action === 'topology') return json(res, 200, topology.map(target));
      if (action === 'windows-fleet') return json(res, 200, windowsFleet.view(target, setup.can(principal, target, 'topology') ||
        setup.can(principal, target, 'integrations'), Date.now(), !url.searchParams.has('summary')));
      if (action === 'windows-fleet-search') return json(res, 200, windowsFleet.searchHosts(target, {
        search: url.searchParams.get('search') ?? '', source: url.searchParams.get('source') ?? '',
        offset: Number(url.searchParams.get('offset') ?? 0),
      }));
      if (action === 'windows-fleet-report') return json(res, 200, windowsFleet.report(target, url.searchParams.get('fingerprint'), Date.now(),
        Number(url.searchParams.get('offset') ?? 0)));
      if (action === 'iis-deployments') return json(res, 200, iisDeployments.view(target));
      if (action === 'iis-deployment') return json(res, 200, iisDeployments.report(target, url.searchParams.get('id')));
      if (action === 'dns-providers') {
        const view = dnsProviders.view(target, Date.now(), url.searchParams.get('zone'));
        const editable = setup.can(principal, target, 'integrations');
        if (!editable && view.sources) {
          view.route53Roles = [];
          view.windowsDnsSigners = [];
        }
        return json(res, 200, view.sources ? { ...view, actionAccess: dnsActions.access(target, view.sources, editable), actions: dnsActions.list(target) } : view);
      }
      if (action === 'windows-dns-report') return json(res, 200, dnsProviders.windowsReceipt(target, url.searchParams.get('source')));
      if (action === 'dns-action') return json(res, 200, dnsActions.report(target, url.searchParams.get('id')));
      if (action === 'managed-keys') {
        const view = managedKeys.view(target);
        if (!setup.can(principal, target, 'integrations')) view.awsRoles = [];
        return json(res, 200, { ...view, actionAccess: keyActions.access(target, setup.can(principal, target, 'integrations')),
          actions: keyActions.list(target) });
      }
      if (action === 'managed-key-action') return json(res, 200, keyActions.report(target, url.searchParams.get('id')));
      if (action === 'cbom') {
        const format = url.searchParams.get('format');
        const paired = format === 'evidence';
        const signed = paired || format === 'signed';
        const workflows = url.searchParams.getAll('workflow');
        if ((paired || workflows.length) && (workflows.length !== 1 || !identifier.test(workflows[0]))) problem(400, 'Choose one confirmed workflow');
        const [workflowId] = workflows;
        const capture = () => {
          const now = Date.now();
          const inventory = inventoryCbom(trust, topology, target, now, store.artifactInventory(target, now),
            managedKeys.view(target, now).sources, signed, { workflowId });
          if (paired) return captureWorkflowCbom(trust, target, workflowId, inventory, now);
          if (!signed) return inventory;
          return signCbom(inventory.bom, trust.scope(target), inventory.mtlsReceipts, trust.coordinatorBuild);
        };
        return json(res, 200, paired ? trust.transaction(capture, { deferred: true }) : capture());
      }
      if (action === 'issuers') {
        const canEdit = setup.can(principal, target, 'integrations');
        const providers = issuerLifecycle.state(target).map(source => {
          if (source.kind === 'adcs') {
            const access = adcsActions.access(target, source.id);
            return access ? { ...source, adcsAccess: { ...access, active: access.providerRevision === source.revision } } : source;
          }
          const access = issuerActions.access(target, source.id);
          if (source.kind === 'aws-acm') {
            const roles = acmInventory.roles(target).includes(source.aws.roleArn) ? acmInventory.actionRoles(target, source.aws) : [];
            return { ...source, ...(canEdit && { acmWriteRoles: roles }), ...(access?.awsRole && { actionAccess: {
              revision: access.revision, active: access.providerRevision === source.revision && roles.includes(access.awsRole),
              issuerFingerprint: access.issuerFingerprint, privateCaEnabled: Boolean(access.privateCa), publicAcmEnabled: Boolean(access.publicAcm),
              ...(canEdit && { awsRole: access.awsRole, issuerCertificate: access.issuerCertificate, privateCa: access.privateCa }),
            } }) };
          }
          if (source.kind === 'azure-key-vault') return !access ? source : { ...source, actionAccess: {
            revision: access.revision, active: access.providerRevision === source.revision,
            issuerFingerprint: access.issuerFingerprint,
            ...(canEdit && { clientId: access.clientId, issuerCertificate: access.issuerCertificate }),
          } };
          if (source.kind === 'acme') return !access ? source : { ...source, actionAccess: {
            revision: access.revision, active: access.providerRevision === source.revision,
            issuerFingerprint: access.issuerFingerprint, ...(canEdit && { issuerCertificate: access.issuerCertificate }),
          } };
          if (source.kind === 'google-ca') return !access ? source : { ...source, actionAccess: {
            revision: access.revision, active: access.providerRevision === source.revision,
            issuerFingerprint: access.issuerFingerprint, ...(access.allowIssue && { allowIssue: true }),
            ...(canEdit && { serviceAccount: access.serviceAccount, issuerCertificate: access.issuerCertificate }),
          } };
          if (!access || !['vault-pki', 'digicert'].includes(source.kind)) return source;
          const { revision, providerRevision, issuerFingerprint, role, ttlHours, allowRevoke, allowReissue, issuerCertificate, crlUrl,
            initialIssue, initialOrder } = access;
          return { ...source, actionAccess: { revision, active: providerRevision === source.revision,
            issuerFingerprint, role, ttlHours, allowRevoke, ...(source.kind === 'digicert' && { allowReissue }),
            ...(initialIssue && { initialIssue }),
            ...(initialOrder && { initialOrder }),
            ...(canEdit && { issuerCertificate, crlUrl }) } };
        });
        return json(res, 200, { storageReady: Boolean(setup.key), targetSha256: setup.scope(target), issuers: providers,
          actions: issuerActions.list(target), adcsActions: adcsActions.list(target),
          renewals: certificateRenewals.view(target),
          ...(canEdit && { adcsRunnerKeys: trust.scope(target).trust.evidenceKeys.map(evidenceKeyId), acmRoles: acmInventory.roles(target),
            ctDomains: [...new Set(issuerLifecycle.ctBindings(target).map(row => row.domain))].sort() }) });
      }
      if (action === 'certificate-transparency-report') return json(res, 200, issuerLifecycle.ctReport(target, url.searchParams.get('source')));
      if (action === 'google-ca-report') return json(res, 200, issuerLifecycle.googleCaReport(target, url.searchParams.get('source')));
      if (action === 'issuer-action') return json(res, 200, issuerActions.report(target, url.searchParams.get('id')));
      if (action === 'issuer-renewal' && url.searchParams.get('operation') === 'evidence') {
        return json(res, 200, certificateRenewals.evidence(target, url.searchParams.get('id')));
      }
      if (action === 'issuer-renewal' && url.searchParams.get('operation') === 'progress') {
        const format = url.searchParams.get('format');
        if (format !== null && format !== 'review') problem(400, 'Choose signed renewal progress or format=review');
        const now = Date.now();
        const evidence = certificateRenewals.progress(target, url.searchParams.get('id'), now);
        return json(res, 200, format === 'review' ? {
          evidence, review: verifyTrustExport(evidence, 'certificate-renewal-progress', trust.scope(target), new Map(), now),
        } : evidence);
      }
      if (action === 'adcs-action') return json(res, 200, adcsActions.report(target, url.searchParams.get('id')));
    }
    if (req.method === 'POST') {
      if (!writable()) problem(409, 'Restored coordinator is in reconcile-only mode');
      if (action === 'topology' && !setup.can(principal, target, 'topology')) problem(403, 'Topology editing access is required');
      if (action === 'dns-provider-association' && !setup.can(principal, target, 'topology')) problem(403, 'Topology editing access is required');
      if (action === 'adcs-observation') allow(principal, target, 'operator');
      if (action === 'windows-fleet' && !setup.can(principal, target, 'integrations')) problem(403, 'Integration management access is required');
      if (action === 'windows-fleet-enroll' && !setup.can(principal, target, 'topology')) problem(403, 'Topology editing access is required');
      if (['issuers', 'refresh-issuer', 'acm-discovery', 'issuer-write-access', 'adcs-action-access', 'managed-keys', 'refresh-key', 'managed-key-access', 'managed-key-discovery'].includes(action) &&
        !setup.can(principal, target, 'integrations')) {
        problem(403, 'Integration management access is required');
      }
      if (['dns-providers', 'dns-provider-discovery', 'dns-provider-refresh', 'dns-write-access'].includes(action) && !setup.can(principal, target, 'integrations')) {
        problem(403, 'Integration management access is required');
      }
      const input = await body(req);
      if (action === 'iis-deployment') {
        const operation = url.searchParams.get('operation');
        const id = url.searchParams.get('id');
        if (operation === 'approve') {
          allow(principal, target, 'approver');
          return json(res, 200, iisDeployments.approve(target, id, principal, input));
        }
        allow(principal, target, 'operator');
        if (operation === 'propose') return json(res, 201, iisDeployments.propose(target, principal, input));
        requireShape(input, []);
        if (['queue', 'cancel'].includes(operation)) return json(res, 200, iisDeployments.control(target, id, principal, operation));
        problem(404, 'Unknown IIS deployment operation');
      }
      if (action === 'windows-fleet') {
        windowsFleet.configure(target, principal.id, input);
        return json(res, 200, windowsFleet.view(target, true));
      }
      if (action === 'windows-fleet-enroll') {
        windowsFleet.enroll(target, principal.id, input);
        return json(res, 200, windowsFleet.view(target, true));
      }
      if (action === 'adcs-action-access') {
        adcsActions.configure(target, principal.id, input);
        return json(res, 200, { access: adcsActions.access(target, input.provider) });
      }
      if (action === 'adcs-action') {
        const operation = url.searchParams.get('operation');
        const id = url.searchParams.get('id');
        if (operation === 'approve') {
          allow(principal, target, 'approver');
          return json(res, 200, adcsActions.approve(target, id, principal, input));
        }
        allow(principal, target, 'operator');
        if (operation === 'propose') return json(res, 201, await adcsActions.propose(target, principal, input));
        requireShape(input, []);
        if (['queue', 'cancel'].includes(operation)) return json(res, 200, adcsActions.control(target, id, principal, operation));
        problem(404, 'Unknown AD CS action');
      }
      if (action === 'dns-write-access') {
        dnsActions.configure(target, principal.id, input);
        return json(res, 200, { actionAccess: dnsActions.access(target, dnsProviders.view(target).sources, true) });
      }
      if (action === 'dns-provider-association') {
        dnsProviders.bind(target, principal.id, input);
        return json(res, 200, { saved: true });
      }
      if (action === 'dns-action') {
        const operation = url.searchParams.get('operation');
        const id = url.searchParams.get('id');
        if (operation === 'approve') {
          allow(principal, target, 'approver');
          return json(res, 200, dnsActions.approve(target, id, principal, input));
        }
        allow(principal, target, 'operator');
        if (operation === 'propose') return json(res, 201, await dnsActions.propose(target, principal, input));
        if (operation === 'prepare-retirement') return json(res, 201, await dnsActions.retire(target, id, principal, input));
        requireShape(input, []);
        if (operation === 'request-retirement') return json(res, 201, await dnsActions.retire(target, id, principal, null));
        if (operation === 'execute') return json(res, 200, await dnsActions.execute(target, id, principal));
        if (operation === 'reconcile') return json(res, 200, await dnsActions.reconcile(target, id, principal));
        if (operation === 'cancel') return json(res, 200, dnsActions.cancel(target, id, principal));
        problem(404, 'Unknown DNS action');
      }
      if (action === 'dns-providers') {
        dnsProviders.configure(target, principal.id, input);
        if (input.configuration && input.configuration.kind !== 'windows-dns') void dnsProviders.refresh(target, input.id).catch(() => {});
        return json(res, 200, dnsProviders.view(target));
      }
      if (action === 'dns-provider-discovery') {
        try {
          return json(res, 200, await dnsProviders.discover(target, input));
        } catch (error) {
          if (error.code === 'ERR_ASSERTION') throw error;
          problem(502, input.kind === 'route53' ? 'Could not discover Route 53 zones. Check the inventory role and ListHostedZones access.' :
            input.kind === 'azure-dns' ? 'Could not discover Azure DNS zones. Check the Entra application and subscription read access.' :
            'Could not discover Cloudflare DNS zones. Check the account and the read token.');
        }
      }
      if (action === 'dns-provider-refresh') {
        requireShape(input, ['id']);
        void dnsProviders.refresh(target, input.id).catch(() => {});
        return json(res, 202, { refreshing: true });
      }
      if (action === 'managed-key-discovery') {
        try {
          return json(res, 200, await managedKeys.discover(target, input));
        } catch (error) {
          if (error.code === 'ERR_ASSERTION') throw error;
          problem(502, 'Could not discover AWS KMS aliases. Check the enrolled role, ListAliases access, and Region.');
        }
      }
      if (action === 'managed-key-access') {
        keyActions.configure(target, principal.id, input);
        return json(res, 200, { actionAccess: keyActions.access(target, true) });
      }
      if (action === 'managed-key-action') {
        const operation = url.searchParams.get('operation');
        const id = url.searchParams.get('id');
        if (operation === 'propose') {
          allow(principal, target, 'operator');
          return json(res, 201, await keyActions.propose(target, principal, input));
        }
        if (operation === 'approve') {
          allow(principal, target, 'approver');
          return json(res, 200, keyActions.approve(target, id, principal, input));
        }
        allow(principal, target, 'operator');
        requireShape(input, []);
        if (operation === 'execute') return json(res, 200, await keyActions.execute(target, id, principal));
        if (operation === 'reconcile') return json(res, 200, await keyActions.reconcile(target, id, principal));
        if (operation === 'cancel') return json(res, 200, keyActions.cancel(target, id, principal));
        problem(404, 'Unknown managed key action');
      }
      if (action === 'managed-keys') {
        managedKeys.configure(target, principal.id, input);
        if (input.configuration) void managedKeys.refresh(target, input.id).catch(() => {});
        return json(res, 200, managedKeys.view(target));
      }
      if (action === 'refresh-key') {
        requireShape(input, ['id']);
        await managedKeys.refresh(target, input.id);
        return json(res, 200, managedKeys.view(target));
      }
      if (action === 'issuer-write-access') {
        issuerActions.configure(target, principal.id, input);
        return json(res, 200, { configured: input.configuration !== null });
      }
      if (action === 'issuer-renewal') {
        allow(principal, target, 'operator');
        const operation = url.searchParams.get('operation');
        if (operation === 'schedule') return json(res, 200, certificateRenewals.configure(target, principal, input));
        if (operation === 'advance') return json(res, 200, certificateRenewals.advance(target, principal, url.searchParams.get('id'), input));
        if (operation === 'propose') return json(res, 201, await certificateRenewals.propose(target, principal, url.searchParams.get('id'), input));
        problem(404, 'Unknown certificate renewal operation');
      }
      if (action === 'issuer-action') {
        const operation = url.searchParams.get('operation');
        const id = url.searchParams.get('id');
        if (operation === 'propose') {
          allow(principal, target, 'operator');
          return json(res, 201, await issuerActions.propose(target, principal, input));
        }
        if (operation === 'approve') {
          allow(principal, target, 'approver');
          return json(res, 200, issuerActions.approve(target, id, principal, input));
        }
        allow(principal, target, 'operator');
        if (operation === 'download-azure-csr') {
          requireShape(input, []);
          return json(res, 200, await issuerActions.azureCsr(target, id, principal));
        }
        if (operation === 'prepare-azure-merge') {
          requireShape(input, ['certificate']);
          return json(res, 200, await issuerActions.prepareAzureMerge(target, id, principal, input.certificate));
        }
        if (operation === 'execute-azure-merge') {
          requireShape(input, []);
          const result = await issuerActions.executeAzureMerge(target, id, principal);
          if (result.status === 'provider-applied') void issuerLifecycle.refresh(target, result.proposal.provider).catch(() => {});
          return json(res, 200, result);
        }
        if (operation === 'cancel') {
          requireShape(input, []);
          return json(res, 200, issuerActions.cancel(target, id, principal));
        }
        if (operation === 'execute' || operation === 'reconcile') {
          requireShape(input, operation === 'execute' ? [] : ['serial']);
          const result = operation === 'execute' ? await issuerActions.execute(target, id, principal) :
            await issuerActions.reconcile(target, id, principal, input.serial);
          if (result.status === 'provider-applied') void issuerLifecycle.refresh(target, result.proposal.provider).catch(() => {});
          return json(res, 200, result);
        }
        problem(404, 'Unknown issuer action');
      }
      if (action === 'integrations') {
        const configuration = setup.save(target, principal.id, input);
        discovery.reconfigure(target);
        return json(res, 200, { ...configuration, discovery: discovery.status(target) });
      }
      if (action === 'access') return json(res, 200, { principals: setup.grant(target, principal.id, input, principals) });
      if (action === 'topology') return json(res, 200, topology.edit(target, principal.id, input));
      if (action === 'adcs-observation') return json(res, 200, issuerLifecycle.publishAdcs(target, input));
      if (action === 'acm-discovery') {
        try {
          return json(res, 200, await acmInventory.discover(target, input));
        } catch (error) {
          if (error.code === 'ERR_ASSERTION') throw error;
          problem(502, 'Could not discover ACM certificates. Check the enrolled role and Region.');
        }
      }
      if (action === 'issuers') {
        issuerLifecycle.configure(target, principal.id, input);
        if (input.provider && input.provider.kind !== 'adcs') void issuerLifecycle.refresh(target, input.id).catch(() => {});
        return json(res, 200, { issuers: issuerLifecycle.state(target) });
      }
      if (action === 'refresh-issuer') {
        requireShape(input, ['id']);
        const provider = issuerLifecycle.providers(target).find(item => item.id === input.id);
        if (!provider) problem(404, 'Unknown issuer connection');
        if (provider.config.kind === 'adcs') problem(409, 'Run the Windows AD CS collector to refresh this source');
        void issuerLifecycle.refresh(target, input.id).catch(() => {});
        return json(res, 202, { refreshing: true });
      }
      if (action === 'discover') {
        requireShape(input, []);
        return json(res, 202, refreshDiscovery(target));
      }
    }
    problem(404, 'Unknown trust settings endpoint');
  }
  if (path === '/api/v1/trust-rollouts' && req.method === 'GET') {
    return json(res, 200, { rollouts: rollouts.list(principal) });
  }
  const rolloutExport = /^\/api\/v1\/trust-rollouts\/([a-f0-9]{64})\/export$/.exec(path)?.[1];
  if (rolloutExport && req.method === 'GET') {
    const format = url.searchParams.get('format');
    if (format !== null && format !== 'review') problem(400, 'Choose signed rollout evidence or format=review');
    return json(res, 200, format === 'review' ? rollouts.reviewEvidence(rolloutExport, principal) : rollouts.export(rolloutExport, principal));
  }
  const rolloutAuthorization = /^\/api\/v1\/trust-rollouts\/([a-f0-9]{64})\/rotation-authorization$/.exec(path)?.[1];
  if (rolloutAuthorization && req.method === 'GET') {
    return json(res, 200, rollouts.rotationRequest(rolloutAuthorization, principal, url.searchParams.get('type')));
  }
  if (rolloutAuthorization && req.method === 'POST') {
    if (principal.role !== 'approver') problem(403, 'Approver access is required');
    if (!writable()) problem(409, 'Restored coordinator is in reconcile-only mode');
    return json(res, 200, rollouts.authorizeRotation(rolloutAuthorization, principal, await body(req)));
  }
  const rolloutTransition = /^\/api\/v1\/trust-rollouts\/([a-f0-9]{64})\/transition-approval$/.exec(path)?.[1];
  if (rolloutTransition && req.method === 'POST') {
    if (principal.role !== 'approver') problem(403, 'Approver access is required');
    if (!writable()) problem(409, 'Restored coordinator is in reconcile-only mode');
    return json(res, 200, rollouts.authorizeTransition(rolloutTransition, principal, await body(req)));
  }
  const rolloutReplacement = /^\/api\/v1\/trust-rollouts\/([a-f0-9]{64})\/replace-wave$/.exec(path)?.[1];
  if (rolloutReplacement && req.method === 'POST') {
    if (principal.role !== 'operator') problem(403, 'Operator access is required');
    if (!writable()) problem(409, 'Restored coordinator is in reconcile-only mode');
    return json(res, 200, rollouts.replaceWave(rolloutReplacement, principal, await body(req)));
  }
  const rolloutWithdrawal = /^\/api\/v1\/trust-rollouts\/([a-f0-9]{64})\/withdraw-wave$/.exec(path)?.[1];
  if (rolloutWithdrawal && req.method === 'POST') {
    if (principal.role !== 'operator') problem(403, 'Operator access is required');
    if (!writable()) problem(409, 'Restored coordinator is in reconcile-only mode');
    return json(res, 200, rollouts.withdraw(rolloutWithdrawal, principal, await body(req), req.headers['idempotency-key']));
  }
  const rolloutCompletion = /^\/api\/v1\/trust-rollouts\/([a-f0-9]{64})\/complete$/.exec(path)?.[1];
  if (rolloutCompletion && req.method === 'POST') {
    if (principal.role !== 'operator') problem(403, 'Operator access is required');
    if (!writable()) problem(409, 'Restored coordinator is in reconcile-only mode');
    requireShape(await body(req), []);
    return json(res, 200, rollouts.complete(rolloutCompletion, principal));
  }
  if (workflowRoute) {
    const [, target, id, action] = workflowRoute;
    const topologyAction = (id === 'bind-ci' && !action) || action === 'confirm';
    const routingPreflight = req.method === 'POST' && action === 'pilot-routing-preflight';
    allow(principal, target, req.method === 'POST' && !topologyAction && !routingPreflight && principal.role !== 'collector' ? 'operator' : undefined);
    if (routingPreflight) {
      const scope = trust.scope(target);
      const document = await body(req);
      const approval = openPilotEnrollment(document, scope);
      return json(res, 200, signPilotRoutingPreflight(document, approval, trust.workflow(target, id), {
        config: setup.effective(target), writable: writable(), scope, coordinatorBuild: trust.coordinatorBuild,
      }));
    }
    if (req.method === 'GET' && !id) {
      return json(res, 200, { target, discovery: discovery.status(target), notificationHealth: discovery.notificationHealth(target), ...trust.view(target) });
    }
    if (req.method === 'GET' && id === 'discovery-health' && !action) return json(res, 200, discovery.report(target));
    if (req.method === 'GET' && id === 'notification-health' && !action) return json(res, 200, discovery.notificationReport(target));
    if (req.method === 'GET' && action === 'history') {
      const workflow = trust.workflow(target, id);
      return json(res, 200, trust.history(target, id, workflow.policy, url.searchParams.get('path')));
    }
    if (req.method === 'GET' && action === 'incident') {
      const report = trust.incidentResponse(target, id, url.searchParams.get('id'));
      report.response.reconcileOnly = !writable();
      const queueOperator = report.events.at(-1).open && !report.response.reconcileOnly ? principal : null;
      report.response.rollbackRequests = iisDeployments.incidentRollbackRequests(target, report.id, queueOperator);
      if (principal.role === 'operator' && !report.response.reconcileOnly) {
        report.response.windowsRollbacks = iisDeployments.incidentRollbackCandidates(target, id, report);
      }
      return json(res, 200, report);
    }
    if (req.method === 'GET' && action === 'incident-rollbacks') {
      const incident = trust.latestIncidentEvent(target, id, url.searchParams.get('id'));
      const reconcileOnly = !writable();
      const queueOperator = incident.open && !reconcileOnly ? principal : null;
      const requests = iisDeployments.incidentRollbackRequests(target, incident.id, queueOperator)
        .map(({ proposal, status, canQueue }) => ({ id: proposal.id, status, canQueue }));
      return json(res, 200, { open: incident.open, reconcileOnly, requests });
    }
    if (req.method === 'GET' && action === 'incident-export') return json(res, 200, trust.exportIncident(target, id, url.searchParams.get('id')));
    if (req.method === 'GET' && action === 'incident-window') {
      if (!writable()) problem(409, 'Reconcile the restored coordinator before exporting a complete incident window');
      const carryIn = url.searchParams.get('includeCarryIn');
      const checkpoints = url.searchParams.get('includeCheckpoints');
      if (carryIn !== null && carryIn !== 'true') problem(400, 'Use includeCarryIn=true for incidents already open at the window start');
      if (checkpoints !== null && checkpoints !== 'true') problem(400, 'Use includeCheckpoints=true for signed checkpoint digests');
      return json(res, 200, trust.incidentWindow(target, id, url.searchParams.get('from'), url.searchParams.get('to'),
        Date.now(), { includeCarryIn: carryIn === 'true', includeCheckpoints: checkpoints === 'true' }));
    }
    if (req.method === 'GET' && action === 'health-export') return json(res, 200, trust.healthReport(target, id));
    if (req.method === 'GET' && action === 'federated-cache') return json(res, 200, trust.federatedCacheReport(target, id));
    if (req.method === 'GET' && action === 'runtime-report') return json(res, 200, trust.runtimeReport(target, id, Date.now(),
      { includeWindowReceipts: url.searchParams.get('includeWindowReceipts') === 'true' }));
    if (req.method === 'GET' && action === 'consumer-report') return json(res, 200, trust.consumerReport(target, id));
    if (req.method === 'GET' && action === 'consumer-review') return json(res, 200, trust.currentConsumerEvidence(target, id));
    if (req.method === 'POST') {
      if (!writable()) problem(409, 'Restored coordinator is in reconcile-only mode');
      if (topologyAction && !setup.can(principal, target, 'topology')) problem(403, 'Topology editing access is required');
      if (id === 'discover' && !action) {
        return json(res, 202, refreshDiscovery(target));
      }
      const input = await body(req);
      if (id === 'bind-ci' && !action) {
        if (!setup.effective(target)) problem(409, 'Configure Dynatrace and ServiceNow for this target');
        const binding = trust.bind(target, principal.id, input);
        discovery.reconfigure(target);
        return json(res, 200, binding);
      }
      if (action === 'confirm') return json(res, 200, trust.confirm(target, id, principal.id, input));
      if (action === 'monitor') return json(res, 200, trust.monitor(target, id, principal.id, input));
      if (action === 'check') return json(res, 200, trust.observe(target, id, input));
      if (action === 'outcome') return json(res, 200, trust.observeOutcome(target, id, input));
      if (action === 'verifier') return json(res, 200, trust.observeDecision(target, id, input));
      if (action === 'federated-cache') return json(res, 200, trust.observeFederatedCache(target, id, input));
      if (action === 'consumer') return json(res, 200, trust.observeConsumer(target, id, input));
      if (action === 'consumer-runtime') return json(res, 200, trust.observeConsumerRuntime(target, id, input));
      if (action === 'telemetry') return json(res, 200, trust.observeTelemetry(target, id, input));
      if (action === 'graph-source') return json(res, 200, graph.observe(target, id, input));
      if (action === 'incident') return json(res, 200, trust.respond(target, id, principal.id, input));
      if (action === 'incident-rollback') {
        allow(principal, target, 'operator');
        return json(res, 201, iisDeployments.proposeIncidentRollback(target, id, principal, input));
      }
      if (action === 'incident-rollback-queue') {
        allow(principal, target, 'operator');
        return json(res, 200, iisDeployments.queueIncidentRollback(target, id, principal, input));
      }
      if (action === 'rollout') return json(res, 200, rollouts.create(target, id, principal, input));
      if (action === 'rehearse') {
        requireShape(input, ['policy', 'since']);
        return json(res, 200, trust.rehearse(target, id, input.policy, input.since));
      }
    }
    problem(404, 'Unknown trust operations endpoint');
  }
  const inventoryTarget = /^\/api\/v1\/inventory\/([a-z][a-z0-9-]{0,62})$/.exec(path)?.[1];
  if (inventoryTarget && req.method === 'POST') {
    allow(principal, inventoryTarget, 'operator');
    const document = await body(req);
    const guard = store.restoration();
    if (guard && !guard.reconciled_at) problem(409, 'Restored coordinator is in reconcile-only mode');
    return json(res, 200, saveInventory(store.db, targets.get(inventoryTarget), document));
  }
  const idempotency = req.headers['idempotency-key'];
  const holdTarget = /^\/api\/v1\/policy-holds\/([a-z][a-z0-9-]{0,62})$/.exec(path)?.[1];
  if (holdTarget && req.method === 'GET') {
    allow(principal, holdTarget);
    return json(res, 200, { holds: store.policyHolds(holdTarget) });
  }
  if (holdTarget && req.method === 'POST') {
    allow(principal, holdTarget, 'operator');
    const input = await body(req);
    requireShape(input, ['hold']);
    return json(res, 200, store.applyPolicyHold({ target: holdTarget, actor: principal.id, principals,
      hold: input.hold, idempotency }));
  }
  if (path === '/api/v1/releases' && req.method === 'POST') {
    const input = await body(req);
    requireShape(input, ['target', 'proposal']);
    allow(principal, input.target, 'operator');
    return json(res, 200, store.append({ target: input.target, actor: principal.id, action: 'propose',
      data: input.proposal, idempotency }));
  }
  const [, , , type, id, action, excess] = path.split('/');
  if (type !== 'releases' || !releaseId.test(id ?? '') || excess !== undefined) problem(404, 'Unknown release endpoint');
  const history = store.read(id, principal.targets);
  if (!history) problem(404, 'Unknown release');
  const { state } = history;
  if (req.method === 'GET') {
    if (!action) return json(res, 200, { ...summary(state), timeline: history.timeline, proposal: {
      sourceCommit: state.proposal.sourceCommit, baselineGit: state.proposal.baselineGit, candidateGit: state.proposal.candidateGit,
      expectedRevision: state.proposal.expectedRevision, baselineRevision: state.baselineRevision,
      ...(state.profile === rsaRetirementProfile && { baselineVerdict: state.baselineVerdict,
        recoveryGit: state.proposal.recoveryGit, recoveryRevision: state.proposal.recoveryRevision,
        ...(state.proposal.policyEpoch && { policyEpoch: state.proposal.policyEpoch }) }),
    } });
    if (action === 'export') return json(res, 200, store.export(id));
    if (action === 'verification') return json(res, 200, history.scope.verification);
    if (action === 'approval-request') {
      allow(principal, state.target, 'approver');
      return json(res, 200, { releaseId: id, targetSha256: state.targetSha256, proposalSha256: state.proposalSha256,
        ...(state.profile === rsaRetirementProfile || state.artifact ? { proposal: state.proposal } : { baseline: state.proposal.baseline }) });
    }
  }
  if (req.method === 'POST' && Object.hasOwn(permissions, action)) {
    allow(principal, state.target, permissions[action]);
    const data = await body(req);
    if (action === 'approve') {
      const { signer } = openSignedEnvelope(data.approval, 'release-approval', history.scope.trust.approvalKeys);
      if (signer !== principal.approvalKeyId) problem(403, 'Approval used a different reviewer key');
    }
    return json(res, 200, store.append({ id, target: state.target, actor: principal.id, action, data, idempotency }));
  }
  problem(404, 'Unknown endpoint');
}

let reconciling = false;
async function reconcile() {
  if (reconciling) return;
  reconciling = true;
  try {
    for (const state of store.pending()) {
      const scope = targets.get(state.target);
      try {
        const receipt = await reconcileArgo(scope.argo, state.intent, () => store.assertDispatch(state));
        if (receipt) store.append({ id: state.releaseId, target: state.target, actor: 'deployment-worker',
          action: 'receipt', data: receipt, idempotency: hash({ receipt: state.intent.operationId }) });
      } catch (err) {
        process.stderr.write('Argo CD reconciliation deferred for ' + state.releaseId + ': ' +
          (err.code === 'ERR_ASSERTION' ? err.message.split('\n')[0] : 'check the operator-side Kubernetes connection') + '\n');
      }
    }
  } finally {
    reconciling = false;
  }
}

const options = { requestTimeout: 20000 };
const server = certFile
  ? createHttpsServer({ ...options, cert: readFileSync(certFile), key: readFileSync(keyFile), minVersion: 'TLSv1.3' })
  : createServer(options);
server.on('request', async (req, res) => {
  try {
    await handle(req, res);
  } catch (error) {
    if (res.destroyed) return;
    const expected = error instanceof RequestError || error.code === 'ERR_ASSERTION';
    if (!expected) process.stderr.write('Internal release coordinator error\n');
    json(res, error.status ?? (expected ? 409 : 500), { error: expected ? error.message.split('\n')[0] : 'Internal coordinator error' });
  }
});
server.listen(port, host, () => process.stdout.write('Trustspan release coordinator listening on port ' + server.address().port + '\n'));
const interval = setInterval(() => {
  reconcile().catch(() => process.stderr.write('Release reconciliation deferred\n'));
  discovery.tick().catch(() => process.stderr.write('Trust monitoring reconciliation deferred\n'));
  issuerLifecycle.tick(targets.keys());
  issuerActions.tick(targets.keys());
  try { certificateRenewals.tick(targets.keys()); }
  catch { process.stderr.write('Certificate renewal scheduling deferred\n'); }
  managedKeys.tick(targets.keys());
  keyActions.tick(targets.keys());
  dnsProviders.tick(targets.keys());
  estateWorkloads.tick().catch(() => process.stderr.write('Kubernetes estate refresh deferred\n'));
}, 1000);
for (const signal of ['SIGINT', 'SIGTERM']) {
  process.on(signal, () => {
    clearInterval(interval);
    server.close(() => {
      if (!reconciling) store.close();
      process.exit(0);
    });
  });
}
