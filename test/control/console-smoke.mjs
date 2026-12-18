import assert from 'node:assert/strict';
import './incident-inbox.mjs';
import { spawn, execFileSync } from 'node:child_process';
import { createPublicKey, generateKeyPairSync, randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { setTimeout as wait } from 'node:timers/promises';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { DatabaseSync } from 'node:sqlite';
import { inventoryStatement } from '../../src/release-inventory.mjs';
import { observeAdmission, signArtifactManifest } from '../../src/release-artifacts.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { digest, evidenceKeyId, measurement, nonce, openSignedEnvelope, seal, target } from '../../src/operator-evidence.mjs';
import { TrustOperations } from '../../src/trust-operations.mjs';
import { signDecision } from '../../src/trust-decisions.mjs';
import { signFederatedCache } from '../../src/trust-federated-cache.mjs';
import { signWorkflowOutcome } from '../../src/trust-outcomes.mjs';
import { dnsChangeApproval } from '../../src/trust-dns-actions.mjs';
import { dnsPolicy } from '../../src/trust-dns.mjs';
import { signConsumerEvidence } from '../../src/trust-consumers.mjs';
import { inspectTrustBundle } from '../../src/trust-bundles.mjs';
import { signTelemetry } from '../../src/trust-telemetry.mjs';
import { signGraphSnapshot } from '../../src/trust-graph.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';
import { verifyWorkflowCoverage } from '../../src/trust-workflow-coverage.mjs';
import { verifyCurrentConsumerReview } from '../../src/trust-reload-review.mjs';
import { verifyWorkflowCbomEvidence } from '../../src/trust-cbom-coverage.mjs';
import { signWindowsFleet } from '../../src/trust-windows-fleet.mjs';
import { signWindowsDns } from '../../src/trust-windows-dns.mjs';
import { runWindowsDnsAction } from '../../src/trust-windows-dns-runner.mjs';
import { hash } from '../../src/release-state.mjs';
import { caControlRequest, signRotationAuthorization, verifyRotationAuthorization } from '../../src/trust-emergency.mjs';

const dir = mkdtempSync(join(tmpdir(), 'trustspan-console-'));
const key = () => generateKeyPairSync('ed25519', { privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  publicKeyEncoding: { type: 'spki', format: 'pem' } });
const observer = key();
const partnerObserver = key();
const outcomeObserver = key();
const verifierObserver = key();
const reviewer = key();
const coordinator = key();
const publisher = key();
const admissionObserver = key();
const deploymentObserver = key();
const runtimeObserver = key();
const issuingObserver = key();
const distributionObserver = key();
const telemetryObserver = key();
const graphObserver = key();
const roles = Object.fromEntries(['operator', 'approver', 'admin', 'collector'].map(role => [role, randomBytes(32).toString('hex')]));
const manifest = { schemaVersion: 1, targetId: 'console-fixture', environment: 'staging-console', topology: 'operator-runner',
  profile: 'gateway-tls', policySha256: 'a'.repeat(64) };
const selected = target(manifest);
const trust = { schemaVersion: 1, environment: manifest.environment, targetSha256: selected.targetSha256,
  evidenceKeys: [observer.publicKey, partnerObserver.publicKey, outcomeObserver.publicKey, verifierObserver.publicKey,
    issuingObserver.publicKey, distributionObserver.publicKey, runtimeObserver.publicKey, telemetryObserver.publicKey, graphObserver.publicKey],
  approvalKeys: [reviewer.publicKey],
  maxObservationAgeSeconds: 600, maxApprovalAgeSeconds: 1200 };
const verification = { manifest, trust, mode: 'report', deploymentBinding: null, coordinatorKey: coordinator.publicKey,
  artifactPolicy: { allowedKeys: [publisher.publicKey], retiredKeys: [], verifierKey: admissionObserver.publicKey,
    deploymentKey: deploymentObserver.publicKey } };
function put(name, value) { const path = join(dir, name); writeFileSync(path, typeof value === 'string' ? value : JSON.stringify(value)); return path; }
const config = put('config.json', { schemaVersion: 1, principals: Object.entries(roles).map(([role, token]) => ({
  id: role + '-console', role, targets: [manifest.targetId], tokenSha256: digest(token), approvalKeyId:
    role === 'approver' ? digest(createPublicKey(reviewer.publicKey).export({ type: 'spki', format: 'der' })) : null,
})), targets: [{ verification, coordinatorKeyPath: put('coordinator.pem', coordinator.privateKey), argo: null }] });
const verify = put('verification.json', verification);
const approveKey = put('approve.pem', reviewer.privateKey);
const portReservation = createServer();
portReservation.listen(0, '127.0.0.1');
await once(portReservation, 'listening');
const port = portReservation.address().port;
await new Promise((resolve, reject) => portReservation.close(error => error ? reject(error) : resolve()));
const awsRole = 'arn:aws:iam::123456789012:role/TrustspanInventory';
const awsWriter = 'arn:aws:iam::123456789012:role/TrustspanChanges';
const server = spawn(process.execPath, ['src/release-server.mjs', config, join(dir, 'test.sqlite')],
  { env: { ...process.env, TRUSTSPAN_PORT: String(port), TRUSTSPAN_INTEGRATIONS_STORAGE_KEY: randomBytes(32).toString('hex'),
    TRUSTSPAN_ALLOWED_INTEGRATION_ORIGINS: 'https://127.0.0.1:1',
    TRUSTSPAN_AWS_KMS_ROLES: JSON.stringify({ [selected.targetId]: [{ roleArn: awsRole }] }),
    TRUSTSPAN_AWS_KMS_WRITE_ROLES: JSON.stringify({ [selected.targetId]: [{ roleArn: awsWriter }] }) },
    windowsHide: true, stdio: ['ignore', 'ignore', 'inherit'] });
const base = 'http://127.0.0.1:' + port;
const until = async fn => {
  for (let attempt = 0; attempt < 100; attempt += 1) {
    const value = await fn();
    if (value) return value;
    await wait(150);
  }
  throw new Error('Timed out in console smoke test');
};
async function openView(page, name) {
  const menu = page.getByRole('button', { name: 'Menu', exact: true });
  if (await menu.isVisible()) await menu.click();
  await page.getByRole('navigation', { name: 'Trustspan workspace' }).getByRole('button', { name, exact: true }).click();
}

for (const asset of ['trustspan-logo-dark.svg', 'mark.svg', 'fonts/dm-sans-latin.woff2', 'fonts/space-grotesk-latin.woff2']) {
  assert.deepEqual(readFileSync('site/' + asset), readFileSync('console/brand/' + asset.split('/').at(-1)), 'Console brand copy differs for ' + asset);
}
const licenseText = file => readFileSync(file, 'utf8').replace(/[^\S\r\n]+(?=\r?$)/gm, '').replaceAll('\r\n', '\n');
assert.equal(licenseText('console/brand/licenses.txt'), licenseText('site/fonts/licenses.txt'));

let browser;
try {
  await until(async () => (await fetch(base + '/health').catch(() => null))?.ok);
  const db = new DatabaseSync(join(dir, 'test.sqlite'));
  const trustPreview = new TrustOperations(db, new Map([[selected.targetId, { selected }]]));
  const owner = { id: 'owner', name: 'Checkout owner' };
  const support = { id: 'support', name: 'Payments support' };
  const fleetHost = 'gateway-a.corp.example';
  const entry = { id: 'checkout-service', name: 'Checkout gateway', ci: { id: 'checkout-ci', fqdn: fleetHost, owner, support } };
  const browserEntry = { id: 'entry:checkout', name: 'Customer browser' };
  const partner = { id: 'partner', name: 'Settlement partner' };
  const responseTeam = { id: 'incident-response', name: 'Incident response operations' };
  const responseService = { id: 'incident-coordination', name: 'Incident coordination', ci: { id: 'coordination-ci', support: responseTeam } };
  const edges = [{ id: hash({ from: browserEntry.id, to: entry.id }), from: browserEntry, to: entry,
    sources: ['configured-entry'], lastSeen: null }, { id: hash({ from: entry.id, to: partner.id }), from: entry, to: partner,
    sources: ['cmdb'], lastSeen: null }];
  trustPreview.discover(selected.targetId, { workflows: [{ id: 'checkout', name: 'Checkout', entry, edges }],
    services: [entry, partner, responseService],
    unmatched: [{ id: 'partner', name: 'Settlement partner', reason: 'unmatched-ci' }] });
  db.close();
  const workflowAPI = base + '/api/v1/trust-workflows/' + selected.targetId + '/checkout';
  const send = (role, path, value) => fetch(workflowAPI + '/' + path, { method: 'POST', headers: {
    authorization: 'Bearer ' + roles[role], 'content-type': 'application/json',
  }, body: JSON.stringify(value) });
  const discovery = await fetch(base + '/api/v1/trust-workflows/' + selected.targetId,
    { headers: { authorization: 'Bearer ' + roles.operator } }).then(response => response.json());
  const keyAPI = '/api/v1/trust-settings/' + selected.targetId + '/managed-keys';
  const keyRequest = (role, path, value) => fetch(base + path, { ...(value && { method: 'POST', body: JSON.stringify(value) }),
    headers: { authorization: 'Bearer ' + roles[role], 'content-type': 'application/json' } });
  const dnsAPI = keyAPI.replace(/managed-keys$/, 'dns-providers');
  const dnsDiscoveryAPI = keyAPI.replace(/managed-keys$/, 'dns-provider-discovery');
  const dnsRefreshAPI = keyAPI.replace(/managed-keys$/, 'dns-provider-refresh');
  const dnsWriteAPI = keyAPI.replace(/managed-keys$/, 'dns-write-access');
  const dnsActionAPI = keyAPI.replace(/managed-keys$/, 'dns-action');
  const dnsAssociationAPI = keyAPI.replace(/managed-keys$/, 'dns-provider-association');
  const adcsActionAPI = keyAPI.replace(/managed-keys$/, 'adcs-action');
  const adcsAccessAPI = keyAPI.replace(/managed-keys$/, 'adcs-action-access');
  const adcsRunnerAPI = keyAPI.replace(/managed-keys$/, 'adcs-runner');
  const fleetAPI = keyAPI.replace(/managed-keys$/, 'windows-fleet');
  const fleetObservationAPI = fleetAPI + '-observation';
  const fleetEnrollAPI = fleetAPI + '-enroll';
  const windowsObservationAPI = fleetAPI.replace(/windows-fleet$/, 'windows-observation');
  const windowsDnsObservationAPI = fleetAPI.replace(/windows-fleet$/, 'windows-dns-observation');
  const iisViewAPI = keyAPI.replace(/managed-keys$/, 'iis-deployments');
  const iisAPI = keyAPI.replace(/managed-keys$/, 'iis-deployment');
  const iisRunnerAPI = keyAPI.replace(/managed-keys$/, 'iis-runner');
  const dnsAccount = 'a'.repeat(32);
  const dnsZone = { id: 'b'.repeat(32), name: 'corp.example' };
  const invalidDns = { id: 'cloudflare-edge', revision: null, accountId: dnsAccount, token: '' };
  assert.equal((await keyRequest('operator', dnsDiscoveryAPI, invalidDns)).status, 403);
  assert.equal((await keyRequest('approver', dnsAPI, invalidDns)).status, 403);
  assert.equal((await keyRequest('admin', dnsDiscoveryAPI, invalidDns)).status, 409);
  assert.equal((await keyRequest('approver', dnsAPI)).status, 200);
  assert.equal((await keyRequest('approver', dnsAPI + '?zone=' + dnsZone.id)).status, 409);
  assert.equal((await keyRequest('approver', dnsWriteAPI, {})).status, 403);
  assert.equal((await keyRequest('approver', dnsActionAPI + '?operation=propose', {})).status, 403);
  assert.equal((await keyRequest('operator', dnsActionAPI + '?operation=approve', {})).status, 403);
  assert.equal((await keyRequest('approver', dnsAssociationAPI, {})).status, 403);
  assert.equal((await keyRequest('operator', windowsDnsObservationAPI, {})).status, 403);
  assert.equal((await keyRequest('collector', dnsAPI)).status, 403);
  assert.equal((await keyRequest('approver', adcsAccessAPI, {})).status, 403);
  assert.equal((await keyRequest('collector', adcsActionAPI + '?operation=propose', {})).status, 403);
  assert.equal((await keyRequest('operator', adcsRunnerAPI + '?operation=submit', {})).status, 403);
  assert.equal((await keyRequest('collector', adcsRunnerAPI + '?operation=submit', {})).status, 409);
  assert.equal((await keyRequest('approver', fleetAPI, {})).status, 403);
  assert.equal((await keyRequest('approver', fleetEnrollAPI, {})).status, 403);
  assert.equal((await keyRequest('collector', fleetAPI)).status, 403);
  assert.equal((await keyRequest('approver', iisAPI + '?operation=queue', {})).status, 403);
  assert.equal((await keyRequest('operator', iisRunnerAPI + '?operation=apply', {})).status, 403);
  assert.equal((await keyRequest('collector', iisRunnerAPI + '?operation=apply', {})).status, 409);
  const initialKey = { id: 'payments-test', revision: null, token: 'fixture-key-token', configuration: { label: 'Endpoint RBAC test',
    origin: 'https://127.0.0.1:1', namespace: '', scope: 'transit', name: 'payments', intervalMinutes: 5, bindings: [] } };
  assert.equal((await keyRequest('approver', keyAPI, initialKey)).status, 403);
  assert.equal((await keyRequest('operator', keyAPI, initialKey)).status, 403);
  assert.equal((await keyRequest('admin', keyAPI, initialKey)).status, 200);
  const initialInventory = await (await keyRequest('approver', keyAPI)).json();
  assert.equal(initialInventory.sources[0].id, initialKey.id);
  assert.doesNotMatch(JSON.stringify(initialInventory), /fixture-key-token/);
  const keyAccessAPI = keyAPI.replace(/managed-keys$/, 'managed-key-access');
  const keyActionAPI = keyAPI.replace(/managed-keys$/, 'managed-key-action');
  const keyDiscoverAPI = keyAPI.replace(/managed-keys$/, 'managed-key-discovery');
  const forbiddenQuery = { roleArn: 'arn:aws:iam::000000000000:role/Other', region: 'us-east-1', prefix: 'alias/' };
  assert.equal((await keyRequest('operator', keyDiscoverAPI, forbiddenQuery)).status, 403);
  assert.equal((await keyRequest('admin', keyDiscoverAPI, forbiddenQuery)).status, 409);
  assert.deepEqual(await (await keyRequest('approver', keyAPI)).json().then(item => item.awsRoles), []);
  assert.deepEqual(await (await keyRequest('admin', keyAPI)).json().then(item => item.awsRoles), [awsRole]);
  const keyWriteAccess = { source: initialKey.id, sourceRevision: initialInventory.sources[0].revision,
    revision: null, token: 'fixture-action-token', configuration: { rotate: true, retire: true } };
  assert.equal((await keyRequest('operator', keyAccessAPI, keyWriteAccess)).status, 403);
  assert.equal((await keyRequest('approver', keyAccessAPI, keyWriteAccess)).status, 403);
  assert.equal((await keyRequest('admin', keyAccessAPI, keyWriteAccess)).status, 200);
  assert.equal((await keyRequest('admin', keyActionAPI + '?operation=propose', { source: initialKey.id, action: 'rotate', reason: 'Testing enrolled role' })).status, 403);
  assert.equal((await keyRequest('operator', keyActionAPI + '?operation=approve', { payload: 'denied' })).status, 403);
  assert.doesNotMatch(JSON.stringify(await (await keyRequest('operator', keyAPI)).json()), /fixture-action-token/);
  assert.equal((await keyRequest('admin', keyAPI, { id: initialKey.id, revision: initialInventory.sources[0].revision,
    configuration: null, token: '' })).status, 200);
  const confirm = { snapshot: discovery.snapshotHash, requiredPaths: [edges[0].id], successCriterion: 'Payment is authorized', maxAgeSeconds: 180 };
  assert.equal((await send('approver', 'confirm', confirm)).status, 403);
  const confirmed = await send('operator', 'confirm', confirm);
  assert.equal(confirmed.status, 200);
  const { version } = await confirmed.json();
  const policy = hash('checkout-live');
  assert.equal((await send('operator', 'monitor', { version, policy })).status, 200);
  const checkAt = new Date().toISOString();
  const workflowCheck = seal({ schemaVersion: 1, kind: 'workflow-check', targetSha256: selected.targetSha256,
    workflow: 'checkout', version, path: edges[0].id, policy, lane: 'live', observedAt: checkAt,
    identitySha256: hash('fixture-cert'), trust: 'accepted', operation: 'passed', detail: 'Fixture payment passed',
    transport: { protocol: 'TLSv1.3', cipher: 'TLS_AES_256_GCM_SHA384', keyExchange: 'X25519', publicKeyAlgorithm: 'rsa',
      rsaBits: 2048, curve: null, signatureOid: '1.2.840.113549.1.1.11' } }, observer.privateKey);
  assert.equal((await send('operator', 'check', workflowCheck)).status, 200);
  const source = '2'.repeat(40);
  const revision = '3'.repeat(64);
  const observation = phase => {
    const challenge = nonce();
    return seal(measurement({ schemaVersion: 1, challenge, targetSha256: selected.targetSha256, revision,
      checks: ['client-tls', 'upstream-tls', 'workload'].map(id => ({ id, verdict: 'pass' })) },
    selected, challenge, revision, new Date().toISOString(), source, phase), observer.privateKey);
  };
  const blank = { transport: null, leafComparison: 'unknown', anchorComparison: 'unknown' };
  const snapshot = { schemaVersion: 1, observedAt: new Date().toISOString(), targets: [{ id: selected.targetId,
    environment: selected.environment, owner: 'platform-team', issuanceChange: 'changed',
    issued: { status: 'ready', revision: 2, certificate: { sha256: 'e'.repeat(64), keyType: 'ec', rsaBits: null,
      expiresAt: new Date(Date.now() + 86400000).toISOString() } },
    trust: null, active: { hybrid: { ...blank, leafComparison: 'different' }, classical: blank } }] };
  const inventory = inventoryStatement(snapshot, selected);
  const publish = (role, statement, signer = observer) => fetch(base + '/api/v1/inventory/' + selected.targetId,
    { method: 'POST', headers: { authorization: 'Bearer ' + roles[role], 'content-type': 'application/json' },
      body: JSON.stringify(seal(statement, signer.privateKey)) });
  assert.equal((await publish('approver', inventory)).status, 403);
  assert.equal((await publish('operator', inventory, reviewer)).status, 409);
  assert.equal((await publish('operator', { ...inventory, targetSha256: '9'.repeat(64) })).status, 409);
  assert.equal((await publish('operator', inventory)).status, 200);
  assert.equal((await publish('operator', inventory)).status, 200);
  assert.equal((await publish('operator', { ...inventory, observedAt: new Date(Date.parse(inventory.observedAt) - 1000).toISOString() })).status, 409);
  const endpoint = base + '/api/v1/releases';
  const candidateFile = put('build.bin', 'console candidate artifact');
  const priorFile = put('recovery.bin', 'console recovery artifact');
  const scope = verificationScope(verification);
  const admission = file => signArtifactManifest(file, source, 'console-fixture', publisher.privateKey)
    .then(manifest => observeAdmission(file, manifest, source, scope, admissionObserver.privateKey));
  const proposed = await fetch(endpoint, { method: 'POST', headers: { authorization: 'Bearer ' + roles.operator,
    'content-type': 'application/json', 'idempotency-key': digest(nonce()) },
    body: JSON.stringify({ target: selected.targetId, proposal: { baseline: observation('baseline'), candidate: observation('promotion'),
      baselineGit: source, candidateGit: source, sourceCommit: source, expectedRevision: revision,
      artifacts: { workflow: { id: 'checkout', version, path: edges[0].id }, candidate: await admission(candidateFile), recovery: await admission(priorFile) },
    } }) });
  const record = await proposed.json();
  assert.equal(record.status, 'awaiting-approval', record.error);
  const request = await fetch(endpoint + '/' + record.releaseId + '/approval-request', { headers: { authorization: 'Bearer ' + roles.approver } });
  const signed = put('signed.json', execFileSync(process.execPath, ['src/release-cli.mjs', 'sign-approval', '--config', verify,
    '--request', put('request.json', await request.json()), '--key', approveKey], { encoding: 'utf8' }));
  const { chromium } = await import(pathToFileURL(process.env.TRUSTSPAN_PLAYWRIGHT).href);
  browser = await chromium.launch({ channel: 'chrome', headless: true });
  const page = await browser.newPage();
  await page.goto(base);
  await page.getByLabel('Role token').fill(roles.approver);
  await page.getByRole('button', { name: 'Connect' }).click();
  await page.getByRole('heading', { name: 'Approve this proposal' }).waitFor();
  assert.match(await page.locator('#summary').innerText(), /Affected workflow\s+checkout/);
  assert.match(await page.locator('#summary').innerText(), new RegExp(record.artifact.candidate.sha256));
  assert.match(await page.locator('#summary').innerText(), /Artifact admission\s+accepted/);
  await page.setViewportSize({ width: 390, height: 840 });
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  if (process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR) {
    await page.screenshot({ path: join(process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR, 'trustspan-artifact-review-mobile.png'), fullPage: true });
  }
  await openView(page, 'Estate inventory');
  await page.locator('#inventory-targets').getByText('platform-team', { exact: false }).first().waitFor();
  assert.match(await page.locator('#inventory-targets').innerText(), /platform-team/);
  assert.match(await page.locator('#inventory-targets').innerText(), /hybrid served leaf\s+different/);
  const zoneAsset = { id: 'sample-zone', target: selected.targetId, kind: 'domain', name: 'site-180.example',
    source: 'public-dns', provider: 'route53', coverage: 'current', details: 'public' };
  const leafAsset = { id: 'sample-leaf', target: selected.targetId, kind: 'certificate', name: 'CN=site-180.example',
    source: 'public-issuer', provider: 'aws-acm', coverage: 'current', fingerprint: 'e'.repeat(64) };
  const windowsAsset = { id: 'sample-windows', target: selected.targetId, kind: 'windows',
    name: 'desktop-15000.west.region01.operations.corporate.example',
    source: 'desktop-29', provider: 'Active Directory', coverage: 'current', details: 'corporate.example' };
  const workloadAsset = { id: 'sample-workload', target: selected.targetId, kind: 'kubernetes',
    name: 'fulfillment-worker-leader', source: 'fulfillment', provider: 'argo-cd', coverage: 'current',
    details: 'StatefulSet · fulfillment · Synced · Healthy', observed: new Date().toISOString() };
  await page.route('**/api/v1/estate?*', async route => {
    const params = new URL(route.request().url()).searchParams;
    if (params.get('kind') === 'windows') {
      assert.equal(params.get('search'), 'desktop-15000');
      await route.fulfill({ json: { offset: 0, next: null, results: [windowsAsset] } });
      return;
    }
    if (params.get('kind') === 'kubernetes') {
      assert.equal(params.get('search'), 'StatefulSet');
      await route.fulfill({ json: { offset: 0, next: null, results: [workloadAsset] } });
      return;
    }
    assert.equal(params.get('search'), 'site-180');
    assert.equal(params.get('coverage'), 'current');
    const offset = Number(params.get('offset'));
    await route.fulfill({ json: { offset, next: offset ? null : 25, results: [offset ? leafAsset : zoneAsset] } });
  });
  await page.getByLabel('Find assets', { exact: true }).fill('site-180');
  await page.locator('#estate-filters select[name=coverage]').selectOption('current');
  await page.getByRole('button', { name: 'Search inventory' }).click();
  await page.getByRole('checkbox', { name: 'site-180.example', exact: true }).waitFor();
  await page.getByRole('button', { name: 'Select all on page' }).click();
  await page.locator('#estate-pages').getByRole('button', { name: 'Next' }).click();
  await page.getByRole('checkbox', { name: 'CN=site-180.example', exact: true }).check();
  await page.getByText('2 assets selected', { exact: true }).waitFor();
  const type = page.getByLabel('Asset type', { exact: true });
  await type.selectOption('windows');
  await page.getByLabel('Find assets', { exact: true }).fill('desktop-15000');
  await page.getByRole('button', { name: 'Search inventory' }).click();
  const windowsChoice = page.getByRole('checkbox', { name: windowsAsset.name });
  await windowsChoice.focus();
  await windowsChoice.press('Space');
  await page.getByText('3 assets selected', { exact: true }).waitFor();
  assert.match(await page.locator('#estate-results').innerText(), /Windows host.*current.*desktop-29/);
  await type.selectOption('kubernetes');
  await page.getByLabel('Find assets', { exact: true }).fill('StatefulSet');
  await page.getByRole('button', { name: 'Search inventory' }).click();
  const workloadChoice = page.getByRole('checkbox', { name: workloadAsset.name });
  await workloadChoice.focus();
  await workloadChoice.press('Space');
  assert.match(await page.locator('#estate-results').innerText(), /StatefulSet.*fulfillment.*Synced.*Healthy/);
  await page.getByText('4 assets selected', { exact: true }).waitFor();
  const currentAssets = [zoneAsset, leafAsset, { ...windowsAsset, coverage: 'stale' }, workloadAsset];
  let selectionRequests = 0;
  await page.route('**/api/v1/estate/export', route => {
    assert.equal(route.request().method(), 'POST');
    assert.deepEqual(route.request().postDataJSON(), { ids: currentAssets.map(asset => asset.id) });
    if (++selectionRequests === 1) return route.fulfill({ status: 409, json: { error: 'A selected asset is no longer available.' } });
    return route.fulfill({ json: { count: currentAssets.length, assets: currentAssets } });
  });
  await page.getByRole('button', { name: 'Export selected assets' }).click();
  await page.getByText('A selected asset is no longer available.', { exact: true }).waitFor();
  const selectedAssetsDownload = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Export selected assets' }).click();
  assert.deepEqual(JSON.parse(readFileSync(await (await selectedAssetsDownload).path(), 'utf8')).assets, currentAssets);
  await page.getByText('4 selected assets exported.', { exact: true }).waitFor();
  for (const width of [390, 1440]) {
    await page.setViewportSize({ width, height: 900 });
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    assert.ok(await workloadChoice.isChecked());
    const controlFit = await type.evaluate(select => {
      const canvas = document.createElement('canvas').getContext('2d');
      const style = getComputedStyle(select);
      canvas.font = style.font;
      return canvas.measureText(select.selectedOptions[0].textContent).width + 32 < select.clientWidth;
    });
    assert.ok(controlFit);
    if (process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR) await page.locator('#inventory').screenshot({
      path: join(process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR, 'trustspan-estate-search-' + width + '.png'),
    });
  }
  let exportRequests = 0;
  await page.route('**/api/v1/estate/export?*', route => {
    const params = new URL(route.request().url()).searchParams;
    assert.equal(params.get('kind'), 'kubernetes');
    assert.equal(params.get('search'), 'StatefulSet');
    assert.equal(params.get('coverage'), 'current');
    assert.equal(params.has('offset'), false);
    exportRequests++;
    if (exportRequests === 1) return route.fulfill({ status: 409, json: { error: 'Narrow the export by target or asset type.' } });
    return route.fulfill({ json: { exportedAt: '2026-11-30T00:00:00.000Z', filters: Object.fromEntries(params),
      count: 1, assets: [workloadAsset] } });
  });
  await page.getByLabel('Find assets', { exact: true }).fill('Unsubmitted edit');
  const exportResults = page.getByRole('button', { name: 'Export search results' });
  await exportResults.click();
  await page.getByText('Narrow the export by target or asset type.', { exact: true }).waitFor();
  const filteredDownload = page.waitForEvent('download');
  await exportResults.click();
  const resultsDownload = await filteredDownload;
  assert.equal(resultsDownload.suggestedFilename(), 'trustspan-estate-results.json');
  assert.deepEqual(JSON.parse(readFileSync(await resultsDownload.path(), 'utf8')).assets, [workloadAsset]);
  await page.getByText('1 matching asset exported.', { exact: true }).waitFor();
  await page.getByText('4 assets selected', { exact: true }).waitFor();
  await page.unroute('**/api/v1/estate/export?*');
  await page.unroute('**/api/v1/estate?*');
  await openView(page, 'Trust health');
  await page.locator('.trust-workflow').getByText('Customer browser → Checkout gateway', { exact: true }).waitFor();
  assert.match(await page.locator('#trust-health-targets').innerText(), /Healthy[\s\S]*Payments support/);
  assert.equal(await page.getByRole('button', { name: 'Confirm required paths' }).count(), 0);
  await page.getByText(/Notification delivery.*No pending notifications/).waitFor();
  const notificationDownload = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Download signed notification health' }).click();
  const notificationFile = await notificationDownload;
  assert.equal(notificationFile.suggestedFilename(), selected.targetId + '-notification-health.json');
  const notificationEvidence = JSON.parse(readFileSync(await notificationFile.path(), 'utf8'));
  const notificationHealth = verifyTrustExport(notificationEvidence, 'trust-notification-health', scope);
  assert.deepEqual(notificationHealth.backlog, { pending: 0, queued: 0, retrying: 0, unrouted: 0, held: 0, oldestPendingAt: null });
  const healthButton = page.getByRole('button', { name: 'Download live workflow evidence' });
  await healthButton.focus();
  const healthDownload = page.waitForEvent('download');
  await healthButton.press('Enter');
  const healthFile = await healthDownload;
  assert.equal(healthFile.suggestedFilename(), 'checkout-live-health.json');
  const healthEvidence = JSON.parse(readFileSync(await healthFile.path(), 'utf8'));
  assert.equal(verifyTrustExport(healthEvidence, 'workflow-health', verificationScope(verification)).status, 'healthy');
  const cbomButton = page.getByRole('button', { name: 'Download workflow CBOM evidence' });
  await healthButton.focus();
  await healthButton.press('Tab');
  assert.ok(await cbomButton.evaluate(button => button === document.activeElement));
  const scopedCbomRoute = '**/api/v1/trust-settings/*/cbom?*';
  await page.route(scopedCbomRoute, route => route.fulfill({ status: 503, json: { error: 'Inventory temporarily unavailable' } }));
  await cbomButton.press('Enter');
  await page.getByText('Inventory temporarily unavailable', { exact: true }).waitFor();
  await page.unroute(scopedCbomRoute);
  const workflowCbomDownload = page.waitForEvent('download');
  await cbomButton.focus();
  await cbomButton.press('Enter');
  const cbomFile = await workflowCbomDownload;
  assert.equal(cbomFile.suggestedFilename(), 'checkout-cbom-evidence.json');
  const cbomEvidence = JSON.parse(readFileSync(await cbomFile.path(), 'utf8'));
  const cbomReview = verifyWorkflowCbomEvidence(cbomEvidence, verificationScope(verification));
  assert.equal(cbomReview.workflow, 'checkout');
  assert.equal(cbomReview.workflowHealthBound, true);
  assert.equal(cbomReview.at, cbomReview.healthAt);
  for (const width of [390, 1440]) {
    await page.setViewportSize({ width, height: 900 });
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    assert.ok(await cbomButton.evaluate(button => button.scrollWidth <= button.clientWidth));
    if (process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR) await page.locator('.trust-workflow').screenshot({
      path: join(process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR, 'trustspan-workflow-evidence-' + width + '.png'),
    });
  }
  await page.setViewportSize({ width: 390, height: 840 });
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  await page.setViewportSize({ width: 1440, height: 980 });
  if (process.env.TRUSTSPAN_TRUST_HEALTH_SCREENSHOT) await page.screenshot({ path: process.env.TRUSTSPAN_TRUST_HEALTH_SCREENSHOT });
  await openView(page, 'Releases');
  const download = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Download request' }).click();
  assert.match((await download).suggestedFilename(), /approval-request\.json$/);
  await page.getByLabel('Signed approval file').setInputFiles(signed);
  await page.getByRole('button', { name: 'Submit approval' }).click();
  await page.getByText('Approval recorded.', { exact: true }).waitFor();
  assert.match(await page.locator('#timeline').innerText(), /approve · report verified/);
  await page.setViewportSize({ width: 390, height: 840 });
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  const bundled = await fetch(endpoint + '/' + record.releaseId + '/export', { headers: { authorization: 'Bearer ' + roles.approver } });
  assert.equal(bundled.status, 200);
  const evidence = put('evidence.json', await bundled.json());
  const check = ['src/release-cli.mjs', 'check', '--config', verify, '--bundle', evidence, '--source-commit'];
  const verified = execFileSync(process.execPath, [...check, source], { encoding: 'utf8' });
  assert.equal(JSON.parse(verified).status, 'report-verified');
  assert.throws(() => execFileSync(process.execPath, [...check, 'f'.repeat(40)], { stdio: 'pipe' }),
    error => error.status === 2 && /different source commit/.test(error.stderr.toString()));
  await openView(page, 'Trust setup');
  await page.getByRole('heading', { name: 'Services and ownership' }).waitFor();
  const settingsView = page.locator('#trust-settings-view');
  assert.equal(await settingsView.locator('option[value=integrations]').count(), 0);
  await page.getByLabel('Role token').fill(roles.admin);
  await page.getByRole('button', { name: 'Connect' }).click();
  await settingsView.locator('option[value=access]').waitFor({ state: 'attached' });
  await settingsView.selectOption('access');
  const operator = page.locator('.trust-settings-section').filter({ has: page.getByRole('heading', { name: 'operator-console' }) });
  await operator.getByLabel('Manage integrations and notification destinations').check();
  await operator.getByRole('button', { name: 'Save permissions' }).click();
  await operator.getByText('Saved.').waitFor();
  await page.getByLabel('Role token').fill(roles.operator);
  await page.getByRole('button', { name: 'Connect' }).click();
  await settingsView.locator('option[value=integrations]').waitFor({ state: 'attached' });
  await settingsView.selectOption('integrations');
  await page.getByRole('heading', { name: 'Dynatrace' }).waitFor();
  await page.getByRole('button', { name: 'Add destination' }).click();
  await page.getByLabel('Delivery type').selectOption('teams');
  assert.equal(await page.getByLabel('Receiver signing key ID').isVisible(), false);
  await page.getByLabel('Workflow ID').fill('checkout');
  await page.getByLabel('Workflow name').fill('Checkout');
  const dynatrace = page.locator('section.trust-settings-section').filter({ has: page.getByRole('heading', { name: 'Dynatrace', exact: true }) });
  const servicenow = page.locator('section.trust-settings-section').filter({ has: page.getByRole('heading', { name: 'ServiceNow CMDB', exact: true }) });
  const discoverSynthetic = dynatrace.getByRole('checkbox', { name: 'Discover Dynatrace HTTP monitors' });
  assert.ok(await discoverSynthetic.isChecked());
  await discoverSynthetic.focus();
  await discoverSynthetic.press('Space');
  assert.ok(!await discoverSynthetic.isChecked());
  await discoverSynthetic.press('Space');
  assert.ok(await discoverSynthetic.isChecked());
  for (const [provider, credential] of [[dynatrace, 'browser-test-dt'], [servicenow, 'browser-test-sn']]) {
    await provider.getByLabel('Tenant URL').fill('https://127.0.0.1:1');
    await provider.getByLabel('Credential type', { exact: true }).selectOption('bearer');
    await provider.getByLabel('Bearer token').fill(credential);
  }
  await page.getByLabel('Seed CI sys IDs').fill('1'.repeat(32));
  await page.getByLabel('Incident console origin').fill('https://127.0.0.1:1');
  await page.getByLabel('Webhook URL').fill('https://127.0.0.1:1/teams?sig=browser-test-teams');
  await page.getByRole('button', { name: 'Add destination' }).click();
  const backupDestination = page.getByRole('group', { name: 'Destination', exact: true }).last();
  await backupDestination.getByLabel('Delivery type').selectOption('webhook');
  const receiptSigner = evidenceKeyId(observer.publicKey);
  await backupDestination.getByLabel('Receiver signing key ID').fill(receiptSigner);
  await backupDestination.getByRole('checkbox', { name: 'Use as incident backup' }).press('Space');
  assert.ok(await backupDestination.getByRole('checkbox', { name: 'Use as incident backup' }).isChecked());
  assert.equal(await backupDestination.getByLabel('ServiceNow support group sys ID').isVisible(), false);
  await backupDestination.getByLabel('Webhook URL').fill('https://127.0.0.1:1/backup?sig=browser-test-backup');
  const saved = page.waitForResponse(response => response.url().endsWith('/integrations') && response.request().method() === 'POST');
  await page.getByRole('button', { name: 'Save and discover' }).click();
  const response = await saved;
  assert.ok(response.ok(), await response.text());
  assert.doesNotMatch(await response.text(), /browser-test-dt|browser-test-sn|browser-test-teams|browser-test-backup/);
  assert.equal(response.request().postDataJSON().config.dynatrace.discoverSynthetic, true);
  assert.equal(response.request().postDataJSON().config.incidentOrigin, 'https://127.0.0.1:1');
  assert.deepEqual(response.request().postDataJSON().config.notifications.map(route => route.backup ?? false), [false, true]);
  assert.equal(response.request().postDataJSON().config.notifications[1].receiptSigner, receiptSigner);
  await page.getByText('Stored. Leave blank to keep it.').first().waitFor();
  assert.ok(await backupDestination.getByRole('checkbox', { name: 'Use as incident backup' }).isChecked());
  assert.equal(await backupDestination.getByLabel('Receiver signing key ID').inputValue(), receiptSigner);
  await page.setViewportSize({ width: 390, height: 840 });
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  assert.ok(await discoverSynthetic.isChecked());
  assert.equal(await page.getByLabel('Incident console origin').inputValue(), 'https://127.0.0.1:1');
  if (process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR) {
    const destinations = page.locator('section.trust-settings-section').filter({ has: page.getByRole('heading', { name: 'Incident destinations', exact: true }) });
    for (const width of [390, 1440]) {
      await page.setViewportSize({ width, height: 840 });
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
      await destinations.screenshot({ path: join(process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR, 'trustspan-alert-links-' + width + '.png') });
      const selectedBackup = backupDestination.getByRole('checkbox', { name: 'Use as incident backup' });
      await selectedBackup.focus();
      assert.ok(await selectedBackup.isChecked());
      await backupDestination.screenshot({ path: join(process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR, 'trustspan-backup-settings-' + width + '.png') });
    }
    await page.setViewportSize({ width: 390, height: 840 });
  }
  if (process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR) await dynatrace.screenshot({
    path: join(process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR, 'trustspan-dynatrace-discovery-390.png'),
  });
  if (process.env.TRUSTSPAN_TRUST_SETUP_SCREENSHOT) {
    await page.setViewportSize({ width: 1440, height: 980 });
    await page.screenshot({ path: process.env.TRUSTSPAN_TRUST_SETUP_SCREENSHOT, fullPage: true });
  }
  await settingsView.selectOption('issuers');
  await page.getByText('Add issuer connection', { exact: true }).waitFor();
  await page.getByLabel('Connection ID', { exact: true }).fill('vault-fixture');
  await page.getByLabel('Connection name', { exact: true }).fill('Vault test connection');
  await page.getByLabel('Issuer URL').fill('https://127.0.0.1:1');
  await page.getByLabel('Issuer provider').selectOption('digicert');
  assert.equal(await page.getByLabel('CertCentral origin').getAttribute('placeholder'), 'https://www.digicert.com');
  assert.equal(await page.getByLabel('CertCentral division ID').getAttribute('pattern'), '[1-9][0-9]{0,14}');
  assert.ok(await page.getByLabel('CertCentral inventory API key').isVisible());
  await page.getByLabel('Issuer provider').selectOption('vault-pki');
  await page.getByLabel('PKI mount').fill('test-pki');
  await page.getByLabel('Provider credential', { exact: true }).fill('fixture-vault-secret');
  const providerSaved = page.waitForResponse(response => response.url().endsWith('/issuers') && response.request().method() === 'POST');
  await page.getByRole('button', { name: 'Save issuer connection' }).click();
  const providerResponse = await providerSaved;
  assert.ok(providerResponse.ok(), await providerResponse.text());
  assert.doesNotMatch(await providerResponse.text(), /fixture-vault-secret/);
  await page.getByRole('heading', { name: 'Vault test connection' }).waitFor();
  const addIssuer = page.locator('details').filter({ has: page.getByText('Add issuer connection', { exact: true }) });
  await addIssuer.getByText('Add issuer connection', { exact: true }).click();
  await addIssuer.getByLabel('Connection ID').fill('adcs-fixture');
  await addIssuer.getByLabel('Connection name').fill('Windows CA');
  await addIssuer.getByLabel('Issuer provider').selectOption('adcs');
  assert.ok(await addIssuer.getByLabel('Provider credential', { exact: true }).isHidden());
  await addIssuer.getByLabel('CA configuration name').fill('ca.corp.example\\Corp CA');
  const directorySaved = page.waitForResponse(response => response.url().endsWith('/issuers') && response.request().method() === 'POST');
  await addIssuer.getByRole('button', { name: 'Save issuer connection' }).click();
  const directoryResponse = await directorySaved;
  assert.ok(directoryResponse.ok(), await directoryResponse.text());
  await page.getByText('Collector enrollment', { exact: true }).click();
  const collector = JSON.parse(await page.locator('.trust-collector-config').textContent());
  assert.equal(collector.provider, 'adcs-fixture');
  assert.equal(collector.coordinator.target, manifest.targetId);
  const issuersPath = '**/api/v1/trust-settings/' + selected.targetId + '/issuers';
  const initialIssuers = await directoryResponse.json();
  const directoryCA = initialIssuers.issuers.find(item => item.id === collector.provider);
  const adcsTemplate = 'TrustspanTls';
  const adcsRunnerKey = hash('console Windows action runner');
  let adcsAccess = null;
  let adcsRequest = null;
  await page.route(issuersPath, route => route.fulfill({ json: { ...initialIssuers, adcsRunnerKeys: [adcsRunnerKey],
    adcsActions: adcsRequest ? [adcsRequest] : [], issuers: [{ ...directoryCA, adcsAccess,
      inventory: { templates: [adcsTemplate], directory: 'observed', certificates: [] } }] } }));
  await page.route('**' + adcsAccessAPI, async route => {
    const input = route.request().postDataJSON();
    assert.deepEqual(input, { provider: collector.provider, revision: null, configuration: { template: adcsTemplate,
      templateOid: '1.3.6.1.4.1.311.21.8.42', suffix: 'corp.example', runner: adcsRunnerKey,
      maxDays: 90, issuerCertificate: 'Fixture CA PEM' } });
    adcsAccess = { active: true, revision: hash('console AD CS access'), ...input.configuration };
    await route.fulfill({ json: { access: adcsAccess } });
  });
  await page.route('**' + adcsActionAPI + '?*', async route => {
    const operation = new URL(route.request().url()).searchParams.get('operation');
    if (operation === 'propose') {
      const input = route.request().postDataJSON();
      assert.equal(input.action, 'renew');
      assert.equal(input.predecessor.trim(), 'Current public leaf');
      assert.equal(input.csr.trim(), 'Replacement request');
      adcsRequest = { status: 'pending', proposal: { id: hash('console AD CS request'), action: input.action, ca: directoryCA.scope,
        reason: input.reason, operator: 'operator-console', template: adcsTemplate,
        replacement: { commonName: 'checkout.corp.example', dns: ['checkout.corp.example'] }, impact: [{ workflow: 'checkout', owner: 'payments' }] } };
    }
    if (operation === 'approve') {
      adcsRequest.status = 'approved';
      adcsRequest.approval = { actor: 'approver-console' };
    }
    if (operation === 'queue') adcsRequest.status = 'queued';
    await route.fulfill({ json: { ...adcsRequest, client: 'unverified' } });
  });
  await settingsView.selectOption('topology');
  await settingsView.selectOption('issuers');
  await page.getByText('Delegated AD CS enrollment · Disabled', { exact: true }).click();
  await page.getByLabel('Published AD CS template').selectOption(adcsTemplate);
  await page.getByLabel('AD CS template OID').fill('1.3.6.1.4.1.311.21.8.42');
  await page.getByLabel('Allowed DNS suffix').fill('corp.example');
  await page.getByLabel('Windows action runner key').selectOption(adcsRunnerKey);
  await page.getByLabel('Issuing CA certificate (PEM)').fill('Fixture CA PEM');
  await page.getByRole('button', { name: 'Save AD CS enrollment access' }).click();
  await page.getByText('Request AD CS issuance or renewal', { exact: true }).click();
  await page.getByLabel('AD CS request type').selectOption('renew');
  await page.getByLabel('Certificate signing request (PEM)').fill('Replacement request');
  await page.getByLabel('Current certificate (PEM)').fill('Current public leaf');
  await page.getByLabel('AD CS request reason').fill('Renew the checkout branch certificate');
  await page.getByRole('button', { name: 'Request AD CS approval' }).click();
  const adcsPending = page.getByText('checkout.corp.example · Renewal · Awaiting approval', { exact: true });
  await adcsPending.waitFor();
  await page.getByLabel('Role token').fill(roles.approver);
  await page.getByRole('button', { name: 'Connect' }).click();
  await page.getByRole('button', { name: 'Download AD CS approval request', includeHidden: true }).waitFor({ state: 'attached' });
  await adcsPending.click();
  await page.getByLabel('Signed AD CS approval').setInputFiles({ name: 'adcs-approval.json', mimeType: 'application/json', buffer: Buffer.from('{}') });
  await page.getByRole('button', { name: 'Submit AD CS approval' }).click();
  const adcsApproved = page.getByText('checkout.corp.example · Renewal · Approved', { exact: true });
  await adcsApproved.waitFor();
  await page.getByLabel('Role token').fill(roles.operator);
  await page.getByRole('button', { name: 'Connect' }).click();
  await page.getByRole('button', { name: 'Queue approved AD CS request', includeHidden: true }).waitFor({ state: 'attached' });
  await adcsApproved.click();
  await page.getByRole('button', { name: 'Queue approved AD CS request' }).click();
  await page.getByText('checkout.corp.example · Renewal · Ready for Windows runner', { exact: true }).waitFor();
  adcsRequest.status = 'provider-issued';
  adcsRequest.requestId = '42';
  adcsRequest.result = { certificate: 'Public TLS certificate' };
  await settingsView.selectOption('topology');
  await settingsView.selectOption('issuers');
  const adcsIssued = page.getByText('checkout.corp.example · Renewal · Issued by AD CS', { exact: true });
  await adcsIssued.click();
  await adcsIssued.locator('..').getByText('Awaiting fresh signed client evidence', { exact: true }).waitFor();
  for (const width of [390, 1440]) {
    await page.setViewportSize({ width, height: 980 });
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    if (process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR) await adcsIssued.locator('..').screenshot({
      path: join(process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR, 'trustspan-adcs-action-' + width + '.png'),
    });
  }
  await page.unroute(issuersPath);
  await page.unroute('**' + adcsAccessAPI);
  await page.unroute('**' + adcsActionAPI + '?*');
  const ctDomain = 'checkout.example.com';
  const ctKey = hash('browser CT approved key');
  const ctIssuance = hash('browser CT unexpected issuance');
  let ctSource = null;
  await page.route(issuersPath, async route => {
    if (route.request().method() === 'POST') {
      const body = route.request().postDataJSON();
      const editing = Boolean(ctSource);
      assert.deepEqual(body, { id: 'checkout-ct', revision: ctSource?.revision ?? null, token: editing ? '' : 'ct-browser-fixture',
        provider: { kind: 'certificate-transparency', label: 'Checkout transparency', origin: '', scope: '', namespace: '',
          intervalMinutes: 15, renewalDays: 30, ct: { domain: ctDomain, expectedKeys: [ctKey], expectedIssuances: editing ? [ctIssuance] : [] } } });
      ctSource = { id: body.id, revision: hash(body), ...body.provider, coverage: 'current', coverageLinked: true,
        paths: [{ name: 'Checkout', from: 'Customer', to: 'Payments', owner: { id: 'payments', name: 'Payments support' } }],
        inventory: { issuances: [{ issuance: ctIssuance, key: hash('browser CT unexpected key'), matchedName: '*.example.com',
          seenAt: new Date().toISOString(), finding: { status: editing ? 'expected' : 'unexpected-issuance', observed: true } }] } };
    }
    await route.fulfill({ json: { ...initialIssuers, ctDomains: [ctDomain], issuers: ctSource ? [ctSource] : [] } });
  });
  await settingsView.selectOption('topology');
  await settingsView.selectOption('issuers');
  await page.getByText('Watch certificate transparency', { exact: true }).click();
  await page.getByLabel('CT source ID').fill('checkout-ct');
  await page.getByLabel('CT source name').fill('Checkout transparency');
  await page.getByLabel('Public workflow hostname', { exact: true }).selectOption(ctDomain);
  await page.getByLabel('CT Search API key').fill('ct-browser-fixture');
  await page.getByLabel('Expected public key digests').fill(ctKey);
  await page.getByRole('button', { name: 'Save certificate transparency source' }).click();
  await page.getByText('Checkout · Customer → Payments · Payments support', { exact: true }).waitFor();
  await page.getByText('Unexpected issuance · *.example.com · Observed on a workflow', { exact: true }).click();
  await page.getByRole('button', { name: 'Record as expected issuance' }).click();
  await page.getByText('Expected issuance · *.example.com · Observed on a workflow', { exact: true }).waitFor();
  await page.unroute(issuersPath);
  const acmeBase = 'https://acme.example.com';
  const acmeOriginal = acmeBase + '/certs/original';
  const acmeSuccessor = acmeBase + '/certs/successor';
  const acmeAccessApi = '/api/v1/trust-settings/' + selected.targetId + '/issuer-write-access';
  const acmeActionApi = '/api/v1/trust-settings/' + selected.targetId + '/issuer-action';
  let acmeSource;
  let acmeAction;
  await page.route(issuersPath, async route => {
    if (route.request().method() === 'POST') {
      const body = route.request().postDataJSON();
      assert.equal(body.token, 'fixture-account-key');
      assert.deepEqual(body.provider.acme, { directory: acmeBase + '/directory', account: acmeBase + '/acct/42',
        keySha256: hash('ACME account key'), certificateUrls: [acmeOriginal, acmeSuccessor] });
      acmeSource = { id: body.id, revision: hash(body.provider), ...body.provider, coverage: 'current',
        inventory: { certificates: [['prior', acmeOriginal], ['replacement', acmeSuccessor]].map(([label, url]) => ({
          subject: label + ' ACME leaf', externalId: url, providerStatus: 'published', fingerprint: hash(url),
          expiresAt: new Date(Date.now() + 86400000).toISOString(), findings: [], paths: [],
        })) } };
    }
    await route.fulfill({ json: { ...initialIssuers, storageReady: true, issuers: acmeSource ? [acmeSource] : [],
      actions: acmeAction ? [acmeAction] : [] } });
  });
  await page.route('**' + acmeAccessApi, async route => {
    assert.deepEqual(route.request().postDataJSON(), { provider: 'checkout-acme', providerRevision: acmeSource.revision,
      revision: null, token: '', configuration: { issuerCertificate: 'Fixture issuer PEM' } });
    acmeSource.actionAccess = { active: true, revision: hash('ACME revocation access') };
    await route.fulfill({ json: { configured: true } });
  });
  await page.route('**' + acmeActionApi + '?*', async route => {
    assert.equal(new URL(route.request().url()).searchParams.get('operation'), 'propose');
    const body = route.request().postDataJSON();
    assert.deepEqual(body, { provider: 'checkout-acme', fingerprint: hash(acmeOriginal), certificateId: acmeOriginal,
      replacementUrl: acmeSuccessor, replacementFingerprint: hash(acmeSuccessor), action: 'revoke', reason: 'Retire the old ACME checkout leaf',
      revocationReason: 'KEY_COMPROMISE', crlUrl: 'https://crl.example.com/checkout.crl' });
    acmeAction = { status: 'pending', proposal: { ...body, id: hash(body), operator: 'operator-console',
      providerKind: 'acme', impact: [], replacement: null, serial: '1234' } };
    await route.fulfill({ json: acmeAction });
  });
  await settingsView.selectOption('topology');
  await settingsView.selectOption('issuers');
  await page.getByText('Add ACME issuer connection', { exact: true }).click();
  await page.getByLabel('ACME connection ID').fill('checkout-acme');
  await page.getByLabel('ACME connection name').fill('Checkout ACME');
  await page.getByLabel('ACME directory URL').fill(acmeBase + '/directory');
  await page.getByLabel('ACME account URL').fill(acmeBase + '/acct/42');
  await page.getByLabel('ACME account public key SHA-256').fill(hash('ACME account key'));
  await page.getByLabel('ACME account key PEM file').setInputFiles({
    name: 'account.pem', mimeType: 'application/x-pem-file', buffer: Buffer.from('fixture-account-key'),
  });
  await page.getByLabel('Enrolled ACME certificate URLs').fill([acmeOriginal, acmeSuccessor].join('\n'));
  await page.getByRole('button', { name: 'Save ACME connection' }).click();
  await page.getByText('Enable ACME revocation', { exact: true }).click();
  await page.getByLabel('ACME issuing CA certificate (PEM)').fill('Fixture issuer PEM');
  await page.getByRole('button', { name: 'Save ACME revocation access' }).click();
  const acmePrior = page.getByText('prior ACME leaf · published', { exact: true });
  await acmePrior.click();
  const acmePriorDetails = acmePrior.locator('..');
  await acmePriorDetails.getByText('Request ACME revocation', { exact: true }).click();
  await acmePriorDetails.getByLabel('Replacement ACME certificate').selectOption(acmeSuccessor);
  await acmePriorDetails.getByLabel('ACME issuer CRL URL').fill('https://crl.example.com/checkout.crl');
  await acmePriorDetails.getByLabel('ACME revocation reason').selectOption('KEY_COMPROMISE');
  await acmePriorDetails.getByLabel('ACME change note').fill('Retire the old ACME checkout leaf');
  await acmePriorDetails.getByRole('button', { name: 'Request ACME revocation approval' }).click();
  await page.getByText(/^ACME revocation · checkout-acme · .* · Awaiting approval$/).click();
  await page.getByText('Replacement URL · ' + acmeSuccessor, { exact: true }).waitFor();
  await page.unroute(issuersPath);
  await page.unroute('**' + acmeAccessApi);
  await page.unroute('**' + acmeActionApi + '?*');
  let googleSource;
  let googleAction;
  const googleWriter = 'payments-revoker@trustspan-fixture.iam.gserviceaccount.com';
  const googleResource = 'projects/trustspan-fixture/locations/us-central1/caPools/payments-pki';
  const googlePool = { project: 'trustspan-fixture', location: 'us-central1', pool: 'payments-pki',
    serviceAccount: 'payments-auditor@trustspan-fixture.iam.gserviceaccount.com' };
  await page.route(issuersPath, async route => {
    if (route.request().method() === 'POST') {
      const { id, revision, provider, token } = route.request().postDataJSON();
      assert.equal(id, 'checkout-google');
      assert.equal(revision, null);
      assert.equal(token, 'fixture-google-json');
      assert.deepEqual(provider, { kind: 'google-ca', label: 'Checkout Google CA', origin: '', scope: '', namespace: '',
        intervalMinutes: 15, renewalDays: 30, gcp: googlePool });
      googleSource = { ...provider, id, revision: hash('Google issuer revision'), coverage: 'partial', inventory: {
        certificates: [{ subject: 'Checkout Google leaf', providerStatus: 'revoked', expiresAt: new Date(Date.now() + 86_400_000).toISOString(),
          issuerResource: 'projects/trustspan-fixture/locations/us-central1/caPools/payments-pki/certificateAuthorities/payments-root',
          revokedAt: new Date().toISOString(), fingerprint: hash('Google issuer leaf'), findings: ['compromise-reported'], paths: [] },
        ...['old', 'next'].map(name => ({ subject: 'Google ' + name + ' leaf', providerStatus: 'issued',
          expiresAt: new Date(Date.now() + 86_400_000).toISOString(), issuerResource: googleResource + '/certificateAuthorities/payments-root',
          externalId: googleResource + '/certificates/' + name, fingerprint: hash('Google ' + name), findings: [], paths: [] }))],
      } };
      await route.fulfill({ json: { configured: true } });
      return;
    }
    await route.fulfill({ json: { ...initialIssuers, storageReady: true, issuers: googleSource ? [googleSource] : [],
      actions: googleAction ? [googleAction] : [] } });
  });
  await page.route('**' + acmeAccessApi, async route => {
    const body = route.request().postDataJSON();
    assert.deepEqual(body, { provider: 'checkout-google', providerRevision: googleSource.revision, revision: null,
      token: 'fixture-writer-json', configuration: { serviceAccount: googleWriter, issuerCertificate: 'Fixture Google issuer PEM', allowIssue: true } });
    googleSource.actionAccess = { active: true, allowIssue: true, revision: hash('Google CA revocation access') };
    await route.fulfill({ json: { configured: true } });
  });
  await page.route('**' + acmeActionApi + '?*', async route => {
    assert.equal(new URL(route.request().url()).searchParams.get('operation'), 'propose');
    const body = route.request().postDataJSON();
    if (body.action === 'renew') {
      assert.deepEqual(body, { provider: 'checkout-google', fingerprint: hash('Google old'),
        certificateId: googleResource + '/certificates/old', action: 'renew', reason: 'Issue a new checkout leaf',
        csr: 'fixture-checkout-CSR', ttlHours: 720 });
      googleAction = { status: 'pending', proposal: { ...body, id: hash(body), operator: 'operator-console', providerKind: 'google-ca-issue',
        replacementId: googleResource + '/certificates/issued-by-trustspan', replacement: { dns: ['checkout.example.com'] },
        impact: [{ workflow: 'checkout', vantage: 'east-client', owner: 'payments-support', monitored: true }] } };
      await route.fulfill({ json: googleAction });
      return;
    }
    assert.deepEqual(body, { provider: 'checkout-google', fingerprint: hash('Google old'), certificateId: googleResource + '/certificates/old',
      replacementId: googleResource + '/certificates/next', replacementFingerprint: hash('Google next'), action: 'revoke',
      reason: 'Retire the old Google checkout leaf', revocationReason: 'SUPERSEDED', crlUrl: 'https://crl.example.com/checkout.crl' });
    googleAction = { status: 'pending', proposal: { ...body, id: hash(body), operator: 'operator-console', providerKind: 'google-ca',
      impact: ['east-client', 'west-client'].map(vantage => ({
        workflow: 'checkout', vantage, owner: 'payments-support', monitored: true,
      })), replacement: null, serial: '1234' } };
    await route.fulfill({ json: googleAction });
  });
  await page.route('**/google-ca-report?source=checkout-google', route => route.fulfill({ json: { evidence: { fixture: 'signed-report' } } }));
  await settingsView.selectOption('topology');
  await settingsView.selectOption('issuers');
  await page.getByText('Add Google CA issuer connection', { exact: true }).click();
  await page.getByLabel('Google CA connection ID').fill('checkout-google');
  await page.getByLabel('Google CA connection name').fill('Checkout Google CA');
  await page.getByLabel('Google Cloud project ID').fill(googlePool.project);
  await page.getByLabel('Google CA location').fill(googlePool.location);
  await page.getByLabel('Google CA pool ID').fill(googlePool.pool);
  await page.getByLabel('Google service account email').fill(googlePool.serviceAccount);
  await page.getByLabel('Google service account JSON key').setInputFiles({
    name: 'account.json', mimeType: 'application/json', buffer: Buffer.from('fixture-google-json'),
  });
  await page.getByRole('button', { name: 'Save Google CA connection' }).click();
  await page.getByText('Checkout Google leaf · revoked', { exact: true }).waitFor();
  const googleRevoked = page.getByText('Checkout Google leaf · revoked', { exact: true });
  await googleRevoked.click();
  await googleRevoked.locator('..').getByText('Issuing CA · payments-root', { exact: true }).waitFor();
  await googleRevoked.locator('..').getByText(/^Provider reported revocation /).waitFor();
  const googleExport = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Download signed Google CA report' }).click();
  assert.equal((await googleExport).suggestedFilename(), 'google-ca-checkout-google.json');
  for (const width of [390, 1440]) {
    await page.setViewportSize({ width, height: 900 });
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    if (process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR) {
      await page.getByText('Checkout Google leaf · revoked', { exact: true }).locator('..').screenshot({
        path: join(process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR, 'trustspan-google-ca-' + width + '.png'),
      });
    }
  }
  await page.getByText('Enable Google CA revocation', { exact: true }).click();
  await page.getByLabel('Google CA action service account').fill(googleWriter);
  await page.getByLabel('Google CA action JSON key').setInputFiles({
    name: 'writer.json', mimeType: 'application/json', buffer: Buffer.from('fixture-writer-json'),
  });
  await page.getByLabel('Google issuing CA certificate (PEM)').fill('Fixture Google issuer PEM');
  await page.getByLabel('Allow Google CA replacement issuance').check();
  await page.getByRole('button', { name: 'Save Google CA revocation access' }).click();
  const googleOld = page.getByText('Google old leaf · issued', { exact: true });
  await googleOld.click();
  const googleIssueDetails = googleOld.locator('..');
  await googleIssueDetails.getByText('Request Google CA replacement', { exact: true }).click();
  await googleIssueDetails.getByLabel('Google CA replacement CSR (PEM)').setInputFiles({
    name: 'checkout.csr', mimeType: 'application/pkcs10', buffer: Buffer.from('fixture-checkout-CSR'),
  });
  await googleIssueDetails.getByLabel('Google CA replacement reason').fill('Issue a new checkout leaf');
  await googleIssueDetails.getByRole('button', { name: 'Request Google CA issuance approval' }).click();
  const googleIssuance = page.getByText(/^Google CA replacement · checkout-google · .* · Awaiting approval$/);
  await googleIssuance.click();
  await page.getByText('Replacement resource · ' + googleResource + '/certificates/issued-by-trustspan', { exact: true }).waitFor();
  if (process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR) {
    await page.setViewportSize({ width: 390, height: 900 });
    await googleIssuance.locator('..').screenshot({ path: join(process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR, 'trustspan-google-issuance-390.png') });
    await page.setViewportSize({ width: 1440, height: 900 });
  }
  googleAction = { ...googleAction, status: 'provider-applied', providerResult: {
    at: new Date().toISOString(), certificate: 'Fixture issued PEM', fingerprint: hash('issued Google CA leaf'),
  } };
  await settingsView.selectOption('topology');
  await settingsView.selectOption('issuers');
  await page.getByText(/^Google CA replacement · checkout-google · .* · Issuer confirmed$/).click();
  await page.getByText('Replacement deployment handoff', { exact: true }).click();
  const issuedPem = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Download issued Google CA certificate' }).click();
  assert.equal((await issuedPem).suggestedFilename(), 'issued-by-trustspan.pem');
  await googleOld.click();
  const googleOldDetails = googleOld.locator('..');
  await googleOldDetails.getByText('Request Google CA revocation', { exact: true }).click();
  await googleOldDetails.getByLabel('Replacement Google CA certificate').selectOption(googleResource + '/certificates/next');
  await googleOldDetails.getByLabel('Google CA issuer CRL URL').fill('https://crl.example.com/checkout.crl');
  await googleOldDetails.getByLabel('Google CA revocation reason').selectOption('SUPERSEDED');
  await googleOldDetails.getByLabel('Google CA change note').fill('Retire the old Google checkout leaf');
  await googleOldDetails.getByRole('button', { name: 'Request Google CA revocation approval' }).click();
  const googleRetirement = page.getByText(/^Google CA revocation · checkout-google · .* · Awaiting approval$/);
  await googleRetirement.click();
  await page.getByText('Replacement resource · ' + googleResource + '/certificates/next', { exact: true }).waitFor();
  await googleRetirement.locator('..').getByText('checkout · west-client · payments-support · Monitored path', { exact: true }).waitFor();
  for (const width of [390, 1440]) {
    await page.setViewportSize({ width, height: 900 });
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    if (process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR) await googleRetirement.locator('..').screenshot({
      path: join(process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR, 'trustspan-google-retirement-' + width + '.png'),
    });
  }
  await page.unroute(issuersPath);
  await page.unroute('**/google-ca-report?source=checkout-google');
  await page.unroute('**' + acmeAccessApi);
  await page.unroute('**' + acmeActionApi + '?*');
  const acmRole = 'arn:aws:iam::123456789012:role/acm-browser-inventory';
  const acmWriteRole = 'arn:aws:iam::123456789012:role/acm-browser-renewal';
  const acmArn = 'arn:aws:acm:us-east-1:123456789012:certificate/12345678-1234-1234-1234-123456789012';
  const publicSuccessorArn = acmArn.replace(/2$/, '3');
  const acmWriteAPI = '/api/v1/trust-settings/' + selected.targetId + '/issuer-write-access';
  const acmActionAPI = '/api/v1/trust-settings/' + selected.targetId + '/issuer-action';
  const acmDiscoveryAPI = '/api/v1/trust-settings/' + selected.targetId + '/acm-discovery';
  const acmContext = { roleArn: acmRole, region: 'us-east-1' };
  assert.equal((await keyRequest('approver', acmDiscoveryAPI, acmContext)).status, 403);
  assert.equal((await keyRequest('admin', acmDiscoveryAPI, acmContext)).status, 409);
  let acmSource = null;
  let acmRenewal = null;
  let pcaRevocation = null;
  let publicAcmRevocation = null;
  const privateCa = { authority: 'arn:aws:acm-pca:us-east-1:123456789012:certificate-authority/12345678-1234-1234-1234-000000000003',
    crlUrl: 'https://crl.acm.example/checkout.crl' };
  await page.route('**' + acmDiscoveryAPI, async route => {
    assert.deepEqual(route.request().postDataJSON(), acmContext);
    await route.fulfill({ json: { certificates: [{ arn: acmArn, domain: 'checkout.acm.example', state: 'ISSUED' }], partial: true } });
  });
  await page.route(issuersPath, async route => {
    if (route.request().method() === 'POST') {
      const payload = route.request().postDataJSON();
      assert.deepEqual(payload, { id: 'checkout-acm', revision: null, token: '', provider: {
        kind: 'aws-acm', label: 'Checkout ACM', origin: '', scope: '', namespace: '', intervalMinutes: 15, renewalDays: 30,
        aws: { ...acmContext, certificates: [acmArn] },
      } });
      acmSource = { ...payload.provider, id: payload.id, revision: hash('ACM browser issuer'), coverage: 'current', acmWriteRoles: [acmWriteRole], inventory: {
        resources: [{ arn: acmArn, domain: 'checkout.acm.example', state: 'ISSUED', coverage: 'current', renewalStatus: 'FAILED' }],
        certificates: [{ subject: 'checkout.acm.example prior leaf', providerStatus: 'issued', fingerprint: hash('ACM prior leaf'),
          externalId: acmArn, acmRenewable: true, acmPublicRevocationCandidate: true, acmCertificateType: 'AMAZON_ISSUED',
          expiresAt: new Date().toISOString(), paths: [], findings: ['acm-replaced-leaf-observed'] },
        { subject: 'checkout.acm.example replacement', providerStatus: 'issued', fingerprint: hash('ACM public replacement'),
          externalId: publicSuccessorArn, acmCertificateType: 'AMAZON_ISSUED', expiresAt: new Date().toISOString(), paths: [], findings: [] }],
      } };
    }
    await route.fulfill({ json: { ...initialIssuers, acmRoles: [acmRole], issuers: acmSource ? [acmSource] : [],
      actions: [acmRenewal, pcaRevocation, publicAcmRevocation].filter(Boolean) } });
  });
  await page.route('**' + acmWriteAPI, async route => {
    assert.deepEqual(route.request().postDataJSON(), { provider: 'checkout-acm', providerRevision: acmSource.revision, revision: null,
      token: '', configuration: { awsRole: acmWriteRole, issuerCertificate: 'Fixture PEM', privateCa, publicAcm: true } });
    acmSource.actionAccess = { active: true, revision: hash('ACM renewal access'), awsRole: acmWriteRole, privateCaEnabled: true, privateCa,
      publicAcmEnabled: true };
    await route.fulfill({ json: { configured: true } });
  });
  await page.route('**' + acmActionAPI + '?*', async route => {
    assert.equal(new URL(route.request().url()).searchParams.get('operation'), 'propose');
    const body = route.request().postDataJSON();
    if (body.action === 'revoke' && body.replacementArn) {
      assert.deepEqual(body, { provider: 'checkout-acm', certificateArn: acmArn, fingerprint: hash('ACM prior leaf'),
        replacementArn: publicSuccessorArn, replacementFingerprint: hash('ACM public replacement'), action: 'revoke',
        reason: 'Revoke the exported checkout predecessor', csr: null, revocationReason: 'KEY_COMPROMISE', crlUrl: privateCa.crlUrl });
      publicAcmRevocation = { status: 'pending', proposal: { ...body, id: hash('Public ACM browser revocation'), providerKind: 'aws-acm-public',
        operator: 'operator-console', impact: [], replacement: null, serial: '1235' } };
      await route.fulfill({ json: publicAcmRevocation });
      return;
    }
    if (body.action === 'revoke') {
      assert.deepEqual(body, { provider: 'checkout-acm', certificateArn: acmArn, fingerprint: hash('ACM prior leaf'),
        action: 'revoke', renewal: acmRenewal.proposal.id, reason: 'Retire checkout predecessor', csr: null, revocationReason: 'SUPERSEDED' });
      pcaRevocation = { status: 'pending', proposal: { ...body, id: hash('PCA browser revocation'), providerKind: 'aws-pca',
        operator: 'operator-console', impact: [], replacement: null, privateCa, serial: '1235' } };
      await route.fulfill({ json: pcaRevocation });
      return;
    }
    assert.deepEqual(body, { provider: 'checkout-acm', certificateArn: acmArn, fingerprint: hash('ACM prior leaf'), action: 'renew',
      reason: 'Renew before checkout maintenance', csr: null });
    acmRenewal = { status: 'pending', proposal: { ...body, id: hash('ACM browser renewal'), providerKind: 'aws-acm',
      certificateType: 'AMAZON_ISSUED', operator: 'operator-console', impact: [], replacement: { dns: ['checkout.acm.example'] } } };
    await route.fulfill({ json: acmRenewal });
  });
  await settingsView.selectOption('topology');
  await settingsView.selectOption('issuers');
  await page.getByText('Add AWS Certificate Manager connection', { exact: true }).click();
  await page.getByLabel('ACM connection ID').fill('checkout-acm');
  await page.getByLabel('ACM connection name').fill('Checkout ACM');
  await page.getByLabel('ACM inventory role').selectOption(acmRole);
  await page.getByLabel('ACM AWS Region').fill(acmContext.region);
  await page.getByRole('button', { name: 'Find ACM certificates' }).click();
  await page.getByText('1 certificates found · partial discovery', { exact: true }).waitFor();
  await page.getByLabel('checkout.acm.example · ISSUED · ' + acmArn).check();
  assert.equal(await page.getByLabel('Enrolled ACM certificate ARNs').inputValue(), acmArn);
  await page.getByRole('button', { name: 'Save ACM connection' }).click();
  await page.getByText('checkout.acm.example · ISSUED', { exact: true }).click();
  await page.getByText('Managed renewal · FAILED', { exact: true }).waitFor();
  await page.getByText('checkout.acm.example prior leaf · issued', { exact: true }).click();
  await page.getByText('ACM leaf replaced · prior certificate still observed', { exact: true }).waitFor();
  await page.getByText('Enable ACM renewal actions', { exact: true }).click();
  await page.getByLabel('ACM renewal role').selectOption(acmWriteRole);
  await page.getByLabel('ACM issuing CA certificate (PEM)').fill('Fixture PEM');
  await page.getByLabel('Enable revocation for exported public ACM certificates').check();
  await page.getByLabel('Enable exact-leaf AWS Private CA revocation').check();
  await page.getByLabel('AWS Private CA ARN').fill(privateCa.authority);
  await page.getByLabel('AWS Private CA CRL URL').fill(privateCa.crlUrl);
  await page.getByRole('button', { name: 'Save ACM renewal access' }).click();
  await page.getByText('Edit ACM renewal access', { exact: true }).waitFor();
  await page.getByText('Request ACM renewal', { exact: true }).waitFor({ state: 'attached' });
  await page.getByText('checkout.acm.example prior leaf · issued', { exact: true }).click();
  await page.getByText('Request ACM renewal', { exact: true }).click();
  await page.getByLabel('ACM renewal reason').fill('Renew before checkout maintenance');
  await page.getByRole('button', { name: 'Request ACM renewal approval' }).click();
  const acmPending = page.getByText(/^ACM renewal · checkout-acm · .* · Awaiting approval$/);
  await acmPending.click();
  await page.getByText('AWS charges a fee for this public ACM renewal.', { exact: true }).waitFor();
  assert.equal(await page.getByText('Request Private CA predecessor revocation', { exact: true }).count(), 0);
  acmRenewal.proposal.certificateType = 'PRIVATE';
  acmRenewal.status = 'provider-applied';
  acmRenewal.providerResult = { fingerprint: hash('ACM replacement leaf') };
  await settingsView.selectOption('topology');
  await settingsView.selectOption('issuers');
  await page.getByText(/^ACM renewal · checkout-acm · .* · Issuer confirmed$/).click();
  await page.getByText('Request Private CA predecessor revocation', { exact: true }).click();
  await page.getByLabel('Private CA revocation reason', { exact: true }).selectOption('SUPERSEDED');
  await page.getByLabel('Private CA change note').fill('Retire checkout predecessor');
  await page.getByRole('button', { name: 'Request Private CA revocation approval' }).click();
  await page.getByText(/^AWS Private CA revocation · checkout-acm · .* · Awaiting approval$/).waitFor();
  await page.getByText('checkout.acm.example prior leaf · issued', { exact: true }).click();
  await page.getByText('Request public ACM revocation', { exact: true }).click();
  await page.getByLabel('Replacement ACM certificate', { exact: true }).selectOption(hash('ACM public replacement'));
  await page.getByLabel('Public ACM issuer CRL URL').fill(privateCa.crlUrl);
  await page.getByLabel('Public ACM revocation reason').selectOption('KEY_COMPROMISE');
  await page.getByLabel('Public ACM change note').fill('Revoke the exported checkout predecessor');
  await page.getByRole('button', { name: 'Request public ACM revocation approval' }).click();
  await page.getByText(/^Public ACM revocation · checkout-acm · .* · Awaiting approval$/).click();
  await page.getByText('Replacement ARN · ' + publicSuccessorArn, { exact: true }).waitFor();
  await page.unroute(issuersPath);
  await page.unroute('**' + acmDiscoveryAPI);
  await page.unroute('**' + acmWriteAPI);
  await page.unroute('**' + acmActionAPI + '?*');
  const azure = { tenantId: '11111111-2222-3333-4444-555555555555', clientId: '22222222-3333-4444-5555-666666666666',
    certificates: ['checkout'] };
  const azureWriterId = '33333333-4444-5555-6666-777777777777';
  const azurePrior = { subject: 'checkout prior version', providerStatus: 'issued', historical: true,
    fingerprint: hash('Azure prior leaf'), externalId: 'checkout', azureVersion: 'a'.repeat(32),
    expiresAt: new Date().toISOString(), paths: [], findings: ['key-vault-prior-leaf-observed'] };
  const azureSuccessor = { ...azurePrior, subject: 'checkout replacement', historical: false,
    fingerprint: hash('Azure replacement leaf'), azureVersion: 'b'.repeat(32), findings: [] };
  let azureSource;
  let azureRetirement;
  let azureRenewal;
  let externalKeyVault = false;
  await page.route('**' + acmWriteAPI, async route => {
    assert.deepEqual(route.request().postDataJSON(), { provider: azureSource.id, providerRevision: azureSource.revision, revision: null,
      token: 'fixture-azure-issuer-action-secret', configuration: { clientId: azureWriterId, issuerCertificate: 'fixture CA' } });
    azureSource.actionAccess = { active: true, clientId: azureWriterId, issuerCertificate: 'fixture CA', revision: hash('Key Vault action access') };
    await route.fulfill({ json: { configured: true } });
  });
  await page.route('**' + acmActionAPI + '?*', async route => {
    const parameters = new URL(route.request().url()).searchParams;
    const operation = parameters.get('operation');
    if (operation === 'propose') {
      const body = route.request().postDataJSON();
      if (body.action === 'renew') {
        assert.deepEqual(body, { provider: azureSource.id, action: 'renew', reason: externalKeyVault ?
          'Renew checkout with the external CA' : 'Renew checkout with the integrated CA',
          certificateName: 'checkout', certificateVersion: azureSuccessor.azureVersion, fingerprint: azureSuccessor.fingerprint });
        azureRenewal = { status: 'pending', proposal: { ...body, id: hash('Key Vault renewal'), providerKind: 'azure-key-vault',
          operator: 'operator-console', impact: [{ workflow: 'checkout', owner: 'payments', monitored: true }],
          azureRenewal: { issuer: externalKeyVault ? 'Unknown' : 'integrated-checkout-ca', policySha256: hash('policy'), tagsSha256: hash('tags') } } };
        return route.fulfill({ json: azureRenewal });
      }
      assert.deepEqual(body, { provider: azureSource.id, action: 'disable-version', reason: 'Retire checkout predecessor after client cutover',
        certificateName: 'checkout', certificateVersion: azurePrior.azureVersion, fingerprint: azurePrior.fingerprint,
        replacementVersion: azureSuccessor.azureVersion, replacementFingerprint: azureSuccessor.fingerprint });
      azureRetirement = { status: 'pending', proposal: { ...body, id: hash('Key Vault version retirement'),
        providerKind: 'azure-key-vault', operator: 'operator-console', impact: [{ workflow: 'checkout', owner: 'payments', monitored: true }] } };
    } else if (parameters.get('id') === azureRenewal?.proposal.id) {
      if (operation === 'approve') {
        if (azureRenewal.mergeProposal) azureRenewal.mergeApproval = { actor: 'reviewer' };
        else azureRenewal.status = 'approved';
      }
      if (operation === 'execute') {
        azureRenewal.status = 'provider-pending';
        if (externalKeyVault) azureRenewal.providerRequestId = 'external-key-vault-request';
      }
      if (operation === 'download-azure-csr') return route.fulfill({ json: { csr: 'fixture-pkcs10-pem' } });
      if (operation === 'prepare-azure-merge') {
        assert.deepEqual(route.request().postDataJSON(), { certificate: 'fixture-leaf-pem' });
        azureRenewal.mergeProposal = { id: hash('external-key-vault-merge'), fingerprint: hash('signed leaf'), expiresAt: '2027-03-01T00:00:00.000Z' };
      }
      if (operation === 'execute-azure-merge') azureRenewal.mergeDispatchedAt = new Date().toISOString();
      if (operation === 'reconcile' || operation === 'execute-azure-merge') {
        assert.deepEqual(route.request().postDataJSON(), operation === 'reconcile' ? { serial: null } : {});
        azureRenewal.status = 'provider-applied';
        azureRenewal.providerResult = { at: new Date().toISOString(), certificateVersion: 'c'.repeat(32) };
      }
      return route.fulfill({ json: { ...azureRenewal, client: 'unverified' } });
    } else if (operation === 'approve') azureRetirement.status = 'approved';
    else if (operation === 'execute') azureRetirement.status = 'uncertain';
    else if (operation === 'reconcile') {
      assert.deepEqual(route.request().postDataJSON(), { serial: null });
      azureRetirement.status = 'provider-applied';
      azureRetirement.providerResult = { at: new Date().toISOString(), enabled: false };
      azurePrior.providerStatus = 'disabled';
    }
    await route.fulfill({ json: { ...azureRetirement, client: 'unverified' } });
  });
  await page.route(issuersPath, async route => {
    if (route.request().method() === 'POST') {
      const body = route.request().postDataJSON();
      assert.deepEqual(body, { id: 'checkout-vault', revision: null, token: 'fixture-app-secret', provider: {
        kind: 'azure-key-vault', label: 'Checkout vault', origin: 'https://checkout-fixture.vault.azure.net', scope: '',
        namespace: '', intervalMinutes: 15, renewalDays: 30, azure,
      } });
      azureSource = { ...body.provider, id: body.id, revision: hash('Azure browser issuer'), coverage: 'current',
        inventory: { operations: [{ name: 'new-checkout', status: 'failed', requestId: 'new-issuance' }],
          certificates: [azurePrior, azureSuccessor] } };
    }
    await route.fulfill({ json: { ...initialIssuers, storageReady: true, issuers: azureSource ? [azureSource] : [],
      actions: [azureRetirement, azureRenewal].filter(Boolean) } });
  });
  await settingsView.selectOption('topology');
  await settingsView.selectOption('issuers');
  await page.getByLabel('Issuer provider', { exact: true }).selectOption('azure-key-vault');
  await page.getByLabel('Connection ID', { exact: true }).fill('checkout-vault');
  await page.getByLabel('Connection name', { exact: true }).fill('Checkout vault');
  await page.getByLabel('Issuer URL', { exact: true }).fill('https://checkout-fixture.vault.azure.net');
  await page.getByLabel('Microsoft Entra tenant ID', { exact: true }).fill(azure.tenantId);
  await page.getByLabel('Microsoft Entra application ID', { exact: true }).fill(azure.clientId);
  await page.getByLabel('Key Vault certificate names', { exact: true }).fill('checkout');
  await page.getByLabel('Provider credential', { exact: true }).fill('fixture-app-secret');
  await page.getByRole('button', { name: 'Save issuer connection' }).click();
  await page.getByText('checkout prior version · issued · Prior leaf', { exact: true }).click();
  await page.getByText('Key Vault version changed · prior certificate still observed', { exact: true }).waitFor();
  await page.getByText('Key Vault issuance · new-checkout · Failed', { exact: true }).click();
  await page.getByText('Awaiting a verified public certificate.', { exact: true }).waitFor();
  await page.getByText('Enable Key Vault certificate actions', { exact: true }).press('Enter');
  await page.getByLabel('Key Vault action application ID').fill(azureWriterId);
  await page.getByLabel('Key Vault action application secret').fill('fixture-azure-issuer-action-secret');
  await page.getByLabel('Key Vault issuing CA certificate (PEM)').fill('fixture CA');
  await page.getByRole('button', { name: 'Save Key Vault action access' }).click();
  await page.getByText('Edit Key Vault action access', { exact: true }).waitFor();
  await page.getByText('checkout prior version · issued · Prior leaf', { exact: true }).click();
  const azureRetirementForm = page.getByText('Request Key Vault version disable', { exact: true });
  await azureRetirementForm.press('Enter');
  await page.getByLabel('Key Vault retirement reason').fill('Retire checkout predecessor after client cutover');
  for (const width of [390, 1440]) {
    await page.setViewportSize({ width, height: 900 });
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), width);
    if (process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR) await azureRetirementForm.locator('..').screenshot({
      path: join(process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR, 'trustspan-key-vault-retirement-' + width + '.png'),
    });
  }
  await page.getByRole('button', { name: 'Request Key Vault retirement approval' }).click();
  const azureRetirementPending = page.getByText(/^Key Vault version retirement · checkout-vault · .* · Awaiting approval$/);
  await azureRetirementPending.waitFor();
  await page.getByLabel('Role token').fill(roles.approver);
  await page.getByRole('button', { name: 'Connect' }).click();
  await page.getByRole('button', { name: 'Submit issuer approval', includeHidden: true }).waitFor({ state: 'attached' });
  await azureRetirementPending.click();
  await page.getByLabel('Signed issuer approval').setInputFiles({
    name: 'key-vault-approval.json', mimeType: 'application/json', buffer: Buffer.from('{}'),
  });
  await page.getByRole('button', { name: 'Submit issuer approval' }).click();
  const approvedAzureRetirement = page.getByText(/^Key Vault version retirement · checkout-vault · .* · Approved$/);
  await approvedAzureRetirement.waitFor();
  await page.getByLabel('Role token').fill(roles.operator);
  await page.getByRole('button', { name: 'Connect' }).click();
  await page.getByRole('button', { name: 'Disable approved Key Vault version', includeHidden: true }).waitFor({ state: 'attached' });
  await approvedAzureRetirement.click();
  await page.getByRole('button', { name: 'Disable approved Key Vault version' }).click();
  await page.getByText(/^Key Vault version retirement · checkout-vault · .* · Issuer result unconfirmed$/).click();
  await page.getByRole('button', { name: 'Check Key Vault version status' }).click();
  await page.getByText(/^Key Vault version retirement · checkout-vault · .* · Key Vault version disabled$/).waitFor();
  await page.getByText('checkout prior version · disabled · Prior leaf', { exact: true }).waitFor();
  await page.getByText('checkout replacement · issued', { exact: true }).click();
  const azureRenewalForm = page.getByText('Request Key Vault renewal', { exact: true });
  await azureRenewalForm.press('Enter');
  await page.getByLabel('Key Vault renewal reason').fill('Renew checkout with the integrated CA');
  for (const width of [390, 1440]) {
    await page.setViewportSize({ width, height: 900 });
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), width);
    if (process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR) await azureRenewalForm.locator('..').screenshot({
      path: join(process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR, 'trustspan-key-vault-renewal-' + width + '.png'),
    });
  }
  await page.getByRole('button', { name: 'Request Key Vault renewal approval' }).click();
  const keyVaultRenewalPending = page.getByText(/^Key Vault renewal · checkout-vault · .* · Awaiting approval$/);
  await keyVaultRenewalPending.waitFor();
  await page.getByLabel('Role token').fill(roles.approver);
  await page.getByRole('button', { name: 'Connect' }).click();
  await keyVaultRenewalPending.click();
  const keyVaultReview = keyVaultRenewalPending.locator('..');
  await keyVaultReview.getByText('Integrated issuer · integrated-checkout-ca', { exact: true }).waitFor();
  await keyVaultReview.getByLabel('Signed issuer approval').setInputFiles({
    name: 'key-vault-renewal-approval.json', mimeType: 'application/json', buffer: Buffer.from('{}'),
  });
  await keyVaultReview.getByRole('button', { name: 'Submit issuer approval' }).click();
  const keyVaultRenewalApproved = page.getByText(/^Key Vault renewal · checkout-vault · .* · Approved$/);
  await keyVaultRenewalApproved.waitFor();
  await page.getByLabel('Role token').fill(roles.operator);
  await page.getByRole('button', { name: 'Connect' }).click();
  await page.getByRole('button', { name: 'Submit approved renewal to Key Vault', includeHidden: true }).waitFor({ state: 'attached' });
  await keyVaultRenewalApproved.click();
  await page.getByRole('button', { name: 'Submit approved renewal to Key Vault' }).click();
  await page.getByText(/^Key Vault renewal · checkout-vault · .* · Awaiting Key Vault issuance$/).click();
  await page.getByRole('button', { name: 'Check Key Vault issuance status' }).click();
  const keyVaultRenewalIssued = page.getByText(/^Key Vault renewal · checkout-vault · .* · Key Vault certificate issued$/);
  await keyVaultRenewalIssued.click();
  await keyVaultRenewalIssued.locator('..').getByText('Issued version · ' + 'c'.repeat(32), { exact: true }).waitFor();
  externalKeyVault = true;
  await page.getByText('checkout replacement · issued', { exact: true }).click();
  await azureRenewalForm.press('Enter');
  await page.getByLabel('Key Vault renewal reason').fill('Renew checkout with the external CA');
  await page.getByRole('button', { name: 'Request Key Vault renewal approval' }).click();
  await keyVaultRenewalPending.waitFor();
  await page.getByLabel('Role token').fill(roles.approver);
  await page.getByRole('button', { name: 'Connect' }).click();
  await keyVaultRenewalPending.click();
  await keyVaultReview.getByLabel('Signed issuer approval').setInputFiles({
    name: 'first-approval.json', mimeType: 'application/json', buffer: Buffer.from('{}'),
  });
  await keyVaultReview.getByRole('button', { name: 'Submit issuer approval' }).click();
  await keyVaultRenewalApproved.waitFor();
  await page.getByLabel('Role token').fill(roles.operator);
  await page.getByRole('button', { name: 'Connect' }).click();
  await page.getByRole('button', { name: 'Submit approved renewal to Key Vault', includeHidden: true }).waitFor({ state: 'attached' });
  await keyVaultRenewalApproved.click();
  await page.getByRole('button', { name: 'Submit approved renewal to Key Vault' }).click();
  const azureExternalPending = page.getByText(/^Key Vault renewal · checkout-vault · .* · Awaiting signed certificate$/);
  await azureExternalPending.click();
  const csrDownload = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Download Key Vault CSR' }).click();
  assert.equal((await csrDownload).suggestedFilename(), 'checkout.csr');
  await page.getByLabel('CA-signed certificate (PEM)').setInputFiles({
    name: 'signed-leaf.pem', mimeType: 'application/x-pem-file', buffer: Buffer.from('fixture-leaf-pem'),
  });
  for (const width of [390, 1440]) {
    await page.setViewportSize({ width, height: 900 });
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), width);
    if (process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR) await azureExternalPending.locator('..').screenshot({
      path: join(process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR, 'trustspan-key-vault-external-' + width + '.png'),
    });
  }
  await page.getByRole('button', { name: 'Request certificate merge approval' }).click();
  const mergePending = page.getByText(/^Key Vault renewal · checkout-vault · .* · Awaiting certificate approval$/);
  await mergePending.waitFor();
  await page.getByLabel('Role token').fill(roles.approver);
  await page.getByRole('button', { name: 'Connect' }).click();
  await mergePending.click();
  const mergeReview = mergePending.locator('..');
  await mergeReview.getByRole('button', { name: 'Download certificate merge approval request' }).waitFor();
  await mergeReview.getByLabel('Signed issuer approval').setInputFiles({
    name: 'merge-approval.json', mimeType: 'application/json', buffer: Buffer.from('{}'),
  });
  await mergeReview.getByRole('button', { name: 'Submit issuer approval' }).click();
  const mergeApproved = page.getByText(/^Key Vault renewal · checkout-vault · .* · Certificate merge approved$/);
  await mergeApproved.waitFor();
  await page.getByLabel('Role token').fill(roles.operator);
  await page.getByRole('button', { name: 'Connect' }).click();
  await page.getByRole('button', { name: 'Merge approved certificate into Key Vault', includeHidden: true }).waitFor({ state: 'attached' });
  await mergeApproved.click();
  await page.getByRole('button', { name: 'Merge approved certificate into Key Vault' }).click();
  await keyVaultRenewalIssued.waitFor();
  await page.unroute('**' + acmWriteAPI);
  await page.unroute('**' + acmActionAPI + '?*');
  await page.unroute(issuersPath);
  await settingsView.selectOption('windows-fleet');
  await page.getByText('Add Windows directory scope', { exact: true }).click();
  await page.getByLabel('Directory scope ID').fill('web-ou');
  await page.getByLabel('Active Directory DNS domain').fill('corp.example');
  await page.getByLabel('Directory search base').fill('OU=Web,DC=corp,DC=example');
  const fleetKey = key => digest(createPublicKey(key.publicKey).export({ type: 'spki', format: 'der' }));
  await page.getByLabel('Directory signing key').selectOption(fleetKey(graphObserver));
  await page.getByRole('button', { name: 'Save Windows directory scope' }).click();
  await page.getByText('web-ou · corp.example · unverified', { exact: true }).waitFor();
  const savedFleet = await (await keyRequest('operator', fleetAPI)).json();
  const directoryScope = savedFleet.sources[0];
  const directoryDocument = signWindowsFleet({ source: directoryScope.id, revision: directoryScope.revision,
    targetSha256: savedFleet.targetSha256, domain: directoryScope.domain, searchBase: directoryScope.searchBase },
  { domain: directoryScope.domain, searchBase: directoryScope.searchBase, state: 'current', hosts: [fleetHost] }, graphObserver.privateKey);
  assert.equal((await keyRequest('collector', fleetObservationAPI, directoryDocument)).status, 200);
  await settingsView.selectOption('topology');
  await settingsView.selectOption('windows-fleet');
  await page.getByText('web-ou · corp.example · current', { exact: true }).click();
  await page.getByText('Review discovered hosts', { exact: true }).click();
  await page.getByText(fleetHost, { exact: true }).click();
  await page.getByText('Checkout gateway · ServiceNow CI FQDN', { exact: true }).waitFor();
  assert.equal(await page.getByLabel('Service for ' + fleetHost).inputValue(), entry.id);
  await page.getByLabel('Signing key for ' + fleetHost).selectOption(fleetKey(partnerObserver));
  await page.getByRole('button', { name: 'Select host for enrollment' }).click();
  await page.getByRole('button', { name: 'Enroll selected Windows hosts' }).click();
  await page.getByRole('heading', { name: 'Enrolled Windows hosts' }).waitFor();
  const oldWindowsLeaf = hash('old Windows TLS leaf');
  const [windowsEnrollment] = (await (await keyRequest('operator', fleetAPI)).json()).enrolled;
  const expiry = new Date(Date.now() + 86400000).toISOString();
  const hostPayload = { schemaVersion: 1, kind: 'windows-stores', targetSha256: savedFleet.targetSha256,
    enrollment: windowsEnrollment.id, revision: windowsEnrollment.revision, observedAt: new Date().toISOString(),
    inventory: { host: fleetHost, stores: [{ name: 'My', state: 'current', certificates: [{ sha256: oldWindowsLeaf, expiresAt: expiry }] },
      { name: 'Root', state: 'current', certificates: [] }, { name: 'NTDS-My', state: 'current',
        certificates: [{ sha256: hash('new Windows TLS leaf'), expiresAt: expiry }] }], iis: { state: 'current', bindings: [{ site: 'Checkout', ip: '*', port: 443, hostname: fleetHost,
        mode: 'sni', store: 'My', configured: { sha256: hash('new Windows TLS leaf'), expiresAt: expiry }, local: null }] },
      winrm: { state: 'current', bindings: [{ site: 'WinRM HTTPS', ip: '127.0.0.1', port: 5986, hostname: fleetHost, mode: 'ip', store: 'My',
        enabled: true, probeAddress: '127.0.0.1', configured: { sha256: hash('new Windows TLS leaf'), expiresAt: expiry },
        local: { sha256: oldWindowsLeaf, expiresAt: expiry } }] },
      ldaps: { state: 'partial', bindings: [[636, 'AD DS LDAPS'], [3269, 'AD DS Global Catalog']].map(([port, site]) => ({
        site, port, ip: '*', hostname: fleetHost, mode: 'ip', store: null, configured: null,
        local: port === 636 ? { sha256: oldWindowsLeaf, expiresAt: expiry } : null, probeAddress: port === 636 ? '::1' : null,
      })) } } };
  assert.equal((await keyRequest('collector', windowsObservationAPI, seal(hostPayload, graphObserver.privateKey))).status, 409);
  assert.equal((await keyRequest('collector', windowsObservationAPI, seal(hostPayload, partnerObserver.privateKey))).status, 200);
  await page.getByLabel('Certificate SHA-256 fingerprint', { exact: true }).fill(oldWindowsLeaf);
  await page.getByRole('button', { name: 'Find certificate in fleet' }).click();
  const fleetMismatch = page.getByText('A listener is configured for a different certificate while local TLS still presents the selected one.', { exact: true });
  await fleetMismatch.waitFor();
  await page.getByText('WinRM HTTPS · ' + fleetHost + ' · Port 5986', { exact: true }).waitFor();
  await page.getByText('AD DS LDAPS · ' + fleetHost + ' · Port 636', { exact: true }).waitFor();
  const globalCatalog = page.getByText('AD DS Global Catalog · ' + fleetHost + ' · Port 3269', { exact: true });
  await globalCatalog.locator('..').getByText(/Local TLS · Unverified/i).waitFor();
  const fleetResult = await (await keyRequest('operator', fleetAPI + '-report?fingerprint=' + oldWindowsLeaf)).json();
  assert.equal(verifyTrustExport(fleetResult.evidence, 'windows-fleet-report', verificationScope(verification)).matchingLocalListeners, 2);
  for (const width of [390, 1440]) {
    await page.setViewportSize({ width, height: 980 });
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    if (process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR) await fleetMismatch.locator('..').screenshot({
      path: join(process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR, 'trustspan-windows-fleet-' + width + '.png'),
    });
  }
  const iisId = hash('checkout IIS binding');
  const winrmId = hash('checkout WinRM binding');
  const addsId = hash('checkout AD DS store');
  const renewalId = hash('issued AD CS renewal');
  const newIisLeaf = hash('new IIS binding certificate');
  const iisHost = { id: windowsEnrollment.id, host: fleetHost, coverage: 'current',
    bindings: [{ id: iisId, site: 'Checkout', hostname: fleetHost, port: 443, configured: oldWindowsLeaf, local: oldWindowsLeaf },
      { id: winrmId, listener: 'winrm', site: 'WinRM HTTPS', hostname: fleetHost, port: 5986, configured: oldWindowsLeaf, local: oldWindowsLeaf },
      { id: addsId, listener: 'ldaps', site: 'AD DS NTDS', hostname: fleetHost, port: 636, configured: oldWindowsLeaf, local: oldWindowsLeaf }] };
  let iisRequest = null;
  await page.route('**' + iisViewAPI, route => route.fulfill({ json: { hosts: [iisHost],
    renewals: [{ id: renewalId, name: fleetHost, dns: [fleetHost], before: oldWindowsLeaf, after: newIisLeaf }],
    deployments: iisRequest ? [iisRequest] : [],
  } }));
  await page.route('**' + iisAPI + '?*', async route => {
    const operation = new URL(route.request().url()).searchParams.get('operation');
    if (operation === 'propose') {
      const input = route.request().postDataJSON();
      assert.ok([iisId, winrmId, addsId].includes(input.binding));
      const binding = iisHost.bindings.find(row => row.id === input.binding);
      assert.equal(input.issuance, renewalId);
      assert.equal(input.host, windowsEnrollment.id);
      assert.equal(input.rollbackOf, null);
      iisRequest = { status: 'pending', proposal: { id: hash('console Windows request ' + input.binding), action: 'deploy', binding,
        host: { id: windowsEnrollment.id, hostname: fleetHost }, before: oldWindowsLeaf, after: newIisLeaf, bindingId: input.binding,
        issuanceId: renewalId, operator: 'operator-console', reason: input.reason, impact: binding.listener === 'ldaps' ?
          [636, 3269].map(port => ({ workflow: 'directory', owner: 'payments', endpoint: { port } })) :
          [{ workflow: 'checkout', owner: 'payments' }] } };
    } else if (operation === 'approve') {
      iisRequest.status = 'approved';
      iisRequest.approval = { actor: 'approver-console' };
    } else if (operation === 'queue') iisRequest.status = 'queued';
    await route.fulfill({ json: { ...iisRequest, client: 'unverified' } });
  });
  await settingsView.selectOption('iis-deployments');
  await page.getByLabel('Windows deployment host').selectOption(windowsEnrollment.id);
  await page.getByLabel('Windows TLS listener').selectOption(iisId);
  await page.getByLabel('Issued AD CS replacement').selectOption(renewalId);
  await page.getByLabel('Windows deployment reason').fill('Install the approved checkout certificate');
  await page.getByRole('button', { name: 'Request IIS deployment approval' }).click();
  const iisPending = page.getByText(fleetHost + ' · Deployment · Awaiting approval', { exact: true });
  await iisPending.waitFor();
  await page.getByLabel('Role token').fill(roles.approver);
  await page.getByRole('button', { name: 'Connect' }).click();
  await page.getByRole('button', { name: 'Download IIS approval request', includeHidden: true }).waitFor({ state: 'attached' });
  await iisPending.click();
  await page.getByLabel('Signed IIS approval').setInputFiles({ name: 'iis-approval.json', mimeType: 'application/json', buffer: Buffer.from('{}') });
  await page.getByRole('button', { name: 'Submit IIS approval' }).click();
  const iisApproved = page.getByText(fleetHost + ' · Deployment · Approved', { exact: true });
  await iisApproved.waitFor();
  await page.getByLabel('Role token').fill(roles.operator);
  await page.getByRole('button', { name: 'Connect' }).click();
  await page.getByRole('button', { name: 'Queue approved IIS change', includeHidden: true }).waitFor({ state: 'attached' });
  await iisApproved.click();
  await page.getByRole('button', { name: 'Queue approved IIS change' }).click();
  await page.getByText(fleetHost + ' · Deployment · Ready for Windows runner', { exact: true }).waitFor();
  iisRequest.status = 'configured';
  iisRequest.readback = { installed: true, configured: true, local: 'unverified' };
  await settingsView.selectOption('windows-fleet');
  await settingsView.selectOption('iis-deployments');
  const iisConfigured = page.getByText(fleetHost + ' · Deployment · IIS binding confirmed', { exact: true });
  await iisConfigured.click();
  await iisConfigured.locator('..').getByText('Awaiting fresh signed client evidence', { exact: true }).waitFor();
  await iisConfigured.locator('..').getByText('Request IIS rollback', { exact: true }).waitFor();
  for (const width of [390, 1440]) {
    await page.setViewportSize({ width, height: 980 });
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    if (process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR) await iisConfigured.locator('..').screenshot({
      path: join(process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR, 'trustspan-iis-deployment-' + width + '.png'),
    });
  }
  await page.getByLabel('Windows deployment host').selectOption(windowsEnrollment.id);
  await page.getByLabel('Windows TLS listener').selectOption(winrmId);
  await page.getByLabel('Issued AD CS replacement').selectOption(renewalId);
  await page.getByLabel('Windows deployment reason').fill('Replace the approved WinRM certificate');
  await page.getByRole('button', { name: 'Request WinRM deployment approval' }).click();
  await page.getByText(fleetHost + ' · Deployment · Awaiting approval', { exact: true }).click();
  await page.getByText(fleetHost + ' · WinRM HTTPS · Port 5986', { exact: true }).waitFor();
  await page.getByLabel('Windows deployment host').selectOption(windowsEnrollment.id);
  await page.getByLabel('Windows TLS listener').selectOption(addsId);
  await page.getByLabel('Issued AD CS replacement').selectOption(renewalId);
  await page.getByLabel('Windows deployment reason').fill('Replace the approved AD DS certificate');
  await page.getByRole('button', { name: 'Request AD DS deployment approval' }).click();
  await page.getByText(fleetHost + ' · Deployment · Awaiting approval', { exact: true }).click();
  await page.getByText(fleetHost + ' · AD DS NTDS · Ports 636, 3269', { exact: true }).waitFor();
  await page.unroute('**' + iisViewAPI);
  await page.unroute('**' + iisAPI + '?*');
  await settingsView.selectOption('impact');
  await page.getByRole('heading', { name: 'Workflow impact' }).waitFor();
  await page.getByLabel('Dependency', { exact: true }).selectOption(hash('fixture-cert'));
  await page.getByRole('button', { name: 'Assess impact' }).focus();
  await page.keyboard.press('Enter');
  await page.getByRole('heading', { name: 'Workflows with this dependency' }).waitFor();
  assert.equal(await page.evaluate(() => document.activeElement.textContent), 'Workflows with this dependency');
  await page.getByText('Observed dependency · healthy · Payments support', { exact: true }).waitFor();
  await page.getByText('Coverage gaps · 1', { exact: true }).click();
  await page.getByText(/Settlement partner.*outside confirmed monitoring/).waitFor();
  const downloaded = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Download signed impact report' }).click();
  assert.match((await downloaded).suggestedFilename(), /^trust-impact-[0-9a-f]{12}\.json$/);
  if (process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR) {
    await page.setViewportSize({ width: 1440, height: 980 });
    await page.screenshot({ path: join(process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR, 'trustspan-impact-desktop.png'), fullPage: true });
  }
  await page.setViewportSize({ width: 390, height: 840 });
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  if (process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR) {
    await page.screenshot({ path: join(process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR, 'trustspan-impact-mobile.png'), fullPage: true });
  }
  await settingsView.selectOption('cbom');
  await page.getByText(/1 of 1 required paths have current TLS metadata/).waitFor();
  await page.getByText(/Server public key · rsa · 2048 bits · Certificate signature OID/).waitFor();
  const cbomDownload = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Download CycloneDX CBOM' }).click();
  assert.equal((await cbomDownload).suggestedFilename(), 'trustspan-cbom.json');
  await settingsView.selectOption('transitions');
  await page.getByLabel('Cryptographic purpose').selectOption('ssh-key-establishment');
  await page.getByText('Enter comma-separated SSH key exchange names, such as curve25519-sha256.').waitFor();
  await page.getByLabel('Cryptographic purpose').selectOption('tls-server-public-key');
  await page.getByLabel('Successor selections').fill('rsa:2048');
  await page.getByRole('button', { name: 'Measure transition' }).click();
  await page.getByRole('heading', { name: 'Signed probe attempts · live' }).waitFor();
  await page.getByText(/1 attempt · 0 legacy · 1 successor/).waitFor();
  const transitionDownload = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Download signed transition report' }).click();
  const transitionFile = await transitionDownload;
  assert.equal(transitionFile.suggestedFilename(), 'trust-transition-checkout.json');
  const report = JSON.parse(readFileSync(await transitionFile.path(), 'utf8'));
  assert.equal(verifyTrustExport(report, 'trust-transition', scope).probeReceiptsVerified, undefined);
  const includeReceipts = page.getByRole('checkbox', { name: 'Include signed receipts' });
  await includeReceipts.check();
  await page.getByRole('button', { name: 'Measure transition' }).click();
  await page.getByRole('heading', { name: 'Signed probe attempts · live' }).waitFor();
  const receiptDownload = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Download signed transition report' }).click();
  const receiptFile = await receiptDownload;
  const reportWithReceipts = JSON.parse(readFileSync(await receiptFile.path(), 'utf8'));
  assert.equal(verifyTrustExport(reportWithReceipts, 'trust-transition', scope).probeReceiptsVerified, 1);
  await page.getByLabel('Cryptographic purpose').selectOption('delegated-credential');
  await includeReceipts.waitFor({ state: 'visible' });
  assert.equal(await includeReceipts.isChecked(), true);
  await includeReceipts.uncheck();
  await page.getByLabel('Cryptographic purpose').selectOption('tls-server-public-key');
  assert.equal(await includeReceipts.isChecked(), false);
  await page.getByRole('button', { name: 'Measure transition' }).click();
  await page.getByRole('heading', { name: 'Signed probe attempts · live' }).waitFor();
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  if (process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR) {
    await page.screenshot({ path: join(process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR, 'trustspan-transitions-mobile.png'), fullPage: true });
    await settingsView.selectOption('cbom');
    await page.getByRole('heading', { name: 'Cryptographic inventory' }).waitFor();
    await page.screenshot({ path: join(process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR, 'trustspan-cbom-mobile.png'), fullPage: true });
    await page.setViewportSize({ width: 1440, height: 980 });
    await page.screenshot({ path: join(process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR, 'trustspan-cbom-desktop.png'), fullPage: true });
    await page.setViewportSize({ width: 390, height: 840 });
  }
  for (let attempt = 0; attempt < 2; attempt++) {
    await wait(5);
    const failed = seal({ schemaVersion: 1, kind: 'workflow-check', targetSha256: selected.targetSha256,
      workflow: 'checkout', version, path: edges[0].id, policy, lane: 'live', observedAt: new Date().toISOString(),
      identitySha256: null, trust: 'rejected', operation: 'unverified', detail: 'Fixture checkout rejected the server certificate' }, observer.privateKey);
    assert.equal((await send('operator', 'check', failed)).status, 200);
  }
  const inbox = await browser.newPage({ viewport: { width: 390, height: 840 } });
  const requested = [];
  inbox.on('request', request => requested.push(new URL(request.url()).pathname));
  await inbox.goto(new URL('/incidents', base).href);
  await inbox.getByLabel('Role token').fill(roles.operator);
  await inbox.getByRole('button', { name: 'Connect' }).click();
  await inbox.getByRole('button', { name: /Checkout.*Trust failure/ }).waitFor();
  const mobileMenu = inbox.getByRole('button', { name: 'Menu', exact: true });
  const workspace = inbox.getByRole('navigation', { name: 'Trustspan workspace' });
  await mobileMenu.waitFor();
  assert.equal(await workspace.isVisible(), false);
  await mobileMenu.press('Enter');
  assert.equal(await inbox.getByRole('button', { name: 'Close menu' }).getAttribute('aria-expanded'), 'true');
  assert.equal(await workspace.evaluate(node => getComputedStyle(node).animationName), 'workspace-enter');
  assert.equal(await workspace.getByRole('button', { name: 'Incidents' }).getAttribute('aria-current'), 'page');
  if (process.env.TRUSTSPAN_MENU_SCREENSHOT) await inbox.screenshot({ path: process.env.TRUSTSPAN_MENU_SCREENSHOT, animations: 'disabled' });
  await workspace.getByRole('button', { name: 'Incidents' }).focus();
  await inbox.keyboard.press('Escape');
  assert.equal(await mobileMenu.getAttribute('aria-expanded'), 'false');
  assert.equal(await mobileMenu.evaluate(button => document.activeElement === button), true);
  await inbox.emulateMedia({ reducedMotion: 'reduce' });
  await mobileMenu.press('Space');
  assert.equal(await workspace.evaluate(node => getComputedStyle(node).animationName), 'none');
  await workspace.getByRole('button', { name: 'Incidents' }).press('Enter');
  await inbox.getByRole('button', { name: /Checkout.*Trust failure/ }).waitFor();
  assert.equal(await inbox.getByRole('heading', { name: 'Trust incidents' }).evaluate(node => document.activeElement === node), true);
  await inbox.setViewportSize({ width: 768, height: 900 });
  assert.ok(await mobileMenu.isVisible());
  await mobileMenu.press('Enter');
  assert.ok(await inbox.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  await inbox.keyboard.press('Escape');
  await inbox.setViewportSize({ width: 390, height: 840 });
  assert.ok(!requested.some(path => ['/api/v1/trust-workflows', '/api/v1/inventory', '/api/v1/releases'].includes(path)),
    'Opening the incident inbox must not fetch entire inventories or workflow and release lists');
  await inbox.getByLabel('Support group').fill('not-a-known-group');
  await inbox.getByRole('button', { name: 'Apply filters' }).click();
  await inbox.getByText('No incidents match these filters.').waitFor();
  await inbox.getByLabel('Support group').fill('Payments support');
  await inbox.getByRole('button', { name: 'Apply filters' }).click();
  await inbox.getByRole('button', { name: /Checkout.*Trust failure.*Payments support/ }).click();
  await inbox.getByText('Who to call', { exact: true }).waitFor();
  await inbox.getByText('Fixture checkout rejected the server certificate', { exact: false }).first().waitFor();
  await inbox.getByText('Next safe action', { exact: true }).waitFor();
  await inbox.getByText('Notification', { exact: true }).waitFor();
  await inbox.getByRole('heading', { name: 'Recovery checklist' }).waitFor();
  await inbox.getByText('0 of 1 affected checks verified. Every required workflow path must pass.', { exact: true }).waitFor();
  if (process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR) await inbox.locator('#incident-detail').screenshot({
    path: join(process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR, 'trustspan-incident-recovery-390.png'),
  });
  assert.ok(await inbox.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  await inbox.getByRole('button', { name: 'Acknowledge incident' }).click();
  await inbox.getByText('Acknowledged by operator-console', { exact: true }).waitFor();
  await inbox.getByLabel('Mitigation note').fill('Restored the approved checkout certificate and started client verification.');
  await inbox.getByRole('button', { name: 'Add mitigation note' }).click();
  await inbox.getByText('Mitigation by operator-console', { exact: true }).waitFor();
  const reassign = inbox.getByText('Reassign response', { exact: true });
  await reassign.press('Enter');
  const newResponseGroup = inbox.getByLabel('New response group');
  await newResponseGroup.selectOption(responseTeam.id);
  const reason = inbox.getByLabel('Reason for reassignment');
  assert.equal(await reason.evaluate(input => input.form.checkValidity()), false);
  await reason.fill('Escalated checkout recovery to the incident response team.');
  if (process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR) {
    for (const width of [390, 1440]) {
      await inbox.setViewportSize({ width, height: 900 });
      await reason.focus();
      assert.ok(await inbox.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
      await inbox.locator('[data-incident-assignment]').screenshot({
        path: join(process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR, 'trustspan-incident-reassign-' + width + '.png'),
      });
    }
  }
  await inbox.getByRole('button', { name: 'Notify new response group' }).click();
  await inbox.getByText('Response assigned to ' + responseTeam.name + ' by operator-console', { exact: true }).waitFor();
  assert.ok(await reassign.evaluate(input => input === document.activeElement));
  await inbox.locator('.incident-facts').getByText(responseTeam.name, { exact: true }).waitFor();
  await inbox.locator('.incident-facts').getByText('Assigned team delivery Unknown', { exact: true }).waitFor();
  await inbox.getByRole('button', { name: 'Back to incidents' }).click();
  await inbox.getByRole('button', { name: /Checkout.*Trust failure/ }).focus();
  await inbox.setViewportSize({ width: 1440, height: 980 });
  await inbox.getByRole('button', { name: /Checkout.*Trust failure/ }).press('Enter');
  await inbox.getByText('Who to call', { exact: true }).waitFor();
  assert.ok(await inbox.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  assert.equal(await workspace.isVisible(), true);
  assert.equal(await inbox.locator('#incident-detail').evaluate(node => getComputedStyle(node).animationName), 'none');
  assert.ok(await inbox.evaluate(async () => {
    await document.fonts.ready;
    const heading = [...document.fonts].find(font => font.family === 'Space Grotesk');
    const body = [...document.fonts].find(font => font.family === 'DM Sans');
    const logo = document.querySelector('.wordmark img');
    return heading?.status === 'loaded' && body?.status === 'loaded' && logo.complete && logo.naturalWidth > 0;
  }));
  if (process.env.TRUSTSPAN_INBOX_SCREENSHOT) await inbox.screenshot({ path: process.env.TRUSTSPAN_INBOX_SCREENSHOT });
  const restrictedInbox = await fetch(new URL('/api/v1/trust-incidents?target=restricted', base), {
    headers: { authorization: 'Bearer ' + roles.operator },
  });
  assert.equal(restrictedInbox.status, 403);
  const relatedId = 'd'.repeat(64);
  const relatedCause = { cause: 'e'.repeat(64), reason: 'revoked' };
  await inbox.route('**/api/v1/trust-incidents?*', async route => {
    const response = await route.fetch();
    const result = await response.json();
    const checkout = result.incidents[0];
    await route.fulfill({ response, json: { ...result, incidents: [
      { ...checkout, sharedCause: relatedCause },
      { ...checkout, id: relatedId, workflow: 'invoice', name: 'Invoice approval', sharedCause: relatedCause },
      { ...checkout, id: 'f'.repeat(64), workflow: 'refund', name: 'Refund approval' },
    ] } });
  });
  let assignmentAcceptedAt = null;
  await inbox.route('**/incident?id=*', async route => {
    const response = await route.fetch();
    const report = await response.json();
    await route.fulfill({ response, json: { ...report, response: { ...report.response,
      requirements: report.response.requirements.map(row => ({ ...row, status: 'verified' })),
      assignmentDelivery: { acceptedAt: assignmentAcceptedAt, sharedOrBackupAccepted: true },
      notification: { status: 'delivered', deliveredAt: new Date().toISOString(), events: [{
        kind: 'trust-incident-opened', backup: { route: 'incident-backup' },
        routes: [{ kind: 'teams', name: 'payments-operations', status: 'destination-rejected', attempts: 1 },
          { kind: 'webhook', name: 'incident-backup', status: 'delivered', attempts: 1 }],
      }] },
      otherRequirements: [{ from: 'Payments', to: 'Order settlement service', vantage: 'Partner gateway',
        status: 'unverified', supportGroup: 'Financial operations support',
        outcome: 'settlement queued', detail: 'Waiting for the signed settlement result.' }],
      relationships: { matches: [
      { incident: relatedId, workflow: 'invoice', name: 'Invoice approval', confidence: 'confirmed', reason: 'revoked' },
      { incident: 'f'.repeat(64), workflow: 'refund', name: 'Refund approval', confidence: 'suspected' },
    ], more: false } } } });
  });
  await inbox.getByRole('button', { name: 'Refresh', exact: true }).click();
  const group = inbox.locator('.incident-confirmed-group').filter({ hasText: 'Confirmed shared cause' });
  await group.getByRole('button', { name: /Invoice approval/ }).waitFor();
  assert.equal(await group.getByRole('button', { name: /Invoice approval/ }).count(), 1);
  assert.equal(await group.getByRole('button', { name: /Refund approval/ }).count(), 0);
  await group.getByRole('button', { name: /Checkout.*Trust failure/ }).click();
  await inbox.locator('.incident-facts').getByText('Assigned team delivery Unknown · Shared or backup destination accepted',
    { exact: true }).waitFor();
  await inbox.getByText('Delivery by destination', { exact: true }).click();
  await inbox.getByText('Delivered to backup · incident-backup', { exact: true }).waitFor();
  await inbox.getByText(/payments-operations · Rejected by destination/).waitFor();
  if (process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR) {
    for (const width of [390, 1440]) {
      await inbox.setViewportSize({ width, height: 900 });
      assert.ok(await inbox.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
      await inbox.locator('details').filter({ hasText: 'Delivery by destination' }).screenshot({
        path: join(process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR, 'trustspan-incident-backup-' + width + '.png'),
      });
    }
  }
  await inbox.getByRole('heading', { name: 'Suspected relationship' }).waitFor();
  await inbox.getByText('Shared credential observed · cause unverified', { exact: true }).waitFor();
  await inbox.getByRole('heading', { name: 'Other required checks' }).waitFor();
  await inbox.getByText('Payments → Order settlement service', { exact: true }).waitFor();
  await inbox.getByText('Partner gateway · Unverified · Financial operations support', { exact: true }).waitFor();
  await inbox.getByText('1 of 1 affected checks verified. 0 of 1 other required checks passing.', { exact: true }).waitFor();
  await inbox.getByText('Ask Financial operations support for fresh passing evidence at the other required locations.',
    { exact: true }).waitFor();
  for (const width of [390, 1440]) {
    await inbox.setViewportSize({ width, height: 980 });
    assert.ok(await inbox.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    if (process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR) await inbox.locator('#incident-detail').screenshot({
      path: join(process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR, 'trustspan-incident-relationships-' + width + '.png'),
    });
  }
  assignmentAcceptedAt = new Date().toISOString();
  await inbox.getByRole('button', { name: 'Back to incidents' }).click();
  await inbox.getByRole('button', { name: /Checkout.*Trust failure/ }).click();
  const teamDelivery = inbox.locator('.incident-facts').getByText(/^Assigned team delivery confirmed · /u);
  await teamDelivery.waitFor();
  for (const width of [390, 1440]) {
    await inbox.setViewportSize({ width, height: 980 });
    await teamDelivery.scrollIntoViewIfNeeded();
    assert.ok(await teamDelivery.evaluate(node => node.scrollWidth <= node.clientWidth));
    if (process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR) await inbox.locator('.incident-facts').screenshot({
      path: join(process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR, 'trustspan-incident-team-delivery-' + width + '.png'),
    });
  }
  await inbox.close();
  await openView(page, 'Trust health');
  await page.getByText('Open incident · 1 affected paths', { exact: true }).click();
  await page.getByText('Acknowledged by operator-console', { exact: true }).waitFor();
  await page.getByText('Mitigation by operator-console', { exact: true }).waitFor();
  const incidentDownload = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Download signed incident' }).click();
  assert.equal((await incidentDownload).suggestedFilename(), 'checkout-incident.json');
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  if (process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR) {
    await page.screenshot({ path: join(process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR, 'trustspan-incident-mobile.png'), fullPage: true });
    await page.setViewportSize({ width: 1440, height: 980 });
    await page.screenshot({ path: join(process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR, 'trustspan-incident-desktop.png'), fullPage: true });
  }
  await openView(page, 'Trust setup');
  await settingsView.selectOption('topology');
  await page.getByText('Set a workflow DNS policy', { exact: true }).click();
  await page.getByLabel('Workflow hostname', { exact: true }).fill('checkout.corp.example');
  await page.getByLabel('DNS zone', { exact: true }).fill('corp.example');
  await page.getByLabel('Trusted DNS-over-HTTPS URL').fill('https://resolver.corp.example/dns-query');
  await page.getByLabel('Require DNSSEC validation from the trusted resolver').check();
  await page.getByText('Zone records and policy', { exact: true }).click();
  await page.getByLabel('Check zone records using the trusted resolver').check();
  await page.getByLabel('Expected nameservers').fill('ns1.corp.example');
  await page.getByLabel('Compare CAA records to an exact set').check();
  await page.getByLabel('Expected CAA records').fill('0 issue ca.example');
  await page.getByLabel('Require authenticated DNSSEC delegation').check();
  await page.getByLabel('Verify DNSKEY signatures against published DS records').check();
  await page.getByLabel('Check effective CAA for the workflow hostname').check();
  await page.getByLabel('Compare effective CAA to an exact set').check();
  await page.getByLabel('Expected effective CAA records').fill('0 issue ca.example');
  await page.getByRole('button', { name: 'Save DNS policy' }).click();
  await page.getByRole('heading', { name: 'Workflow DNS policies' }).waitFor();
  await page.getByText('checkout.corp.example · A · checkout', { exact: true }).click();
  await page.getByText(/"expectedCaa": \[/).waitFor();
  await page.getByText(/"proveDnskey": true/).waitFor();
  await page.getByText(/"effectiveCaa": \{/).waitFor();
  await page.getByText('Enroll Windows certificate stores', { exact: true }).click();
  await page.getByLabel('Windows DNS hostname').fill('checkout.corp.example');
  await page.getByLabel('Service deployed on the host').selectOption('checkout-service');
  await page.getByRole('button', { name: 'Save Windows store enrollment' }).click();
  await page.getByRole('heading', { name: 'Windows certificate stores' }).waitFor();
  const checkoutHost = page.getByText('checkout.corp.example · Checkout gateway', { exact: true });
  await checkoutHost.click();
  const checkoutWindowsSettings = checkoutHost.locator('..');
  await checkoutWindowsSettings.getByText('Windows store collector enrollment', { exact: true }).click();
  await checkoutWindowsSettings.getByText(/"enrollment": "[a-f0-9]{64}"/).waitFor();
  await openView(page, 'Trust health');
  await page.locator('summary').getByText('Checkout', { exact: true }).click();
  await page.getByText('Observer locations for Checkout gateway', { exact: true }).click();
  const signer = key => digest(createPublicKey(key).export({ type: 'spki', format: 'der' }));
  await page.getByLabel('Location and signing key digest, one pair per line').filter({ visible: true }).fill(
    'east-client=' + signer(observer.publicKey) + '\nwest-client=' + signer(partnerObserver.publicKey));
  const httpsEndpoint = page.getByLabel('HTTPS endpoint for Checkout gateway', { exact: true });
  const httpsObservers = page.getByText('Observer locations for Checkout gateway', { exact: true }).locator('..');
  const beforeHttpsViewport = page.viewportSize();
  await httpsEndpoint.fill('http://checkout.corp.example/orders');
  await page.getByRole('button', { name: 'Confirm required paths' }).click();
  await page.getByText('Enter an HTTPS URL without credentials or a fragment.', { exact: true }).waitFor();
  const checkoutUrl = 'https://checkout.corp.example:8443/orders?mode=check';
  await httpsEndpoint.fill(checkoutUrl);
  const oldHttpsField = await httpsEndpoint.elementHandle();
  const confirmPaths = () => page.waitForResponse(response => response.url().endsWith('/checkout/confirm') &&
    response.request().method() === 'POST');
  const savedHttps = confirmPaths();
  await page.getByRole('button', { name: 'Confirm required paths' }).click();
  const savedHttpsResponse = await savedHttps;
  assert.equal(savedHttpsResponse.status(), 200);
  assert.ok(!savedHttpsResponse.request().postData().includes(checkoutUrl), 'The request path and query are represented only by a digest');
  const httpsPin = { hostname: 'checkout.corp.example', port: 8443, requestTargetSha256: digest('/orders?mode=check') };
  assert.deepEqual((await savedHttpsResponse.json()).vantages[edges[0].id].map(location => location.endpoint), [httpsPin, httpsPin]);
  await page.waitForFunction(element => !element.isConnected, oldHttpsField);
  await page.locator('summary').getByText('Checkout', { exact: true }).click();
  const keepEndpoint = page.getByRole('checkbox', { name: 'Keep enrolled HTTPS endpoint' }).filter({ visible: true });
  await keepEndpoint.waitFor();
  assert.equal(await keepEndpoint.isChecked(), true);
  const keptHttps = confirmPaths();
  const previousKeep = await keepEndpoint.elementHandle();
  await page.getByRole('button', { name: 'Confirm required paths' }).click();
  assert.deepEqual((await (await keptHttps).json()).vantages[edges[0].id][0].endpoint, httpsPin);
  await page.waitForFunction(element => !element.isConnected, previousKeep);
  await page.locator('summary').getByText('Checkout', { exact: true }).click();
  await keepEndpoint.waitFor();
  for (const width of [1440, 390]) {
    await page.setViewportSize({ width, height: 900 });
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    assert.ok(await httpsObservers.evaluate(element => element.scrollWidth <= element.clientWidth));
    if (process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR) {
      await httpsObservers.screenshot({ path: join(process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR, 'trustspan-https-endpoint-' + width + '.png') });
    }
  }
  await page.setViewportSize(beforeHttpsViewport);
  await keepEndpoint.focus();
  await page.keyboard.press('Space');
  assert.equal(await keepEndpoint.isChecked(), false);
  const ldapsEndpoint = page.getByLabel('LDAPS endpoint for Checkout gateway', { exact: true });
  await ldapsEndpoint.fill('ldaps://dc.corp.example:3269');
  const oldLdapsField = await ldapsEndpoint.elementHandle();
  const savedLdaps = page.waitForResponse(response => response.url().endsWith('/checkout/confirm') && response.request().method() === 'POST');
  await page.getByRole('button', { name: 'Confirm required paths' }).click();
  const savedLdapsResponse = await savedLdaps;
  assert.equal(savedLdapsResponse.status(), 200);
  assert.deepEqual((await savedLdapsResponse.json()).vantages[edges[0].id][0].endpoint,
    { hostname: 'dc.corp.example', port: 3269, operation: 'ldaps-root-dse' });
  await page.waitForFunction(element => !element.isConnected, oldLdapsField);
  await page.getByText(/west-client · Unverified · Awaiting first check/).waitFor();
  await page.locator('summary').getByText('Checkout', { exact: true }).click();
  await ldapsEndpoint.waitFor({ state: 'visible' });
  assert.equal(await ldapsEndpoint.inputValue(), 'ldaps://dc.corp.example:3269');
  await ldapsEndpoint.fill('');
  const sshEndpoint = page.getByLabel('SSH endpoint for Checkout gateway', { exact: true });
  const sshHost = page.getByLabel('SSH host key fingerprint', { exact: true }).filter({ visible: true });
  const sshCa = page.getByLabel('SSH user CA fingerprint', { exact: true }).filter({ visible: true });
  const sshHostFingerprint = hash('console SSH host key');
  const sshCaFingerprint = hash('console SSH user CA');
  await sshEndpoint.fill('ssh://gateway.corp.example');
  await sshHost.fill('SHA256:' + Buffer.from(sshHostFingerprint, 'hex').toString('base64').replace(/=+$/, ''));
  await sshCa.fill(sshCaFingerprint);
  const oldSshField = await sshEndpoint.elementHandle();
  const savedSsh = page.waitForResponse(response => response.url().endsWith('/checkout/confirm') && response.request().method() === 'POST');
  await page.getByRole('button', { name: 'Confirm required paths' }).click();
  const savedSshResponse = await savedSsh;
  assert.equal(savedSshResponse.status(), 200);
  assert.deepEqual((await savedSshResponse.json()).vantages[edges[0].id][0].endpoint,
    { hostname: 'gateway.corp.example', port: 22, operation: 'ssh-user-certificate',
      hostKeySha256: sshHostFingerprint, userCaSha256: sshCaFingerprint });
  await page.waitForFunction(element => !element.isConnected, oldSshField);
  await page.getByText(/west-client · Unverified · Awaiting first check/).waitFor();
  await page.locator('summary').getByText('Checkout', { exact: true }).click();
  await sshEndpoint.waitFor({ state: 'visible' });
  const sshHostCa = page.getByLabel('SSH host CA fingerprint', { exact: true }).filter({ visible: true });
  const sshHostCaFingerprint = hash('console SSH host CA');
  await sshHost.fill('');
  await sshHostCa.fill(sshHostCaFingerprint);
  const oldSshCaField = await sshEndpoint.elementHandle();
  const savedSshCa = page.waitForResponse(response => response.url().endsWith('/checkout/confirm') && response.request().method() === 'POST');
  await page.getByRole('button', { name: 'Confirm required paths' }).click();
  const savedSshCaResponse = await savedSshCa;
  assert.equal(savedSshCaResponse.status(), 200);
  assert.deepEqual((await savedSshCaResponse.json()).vantages[edges[0].id][0].endpoint,
    { hostname: 'gateway.corp.example', port: 22, operation: 'ssh-user-certificate',
      hostCaSha256: sshHostCaFingerprint, userCaSha256: sshCaFingerprint });
  await page.waitForFunction(element => !element.isConnected, oldSshCaField);
  await page.locator('summary').getByText('Checkout', { exact: true }).click();
  await sshEndpoint.waitFor({ state: 'visible' });
  await sshEndpoint.fill('');
  await sshHostCa.fill('');
  await sshCa.fill('');
  await page.getByText('Application outcome for Checkout gateway', { exact: true }).click();
  await page.getByLabel('Outcome assertion ID').filter({ visible: true }).fill('payment-acknowledged');
  await page.getByLabel('Outcome source ID').filter({ visible: true }).fill('payment-service');
  await page.getByLabel('Outcome signing key digest').filter({ visible: true }).fill(signer(outcomeObserver.publicKey));
  await page.getByText('Verifier decision for Checkout gateway', { exact: true }).click();
  await page.getByLabel('Verifier profile').filter({ visible: true }).selectOption('delegated-action');
  await page.getByLabel('Verifier action ID').filter({ visible: true }).fill('settle-order');
  await page.getByLabel('Verifier source ID').filter({ visible: true }).fill('checkout-verifier');
  await page.getByLabel('Verifier signing key digest').filter({ visible: true }).fill(signer(verifierObserver.publicKey));
  await page.getByLabel('Retired credential digest').filter({ visible: true }).fill(hash('fixture-retired-grant'));
  const delegatedActor = hash('checkout agent');
  const delegatedPrincipal = hash('checkout principal');
  await page.getByLabel('Expected acting agent digest').filter({ visible: true }).fill(delegatedActor);
  await page.getByLabel('Expected represented principal digest').filter({ visible: true }).fill(delegatedPrincipal);
  await page.getByText('Trust consumers for Checkout gateway', { exact: true }).click();
  await page.getByRole('button', { name: 'Add trust consumer' }).click();
  await page.getByLabel('Consumer ID', { exact: true }).fill('checkout-bundle');
  await page.getByLabel('Enrolled observer location (optional)').fill('east-client');
  await page.getByLabel('Trust store', { exact: true }).selectOption('static-bundle');
  await page.getByLabel('Refresh method', { exact: true }).selectOption('manual');
  const consoleCa = join(dir, 'consumer-ca.pem');
  execFileSync(process.env.TRUSTSPAN_OPENSSL ?? 'openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes',
    '-days', '2', '-subj', '/CN=Console fixture CA', '-keyout', join(dir, 'consumer-ca-key.pem'), '-out', consoleCa], { stdio: 'pipe' });
  const consoleBundle = inspectTrustBundle(readFileSync(consoleCa, 'utf8'));
  await page.getByLabel('Declared dependency SHA-256 (optional)').fill(consoleBundle.digest);
  await page.getByLabel('CA bundle PEM (optional)').setInputFiles(consoleCa);
  await page.getByLabel('Issuer signing key digest (optional)').fill(signer(issuingObserver.publicKey));
  await page.getByLabel('Distribution signing key digest (optional)').fill(signer(distributionObserver.publicKey));
  await page.getByLabel('Runtime signing key digest (optional)').fill(signer(runtimeObserver.publicKey));
  await page.getByText('Runtime sources for Checkout gateway', { exact: true }).click();
  await page.getByRole('button', { name: 'Add runtime source' }).click();
  await page.getByLabel('Runtime source ID').fill('edge-listener');
  await page.getByLabel('Runtime observer location (optional)').fill('east-client');
  await page.getByLabel('Runtime source signing key digest').fill(signer(telemetryObserver.publicKey));
  await page.getByLabel('Minimum known results').fill('1');
  await page.getByRole('button', { name: 'Confirm required paths' }).click();
  await page.getByText(/west-client · Unverified · Awaiting first check/).waitFor();
  await page.getByText(/east-client · Unverified · Awaiting first check/).waitFor();
  await page.getByText('Application outcome · missing · payment-acknowledged · payment-service', { exact: true }).last().waitFor();
  await page.getByText('Verifier decision · missing', { exact: true }).last().waitFor();
  await page.getByText('Retired credential check · missing', { exact: true }).last().click();
  await page.getByText('Awaiting a signed decision for this operation.', { exact: true }).filter({ visible: true }).waitFor();
  const enrolled = await fetch(base + '/api/v1/trust-workflows/' + selected.targetId,
    { headers: { authorization: 'Bearer ' + roles.operator } }).then(response => response.json());
  assert.equal(enrolled.workflows[0].decisions[edges[0].id].actorSha256, delegatedActor);
  assert.equal(enrolled.workflows[0].decisions[edges[0].id].principalSha256, delegatedPrincipal);
  assert.equal(enrolled.workflows[0].consumers[0].id, 'checkout-bundle');
  assert.equal(enrolled.workflows[0].consumers[0].declaredDigest, consoleBundle.digest);
  assert.deepEqual(enrolled.workflows[0].consumers[0].declaredBundle, consoleBundle);
  assert.equal(enrolled.workflows[0].telemetry[0].source, 'edge-listener');
  await openView(page, 'Trust setup');
  await settingsView.selectOption('graph');
  const identityLookup = page.getByText('Find a delegated identity', { exact: true });
  await identityLookup.press('Enter');
  const identitySearch = identityLookup.locator('..');
  const lookupRole = identitySearch.getByLabel('Identity role', { exact: true });
  const identityDigest = identitySearch.getByLabel('Identity digest', { exact: true });
  const identityTrace = identitySearch.getByRole('button', { name: 'Trace identity consumers', exact: true });
  const downloadIdentityLookup = async () => {
    const pending = page.waitForEvent('download');
    await identitySearch.getByRole('button', { name: 'Download signed graph report' }).click();
    return JSON.parse(readFileSync(await (await pending).path(), 'utf8'));
  };
  await identityDigest.fill(delegatedActor.toUpperCase());
  await identityDigest.press('Enter');
  const identityCoverage = identitySearch.getByRole('heading', { name: 'Unknown delegated identity coverage' });
  await identityCoverage.waitFor();
  const identityResult = identityCoverage.locator('..');
  const bindingsHeading = identityResult.getByRole('heading', { name: 'Agent and principal bindings' });
  const identityBindings = bindingsHeading.locator('xpath=following-sibling::details[1]');
  await identityBindings.locator('summary').press('Enter');
  const operationsOwner = 'Payments support';
  await identityBindings.getByText('Enrolled agent ' + delegatedActor.slice(0, 12) + ' · Enrolled principal ' +
    delegatedPrincipal.slice(0, 12) + ' · ' + operationsOwner, { exact: true }).first().waitFor({ state: 'visible' });
  const agentLookupEvidence = await downloadIdentityLookup();
  const agentLookupReview = verifyTrustExport(agentLookupEvidence, 'trust-target-graph-impact', scope);
  assert.equal(agentLookupReview.subject.kind, 'workload');
  assert.equal(agentLookupReview.subject.ref, delegatedActor);
  assert.deepEqual(agentLookupReview.delegation[0].bindings.map(row => [row.vantage, row.owner.name, row.status]),
    [['east-client', operationsOwner, 'unknown'], ['west-client', operationsOwner, 'unknown']]);
  const previousViewport = page.viewportSize();
  for (const width of [390, 1440]) {
    await page.setViewportSize({ width, height: 900 });
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    if (process.env.TRUSTSPAN_DELEGATED_LOOKUP_SCREENSHOTS) {
      await identitySearch.locator('form').screenshot({ path: join(process.env.TRUSTSPAN_DELEGATED_LOOKUP_SCREENSHOTS, 'delegated-lookup-' + width + '.png') });
      await identityResult.screenshot({ path: join(process.env.TRUSTSPAN_DELEGATED_LOOKUP_SCREENSHOTS, 'delegated-coverage-' + width + '.png') });
    }
  }
  await page.setViewportSize(previousViewport);
  await lookupRole.selectOption('principalSha256');
  assert.equal(await identityCoverage.count(), 0);
  await identityTrace.click();
  await identitySearch.getByText('No workflows matched this principal in the search.', { exact: true }).waitFor();
  const noPrincipalEvidence = await downloadIdentityLookup();
  const noPrincipal = verifyTrustExport(noPrincipalEvidence, 'trust-target-graph-impact', scope);
  assert.equal(noPrincipal.subject.ref, delegatedActor);
  assert.equal(noPrincipal.matched, 0);
  await identityDigest.fill(delegatedPrincipal);
  await identityTrace.click();
  await identityCoverage.waitFor();
  const principalLookupEvidence = await downloadIdentityLookup();
  const principalLookupReview = verifyTrustExport(principalLookupEvidence, 'trust-target-graph-impact', scope);
  assert.equal(principalLookupReview.subject.kind, 'service-account');
  assert.equal(principalLookupReview.subject.ref, delegatedPrincipal);
  assert.equal(principalLookupReview.matched, 1);
  if (process.env.TRUSTSPAN_DELEGATED_LOOKUP_SCREENSHOTS) {
    writeFileSync(join(process.env.TRUSTSPAN_DELEGATED_LOOKUP_SCREENSHOTS, 'agent-impact.json'), JSON.stringify(agentLookupEvidence) + '\n');
    writeFileSync(join(process.env.TRUSTSPAN_DELEGATED_LOOKUP_SCREENSHOTS, 'principal-impact.json'), JSON.stringify(principalLookupEvidence) + '\n');
    writeFileSync(join(process.env.TRUSTSPAN_DELEGATED_LOOKUP_SCREENSHOTS, 'verification.json'), JSON.stringify(verification) + '\n');
  }
  await openView(page, 'Trust health');
  console.log('Chrome verified role-specific delegated identity search, attributed Unknown observers, and signed agent and principal reports.');
  const nextDigest = hash('fixture successor bundle');
  for (const [stage, digest, source] of [['issued', nextDigest, issuingObserver], ['distributed', nextDigest, distributionObserver],
    ['loaded', consoleBundle.digest, runtimeObserver]]) {
    const at = new Date().toISOString();
    const observation = signConsumerEvidence({ targetSha256: selected.targetSha256, workflow: 'checkout', version: enrolled.workflows[0].version,
      path: edges[0].id, policy, lane: 'live', vantage: 'east-client', consumer: 'checkout-bundle',
      stage, digest, stateAt: at, observedAt: at, validUntil: null }, source.privateKey);
    assert.equal((await send('approver', 'consumer', observation)).status, 403);
    assert.equal((await send('operator', 'consumer', observation)).status, 200);
  }
  const observedProcess = new Date().toISOString();
  const runtimeEvent = { targetSha256: selected.targetSha256, workflow: 'checkout', version: enrolled.workflows[0].version,
    path: edges[0].id, policy, lane: 'live', vantage: 'east-client', consumer: 'checkout-bundle',
    observedAt: observedProcess, validUntil: null };
  const processLoad = signConsumerEvidence({ ...runtimeEvent, stage: 'loaded', digest: consoleBundle.digest,
    stateAt: observedProcess, bundleMembers: consoleBundle.members }, runtimeObserver.privateKey);
  const processUse = signConsumerEvidence({ ...runtimeEvent, stage: 'exercised', digest: null, stateAt: null }, runtimeObserver.privateKey);
  assert.equal((await send('collector', 'consumer', processLoad)).status, 403);
  assert.equal((await send('approver', 'consumer-runtime', [processLoad, processUse])).status, 403);
  const swappedProcessStages = await send('collector', 'consumer-runtime', [processUse, processLoad]);
  assert.equal(swappedProcessStages.status, 409);
  assert.match(await swappedProcessStages.text(), /only load and use observations/);
  assert.equal((await send('collector', 'consumer-runtime', [processLoad, processUse])).status, 200);
  const telemetryTime = new Date().toISOString();
  const meshClient = hash('fixture mesh client certificate');
  const meshIssuer = hash('fixture mesh verified issuer');
  const telemetry = signTelemetry({ targetSha256: selected.targetSha256, workflow: 'checkout', version: enrolled.workflows[0].version,
    path: edges[0].id, policy, lane: 'live', vantage: 'east-client', source: 'edge-listener', batchSha256: hash('fixture runtime batch'),
    profile: 'tls', observedAt: telemetryTime, coverage: 'complete', events: [{ id: hash('fixture TLS rejection'), at: telemetryTime,
      outcome: 'failed', reason: 'handshake-rejected', operationSha256: null, algorithm: null, lifetimeSeconds: null },
    { id: hash('fixture mesh TLS acceptance'), at: telemetryTime, outcome: 'passed', reason: 'accepted',
      operationSha256: null, algorithm: 'tlsv1.3', lifetimeSeconds: null,
      tlsPeer: { certificateSha256: meshClient, verifiedIssuerSha256: meshIssuer } }] }, telemetryObserver.privateKey);
  assert.equal((await send('approver', 'telemetry', telemetry)).status, 403);
  assert.equal((await send('collector', 'monitor', { version: enrolled.workflows[0].version, policy })).status, 403);
  assert.equal((await fetch(base + '/api/v1/releases', { headers: { authorization: 'Bearer ' + roles.collector } })).status, 403);
  await wait(25);
  assert.equal((await send('collector', 'telemetry', telemetry)).status, 200);
  await openView(page, 'Trust health');
  const consumerStatus = page.getByText('checkout-bundle · east-client · loaded different digest', { exact: true });
  await consumerStatus.click();
  await page.getByText('loaded · different digest', { exact: true }).waitFor();
  await page.getByText('exercised · unknown', { exact: true }).waitFor();
  await page.getByText('Same-operation application outcome · Unknown', { exact: true }).waitFor();
  await page.getByText(/Reload · Unknown · First observed use · Unknown/).waitFor();
  const currentDownload = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Download current consumer evidence' }).click();
  const currentFile = await currentDownload;
  assert.equal(currentFile.suggestedFilename(), 'checkout-consumer-review.json');
  const currentReview = verifyCurrentConsumerReview(JSON.parse(readFileSync(await currentFile.path(), 'utf8')), verificationScope(verification));
  assert.equal(currentReview.workflow, 'checkout');
  const [reviewedConsumer] = currentReview.consumers;
  assert.equal(reviewedConsumer.stageStatus, 'loaded-different-digest');
  assert.equal(reviewedConsumer.timing.reloadMs, null);
  assert.equal(reviewedConsumer.applicationOutcome.status, 'unverified');
  const processExport = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Download signed consumer report' }).click();
  assert.equal((await processExport).suggestedFilename(), 'checkout-consumers.json');
  const runtimeDetails = page.locator('details').filter({ has: page.locator('summary').getByText('Runtime telemetry', { exact: true }) });
  await runtimeDetails.locator('summary').click();
  await runtimeDetails.getByText('edge-listener · east-client · degraded').waitFor();
  await runtimeDetails.getByRole('button', { name: 'View recent runtime events' }).click();
  const runtimeFailure = runtimeDetails.getByRole('listitem').filter({ hasText: 'failed · handshake rejected' });
  await runtimeFailure.getByText(/Coordinator receipt/).waitFor();
  const [displayedObservation, displayedReceipt] = await runtimeFailure.locator('time').evaluateAll(items => items.map(item => item.dateTime));
  assert.equal(displayedObservation, telemetryTime);
  assert.ok(displayedReceipt > displayedObservation, 'The console shows the recorded receipt rather than the observation time');
  const { payload: signedTelemetry } = openSignedEnvelope(telemetry, 'workflow-telemetry', verificationScope(verification).trust.evidenceKeys);
  const incompleteTelemetry = signTelemetry({ ...signedTelemetry, observedAt: new Date().toISOString(), coverage: 'unavailable',
    coverageReason: 'grail-access-denied', batchSha256: hash('fixture coverage heartbeat'), events: [] }, telemetryObserver.privateKey);
  assert.equal((await send('collector', 'telemetry', incompleteTelemetry)).status, 200);
  await runtimeDetails.getByRole('button', { name: 'View recent runtime events' }).click();
  await runtimeDetails.getByText(/Grail access denied/).waitFor();
  const credentialUnavailable = signTelemetry({ ...signedTelemetry, observedAt: new Date().toISOString(), coverage: 'unavailable',
    coverageReason: 'grail-authentication-unavailable', batchSha256: hash('fixture unavailable Grail credential'), events: [] }, telemetryObserver.privateKey);
  assert.equal((await send('collector', 'telemetry', credentialUnavailable)).status, 200);
  await runtimeDetails.getByRole('button', { name: 'View recent runtime events' }).click();
  await runtimeDetails.getByText(/Grail credential unavailable/).waitFor();
  const runtimeDownload = page.waitForEvent('download');
  await runtimeDetails.getByRole('button', { name: 'Download signed runtime report' }).click();
  const runtimeFile = await runtimeDownload;
  assert.equal(runtimeFile.suggestedFilename(), 'checkout-runtime.json');
  const runtimeReport = JSON.parse(readFileSync(await runtimeFile.path(), 'utf8'));
  const checkedReceipt = verifyTrustExport(runtimeReport, 'trust-runtime-report', verificationScope(verification))
    .runtimeEventReceipts.find(item => item.eventSha256 === hash('fixture TLS rejection'));
  assert.equal(checkedReceipt.receivedAt, displayedReceipt);
  const runtimeReview = verifyTrustExport(runtimeReport, 'trust-runtime-report', verificationScope(verification));
  assert.ok(runtimeReview.heartbeatCoverage.some(row => row.source === 'edge-listener' && row.status === 'receipt-verified'));
  assert.equal(runtimeReview.sourceCoverage.find(row => row.source === 'edge-listener').collectionIssues[0].reason, 'grail-authentication-unavailable');
  const resumedTelemetry = signTelemetry({ ...signedTelemetry, observedAt: new Date().toISOString(),
    batchSha256: hash('fixture restored heartbeat'), events: [] }, telemetryObserver.privateKey);
  assert.equal((await send('collector', 'telemetry', resumedTelemetry)).status, 200);
  const runtimeEventsRoute = '**/checkout/runtime-report';
  await page.route(runtimeEventsRoute, async route => {
    const response = await route.fetch();
    const report = await response.json();
    const event = report.sources.find(row => row.rule.source === 'edge-listener').recent[0];
    event.event.operationSha256 = hash('console migrated runtime probe');
    event.correlated = { probeAt: event.event.at, probeResult: 'unverified', receivedAt: { probe: null, verifier: null, outcome: null },
      verifier: null, outcome: null };
    await route.fulfill({ response, json: report });
  });
  await runtimeDetails.getByRole('button', { name: 'View recent runtime events' }).click();
  await runtimeDetails.getByText('Probe receipt time Unknown', { exact: true }).waitFor();
  await page.unroute(runtimeEventsRoute);
  for (const width of [390, 1440]) {
    await page.setViewportSize({ width, height: 980 });
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    if (process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR) {
      await page.screenshot({ path: join(process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR, 'trustspan-observer-locations-' + width + '.png'), fullPage: true });
      await consumerStatus.locator('..').screenshot({ path: join(process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR, 'trustspan-consumer-' + width + '.png') });
      await runtimeDetails.screenshot({ path: join(process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR, 'trustspan-runtime-' + width + '.png') });
    }
  }
  await openView(page, 'Trust setup');
  await settingsView.selectOption('impact');
  await page.getByRole('heading', { name: 'Workflow impact' }).waitFor();
  await page.getByLabel('Dependency type').selectOption('consumer-digest');
  await page.getByLabel('Dependency', { exact: true }).selectOption(consoleBundle.digest);
  await page.getByRole('button', { name: 'Assess impact' }).focus();
  await page.keyboard.press('Enter');
  const consumerMatch = page.getByText(/Observed at trust consumer · east-client · .* · Payments support/);
  await consumerMatch.waitFor();
  await page.getByText('checkout-bundle · static bundle · manual refresh · Declared digest', { exact: true }).waitFor();
  await page.getByText('Load · differs from issued or distributed digest · Use · unknown', { exact: true }).waitFor();
  for (const width of [390, 1440]) {
    await page.setViewportSize({ width, height: 900 });
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    if (process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR) {
      await consumerMatch.locator('..').screenshot({ path: join(process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR, 'trustspan-consumer-impact-' + width + '.png') });
    }
  }
  await page.getByLabel('Dependency type').selectOption('certificate');
  await page.getByLabel('Dependency', { exact: true }).selectOption(consoleBundle.members[0]);
  await page.getByRole('button', { name: 'Assess impact' }).click();
  const bundleImpact = page.getByText('CA found in bundle SHA-256', { exact: true }).locator('..');
  await bundleImpact.getByText(consoleBundle.digest, { exact: true }).waitFor();
  await bundleImpact.getByText(/^Containing bundle loaded/).waitFor();
  if (process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR) {
    await page.setViewportSize({ width: 390, height: 900 });
    await bundleImpact.screenshot({
      path: join(process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR, 'trustspan-bundle-impact-390.png'),
    });
    await page.setViewportSize({ width: 1440, height: 900 });
  }
  await page.getByLabel('Dependency', { exact: true }).selectOption(meshIssuer);
  await page.getByRole('button', { name: 'Assess impact' }).focus();
  await page.keyboard.press('Enter');
  await page.getByRole('heading', { name: 'Workflows with this dependency' }).waitFor();
  assert.equal(await page.evaluate(() => document.activeElement.textContent), 'Workflows with this dependency');
  const meshMatch = page.getByText(/Observed at mTLS listener · east-client · .* · Payments support/);
  await meshMatch.waitFor();
  await page.getByText(/Verified issuer · edge-listener/).waitFor();
  const meshExport = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Download signed impact report' }).click();
  assert.match((await meshExport).suggestedFilename(), /^trust-impact-[0-9a-f]{12}\.json$/);
  for (const width of [390, 768, 1440]) {
    await page.setViewportSize({ width, height: 900 });
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    if (process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR) {
      await meshMatch.locator('..').screenshot({ path: join(process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR, 'trustspan-mtls-impact-' + width + '.png') });
    }
  }
  await settingsView.selectOption('cbom');
  const bundleDetails = page.getByText('CA trust bundle · checkout-bundle · Current runtime evidence', { exact: true });
  await bundleDetails.focus();
  await page.keyboard.press('Enter');
  await bundleDetails.locator('..').getByText(consoleBundle.members[0], { exact: true }).waitFor();
  const meshDetails = page.getByText(/Verified mTLS client certificates · edge-listener/);
  await meshDetails.focus();
  await page.keyboard.press('Enter');
  await page.getByText(meshClient, { exact: true }).waitFor();
  await page.getByText(meshIssuer, { exact: true }).waitFor();
  for (const width of [390, 1440]) {
    await page.setViewportSize({ width, height: 900 });
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    if (process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR) {
      await meshDetails.locator('..').screenshot({ path: join(process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR, 'trustspan-mtls-cbom-' + width + '.png') });
    }
  }
  await settingsView.selectOption('graph');
  await page.getByRole('heading', { name: 'Directed trust graph' }).waitFor();
  const meshLookup = page.getByText('Find an X.509 certificate', { exact: true });
  await meshLookup.press('Enter');
  const meshSearch = meshLookup.locator('..');
  const meshFingerprint = meshSearch.getByLabel('Certificate fingerprint', { exact: true });
  const meshTrace = meshSearch.getByRole('button', { name: 'Trace certificate consumers', exact: true });
  const replayMeshDownload = async () => {
    const pending = page.waitForEvent('download');
    await meshSearch.getByRole('button', { name: 'Download signed graph report' }).click();
    return verifyTrustExport(JSON.parse(readFileSync(await (await pending).path(), 'utf8')), 'trust-target-graph-impact', scope);
  };
  for (const fingerprint of [meshClient, meshIssuer]) {
    await meshFingerprint.fill(fingerprint);
    const response = page.waitForResponse(response => response.url().endsWith('/graph-impact') && response.request().method() === 'POST');
    await meshTrace.click();
    assert.ok((await response).ok(), 'The enrolled target accepts the exact mTLS certificate search');
    await meshSearch.getByText(/1 workflow entry reached/).waitFor();
    const replay = await replayMeshDownload();
    assert.deepEqual([replay.subject.ref, replay.affectedWorkflows, replay.workflowDependencies[0].workflow], [fingerprint, 1, 'checkout']);
  }
  await meshFingerprint.fill(hash('unseen mesh certificate'));
  await meshTrace.click();
  await meshSearch.getByText('No workflows matched this certificate in the search.', { exact: true }).waitFor();
  const meshCoverageHeading = meshSearch.getByRole('heading', { name: 'Unknown certificate coverage' });
  const meshCoverage = meshCoverageHeading.locator('..');
  await meshCoverage.locator('summary').getByText('Checkout', { exact: true }).press('Enter');
  await meshCoverage.getByText(/mTLS client or issuer · edge-listener · No current signed match in mTLS listener telemetry/).waitFor();
  const meshAbsent = await replayMeshDownload();
  assert.equal(meshAbsent.matched, 0);
  assert.ok(meshAbsent.coverageWorkflows.find(item => item.workflow === 'checkout').gaps.some(gap =>
    gap.certificateRole === 'mtls-peer' && gap.source === 'edge-listener' && gap.vantage === 'east-client'));
  console.log('Chrome verified exact mTLS client and issuer search, Unknown listener coverage, and signed downloads.');
  await meshLookup.press('Enter');
  const policyLookup = page.getByText('Find a workflow policy', { exact: true });
  await policyLookup.press('Enter');
  const policySearch = policyLookup.locator('..');
  const policyDigest = policySearch.getByLabel('Policy digest', { exact: true });
  const tracePolicy = policySearch.getByRole('button', { name: 'Trace policy consumers', exact: true });
  await policyDigest.fill(policy.toUpperCase());
  await tracePolicy.click();
  await policySearch.getByRole('heading', { name: 'Live policy evidence', exact: true }).waitFor();
  const policyDownload = page.waitForEvent('download');
  await policySearch.getByRole('button', { name: 'Download signed graph report' }).click();
  const policyReceipt = verifyTrustExport(JSON.parse(readFileSync(await (await policyDownload).path(), 'utf8')), 'trust-target-graph-impact', scope);
  const livePolicy = policyReceipt.policyEvaluations.find(item => item.workflow === 'checkout');
  assert.equal(livePolicy.policy, policy);
  assert.ok(livePolicy.requiredPairs > 0 && livePolicy.evidenceSha256);
  await policyDigest.fill(hash('absent console monitoring policy'));
  await tracePolicy.click();
  await policySearch.getByText('No workflows matched this policy in the search.', { exact: true }).waitFor();
  await policyLookup.press('Enter');
  console.log('Chrome verified active policy lookup, signed same-cutoff coverage, and a no-match policy search.');
  const storeLookup = page.getByText('Find a trust-store digest', { exact: true });
  await storeLookup.press('Enter');
  const storeSearch = storeLookup.locator('..');
  const storeDigest = storeSearch.getByLabel('Trust-store digest', { exact: true });
  const traceStore = storeSearch.getByRole('button', { name: 'Trace trust material consumers', exact: true });
  await storeDigest.fill(consoleBundle.digest);
  await traceStore.click();
  await storeSearch.getByText(/1 workflow entry reached/).waitFor();
  const storeDownload = page.waitForEvent('download');
  await storeSearch.getByRole('button', { name: 'Download signed graph report' }).click();
  const storeReceipt = verifyTrustExport(JSON.parse(readFileSync(await (await storeDownload).path(), 'utf8')), 'trust-target-graph-impact', scope);
  assert.deepEqual([storeReceipt.subject.ref, storeReceipt.workflowDependencies[0].workflow], [consoleBundle.digest, 'checkout']);
  assert.ok(storeReceipt.coverageWorkflows.find(row => row.workflow === 'checkout').gaps.some(gap =>
    gap.consumer.id === 'checkout-bundle' && gap.consumer.use === 'unknown'));
  await storeDigest.fill(hash('unseen console trust-store material'));
  await traceStore.click();
  await storeSearch.getByText('No workflows matched this trust material in the search.', { exact: true }).waitFor();
  await storeSearch.getByRole('heading', { name: 'Unknown trust-store coverage', exact: true }).waitFor();
  await storeLookup.press('Enter');
  console.log('Chrome verified direct trust-store digest lookup, Unknown runtime coverage, and the signed target report.');
  const artifactLookup = page.getByText('Find an artifact signing key', { exact: true });
  await artifactLookup.press('Enter');
  const artifactSearch = artifactLookup.locator('..');
  const artifactSigner = evidenceKeyId(publisher.publicKey);
  await artifactSearch.getByLabel('Artifact signing key fingerprint', { exact: true }).fill(artifactSigner.toUpperCase());
  const artifactRequest = page.waitForRequest(request => request.method() === 'POST' && request.url().endsWith('/graph-impact'));
  await artifactSearch.getByRole('button', { name: 'Trace artifact signer consumers', exact: true }).click();
  assert.deepEqual((await artifactRequest).postDataJSON(), {
    artifactSignerSha256: artifactSigner, action: 'revoke', scope: 'target', direction: 'consumers',
  });
  await artifactSearch.getByText('No workflows matched this artifact signing key in the search.', { exact: true }).waitFor();
  const artifactCoverage = artifactSearch.getByRole('heading', { name: 'Unknown installed artifact coverage', exact: true }).locator('..');
  await artifactCoverage.locator('summary').getByText('Checkout', { exact: true }).press('Enter');
  await artifactCoverage.getByText(/No current signed installed-artifact evidence/).waitFor();
  const artifactDownload = page.waitForEvent('download');
  await artifactSearch.getByRole('button', { name: 'Download signed graph report' }).click();
  const artifactReceipt = verifyTrustExport(JSON.parse(readFileSync(await (await artifactDownload).path(), 'utf8')), 'trust-target-graph-impact', scope);
  assert.deepEqual([artifactReceipt.subject.ref, artifactReceipt.matched, artifactReceipt.coverageProtocol], [artifactSigner, 0, 'installed-artifact-signer']);
  assert.ok(artifactReceipt.coverageWorkflows.find(item => item.workflow === 'checkout').gaps.some(gap => gap.path === edges[0].id));
  await artifactLookup.press('Enter');
  console.log('Chrome verified exact artifact signing-key search and signed Unknown deployment coverage after admission.');
  const artifactAlgorithmLookup = page.getByText('Find a cryptographic algorithm', { exact: true });
  await artifactAlgorithmLookup.press('Enter');
  const artifactAlgorithmSearch = artifactAlgorithmLookup.locator('..');
  await artifactAlgorithmSearch.getByLabel('Algorithm purpose').selectOption('artifact-signature');
  await artifactAlgorithmSearch.getByLabel('Algorithm', { exact: true }).fill('Ed25519');
  await artifactAlgorithmSearch.getByRole('button', { name: 'Trace algorithm consumers', exact: true }).click();
  await artifactAlgorithmSearch.getByText('No workflows matched this algorithm in the search.', { exact: true }).waitFor();
  await artifactAlgorithmSearch.getByRole('heading', { name: 'Unknown artifact signature coverage', exact: true }).waitFor();
  const artifactAlgorithmDownload = page.waitForEvent('download');
  await artifactAlgorithmSearch.getByRole('button', { name: 'Download signed graph report' }).click();
  const artifactAlgorithm = verifyTrustExport(JSON.parse(readFileSync(await (await artifactAlgorithmDownload).path(), 'utf8')),
    'trust-target-graph-impact', scope);
  assert.deepEqual([artifactAlgorithm.subject.ref, artifactAlgorithm.matched], ['artifact-signature:ed25519', 0]);
  assert.ok(artifactAlgorithm.coverageWorkflows.find(row => row.workflow === 'checkout').gaps.some(gap =>
    gap.path === edges[0].id && gap.reason === 'No current signed installed-artifact evidence'));
  await artifactAlgorithmLookup.press('Enter');
  console.log('Chrome verified target-wide artifact algorithm search, attributed Unknown coverage, and offline replay.');
  const sources = page.getByText('Graph sources and declared relationships', { exact: true });
  await sources.click();
  await page.getByText('Enroll or update a graph source', { exact: true }).click();
  await page.getByLabel('Graph source ID').fill('checkout-trust');
  await page.getByLabel('Graph source signing key digest').fill(signer(graphObserver.publicKey));
  await page.getByRole('button', { name: 'Save graph source' }).click();
  await page.getByText('checkout-trust · missing', { exact: true }).waitFor({ state: 'attached' });
  const graphUrl = base + '/api/v1/trust-settings/' + selected.targetId + '/graph?workflow=checkout';
  const savedGraph = await fetch(graphUrl, { headers: { authorization: 'Bearer ' + roles.operator } }).then(response => response.json());
  const graphSource = savedGraph.configuration.sources[0];
  assert.equal(graphSource.id, 'checkout-trust');
  const checkoutGraph = { kind: 'service', ref: entry.id, name: entry.name };
  const queueGraph = { kind: 'queue', ref: 'settlement-queue', name: 'Settlement queue' };
  const adapterSnapshot = { targetSha256: selected.targetSha256, workflow: 'checkout', version: savedGraph.version,
    enrollment: graphSource.enrollment, source: graphSource.id, observedAt: new Date().toISOString(), coverage: 'complete',
    edges: [{ from: checkoutGraph, to: queueGraph, relation: 'publishes-to' }] };
  const collectorConfig = put('graph-collector.json', { snapshot: adapterSnapshot, signingKeyFile: put('graph-adapter.pem', graphObserver.privateKey),
    coordinator: { origin: base, target: selected.targetId, tokenEnv: 'TRUSTSPAN_GRAPH_FIXTURE_TOKEN' } });
  const graphCollector = fileURLToPath(new URL('../../src/trust-graph-collector.mjs', import.meta.url));
  const runCollector = () => JSON.parse(execFileSync(process.execPath, [graphCollector, collectorConfig], {
    encoding: 'utf8', env: { ...process.env, TRUSTSPAN_GRAPH_FIXTURE_TOKEN: roles.collector },
  }));
  const applied = runCollector();
  const duplicate = runCollector();
  for (const [result, disposition] of [[applied, 'applied'], [duplicate, 'duplicate']]) {
    assert.equal(result.disposition, disposition);
    const receipt = verifyTrustExport(result.receipt, 'trust-graph-source-receipt', verificationScope(verification));
    assert.equal(receipt.disposition, disposition);
    assert.equal(receipt.snapshotSha256, hash(signGraphSnapshot(adapterSnapshot, graphObserver.privateKey)));
  }
  await page.getByRole('button', { name: 'Reload graph' }).click();
  await page.getByLabel('Start at', { exact: true }).selectOption({ label: 'Settlement queue · queue' });
  await sources.click();
  await page.getByText('Declare a directed relationship', { exact: true }).click();
  await page.getByLabel('Consumer from graph').selectOption({ label: 'Settlement queue · queue' });
  await page.getByLabel('Dependency type', { exact: true }).selectOption('partner');
  await page.getByLabel('Dependency reference').fill('settlement-provider');
  await page.getByLabel('Dependency name').fill('Settlement provider');
  await page.getByLabel('Relationship', { exact: true }).selectOption('publishes-to');
  await page.getByRole('button', { name: 'Save relationship' }).click();
  await page.getByText('Settlement queue → Settlement provider · publishes to', { exact: true }).waitFor({ state: 'attached' });
  await page.getByLabel('Start at', { exact: true }).selectOption({ label: 'Checkout gateway · service' });
  await page.getByRole('button', { name: 'Trace trust relationships' }).click();
  await page.getByText('Settlement queue · queue · confirmed', { exact: true }).click();
  await page.getByText('Settlement provider · partner · unknown', { exact: true }).waitFor();
  const graphDownload = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Download signed graph report' }).click();
  const graphRecord = await graphDownload;
  assert.match(graphRecord.suggestedFilename(), /^trust-graph-[a-f0-9]{12}\.json$/);
  assert.ok(verifyTrustExport(JSON.parse(readFileSync(await graphRecord.path(), 'utf8')), 'trust-graph-impact', verificationScope(verification)).affected >= 2);
  for (const width of [390, 1440]) {
    await page.setViewportSize({ width, height: 980 });
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    if (process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR) await page.screenshot({
      path: join(process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR, 'trustspan-graph-' + width + '.png'), fullPage: true,
    });
  }
  await page.getByLabel('Start at', { exact: true }).selectOption({ label: 'Settlement queue · queue' });
  await page.getByLabel('Trace', { exact: true }).selectOption('consumers');
  await page.getByLabel('Search scope', { exact: true }).selectOption('target');
  await page.getByRole('button', { name: 'Trace trust relationships' }).click();
  await page.getByText('1 workflow searched · 1 workflow entry reached', { exact: true }).filter({ visible: true }).waitFor();
  const targetDownload = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Download signed graph report' }).click();
  const targetRecord = await targetDownload;
  assert.equal(verifyTrustExport(JSON.parse(readFileSync(await targetRecord.path(), 'utf8')), 'trust-target-graph-impact',
    verificationScope(verification)).affectedWorkflows, 1);
  const retiredGrant = hash('fixture-retired-grant');
  await page.getByLabel('Start at', { exact: true }).selectOption(hash({ kind: 'credential', ref: retiredGrant }));
  await page.getByRole('button', { name: 'Trace trust relationships' }).click();
  await page.getByRole('heading', { name: 'Retired credential checks' }).waitFor();
  const retiredChecks = page.locator('h4:has-text("Retired credential checks") + details');
  await retiredChecks.locator('summary').click();
  for (const observer of ['east-client', 'west-client']) {
    await retiredChecks.getByText('Checkout gateway · ' + observer + ' · Unknown', { exact: true }).waitFor();
  }
  const retiredDownload = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Download signed graph report' }).click();
  const retiredReview = verifyTrustExport(JSON.parse(readFileSync(await (await retiredDownload).path(), 'utf8')), 'trust-target-graph-impact',
    verificationScope(verification));
  assert.deepEqual(retiredReview.retirementControls[0].checks.map(check => [check.path, check.vantage, check.status]), [
    [edges[0].id, 'east-client', 'unknown'], [edges[0].id, 'west-client', 'unknown'],
  ]);
  const tlsGraph = await fetch(graphUrl, { headers: { authorization: 'Bearer ' + roles.operator } }).then(response => response.json());
  const tlsSubject = { kind: 'algorithm', ref: 'server-public-key:rsa:2048', name: 'rsa:2048 · server-public-key',
    id: hash({ kind: 'algorithm', ref: 'server-public-key:rsa:2048' }) };
  const sshSubject = { kind: 'algorithm', ref: 'ssh-key-establishment:curve25519-sha256', name: 'curve25519-sha256 · ssh-key-establishment',
    id: hash({ kind: 'algorithm', ref: 'ssh-key-establishment:curve25519-sha256' }) };
  const gateway = tlsGraph.nodes.find(node => node.ref === entry.id);
  const returnsGateway = { id: hash('browser returns gateway'), name: 'Partner returns gateway' };
  const coveragePath = hash('browser returns path');
  const tlsFixture = '**/graph?workflow=checkout';
  const tlsResults = '**/graph-impact?workflow=checkout';
  await page.route(tlsFixture, route => route.fulfill({ json: { ...tlsGraph, nodes: [...tlsGraph.nodes, tlsSubject, sshSubject] } }));
  await page.route(tlsResults, async route => {
    const { subject, scope } = route.request().postDataJSON();
    assert.ok([tlsSubject.id, sshSubject.id].includes(subject));
    assert.equal(scope, 'target');
    const ssh = subject === sshSubject.id;
    return route.fulfill({ json: { scanned: 2, ...(ssh && { coverageProtocol: 'ssh' }),
      workflows: [{ name: 'Checkout', subject: ssh ? sshSubject : tlsSubject, direction: 'consumers',
      nodes: tlsGraph.nodes, edges: tlsGraph.edges, gaps: [], alternatives: [], rootAffected: true,
      matches: [{ node: gateway, owner: tlsGraph.owner, ownerSource: 'workflow', route: [], confidence: 'confirmed' }] }],
    coverageWorkflows: [{ workflow: 'returns', name: 'Returns and partner refunds', owner: { name: 'Returns support' },
      nodes: [returnsGateway], gaps: [{ node: returnsGateway.id, path: coveragePath, vantage: 'west-client',
        ...(ssh ? {} : { certificateRole: 'trust-anchor', owner: { name: 'Partner returns support' }, ownerSource: 'path' }),
        reason: ssh ? 'No current verified SSH host observation' : 'No current accepted TLS observation' },
        ...(!ssh ? [{ node: returnsGateway.id, path: coveragePath, vantage: 'west-client', certificateRole: 'tls-server-certificate',
          owner: { name: 'Partner returns support' }, ownerSource: 'path', reason: 'No current accepted TLS observation' }] : [])] }],
    evidence: JSON.parse(readFileSync(await targetRecord.path(), 'utf8')) } });
  });
  await page.getByRole('button', { name: 'Reload graph' }).click();
  await page.getByLabel('Start at', { exact: true }).selectOption(tlsSubject.id);
  await page.getByLabel('Trace', { exact: true }).selectOption('consumers');
  await page.getByLabel('Search scope', { exact: true }).selectOption('target');
  await page.getByRole('button', { name: 'Trace trust relationships' }).click();
  await page.getByText('2 workflows searched · 1 workflow entry reached', { exact: true }).waitFor();
  await page.getByText('Checkout · 1 relationship', { exact: true }).waitFor();
  const unknownTls = page.getByRole('heading', { name: 'Unknown TLS coverage' });
  await unknownTls.waitFor();
  const returnsCoverage = page.locator('summary').getByText('Returns and partner refunds', { exact: true });
  await returnsCoverage.press('Enter');
  assert.equal(await page.getByText('Partner returns gateway · west-client', { exact: true }).count(), 2);
  await page.getByText('Workflow support group · Returns support', { exact: true }).waitFor();
  for (const role of ['TLS trust anchor', 'TLS server certificate']) {
    await page.getByText(role + ' · No current accepted TLS observation · Support group Partner returns support', { exact: true }).waitFor();
  }
  for (const width of [390, 1440]) {
    await page.setViewportSize({ width, height: 980 });
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    if (process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR) await unknownTls.locator('..').screenshot({
      path: join(process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR, 'trustspan-target-tls-coverage-' + width + '.png'),
    });
  }
  await page.getByLabel('Trace', { exact: true }).selectOption('dependencies');
  assert.equal(await unknownTls.count(), 0);
  await page.getByLabel('Start at', { exact: true }).selectOption(sshSubject.id);
  await page.getByLabel('Trace', { exact: true }).selectOption('consumers');
  await page.getByLabel('Search scope', { exact: true }).selectOption('target');
  await page.getByRole('button', { name: 'Trace trust relationships' }).click();
  await page.getByRole('heading', { name: 'Unknown SSH coverage' }).waitFor();
  await returnsCoverage.press('Enter');
  await page.getByText('No current verified SSH host observation', { exact: true }).waitFor();
  assert.equal(await unknownTls.count(), 0);
  await page.unroute(tlsFixture);
  await page.unroute(tlsResults);
  const issuerFingerprint = hash('browser issuer leaf');
  const renewalLineage = 'checkout-gateway-production-certificate';
  const currentJobId = hash('browser current renewal job');
  const completedJobId = hash('browser completed renewal job');
  const completedAt = '2026-01-09T19:00:00.000Z';
  const renewalExpiry = '2030-01-10T19:00:00.000Z';
  const renewalRevision = hash('renewal schedule revision');
  const renewalReplacement = hash('browser replacement identity');
  const advancedExpiry = '2030-02-10T19:00:00.000Z';
  let readyRenewal = false;
  let advancedRenewal = false;
  let advanceAttempts = 0;
  const completion = seal({ kind: 'certificate-renewal-completion', jobId: completedJobId, at: completedAt }, coordinator.privateKey);
  const renewalProgress = seal({ kind: 'certificate-renewal-progress', jobId: currentJobId, at: completedAt }, coordinator.privateKey);
  let renewalEvidenceAttempts = 0;
  let renewalReviewRequests = 0;
  let rawProgressRequests = 0;
  await page.route('**/api/v1/trust-settings/*/issuer-renewal?*', async route => {
    const url = new URL(route.request().url());
    if (url.searchParams.get('operation') === 'advance') {
      assert.equal(route.request().method(), 'POST');
      assert.equal(url.searchParams.get('id'), currentJobId);
      assert.deepEqual(route.request().postDataJSON(), { revision: renewalRevision });
      if (++advanceAttempts === 1) return route.fulfill({ status: 409, json: { error: 'Verify the renewed leaf before advancing.' } });
      advancedRenewal = true;
      return route.fulfill({ json: { fingerprint: renewalReplacement, expiresAt: advancedExpiry } });
    }
    assert.equal(route.request().method(), 'GET');
    if (url.searchParams.get('operation') === 'progress') {
      assert.equal(url.searchParams.get('id'), currentJobId);
      if (url.searchParams.get('format') === 'review') {
        renewalReviewRequests++;
        return route.fulfill({ json: { evidence: renewalProgress, review: { at: completedAt,
          status: readyRenewal ? 'client-verified' : 'replacement-lifetime-exceeded', scheduleRevision: renewalRevision,
          replacementFingerprint: renewalReplacement, replacementExpiresAt: advancedExpiry,
          replacementValiditySeconds: 24 * 3600, maximumReplacementLifetimeHours: readyRenewal ? 24 : 12,
          replacementLifetimeLimitMet: readyRenewal,
          clientChecks: readyRenewal ? [] : [
            { workflow: 'checkout', observer: 'east-client', supportGroup: 'payments', blocker: 'probe-receipt-time-unknown',
              replacementObserved: true, probeReceivedAt: null, applicationOutcome: 'passed', operationSha256: hash('east order') },
            { workflow: 'checkout', observer: 'west-client', supportGroup: 'settlement', blocker: 'application-outcome-missing',
              replacementObserved: true, probeReceivedAt: completedAt, applicationOutcome: 'missing', operationSha256: hash('west order') },
          ] } } });
      }
      rawProgressRequests++;
      return route.fulfill({ json: renewalProgress });
    }
    assert.equal(url.searchParams.get('operation'), 'evidence');
    assert.equal(url.searchParams.get('id'), completedJobId);
    if (++renewalEvidenceAttempts === 1) {
      return route.fulfill({ status: 503, json: { error: 'Completion evidence is temporarily unavailable.' } });
    }
    await route.fulfill({ json: completion });
  });
  const issuerProposal = { id: hash('browser issuer approval'), operator: 'operator-console', action: 'revoke', provider: 'checkout-ca',
    fingerprint: issuerFingerprint, reason: 'Withdraw the retired checkout leaf following deployment',
    impact: [{ workflow: 'checkout', vantage: 'east-client', owner: 'Payments support', monitored: true }] };
  let issuerRecord = null;
  let initialVaultRecord = null;
  const initialVaultPolicy = { issuerId: 'daa15144-a172-4327-8aae-4a8fb496de29', names: ['initial.example.test'] };
  const initialVaultCsr = 'Fixture CSR for the initial Vault enrollment';
  const initialVaultProposal = { id: hash('initial Vault approval'), operator: 'operator-console', action: 'issue',
    provider: issuerProposal.provider, providerKind: 'vault-pki', fingerprint: hash('first CSR key'),
    reason: 'Enroll the new checkout hostname', initialIssue: initialVaultPolicy, signingRole: 'first-tls', ttlHours: 2,
    replacement: { dns: initialVaultPolicy.names, csrSha256: hash(initialVaultCsr) }, impact: [] };
  await page.route('**/api/v1/trust-settings/*/issuers', route => route.fulfill({ json: {
    storageReady: true, targetSha256: selected.targetSha256, actions: [initialVaultRecord, issuerRecord].filter(Boolean),
    renewals: {
      policies: [{ lineage: renewalLineage, owner: 'operator-console', dueAt: '2029-12-11T19:00:00.000Z', revision: renewalRevision,
        expiresAt: advancedRenewal ? advancedExpiry : renewalExpiry, fingerprint: advancedRenewal ? renewalReplacement : issuerFingerprint }],
      jobs: [
        { id: currentJobId, lineage: renewalLineage, current: !advancedRenewal, status: 'issued-awaiting-client',
          escalation: 'urgent', replacementFingerprint: renewalReplacement, ...(advancedRenewal && { completedAt }) },
        { id: completedJobId, lineage: renewalLineage, current: false, status: 'client-verified', completedAt },
        { id: hash('older renewal without signed completion'), lineage: renewalLineage, current: false, status: 'client-verified' },
      ],
    }, issuers: [{
      id: issuerProposal.provider, label: 'Checkout issuer', kind: 'vault-pki', origin: 'https://vault.fixture.invalid', scope: 'checkout-pki',
      coverage: 'current', checkedAt: new Date().toISOString(),
      actionAccess: { active: true, role: null, allowRevoke: true, initialIssue: initialVaultPolicy },
      inventory: { certificates: [{ fingerprint: issuerFingerprint, subject: 'CN=checkout.fixture', expiresAt: new Date(Date.now() + 86400000).toISOString(),
        remaining: 1, providerStatus: 'issued', findings: [], paths: [] }] },
    }],
  } }));
  await page.route('**/api/v1/trust-settings/*/issuer-action?*', async route => {
    const url = new URL(route.request().url());
    const operation = url.searchParams.get('operation');
    if (operation === 'propose') {
      if (route.request().postDataJSON().action === 'issue') {
        assert.deepEqual(route.request().postDataJSON(), { provider: issuerProposal.provider, action: 'issue',
          reason: initialVaultProposal.reason, csr: initialVaultCsr });
        initialVaultRecord = { proposal: initialVaultProposal, status: 'pending' };
        await route.fulfill({ json: initialVaultRecord });
        return;
      }
      assert.deepEqual(route.request().postDataJSON(), { provider: issuerProposal.provider, fingerprint: issuerFingerprint,
        reason: issuerProposal.reason, action: 'revoke', csr: null });
      issuerRecord = { proposal: issuerProposal, status: 'pending' };
    } else if (operation === 'approve') {
      assert.deepEqual(route.request().postDataJSON(), { payload: 'fixture approval for browser' });
      issuerRecord = { ...issuerRecord, status: 'approved', approval: { actor: 'approver-console' } };
    } else if (operation === 'execute') {
      assert.deepEqual(route.request().postDataJSON(), {});
      issuerRecord = { ...issuerRecord, status: 'provider-applied', providerResult: { at: new Date().toISOString() } };
    }
    await route.fulfill({ json: { ...issuerRecord, client: 'unverified' } });
  });
  await settingsView.selectOption('issuers');
  const renewalSummary = page.getByText(renewalLineage + ' · urgent · issued awaiting client', { exact: true });
  await renewalSummary.click();
  const renewalRow = renewalSummary.locator('..');
  await renewalRow.getByRole('button', { name: 'Review client checks' }).click();
  await renewalRow.getByRole('status').getByText('Client checks loaded.', { exact: true }).waitFor();
  await renewalRow.getByText('Issued validity · 24 hours · approved limit 12 hours · Limit exceeded', { exact: true }).waitFor();
  const eastRenewalCheck = renewalRow.getByRole('listitem').filter({ hasText: 'checkout · east-client' });
  await eastRenewalCheck.getByText('Probe receipt time is Unknown', { exact: true }).waitFor();
  await eastRenewalCheck.getByText('Current replacement observation · Verified', { exact: true }).waitFor();
  const westRenewalCheck = renewalRow.getByRole('listitem').filter({ hasText: 'checkout · west-client' });
  await westRenewalCheck.getByText('Awaiting acknowledgment for this operation', { exact: true }).waitFor();
  await westRenewalCheck.getByText('Approved support group · settlement', { exact: true }).waitFor();
  const downloadProgress = renewalRow.getByRole('button', { name: 'Download signed renewal progress' });
  const progressDownload = page.waitForEvent('download');
  await downloadProgress.press('Enter');
  const progressFile = await progressDownload;
  assert.equal(progressFile.suggestedFilename(), 'renewal-progress-' + currentJobId.slice(0, 12) + '.json');
  assert.deepEqual(JSON.parse(readFileSync(await progressFile.path(), 'utf8')), renewalProgress);
  assert.equal(renewalReviewRequests, 1);
  assert.equal(rawProgressRequests, 0);
  await renewalRow.getByRole('status').filter({ hasText: 'Downloaded.' }).waitFor();
  const downloadRenewal = renewalRow.getByRole('button', { name: /^Download signed completion/ });
  assert.equal(await downloadRenewal.count(), 1);
  await downloadRenewal.click();
  await renewalRow.getByRole('status').filter({ hasText: 'Completion evidence is temporarily unavailable.' }).waitFor();
  const renewalDownload = page.waitForEvent('download');
  await downloadRenewal.focus();
  await page.keyboard.press('Enter');
  const renewalFile = await renewalDownload;
  assert.equal(renewalFile.suggestedFilename(), 'renewal-completion-' + completedJobId.slice(0, 12) + '.json');
  assert.deepEqual(JSON.parse(readFileSync(await renewalFile.path(), 'utf8')), completion);
  await renewalRow.getByRole('button', { name: 'Advance renewal schedule' }).waitFor({ state: 'hidden' });
  readyRenewal = true;
  await renewalRow.getByRole('button', { name: 'Review client checks' }).click();
  const advanceSchedule = renewalRow.getByRole('button', { name: 'Advance renewal schedule' });
  await advanceSchedule.click();
  await renewalRow.getByRole('status').getByText('Verify the renewed leaf before advancing.', { exact: true }).waitFor();
  await advanceSchedule.click();
  const refreshedRenewal = page.getByText(renewalLineage + ' · Scheduled', { exact: true }).locator('..');
  await refreshedRenewal.getByText(renewalReplacement, { exact: true }).waitFor();
  assert.equal(advanceAttempts, 2);
  assert.equal(await refreshedRenewal.getByRole('button', { name: /^Download signed completion/ }).count(), 2);
  for (const width of [390, 1440]) {
    await page.setViewportSize({ width, height: 980 });
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    if (process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR) await refreshedRenewal.screenshot({
      path: join(process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR, 'trustspan-renewal-completion-' + width + '.png'),
    });
  }
  await page.getByText('CN=checkout.fixture · issued', { exact: true }).click();
  await page.getByText('Request an issuer action', { exact: true }).click();
  await page.getByLabel('Issuer change reason').fill(issuerProposal.reason);
  await page.getByRole('button', { name: 'Request issuer approval' }).click();
  await page.getByText(/Revocation · checkout-ca.*Awaiting approval/).waitFor();
  await page.getByLabel('Role token').fill(roles.approver);
  await page.getByRole('button', { name: 'Connect' }).click();
  await page.getByRole('button', { name: 'Download issuer approval request', includeHidden: true }).waitFor({ state: 'attached' });
  await page.getByText(/Revocation · checkout-ca.*Awaiting approval/).click();
  const downloadIssuer = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Download issuer approval request' }).click();
  assert.match((await downloadIssuer).suggestedFilename(), /^issuer-approval-[a-f0-9]{12}\.json$/);
  await page.getByLabel('Signed issuer approval').setInputFiles({ name: 'approval.json', mimeType: 'application/json',
    buffer: Buffer.from(JSON.stringify({ payload: 'fixture approval for browser' })) });
  await page.getByRole('button', { name: 'Submit issuer approval' }).click();
  await page.getByText(/Revocation · checkout-ca.*Approved/).waitFor();
  await page.getByLabel('Role token').fill(roles.operator);
  await page.getByRole('button', { name: 'Connect' }).click();
  await page.getByRole('button', { name: 'Execute approved revoke', includeHidden: true }).waitFor({ state: 'attached' });
  await page.getByText(/Revocation · checkout-ca.*Approved/).click();
  await page.getByRole('button', { name: 'Execute approved revoke' }).click();
  await page.getByText(/Revocation · checkout-ca.*Issuer confirmed/).click();
  await page.getByText('Client evidence', { exact: true }).click();
  await page.getByText('Awaiting fresh evidence for affected client paths', { exact: true }).waitFor();
  for (const width of [390, 1440]) {
    await page.setViewportSize({ width, height: 980 });
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    if (process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR) await page.screenshot({
      path: join(process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR, 'trustspan-issuer-action-' + width + '.png'), fullPage: true,
    });
  }
  const initialVaultAction = page.getByText('Request a new Vault certificate', { exact: true });
  await initialVaultAction.click();
  const initialVaultForm = initialVaultAction.locator('..');
  await initialVaultForm.getByLabel('Certificate signing request (PEM)', { exact: true }).setInputFiles({
    name: 'initial.csr', mimeType: 'text/plain', buffer: Buffer.from(initialVaultCsr),
  });
  await page.getByLabel('Issuance reason', { exact: true }).fill(initialVaultProposal.reason);
  await page.getByRole('button', { name: 'Request Vault issuance approval' }).click();
  await page.getByText(/New Vault certificate · checkout-ca.*Awaiting approval/).click();
  await page.getByText('Approved Vault issuer · ' + initialVaultPolicy.issuerId + ' · first-tls', { exact: true }).waitFor();
  await page.getByText('Approved CSR SHA-256 · ' + initialVaultProposal.replacement.csrSha256, { exact: true }).waitFor();
  const certcentral = { ...issuerProposal, id: hash('certcentral browser approval'), provider: 'certcentral', providerKind: 'digicert',
    orderId: '73', certificateId: '501' };
  let digiReview = { proposal: certcentral, status: 'approved', approval: { actor: 'approver-console' } };
  await page.unroute('**/api/v1/trust-settings/*/issuers');
  await page.route('**/api/v1/trust-settings/*/issuers', route => route.fulfill({ json: {
    storageReady: true, targetSha256: selected.targetSha256, actions: [digiReview], issuers: [{
      id: certcentral.provider, label: 'Checkout CertCentral', kind: 'digicert', scope: '41', origin: 'https://www.digicert.com',
      coverage: 'current', checkedAt: new Date().toISOString(), actionAccess: { active: true, allowReissue: true, allowRevoke: true },
      inventory: { certificates: [{ fingerprint: issuerFingerprint, subject: 'CN=checkout.fixture', expiresAt: new Date(Date.now() + 86400000).toISOString(),
        remaining: 1, providerStatus: 'issued', historical: true, findings: [], paths: [] }] },
    }],
  } }));
  await page.unroute('**/api/v1/trust-settings/*/issuer-action?*');
  await page.route('**/api/v1/trust-settings/*/issuer-action?*', async route => {
    const operation = new URL(route.request().url()).searchParams.get('operation');
    if (operation === 'execute') {
      assert.deepEqual(route.request().postDataJSON(), {});
      digiReview = { ...digiReview, status: 'provider-pending', providerRequest: { id: '902', status: 'pending' } };
    } else if (operation === 'reconcile') {
      assert.deepEqual(route.request().postDataJSON(), { serial: null });
      digiReview = { ...digiReview, providerRequest: { id: '902', status: 'approved' }, diagnostic: 'Waiting for the issuer CRL to contain the approved leaf' };
    }
    await route.fulfill({ json: { ...digiReview, client: 'unverified' } });
  });
  await settingsView.selectOption('integrations');
  await settingsView.selectOption('issuers');
  await page.getByText(/CN=checkout.fixture · issued · Prior leaf/).click();
  await page.getByText('Request an issuer action', { exact: true }).click();
  assert.deepEqual(await page.getByLabel('Issuer action', { exact: true }).locator('option').allTextContents(), ['Revoke this leaf']);
  await page.getByText(/Revocation · certcentral.*Approved/).click();
  await page.getByRole('button', { name: 'Submit to CertCentral' }).click();
  await page.getByText(/Revocation · certcentral.*CertCentral request pending/).click();
  await page.getByRole('button', { name: 'Check CertCentral status' }).click();
  await page.getByText(/Revocation · certcentral.*Awaiting issuer evidence/).click();
  await page.getByText('CertCentral request 902 · approved', { exact: true }).waitFor();
  const crlPending = page.getByText('Waiting for the issuer CRL to contain the approved leaf', { exact: true });
  await crlPending.waitFor();
  for (const width of [390, 1440]) {
    await page.setViewportSize({ width, height: 980 });
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    if (process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR) {
      await crlPending.scrollIntoViewIfNeeded();
      await page.screenshot({ path: join(process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR, 'trustspan-certcentral-pending-' + width + '.png') });
    }
  }
  const keyPath = hash('payment webhook path');
  const keyIdentity = hash('payment webhook signing key');
  const keyItems = [{ id: 'payment-events', revision: hash('payment key connection'), label: 'Payment event signing', origin: 'https://vault.fixture.invalid',
    namespace: 'payments', scope: 'transit', name: 'checkout', intervalMinutes: 5, bindings: [], coverage: 'current',
    observation: { observedAt: new Date().toISOString(), algorithm: 'ed25519', latest: 2, minVerify: 2, supportsSigning: true,
      publicSigning: true, autoRotate: 0,
      versions: [{ version: 2, fingerprint: keyIdentity }, { version: 1, fingerprint: hash('prior payment key'), retained: true }] },
    matches: [{ name: 'Checkout', from: 'Webhook', to: 'Gateway', owner: { name: 'Payments support' },
      basis: 'signed-verifier', version: 2, client: 'accepted' }] }];
  let keyRecord = null;
  let cloudRecord = null;
  let cloudAccess = false;
  const keyProposal = { id: hash('key rotation request'), source: keyItems[0].id, operator: 'operator-console', action: 'rotate',
    reason: 'Rotate payment webhook signing key', before: { latest: 2, previous: { fingerprint: keyIdentity, version: 2 } },
    impact: [{ workflow: 'checkout', owner: 'Payments support' }] };
  const keyArn = 'arn:aws:kms:us-east-1:123456789012:key/6671408a-378a-4614-a63a-08acf86cb903';
  const nextArn = 'arn:aws:kms:us-east-1:123456789012:key/f0459768-b5b4-4f6e-9e93-b18402d466a8';
  const cloudAlias = 'alias/payments/checkout';
  const cloudProposal = { id: hash('cloud key change request'), source: 'cloud-checkout', operator: 'operator-console', action: 'cutover',
    reason: 'Replace the checkout signing key behind its alias', before: { alias: cloudAlias, previous: { version: keyArn }, successor: { version: nextArn } },
    impact: [{ workflow: 'checkout', vantage: 'east', owner: 'Payments support' }] };
  await page.route('**' + keyDiscoverAPI, async route => {
    assert.deepEqual(route.request().postDataJSON(), { roleArn: awsRole, region: 'us-east-1', prefix: 'alias/payments/' });
    await route.fulfill({ json: { aliases: [{ name: cloudAlias, keyArn }], scanned: 1, partial: true } });
  });
  await page.route('**' + keyAPI, async route => {
    if (route.request().method() === 'POST') {
      const input = route.request().postDataJSON();
      assert.equal(input.token, '');
      if (input.configuration.kind === 'aws-kms') {
        assert.deepEqual(input, { id: 'cloud-checkout', revision: null, token: '',
          configuration: { kind: 'aws-kms', roleArn: awsRole, region: 'us-east-1', reference: cloudAlias,
            label: 'Checkout KMS', intervalMinutes: 5, bindings: [] } });
        keyItems.push({ ...input.configuration, id: input.id, revision: hash(input), coverage: 'current',
          observation: { observedAt: new Date().toISOString(), algorithm: 'ECC_NIST_EDWARDS25519', keyState: 'Disabled',
            versions: [{ version: keyArn, fingerprint: keyIdentity, retained: true, providerState: 'Disabled', stateCoverage: 'current' }] },
          matches: [{ name: 'Checkout', from: 'Webhook', to: 'Gateway', owner: { name: 'Payments support' },
            basis: 'signed-verifier', version: keyArn, client: 'accepted' }] });
      } else {
        assert.equal(input.revision, keyItems[0].revision);
        assert.deepEqual(input.configuration.bindings, [{ workflow: 'checkout', path: keyPath }]);
        keyItems[0] = { ...keyItems[0], bindings: input.configuration.bindings,
          matches: [{ ...keyItems[0].matches[0], basis: 'declared' }] };
      }
    }
    await route.fulfill({ json: { storageReady: true, awsRoles: [awsRole], sources: keyItems, actions: [keyRecord, cloudRecord].filter(Boolean),
      actionAccess: { [keyItems[0].id]: { revision: hash('key access'), active: true, rotate: true, retire: true }, 'cloud-checkout': {
        revision: cloudAccess ? hash('cloud-key-access') : null, active: cloudAccess, cutover: cloudAccess, disable: cloudAccess,
        roles: [awsWriter], roleArn: cloudAccess ? awsWriter : null,
      } },
      paths: [{ workflow: 'checkout', path: keyPath, name: 'Checkout', from: 'Webhook', to: 'Gateway' }] } });
  });
  await page.route('**' + keyAccessAPI, async route => {
    assert.deepEqual(route.request().postDataJSON(), { source: 'cloud-checkout', sourceRevision: keyItems[1].revision,
      revision: null, token: '', configuration: { roleArn: awsWriter, cutover: true, disable: true } });
    cloudAccess = true;
    keyItems[1].observation = { ...keyItems[1].observation, publicSigning: true, keyState: 'Enabled' };
    await route.fulfill({ json: {} });
  });
  await page.route('**' + keyActionAPI + '?*', async route => {
    const params = new URL(route.request().url()).searchParams;
    const operation = params.get('operation');
    const input = route.request().postDataJSON();
    if (input?.source === cloudProposal.source || params.get('id') === cloudProposal.id) {
      if (operation === 'propose') {
        assert.deepEqual(input, { source: cloudProposal.source, action: 'cutover', reason: cloudProposal.reason, successor: nextArn });
        cloudRecord = { proposal: cloudProposal, status: 'pending' };
      } else if (operation === 'approve') {
        assert.deepEqual(input, { payload: 'browser KMS action approval' });
        cloudRecord = { ...cloudRecord, status: 'approved', approval: { actor: 'approver-console' } };
      } else if (operation === 'execute') {
        assert.deepEqual(input, {});
        cloudRecord = { ...cloudRecord, status: 'uncertain' };
      } else if (operation === 'reconcile') {
        assert.deepEqual(input, {});
        cloudRecord = { ...cloudRecord, status: 'provider-observed', acknowledged: false, result: { active: { version: nextArn } } };
      }
      await route.fulfill({ json: { ...cloudRecord, client: 'unverified' } });
      return;
    }
    if (operation === 'propose') {
      assert.deepEqual(route.request().postDataJSON(), { source: keyProposal.source, action: 'rotate', reason: keyProposal.reason });
      keyRecord = { proposal: keyProposal, status: 'pending' };
    } else if (operation === 'approve') {
      assert.deepEqual(route.request().postDataJSON(), { payload: 'fixture key approval for browser' });
      keyRecord = { ...keyRecord, status: 'approved', approval: { actor: 'approver-console' } };
    } else if (operation === 'execute') {
      assert.deepEqual(route.request().postDataJSON(), {});
      keyRecord = { ...keyRecord, status: 'uncertain' };
    } else if (operation === 'reconcile') {
      assert.deepEqual(route.request().postDataJSON(), {});
      keyRecord = { ...keyRecord, status: 'provider-observed', acknowledged: false, result: { latest: 3, minVerify: 2 } };
    }
    await route.fulfill({ json: { ...keyRecord, client: 'unverified' } });
  });
  await settingsView.selectOption('managed-keys');
  await page.getByText('Payments support · Signed verifier · version 2 · accepted', { exact: true }).waitFor();
  await page.getByText('Observed key versions', { exact: true }).click();
  await page.getByText(keyIdentity, { exact: true }).waitFor();
  await page.getByText('Edit managed key connection', { exact: true }).click();
  const keyEditor = page.locator('details').filter({ has: page.getByText('Edit managed key connection', { exact: true }) });
  await keyEditor.getByText('Link verifier paths manually', { exact: true }).click();
  await keyEditor.getByLabel('Checkout · Webhook → Gateway').check();
  await keyEditor.getByRole('button', { name: 'Save managed key connection' }).click();
  const matchedKey = page.getByText('Payments support · Manually linked · client evidence unverified', { exact: true });
  await matchedKey.waitFor();
  await page.getByText('Request a managed key change', { exact: true }).click();
  await page.getByLabel('Key change reason').fill(keyProposal.reason);
  await page.getByRole('button', { name: 'Request key approval' }).click();
  const pendingKey = page.getByText(/Rotation · payment-events · Awaiting approval/);
  await pendingKey.waitFor();
  await page.getByLabel('Role token').fill(roles.approver);
  await page.getByRole('button', { name: 'Connect' }).click();
  await page.getByRole('button', { name: 'Download key approval request', includeHidden: true }).waitFor({ state: 'attached' });
  await pendingKey.click();
  const keyDownload = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Download key approval request' }).click();
  assert.match((await keyDownload).suggestedFilename(), /^key-approval-[a-f0-9]{12}\.json$/);
  await page.getByLabel('Signed key approval').setInputFiles({ name: 'key-approval.json', mimeType: 'application/json',
    buffer: Buffer.from(JSON.stringify({ payload: 'fixture key approval for browser' })) });
  await page.getByRole('button', { name: 'Submit key approval' }).click();
  const approvedKey = page.getByText('Rotation · payment-events · Approved', { exact: true });
  await approvedKey.waitFor();
  await page.getByLabel('Role token').fill(roles.operator);
  await page.getByRole('button', { name: 'Connect' }).click();
  await page.getByRole('button', { name: 'Execute approved key change', includeHidden: true }).waitFor({ state: 'attached' });
  await approvedKey.click();
  await page.getByRole('button', { name: 'Execute approved key change' }).click();
  await page.getByText(/Rotation · payment-events · Waiting for Vault read-back/).click();
  await page.getByRole('button', { name: 'Check Vault status' }).click();
  await page.getByText(/Rotation · payment-events · Vault state observed/).click();
  await page.getByText('Key client evidence', { exact: true }).click();
  const keyClientPending = page.getByText('Awaiting fresh evidence from affected verifiers', { exact: true });
  await keyClientPending.waitFor();
  for (const width of [390, 1440]) {
    await page.setViewportSize({ width, height: 980 });
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    if (process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR) {
      await keyClientPending.scrollIntoViewIfNeeded();
      await page.screenshot({ path: join(process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR, 'trustspan-managed-key-actions-' + width + '.png') });
    }
  }
  await page.getByText('Add AWS KMS key', { exact: true }).click();
  const addKms = page.locator('details').filter({ has: page.getByText('Add AWS KMS key', { exact: true }) });
  await addKms.getByLabel('Connection ID').fill('cloud-checkout');
  await addKms.getByLabel('Connection name').fill('Checkout KMS');
  await addKms.getByLabel('AWS Region').fill('us-east-1');
  await addKms.getByText('Discover aliases', { exact: true }).click();
  await addKms.getByLabel('Alias prefix').fill('alias/payments/');
  await addKms.getByRole('button', { name: 'Find KMS aliases' }).click();
  await addKms.getByText('1 alias found · Partial coverage', { exact: true }).waitFor();
  await addKms.getByRole('button', { name: 'Use selected alias' }).click();
  assert.equal(await addKms.getByLabel('KMS alias or key ARN').inputValue(), cloudAlias);
  await addKms.getByRole('button', { name: 'Save KMS key connection' }).click();
  const cloudBlock = page.locator('.trust-settings-section').filter({ has: page.getByRole('heading', { name: 'Checkout KMS', exact: true }) });
  await cloudBlock.getByText(/Signed verifier · KMS key.*accepted/).waitFor();
  await cloudBlock.getByText('Observed key identities', { exact: true }).click();
  await cloudBlock.getByText(/Disabled · Previously observed public key/).waitFor();
  for (const width of [390, 1440]) {
    await page.setViewportSize({ width, height: 980 });
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    if (process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR) await cloudBlock.screenshot({
      path: join(process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR, 'trustspan-aws-kms-' + width + '.png'),
    });
  }
  await cloudBlock.getByText('Enroll KMS action access', { exact: true }).click();
  await cloudBlock.getByLabel('Allow approved alias cutovers').check();
  await cloudBlock.getByLabel('Allow approved predecessor retirement').check();
  await cloudBlock.getByRole('button', { name: 'Save KMS action access' }).click();
  await cloudBlock.getByText('Request a managed key change', { exact: true }).click();
  await cloudBlock.getByLabel('Key action', { exact: true }).selectOption('disable');
  await cloudBlock.getByLabel('Successor KMS key ARN').waitFor({ state: 'hidden' });
  await cloudBlock.getByLabel('Key action', { exact: true }).selectOption('cutover');
  await cloudBlock.getByLabel('Successor KMS key ARN').fill(nextArn);
  await cloudBlock.getByLabel('Key change reason').fill(cloudProposal.reason);
  await cloudBlock.getByRole('button', { name: 'Request key approval' }).click();
  const cloudPending = page.getByText('Alias cutover · cloud-checkout · Awaiting approval', { exact: true });
  await cloudPending.waitFor();
  await page.getByLabel('Role token').fill(roles.approver);
  await page.getByRole('button', { name: 'Connect' }).click();
  await page.getByRole('button', { name: 'Download key approval request', includeHidden: true }).waitFor({ state: 'attached' });
  await cloudPending.click();
  await page.getByLabel('Signed key approval').setInputFiles({ name: 'aws-approval.json', mimeType: 'application/json',
    buffer: Buffer.from(JSON.stringify({ payload: 'browser KMS action approval' })) });
  await page.getByRole('button', { name: 'Submit key approval' }).click();
  const cloudApproved = page.getByText('Alias cutover · cloud-checkout · Approved', { exact: true });
  await cloudApproved.waitFor();
  await page.getByLabel('Role token').fill(roles.operator);
  await page.getByRole('button', { name: 'Connect' }).click();
  await page.getByRole('button', { name: 'Execute approved key change', includeHidden: true }).waitFor({ state: 'attached' });
  await cloudApproved.click();
  await page.getByRole('button', { name: 'Execute approved key change' }).click();
  await page.getByText('Alias cutover · cloud-checkout · Waiting for AWS KMS read-back', { exact: true }).click();
  await page.getByRole('button', { name: 'Check AWS KMS status' }).click();
  const cloudObserved = page.getByText('Alias cutover · cloud-checkout · AWS KMS state observed', { exact: true });
  await cloudObserved.click();
  const cloudReview = cloudObserved.locator('..');
  await cloudReview.getByText('Key client evidence', { exact: true }).click();
  await cloudReview.getByText('Awaiting fresh evidence from affected verifiers', { exact: true }).waitFor();
  for (const width of [390, 1440]) {
    await page.setViewportSize({ width, height: 980 });
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    if (process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR) await cloudReview.screenshot({
      path: join(process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR, 'trustspan-aws-kms-cutover-' + width + '.png'),
    });
  }
  let dnsSource = null;
  let dnsWriteAccess = {};
  let dnsChange = null;
  const manualZone = { id: 'c'.repeat(32), name: 'returns.example' };
  const discoveryRequest = { id: 'cloudflare-edge', revision: null, accountId: dnsAccount, token: 'fixture-dns-token' };
  const resolver = { status: 'resolved', effectiveCaa: { status: 'current', steps: [{ owner: 'corp.example', records: ['0 issue ca.example'] }] } };
  const caaRecord = { id: 'e'.repeat(32), name: 'corp.example', type: 'CAA', ttl: 60, proxied: false, content: '0 issue old.example' };
  const requestId = hash('dns change request');
  const dsPrior = { ...caaRecord, name: 'pay.corp.example', type: 'DS',
    content: { keyTag: 7, algorithm: 13, digestType: 2, digest: 'ad'.repeat(32) } };
  const dsNext = { ...dsPrior, id: hash('ds successor').slice(0, 32), content: { ...dsPrior.content, keyTag: 8 } };
  const dsPublication = { status: 'provider-observed', result: { at: new Date().toISOString() }, proposal: {
    id: hash('ds publication'), operation: 'record-set', operator: 'operator-console', type: 'DS', name: dsPrior.name,
    delegation: {}, before: [dsPrior], after: [dsPrior, dsNext], impact: [],
  } };
  let dsRetirement = null;
  await page.route('**' + dnsWriteAPI, async route => {
    assert.deepEqual(route.request().postDataJSON(), { source: discoveryRequest.id, zone: dnsZone.id, revision: null, token: 'fixture-dns-write-token' });
    dnsWriteAccess = { [dnsZone.id]: { active: true, revision: hash('dns write access') } };
    await route.fulfill({ json: { actionAccess: dnsWriteAccess } });
  });
  await page.route('**' + dnsActionAPI + '?*', async route => {
    const query = new URL(route.request().url()).searchParams;
    const operation = query.get('operation');
    if (query.get('id') === dsPublication.proposal.id) {
      if (operation === 'prepare-retirement') {
        assert.deepEqual(route.request().postDataJSON(), {
          predecessors: ['7 13 2 ' + dsPrior.content.digest], priorDnskeyTtl: 120, propagationSeconds: 30,
        });
        dsPublication.retirementWindow = { operator: 'operator-console', readyAt: new Date().toISOString() };
      } else if (operation === 'request-retirement') {
        assert.deepEqual(route.request().postDataJSON(), {});
        dsRetirement = { status: 'pending', proposal: { ...dsPublication.proposal, id: hash('ds retirement'),
          retirement: { checkpoint: dsPublication.retirementWindow }, before: [dsPrior, dsNext], after: [dsNext] } };
      }
      await route.fulfill({ json: { client: 'unverified' } });
      return;
    }
    if (operation === 'propose') {
      const input = route.request().postDataJSON();
      assert.deepEqual(input, { source: discoveryRequest.id, zone: dnsZone.id, record: caaRecord.id, value: '0 issue ca.example' });
      dnsChange = { status: 'pending', proposal: { id: requestId, operator: 'operator-console', name: caaRecord.name, type: caaRecord.type,
        before: [caaRecord], after: [{ ...caaRecord, content: input.value }],
        impact: [{ workflow: 'checkout', owner: 'payments', vantage: 'external' }] } };
    } else {
      assert.equal(query.get('id'), requestId);
      if (operation === 'approve') dnsChange.status = 'approved';
      else if (operation === 'execute') dnsChange.status = 'uncertain';
      else if (operation === 'reconcile') {
        dnsChange.status = 'provider-observed';
        dnsChange.acknowledged = false;
        dnsChange.result = { at: new Date().toISOString() };
      }
    }
    await route.fulfill({ json: { ...dnsChange, client: 'unverified' } });
  });
  await page.route('**' + dnsDiscoveryAPI, async route => {
    assert.deepEqual(route.request().postDataJSON(), discoveryRequest);
    await route.fulfill({ json: { zones: [{ ...dnsZone, status: 'active' }], partial: false } });
  });
  await page.route('**' + dnsAPI + '?zone=*', async route => {
    assert.equal(new URL(route.request().url()).searchParams.get('zone'), dnsZone.id);
    await route.fulfill({ json: { records: [{ id: 'd'.repeat(32), name: 'checkout.corp.example', type: 'A', ttl: 1, proxied: true, content: null }, caaRecord],
      edgePacks: [{ type: 'universal', status: 'active', authority: 'Fixture CA', hosts: ['*.corp.example'],
        certificates: [{ hosts: ['*.corp.example'], issuer: 'Fixture CA', status: 'active', expiresAt: '2030-01-01T00:00:00Z' }] }],
      customEdgeCertificates: [{ status: 'active', issuer: 'Custom Fixture CA', hosts: ['checkout.corp.example'],
        signature: 'SHA256WithRSA', priority: 2, expiresAt: '2030-02-01T00:00:00Z' }] } });
  });
  await page.route('**' + dnsRefreshAPI, async route => {
    assert.deepEqual(route.request().postDataJSON(), { id: 'cloudflare-edge' });
    await route.fulfill({ json: { refreshing: true } });
  });
  await page.route('**' + dnsAPI, async route => {
    if (route.request().method() === 'POST') {
      const data = route.request().postDataJSON();
      assert.deepEqual(data, { id: discoveryRequest.id, revision: null, token: discoveryRequest.token,
        configuration: { label: 'Checkout DNS', accountId: dnsAccount, intervalMinutes: 5, zones: [dnsZone, manualZone], edgeCertificates: true } });
      dnsSource = { id: data.id, revision: hash('dns connection'), ...data.configuration, zones: [
        { ...dnsZone, coverage: 'current', edgeTls: { coverage: 'current', count: 1, custom: { coverage: 'current', count: 1, plan: 'enterprise' } },
          observation: { status: 'active', recordsCount: 2, recordsComplete: true, observedAt: new Date().toISOString(),
          nameservers: ['ns1.corp.example'], dnssec: { status: 'active' } }, paths: [{ name: 'Checkout', hostname: 'checkout.corp.example',
          owner: { name: 'Payments support' }, resolver, clientTls: { fingerprint: 'a'.repeat(64), status: 'healthy' },
          relations: { address: 'proxied', nameservers: 'match', caa: 'different', delegation: 'match' } }] },
        { ...manualZone, coverage: 'unverified', observation: null, paths: [] },
      ] };
    }
    await route.fulfill({ json: { storageReady: true, sources: dnsSource ? [dnsSource] : [],
      actionAccess: dnsWriteAccess, actions: [dnsChange, dsRetirement, dsPublication].filter(Boolean) } });
  });
  await settingsView.selectOption('dns-providers');
  const cloudflareEditor = page.getByText('Add Cloudflare DNS connection', { exact: true }).locator('..');
  await cloudflareEditor.getByLabel('DNS connection ID').fill(discoveryRequest.id);
  await cloudflareEditor.getByLabel('DNS connection name').fill('Checkout DNS');
  await page.getByLabel('Cloudflare account ID').fill(dnsAccount);
  await page.getByLabel('Cloudflare DNS read token').fill(discoveryRequest.token);
  await cloudflareEditor.getByLabel('Collect Cloudflare edge certificates').check();
  await page.getByText('Find Cloudflare zones', { exact: true }).click();
  await page.getByRole('button', { name: 'Discover DNS zones' }).click();
  await page.getByText('1 zone found', { exact: true }).waitFor();
  await page.getByRole('button', { name: 'Add selected DNS zone' }).click();
  await cloudflareEditor.getByText('Enter a zone manually', { exact: true }).click();
  await page.getByLabel('Cloudflare zone name', { exact: true }).fill(manualZone.name);
  await page.getByLabel('Cloudflare zone ID', { exact: true }).fill(manualZone.id);
  await page.getByRole('button', { name: 'Add manual DNS zone' }).click();
  await page.getByText('2 zones selected', { exact: true }).waitFor();
  await page.getByRole('button', { name: 'Save DNS provider connection' }).click();
  await page.getByText('corp.example · current · active', { exact: true }).click();
  await page.getByText('Cloudflare edge certificates · current', { exact: true }).click();
  await page.getByText('Uploaded custom certificate · active · Custom Fixture CA', { exact: true }).waitFor();
  await page.getByText(/\*\.corp\.example · Fixture CA · active · Expires/).waitFor();
  await page.getByText('Signed client TLS · healthy · SHA-256 ' + 'a'.repeat(64), { exact: true }).waitFor();
  await page.getByText('Provider records · 2', { exact: true }).click();
  await page.getByText('checkout.corp.example · A · Proxied · Auto TTL', { exact: true }).waitFor();
  const dnsRelation = page.getByText(/Addresses proxied · Nameservers match · Apex CAA different/);
  await dnsRelation.waitFor();
  await page.getByText('Effective CAA · current · corp.example · 0 issue ca.example', { exact: true }).waitFor();
  for (const width of [390, 1440]) {
    await page.setViewportSize({ width, height: 980 });
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    if (process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR) {
      await dnsRelation.scrollIntoViewIfNeeded();
      await page.screenshot({ path: join(process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR, 'trustspan-dns-provider-' + width + '.png') });
    }
  }
  await page.getByRole('button', { name: 'Refresh DNS inventory' }).click();
  await page.getByRole('heading', { name: 'Checkout DNS' }).waitFor();
  await page.getByText('corp.example · current · active', { exact: true }).click();
  await page.getByText('DNS write access · Disabled', { exact: true }).first().click();
  await page.getByLabel('Cloudflare DNS write token').filter({ visible: true }).fill('fixture-dns-write-token');
  await page.getByRole('button', { name: 'Save DNS write access' }).click();
  await page.getByText('DNS write access · Enabled', { exact: true }).waitFor({ state: 'attached' });
  await page.getByText('corp.example · current · active', { exact: true }).click();
  await page.getByText('Request record-set change', { exact: true }).click();
  await page.getByLabel('Record-set type').selectOption('CAA');
  await page.getByRole('button', { name: 'Load current record set' }).click();
  await page.getByText('1 current value loaded', { exact: true }).waitFor();
  assert.equal(await page.getByLabel('Desired DNS values, one per line').inputValue(), caaRecord.content);
  assert.equal(await page.getByLabel('Record-set TTL in seconds').inputValue(), '60');
  assert.equal(await page.getByLabel('Remove the entire record set').isChecked(), false);
  await page.getByText('Request record-set change', { exact: true }).click();
  await page.getByText('Provider records · 2', { exact: true }).click();
  await page.getByText('Request value replacement', { exact: true }).click();
  await page.getByLabel('Replacement CAA value').fill('0 issue ca.example');
  await page.getByRole('button', { name: 'Request DNS change' }).click();
  const dnsPending = page.getByText('corp.example · CAA · Awaiting approval', { exact: true });
  await dnsPending.waitFor();
  await page.getByLabel('Role token').fill(roles.approver);
  await page.getByRole('button', { name: 'Connect' }).click();
  await page.getByRole('button', { name: 'Download DNS approval request', includeHidden: true }).waitFor({ state: 'attached' });
  await dnsPending.click();
  await page.getByLabel('Signed DNS approval').setInputFiles({ name: 'dns-approval.json', mimeType: 'application/json', buffer: Buffer.from('{}') });
  await page.getByRole('button', { name: 'Submit DNS approval' }).click();
  const dnsApproved = page.getByText('corp.example · CAA · Approved', { exact: true });
  await dnsApproved.waitFor();
  await page.getByLabel('Role token').fill(roles.operator);
  await page.getByRole('button', { name: 'Connect' }).click();
  await page.getByRole('button', { name: 'Execute approved DNS change', includeHidden: true }).waitFor({ state: 'attached' });
  await dnsApproved.click();
  await page.getByRole('button', { name: 'Execute approved DNS change' }).click();
  await page.getByText('corp.example · CAA · Cloudflare result unconfirmed', { exact: true }).click();
  await page.getByRole('button', { name: 'Check Cloudflare result' }).click();
  const dnsObserved = page.getByText('corp.example · CAA · Observed in Cloudflare', { exact: true });
  await dnsObserved.click();
  await page.getByText('Cloudflare’s write response was unavailable.', { exact: true }).waitFor();
  await page.getByText('Awaiting fresh signed client evidence', { exact: true }).waitFor();
  for (const width of [390, 1440]) {
    await page.setViewportSize({ width, height: 980 });
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    if (process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR) await dnsObserved.locator('..').screenshot({
      path: join(process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR, 'trustspan-dns-change-' + width + '.png'),
    });
  }
  const dsObserved = page.getByText('pay.corp.example · DS · Observed in Cloudflare', { exact: true });
  await dsObserved.click();
  await page.getByText('Retire predecessor DS records', { exact: true }).click();
  await page.getByLabel('Retire DS 7 13 2 ' + dsPrior.content.digest).check();
  await page.getByLabel('Prior DNSKEY TTL in seconds').fill('120');
  await page.getByLabel('DNS propagation allowance in seconds').fill('30');
  await page.getByRole('button', { name: 'Start DS retirement waiting period' }).click();
  await page.getByRole('button', { name: 'Request DS retirement approval', includeHidden: true }).waitFor({ state: 'attached' });
  await dsObserved.click();
  await page.getByText('Retire predecessor DS records', { exact: true }).click();
  await page.getByRole('button', { name: 'Request DS retirement approval' }).click();
  await page.getByText('pay.corp.example · DNSSEC predecessor retirement · Awaiting approval', { exact: true }).waitFor();
  await page.unroute('**' + dnsAPI);
  await page.unroute('**' + dnsDiscoveryAPI);
  await page.unroute('**' + dnsWriteAPI);
  await page.unroute('**' + dnsAPI + '?zone=*');
  await page.unroute('**' + dnsActionAPI + '?*');
  const routeReadRole = 'arn:aws:iam::123456789012:role/route53-read';
  const routeWriteRole = 'arn:aws:iam::123456789012:role/route53-write';
  const routePublic = { id: 'ZBROWSERPUB', name: 'corp.example', visibility: 'public' };
  const routePrivate = { id: 'ZBROWSERPRIV', name: 'corp.example', visibility: 'private' };
  const routeHost = 'checkout.corp.example';
  const routePolicy = { workflow: 'checkout', name: 'Checkout', path: edges[0].id, hostname: routeHost, zone: routePublic.name, association: null };
  const routeRecord = { id: 'a'.repeat(32), name: routeHost, type: 'A', content: '192.0.2.10', ttl: 1, routing: 'simple', proxied: false };
  let routeSource = null;
  let routeAccess = { active: false, roles: [routeWriteRole], revision: null };
  let routeChange = null;
  await page.route('**' + dnsDiscoveryAPI, async route => {
    assert.deepEqual(route.request().postDataJSON(), { kind: 'route53', id: 'route53-dns', revision: null, readRole: routeReadRole });
    await route.fulfill({ json: { zones: [routePublic, routePrivate], partial: false } });
  });
  await page.route('**' + dnsAPI, async route => {
    if (route.request().method() === 'POST') {
      const body = route.request().postDataJSON();
      assert.deepEqual(body, { id: 'route53-dns', revision: null, token: '', configuration: { kind: 'route53',
        label: 'Checkout Route 53', readRole: routeReadRole, intervalMinutes: 5, zones: [routePublic, routePrivate] } });
      routeSource = { id: body.id, revision: hash('route53-source'), ...body.configuration };
    }
    const sources = routeSource ? [{ ...routeSource, zones: routeSource.zones.map(zone => ({ ...zone,
      coverage: 'current', observation: { status: 'active', recordsCount: 1, nameservers: [], dnssec: { status: zone.visibility === 'public' ? 'active' : 'not-applicable' },
        observedAt: new Date().toISOString() }, paths: routePolicy.association?.zone === zone.id ? [{ name: 'Checkout', hostname: routeHost,
        owner: { name: 'Payments support' }, resolver, relations: { address: 'different', nameservers: 'match', caa: 'match', delegation: 'match' } }] : [],
    })) }] : [];
    await route.fulfill({ json: { storageReady: false, route53Roles: [routeReadRole], sources, policies: [routePolicy],
      actionAccess: { [routePublic.id]: routeAccess }, actions: routeChange ? [routeChange] : [] } });
  });
  await page.route('**' + dnsAssociationAPI, async route => {
    const body = route.request().postDataJSON();
    assert.deepEqual(body, { workflow: 'checkout', path: edges[0].id, association: { source: 'route53-dns', zone: routePublic.id } });
    routePolicy.association = body.association;
    await route.fulfill({ json: { saved: true } });
  });
  await page.route('**' + dnsWriteAPI, async route => {
    assert.deepEqual(route.request().postDataJSON(), { source: 'route53-dns', zone: routePublic.id, revision: null, roleArn: routeWriteRole });
    routeAccess = { active: true, roles: [routeWriteRole], roleArn: routeWriteRole, revision: hash('approved writer') };
    await route.fulfill({ json: { actionAccess: { [routePublic.id]: routeAccess } } });
  });
  await page.route('**' + dnsAPI + '?zone=*', async route => {
    assert.equal(new URL(route.request().url()).searchParams.get('zone'), routePublic.id);
    await route.fulfill({ json: { records: [routeRecord] } });
  });
  await page.route('**' + dnsActionAPI + '?*', async route => {
    const operation = new URL(route.request().url()).searchParams.get('operation');
    if (operation === 'propose') {
      const body = route.request().postDataJSON();
      assert.deepEqual(body, { source: 'route53-dns', zone: routePublic.id, record: routeRecord.id, value: '192.0.2.11' });
      routeChange = { status: 'pending', proposal: { id: hash('route53 browser change'), operator: 'operator-console', provider: 'route53',
        name: routeHost, type: 'A', before: [routeRecord], after: [{ ...routeRecord, content: body.value }],
        impact: [{ workflow: 'checkout', owner: 'payments' }],
      } };
    } else if (operation === 'approve') routeChange.status = 'approved';
    else if (operation === 'execute') {
      routeChange.status = 'provider-observed';
      routeChange.result = { at: new Date().toISOString() };
      routeChange.providerReceipt = { id: '/change/CBROWSER', status: 'PENDING' };
    }
    await route.fulfill({ json: { ...routeChange, client: 'unverified' } });
  });
  await settingsView.selectOption('topology');
  await settingsView.selectOption('dns-providers');
  const routeHeading = page.getByText('Add Route 53 DNS connection', { exact: true });
  await routeHeading.click();
  const routeEditor = routeHeading.locator('..');
  await routeEditor.getByLabel('DNS connection ID').fill('route53-dns');
  await routeEditor.getByLabel('DNS connection name').fill('Checkout Route 53');
  await page.getByLabel('Route 53 inventory role').selectOption(routeReadRole);
  await page.getByText('Find Route 53 zones', { exact: true }).click();
  await page.getByRole('button', { name: 'Discover DNS zones' }).click();
  await page.getByRole('button', { name: 'Add selected DNS zone' }).click();
  await page.getByLabel('Discovered DNS zone').selectOption(routePrivate.id);
  await page.getByRole('button', { name: 'Add selected DNS zone' }).click();
  await page.getByRole('button', { name: 'Save DNS provider connection' }).click();
  await page.getByText('corp.example · private · current · active', { exact: true }).waitFor();
  await page.getByText('Checkout · ' + routeHost, { exact: true }).click();
  await page.getByLabel('Provider zone for ' + routeHost).selectOption('route53-dns|' + routePublic.id);
  await page.getByRole('button', { name: 'Save workflow DNS zone' }).click();
  const routePanel = page.getByText('corp.example · public · current · active', { exact: true });
  await routePanel.click();
  const publicDetails = routePanel.locator('..');
  await publicDetails.getByText('DNS write access · Disabled', { exact: true }).click();
  await publicDetails.getByLabel('Route 53 action role').selectOption(routeWriteRole);
  await publicDetails.getByRole('button', { name: 'Save DNS write access' }).click();
  await routePanel.click();
  await publicDetails.getByText('Provider records · 1', { exact: true }).click();
  await publicDetails.getByText(routeHost + ' · A · 192.0.2.10 · 1 s', { exact: true }).waitFor();
  await publicDetails.getByText('Request value replacement', { exact: true }).click();
  await page.getByLabel('Replacement A value', { exact: true }).fill('192.0.2.11');
  await publicDetails.getByRole('button', { name: 'Request DNS change' }).click();
  const routePending = page.getByText(routeHost + ' · A · Awaiting approval', { exact: true });
  await routePending.waitFor();
  await page.getByLabel('Role token').fill(roles.approver);
  await page.getByRole('button', { name: 'Connect' }).click();
  await page.getByRole('button', { name: 'Download DNS approval request', includeHidden: true }).waitFor({ state: 'attached' });
  await routePending.click();
  await page.getByLabel('Signed DNS approval').setInputFiles({ name: 'route53-approval.json', mimeType: 'application/json', buffer: Buffer.from('{}') });
  await page.getByRole('button', { name: 'Submit DNS approval' }).click();
  const routeApproved = page.getByText(routeHost + ' · A · Approved', { exact: true });
  await routeApproved.waitFor();
  await page.getByLabel('Role token').fill(roles.operator);
  await page.getByRole('button', { name: 'Connect' }).click();
  await page.getByRole('button', { name: 'Execute approved DNS change', includeHidden: true }).waitFor({ state: 'attached' });
  await routeApproved.click();
  await page.getByRole('button', { name: 'Execute approved DNS change' }).click();
  const routeObserved = page.getByText(routeHost + ' · A · Observed in Route 53', { exact: true });
  await routeObserved.click();
  await routeObserved.locator('..').getByText('Route 53 submission receipt · PENDING · /change/CBROWSER', { exact: true }).waitFor();
  await routeObserved.locator('..').getByText('Awaiting fresh signed client evidence', { exact: true }).waitFor();
  for (const width of [390, 1440]) {
    await page.setViewportSize({ width, height: 980 });
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    if (process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR) await routeObserved.locator('..').screenshot({
      path: join(process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR, 'trustspan-route53-change-' + width + '.png'),
    });
  }
  await page.unroute('**' + dnsAPI);
  await page.unroute('**' + dnsDiscoveryAPI);
  await page.unroute('**' + dnsAssociationAPI);
  const azureDnsConfig = { tenantId: '11111111-1111-1111-1111-111111111111', clientId: '22222222-2222-2222-2222-222222222222',
    subscriptionId: '33333333-3333-3333-3333-333333333333' };
  const arm = '/subscriptions/' + azureDnsConfig.subscriptionId + '/resourcegroups/checkout/providers/microsoft.network/';
  const azurePublic = { id: arm + 'dnszones/corp.example', name: 'corp.example', visibility: 'public' };
  const azurePrivate = { id: arm + 'privatednszones/corp.example', name: 'corp.example', visibility: 'private' };
  const azureChild = { id: arm + 'dnszones/' + routeHost, name: routeHost, visibility: 'public' };
  const azurePolicy = { ...routePolicy, association: null };
  let azureDnsSource = null;
  const azureAccess = {};
  let azureChange = null;
  const azureConnection = { id: 'checkout-azure-dns', revision: null, token: 'fixture-azure-dns-secret' };
  const azureWriter = { clientId: '44444444-4444-4444-4444-444444444444', secret: 'fixture-azure-dns-action-secret' };
  const azureRecord = { id: hash('azure fixture record'), name: routeHost, type: 'A', content: '10.40.0.8', ttl: 300, proxied: false };
  const azureDsRequest = { operation: 'record-set', source: azureConnection.id, zone: azurePublic.id, name: azureChild.name,
    type: 'DS', values: null, ttl: 300, child: { source: azureConnection.id, zone: azureChild.id } };
  await page.unroute('**' + dnsWriteAPI);
  await page.unroute('**' + dnsAPI + '?zone=*');
  await page.unroute('**' + dnsActionAPI + '?*');
  await page.route('**' + dnsWriteAPI, async route => {
    const body = route.request().postDataJSON();
    assert.ok([azurePrivate.id, azurePublic.id].includes(body.zone));
    assert.deepEqual(body, { source: azureConnection.id, zone: body.zone, revision: null, application: azureWriter });
    azureAccess[body.zone] = { active: true, clientId: azureWriter.clientId, revision: hash('Azure DNS write access ' + body.zone) };
    await route.fulfill({ json: { actionAccess: azureAccess } });
  });
  await page.route('**' + dnsAPI + '?zone=*', async route => {
    assert.equal(new URL(route.request().url()).searchParams.get('zone'), azurePrivate.id);
    await route.fulfill({ json: { records: [azureRecord] } });
  });
  await page.route('**' + dnsActionAPI + '?*', async route => {
    const operation = new URL(route.request().url()).searchParams.get('operation');
    if (operation === 'propose') {
      const body = route.request().postDataJSON();
      const delegation = body.type === 'DS';
      assert.deepEqual(body, delegation ? azureDsRequest : { operation: 'record-set', source: azureConnection.id, zone: azurePrivate.id,
        name: routeHost, type: 'A', values: ['10.40.0.9'], ttl: 120, child: null });
      const ds = { name: body.name, type: 'DS', ttl: 300, content: { keyTag: 123, algorithm: 13, digestType: 2, digest: 'cd'.repeat(32) } };
      azureChange = { status: 'pending', proposal: { id: hash('Azure DNS change ' + body.type), operator: 'operator-console', provider: 'azure-dns',
        operation: 'record-set', zone: body.zone, source: azureConnection.id, visibility: delegation ? 'public' : 'private',
        name: body.name, type: body.type, before: delegation ? [ds] : [azureRecord],
        after: delegation ? [ds, { ...ds, content: { ...ds.content, keyTag: 456, digest: 'ab'.repeat(32) } }] :
          [{ ...azureRecord, content: '10.40.0.9', ttl: 120 }],
        impact: [{ workflow: 'checkout', owner: 'payments' }],
      } };
    } else if (operation === 'approve') azureChange.status = 'approved';
    else if (operation === 'execute') {
      azureChange.status = 'provider-observed';
      azureChange.result = { at: new Date().toISOString() };
    }
    await route.fulfill({ json: { ...azureChange, client: 'unverified' } });
  });
  await page.route('**' + dnsDiscoveryAPI, async route => {
    assert.deepEqual(route.request().postDataJSON(), { ...azureConnection, kind: 'azure-dns', azure: azureDnsConfig });
    await route.fulfill({ json: { zones: [azurePublic, azurePrivate, azureChild], partial: false } });
  });
  await page.route('**' + dnsAPI, async route => {
    if (route.request().method() === 'POST') {
      const body = route.request().postDataJSON();
      assert.deepEqual(body, { ...azureConnection, configuration: { kind: 'azure-dns',
        label: 'Checkout Azure DNS', azure: azureDnsConfig, intervalMinutes: 5, zones: [azurePublic, azureChild, azurePrivate] } });
      azureDnsSource = { id: body.id, revision: hash('azure-dns-source'), ...body.configuration };
    }
    const sources = azureDnsSource ? [{ ...azureDnsSource, zones: azureDnsSource.zones.map(zone => ({ ...zone, coverage: 'current',
      observation: { status: 'active', recordsCount: 1, recordsComplete: true, nameservers: [], observedAt: new Date().toISOString(),
        dnssec: { status: zone.visibility === 'private' ? 'not-applicable' : 'active' } },
      paths: azurePolicy.association?.zone === zone.id ? [{ name: 'Checkout', hostname: routeHost,
        owner: { name: 'Payments support' }, resolver, relations: { address: 'match', nameservers: 'match', caa: 'match', delegation: 'match' } }] : [],
    })) }] : [];
    await route.fulfill({ json: { storageReady: true, sources, policies: [azurePolicy],
      actionAccess: azureAccess, actions: azureChange ? [azureChange] : [] } });
  });
  await page.route('**' + dnsAssociationAPI, async route => {
    const body = route.request().postDataJSON();
    assert.deepEqual(body, { workflow: 'checkout', path: edges[0].id, association: { source: azureConnection.id, zone: azurePrivate.id } });
    azurePolicy.association = body.association;
    await route.fulfill({ json: { saved: true } });
  });
  await settingsView.selectOption('topology');
  await settingsView.selectOption('dns-providers');
  const azureHeading = page.getByText('Add Azure DNS connection', { exact: true });
  await azureHeading.click();
  const azureEditor = azureHeading.locator('..');
  await azureEditor.getByLabel('DNS connection ID').fill(azureConnection.id);
  await azureEditor.getByLabel('DNS connection name').fill('Checkout Azure DNS');
  await azureEditor.getByLabel('Azure DNS tenant ID').fill(azureDnsConfig.tenantId);
  await azureEditor.getByLabel('Azure DNS application ID').fill(azureDnsConfig.clientId);
  await azureEditor.getByLabel('Azure DNS subscription ID').fill(azureDnsConfig.subscriptionId);
  await azureEditor.getByLabel('Azure DNS application secret').fill(azureConnection.token);
  await azureEditor.getByText('Find Azure DNS zones', { exact: true }).click();
  await azureEditor.getByRole('button', { name: 'Discover DNS zones' }).click();
  await azureEditor.getByLabel('Discovered DNS zone').selectOption(azurePublic.id);
  await azureEditor.getByRole('button', { name: 'Add selected DNS zone' }).click();
  await azureEditor.getByLabel('Discovered DNS zone').selectOption(azureChild.id);
  await azureEditor.getByRole('button', { name: 'Add selected DNS zone' }).click();
  await azureEditor.getByText('Enter a zone manually', { exact: true }).click();
  await azureEditor.getByLabel('Azure DNS zone name').fill(azurePrivate.name);
  await azureEditor.getByLabel('Azure DNS zone ID').fill(azurePrivate.id);
  await azureEditor.getByLabel('Azure DNS zone visibility').selectOption('private');
  await azureEditor.getByRole('button', { name: 'Add manual DNS zone' }).click();
  await azureEditor.getByRole('button', { name: 'Save DNS provider connection' }).click();
  const privateAzureZone = page.getByText('corp.example · private · current · active', { exact: true });
  await privateAzureZone.waitFor();
  await page.getByText('Checkout · ' + routeHost, { exact: true }).click();
  await page.getByLabel('Provider zone for ' + routeHost).selectOption(azureConnection.id + '|' + azurePrivate.id);
  await page.getByRole('button', { name: 'Save workflow DNS zone' }).click();
  await privateAzureZone.click();
  const azureZonePanel = privateAzureZone.locator('..');
  assert.equal(await azureZonePanel.getByText('Request record-set change', { exact: true }).count(), 0);
  await azureZonePanel.getByText('DNS write access · Disabled', { exact: true }).press('Enter');
  await azureZonePanel.getByLabel('Azure DNS action application ID').fill(azureWriter.clientId);
  await azureZonePanel.getByLabel('Azure DNS action application secret').fill(azureWriter.secret);
  await azureZonePanel.getByRole('button', { name: 'Save DNS write access' }).click();
  await azureZonePanel.getByText('DNS write access · Enabled', { exact: true }).waitFor({ state: 'attached' });
  await privateAzureZone.click();
  await azureZonePanel.getByText('Request record-set change', { exact: true }).press('Enter');
  assert.equal(await azureZonePanel.getByText('Publish child DNSSEC records', { exact: true }).count(), 0);
  await azureZonePanel.getByLabel('Record-set DNS name').fill(routeHost);
  assert.deepEqual(await azureZonePanel.getByLabel('Record-set type').locator('option').allTextContents(), ['A', 'AAAA']);
  await azureZonePanel.getByRole('button', { name: 'Load current record set' }).click();
  await azureZonePanel.getByText('1 current value loaded', { exact: true }).waitFor();
  await azureZonePanel.getByLabel('Desired DNS values, one per line').fill('10.40.0.9');
  await azureZonePanel.getByLabel('Record-set TTL in seconds').fill('120');
  for (const width of [390, 1440]) {
    await page.setViewportSize({ width, height: 900 });
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), width);
    if (process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR) await azureZonePanel.screenshot({
      path: join(process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR, 'trustspan-azure-dns-edit-' + width + '.png'),
    });
  }
  await azureZonePanel.getByRole('button', { name: 'Request record-set approval' }).click();
  const azurePending = page.getByText(routeHost + ' · A · Awaiting approval', { exact: true });
  await azurePending.waitFor();
  await page.getByLabel('Role token').fill(roles.approver);
  await page.getByRole('button', { name: 'Connect' }).click();
  await page.getByRole('button', { name: 'Submit DNS approval', includeHidden: true }).waitFor({ state: 'attached' });
  await azurePending.click();
  await azurePending.locator('..').getByText(/Azure DNS · private · checkout-azure-dns/).waitFor();
  await page.getByLabel('Signed DNS approval').setInputFiles({ name: 'azure-dns-approval.json', mimeType: 'application/json', buffer: Buffer.from('{}') });
  await page.getByRole('button', { name: 'Submit DNS approval' }).click();
  const azureApproved = page.getByText(routeHost + ' · A · Approved', { exact: true });
  await azureApproved.waitFor();
  await page.getByLabel('Role token').fill(roles.operator);
  await page.getByRole('button', { name: 'Connect' }).click();
  await page.getByRole('button', { name: 'Execute approved DNS change', includeHidden: true }).waitFor({ state: 'attached' });
  await azureApproved.click();
  await page.getByRole('button', { name: 'Execute approved DNS change' }).click();
  const azureObserved = page.getByText(routeHost + ' · A · Observed in Azure DNS', { exact: true });
  await azureObserved.click();
  await azureObserved.locator('..').getByText('Awaiting fresh signed client evidence', { exact: true }).waitFor();
  const azureParent = page.getByText('corp.example · public · current · active', { exact: true });
  const azureParentPanel = azureParent.locator('..');
  await azureParent.press('Enter');
  await azureParentPanel.getByText('DNS write access · Disabled', { exact: true }).press('Enter');
  await azureParentPanel.getByLabel('Azure DNS action application ID').fill(azureWriter.clientId);
  await azureParentPanel.getByLabel('Azure DNS action application secret').fill(azureWriter.secret);
  await azureParentPanel.getByRole('button', { name: 'Save DNS write access' }).click();
  await azureParentPanel.getByText('DNS write access · Enabled', { exact: true }).waitFor({ state: 'attached' });
  await azureParent.press('Enter');
  const azurePublishHeading = azureParentPanel.getByText('Publish child DNSSEC records', { exact: true });
  await azurePublishHeading.press('Enter');
  const azurePublishPanel = azurePublishHeading.locator('..');
  await azurePublishPanel.getByLabel('Signed child zone').selectOption(azureConnection.id + '|' + azureChild.id);
  for (const width of [390, 1440]) {
    await page.setViewportSize({ width, height: 900 });
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), width);
    if (process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR) await azurePublishPanel.screenshot({
      path: join(process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR, 'trustspan-azure-dnssec-' + width + '.png'),
    });
  }
  await azurePublishPanel.getByRole('button', { name: 'Request DNSSEC publication approval' }).click();
  await page.getByText(routeHost + ' · DS · Awaiting approval', { exact: true }).waitFor();
  await page.unroute('**' + dnsAPI);
  await page.unroute('**' + dnsAPI + '?zone=*');
  await page.unroute('**' + dnsWriteAPI);
  await page.unroute('**' + dnsActionAPI + '?*');
  await settingsView.selectOption('topology');
  await settingsView.selectOption('dns-providers');
  const addWindowsDns = page.getByText('Add Windows DNS connection', { exact: true });
  await addWindowsDns.press('Enter');
  const windowsDnsEditor = addWindowsDns.locator('..');
  await windowsDnsEditor.getByLabel('Windows DNS connection ID').fill('windows-checkout');
  await windowsDnsEditor.getByLabel('Windows DNS connection name').fill('Corporate Windows DNS');
  await windowsDnsEditor.getByLabel('Active Directory DNS domain').fill('corp.example');
  await windowsDnsEditor.getByLabel('Windows DNS server hostname').fill('dc1.corp.example');
  const windowsDnsSigner = evidenceKeyId(observer.publicKey);
  await windowsDnsEditor.getByLabel('Windows DNS collector signing key').selectOption(windowsDnsSigner);
  await windowsDnsEditor.getByRole('button', { name: 'Save Windows DNS connection' }).click();
  await page.getByText(/dc1.corp.example · Awaiting signed inventory/).waitFor();
  const windowsDnsSource = () => keyRequest('operator', dnsAPI).then(response => response.json())
    .then(view => view.sources.find(source => source.id === 'windows-checkout'));
  const savedWindowsDns = await windowsDnsSource();
  const windowsDnsInventory = { domain: 'corp.example', server: 'dc1.corp.example', state: 'current', zones: [
    { name: 'corp.example', scope: null, state: 'current', adIntegrated: true, signed: false,
      records: [{ name: routeHost, type: 'A', value: '10.20.0.8', ttl: 300 }] },
    { name: 'corp.example', scope: 'payments', state: 'current', adIntegrated: true, signed: false,
      records: [{ name: routeHost, type: 'A', value: '10.40.0.8', ttl: 300, static: true }] },
  ] };
  const windowsDnsEvidence = signWindowsDns({ ...savedWindowsDns.windows, source: savedWindowsDns.id, revision: savedWindowsDns.revision,
    targetSha256: selected.targetSha256 }, windowsDnsInventory, observer.privateKey);
  const windowsDnsIngest = await keyRequest('collector', windowsDnsObservationAPI, windowsDnsEvidence);
  assert.equal(windowsDnsIngest.status, 200, await windowsDnsIngest.text());
  const reportResponse = await keyRequest('operator', keyAPI.replace(/managed-keys$/, 'windows-dns-report') + '?source=windows-checkout');
  assert.equal(reportResponse.status, 200);
  assert.equal(verifyTrustExport((await reportResponse.json()).evidence, 'windows-dns-report', verificationScope(verification)).zones, 2);
  await settingsView.selectOption('topology');
  await settingsView.selectOption('dns-providers');
  const paymentsScope = page.getByText('corp.example · payments · current · active', { exact: true });
  await paymentsScope.press('Enter');
  const paymentsPanel = paymentsScope.locator('..');
  await paymentsPanel.getByText('Provider records · 1', { exact: true }).click();
  await paymentsPanel.getByText(routeHost + ' · A · 10.40.0.8 · 300 s', { exact: true }).waitFor();
  await paymentsPanel.getByText('DNS write access · Disabled', { exact: true }).waitFor();
  const windowsEditorSummary = page.getByText('Edit DNS provider connection', { exact: true });
  await windowsEditorSummary.click();
  const windowsEdit = windowsEditorSummary.locator('..');
  await windowsEdit.getByText('Enter a Windows DNS zone manually', { exact: true }).click();
  await windowsEdit.getByLabel('Discovered Windows DNS scope').selectOption((await windowsDnsSource()).zones.find(zone => zone.scope === 'payments').id);
  await windowsEdit.getByRole('button', { name: 'Keep selected Windows DNS scope' }).click();
  await windowsEdit.getByLabel('Discover AD-integrated zones in this domain').uncheck();
  for (const width of [390, 1440]) {
    await page.setViewportSize({ width, height: 900 });
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), width);
    if (process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR) await windowsEdit.screenshot({
      path: join(process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR, 'trustspan-windows-dns-' + width + '.png'),
    });
  }
  await windowsEdit.getByRole('button', { name: 'Save Windows DNS connection' }).click();
  await page.getByText('corp.example · payments · unverified', { exact: true }).waitFor();
  assert.equal((await windowsDnsSource()).manual[0].scope, 'payments');
  assert.equal((await keyRequest('collector', windowsDnsObservationAPI, windowsDnsEvidence)).status, 409);
  const currentWindowsDns = await windowsDnsSource();
  const configuredWindowsZone = currentWindowsDns.zones.find(zone => zone.scope === 'payments');
  const currentInventory = signWindowsDns({ ...currentWindowsDns.windows, source: currentWindowsDns.id, revision: currentWindowsDns.revision,
    targetSha256: selected.targetSha256 }, { ...windowsDnsInventory, zones: windowsDnsInventory.zones.filter(zone => zone.scope === 'payments') }, observer.privateKey);
  assert.equal((await keyRequest('collector', windowsDnsObservationAPI, currentInventory)).status, 200);
  const topologyAPI = keyAPI.replace(/managed-keys$/, 'topology');
  const dnsTopology = await (await keyRequest('operator', topologyAPI)).json();
  const dnsRule = { name: routeHost, zone: 'corp.example', recordType: 'A', resolverUrl: '', requireDnssec: false, expectedAddresses: [] };
  const dnsEnrollment = await keyRequest('operator', topologyAPI, { revision: dnsTopology.revision, kind: 'dns', id: '',
    value: { workflow: 'checkout', path: edges[0].id, config: dnsRule } });
  assert.equal(dnsEnrollment.status, 200, await dnsEnrollment.text());
  const scopeAssociation = await keyRequest('operator', dnsAssociationAPI, { workflow: 'checkout', path: edges[0].id,
    association: { source: currentWindowsDns.id, zone: configuredWindowsZone.id } });
  assert.equal(scopeAssociation.status, 200, await scopeAssociation.text());
  await settingsView.selectOption('topology');
  await settingsView.selectOption('dns-providers');
  await paymentsScope.press('Enter');
  await paymentsPanel.getByText('DNS write access · Disabled', { exact: true }).press('Enter');
  await paymentsPanel.getByLabel('Windows DNS runner key SHA-256').fill(evidenceKeyId(partnerObserver.publicKey));
  await paymentsPanel.getByRole('button', { name: 'Save DNS write access' }).click();
  await paymentsPanel.getByText('DNS write access · Enabled', { exact: true }).waitFor({ state: 'attached' });
  await paymentsScope.press('Enter');
  const windowsRecordEditor = paymentsPanel.getByText('Request record-set change', { exact: true });
  await windowsRecordEditor.click();
  await paymentsPanel.getByLabel('Record-set DNS name').fill(routeHost);
  await paymentsPanel.getByRole('button', { name: 'Load current record set' }).click();
  await paymentsPanel.getByText('1 current value loaded', { exact: true }).waitFor();
  await paymentsPanel.getByLabel('Replacement DNS address').fill('10.40.0.12');
  await paymentsPanel.getByLabel('Record-set TTL in seconds').fill('180');
  await paymentsPanel.getByRole('button', { name: 'Request record-set approval' }).click();
  const windowsPendingChange = page.getByText(routeHost + ' · A · Awaiting approval', { exact: true });
  await windowsPendingChange.waitFor();
  const windowsAction = (await (await keyRequest('operator', dnsAPI)).json()).actions.find(row => row.proposal.provider === 'windows-dns');
  assert.equal(windowsAction.proposal.windows.scope, 'payments');
  await page.getByLabel('Role token').fill(roles.approver);
  await page.getByRole('button', { name: 'Connect' }).click();
  await windowsPendingChange.click();
  const windowsReview = windowsPendingChange.locator('..');
  await windowsReview.getByLabel('Signed DNS approval').setInputFiles({ name: 'dns-review.json', mimeType: 'application/json',
    buffer: Buffer.from(JSON.stringify(seal(dnsChangeApproval(windowsAction.proposal, new Date().toISOString()), reviewer.privateKey))) });
  await windowsReview.getByRole('button', { name: 'Submit DNS approval' }).click();
  const windowsApproved = page.getByText(routeHost + ' · A · Approved', { exact: true });
  await windowsApproved.waitFor();
  await page.getByLabel('Role token').fill(roles.operator);
  await page.getByRole('button', { name: 'Connect' }).click();
  await windowsApproved.locator('..').getByRole('button', { name: 'Download Windows DNS runner settings', includeHidden: true }).waitFor({ state: 'attached' });
  await windowsApproved.click();
  const windowsApprovalPanel = windowsApproved.locator('..');
  await windowsApprovalPanel.getByText(/windows-dns-runner\.mjs apply/).waitFor();
  for (const width of [390, 1440]) {
    await page.setViewportSize({ width, height: 900 });
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), width);
    if (process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR) await windowsApprovalPanel.screenshot({
      path: join(process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR, 'trustspan-windows-dns-change-' + width + '.png'),
    });
  }
  const windowsRunnerDownload = page.waitForEvent('download');
  await windowsApprovalPanel.getByRole('button', { name: 'Download Windows DNS runner settings' }).click();
  const browserRunnerConfig = JSON.parse(readFileSync(await (await windowsRunnerDownload).path(), 'utf8'));
  assert.equal(browserRunnerConfig.server, 'dc1.corp.example');
  process.env[browserRunnerConfig.tokenEnv] = roles.collector;
  const windowsActionResult = await runWindowsDnsAction('apply', { ...browserRunnerConfig, verificationFile: verify,
    signingKeyFile: put('dns-runner.pem', partnerObserver.privateKey), stateDirectory: join(dir, 'dns-runner') }, windowsAction.proposal.id, {
    change: async () => ({ execution: 'returned', readback: { server: browserRunnerConfig.server, domain: 'corp.example', zoneName: 'corp.example',
      scope: 'payments', rows: [{ content: '10.40.0.12', ttl: 180, static: true }] } }),
  });
  assert.equal(windowsActionResult.status, 'provider-observed');
  await settingsView.selectOption('topology');
  await settingsView.selectOption('dns-providers');
  const windowsObserved = page.getByText(routeHost + ' · A · Observed in Windows DNS', { exact: true });
  await windowsObserved.click();
  await windowsObserved.locator('..').getByText('Awaiting fresh signed client evidence', { exact: true }).waitFor();
  const westTarget = 'west-fixture';
  const westVersion = hash('west workflow');
  const eastRelease = 'a'.repeat(32);
  const westRelease = 'b'.repeat(32);
  const rotationId = hash('browser rotation plan');
  const eastPolicy = hash('east candidate policy');
  const westPolicy = hash('west candidate policy');
  const eastRetired = hash('east retired issuer');
  const westRetired = hash('west retired issuer');
  const eastReplacement = hash('east replacement');
  const westReplacement = hash('west replacement');
  const plannedId = hash('browser planned rollout');
  const rolloutCheckpointAt = '2026-01-09T19:00:00.000Z';
  const signedRollout = seal({ kind: 'trust-rollout', id: plannedId, at: rolloutCheckpointAt }, coordinator.privateKey);
  let rolloutEvidenceRequests = 0;
  const eastWorkflow = enrolled.workflows[0];
  const caControls = Object.fromEntries([[selected.targetId, eastWorkflow.vantages], [westTarget, {}]].map(([target, vantages]) =>
    [target, eastWorkflow.paths.flatMap(path => (vantages[path.id] ?? [null]).map(observer => ({
      path: path.id, observer: observer?.id ?? null,
      endpointSha256: hash([target, path.id, observer?.id ?? null, 'endpoint']),
      leafSha256: hash([target, path.id, observer?.id ?? null, 'leaf']),
    })))]));
  const rows = [enrolled, { ...enrolled, target: westTarget, snapshot: null,
    workflows: [{ ...eastWorkflow, version: westVersion, vantages: {},
      consumers: enrolled.workflows[0].consumers.map(rule => ({ ...rule, id: 'west-bundle' })) }] }];
  const approvedWaves = [{ target: selected.targetId, releaseId: eastRelease, status: 'approved' },
    { target: westTarget, releaseId: westRelease, status: 'approved' }];
  let plannedRollout = null;
  let emergencyPlan = null;
  let authorized = false;
  let caAuthorized = false;
  await page.route('**/api/v1/trust-workflows', route => route.fulfill({ json: { targets: rows } }));
  await page.route('**/api/v1/releases', route => route.fulfill({ json: { releases: approvedWaves } }));
  await page.route('**/api/v1/trust-rollouts', route => route.fulfill({ json: { rollouts: [plannedRollout, emergencyPlan].filter(Boolean) } }));
  await page.route('**/api/v1/trust-rollouts/' + plannedId + '/export*', async route => {
    rolloutEvidenceRequests++;
    const url = new URL(route.request().url());
    assert.equal(url.searchParams.get('format'), 'review');
    const proof = { criterion: 'consumer-outcome', lane: 'live', at: rolloutCheckpointAt,
      reason: 'The signed workflow check refers to a different operation',
      pairs: [{ path: eastWorkflow.paths[0].id, observer: 'east-client', status: 'verified', supportGroup: { id: 'payments', name: 'Payments' } }],
      unresolvedConsumers: [{ consumer: 'checkout-bundle', vantage: 'east-client', status: 'application-outcome-unverified',
        applicationOutcome: 'unverified', supportGroup: { id: 'payments', name: 'Payments' }, receiptHold: { operationSha256: hash('signed order'), probeReceivedAt: null } }],
    };
    const consumerTiming = [{ target: selected.targetId, consumers: [
      { consumer: 'checkout-edge-bundle', observer: 'east-client',
        supportGroup: { id: 'payments', name: 'Payments' }, refresh: 'automatic', status: 'ready',
        timing: { distributionMs: 420, reloadMs: 675, firstUseMs: 210 }, firstUse: { receivedAt: rolloutCheckpointAt },
        applicationOutcome: { status: 'passed', proof: { operationSha256: hash('later acknowledged order') } } },
      { consumer: 'partner-manual-verifier-with-a-long-enrolled-name', observer: null,
        supportGroup: { id: 'partner-operations', name: 'Partner operations' }, refresh: 'manual', status: 'exercised-missing',
        timing: { distributionMs: 600, reloadMs: 1200, firstUseMs: null }, firstUse: null },
    ] }];
    return route.fulfill({ json: { evidence: signedRollout, consumerTiming, review: { status: 'held', workflow: 'checkout', at: rolloutCheckpointAt,
      hold: { ...proof, gate: 'promotion', destination: westTarget, target: selected.targetId },
      promotionHoldHistory: [{ ...proof, target: westTarget, affectedTarget: selected.targetId, actor: 'promotion-operator' }],
      dispatchHoldHistory: [{ ...proof, target: westTarget, affectedTarget: selected.targetId }],
      completionHoldHistory: [{ ...proof, gate: 'completion', destination: westTarget, target: westTarget, actor: 'operator-console' }],
    } } });
  });
  await page.route('**/checkout/rollout', async route => {
    const input = route.request().postDataJSON();
    assert.deepEqual(input.waves, [eastRelease, westRelease]);
    if (!input.emergency) {
      assert.equal(input.version, enrolled.workflows[0].version);
      assert.equal(input.policy, eastPolicy);
      assert.equal(input.retiredIdentity, eastRetired);
      assert.equal(input.requireConsumerOutcomes, true);
      assert.equal(input.requireLatestTransition, true);
      assert.deepEqual(input.waveConsumerTargets, { [selected.targetId]: { 'checkout-bundle': eastReplacement },
        [westTarget]: { 'west-bundle': westReplacement } });
      assert.deepEqual(input.waveRetiredCaControls, caControls);
      plannedRollout = { id: plannedId, workflowId: 'checkout', scope: selected.targetSha256, status: 'held',
        requireLatestTransition: true, transitionApprovals: {},
        blockedReason: 'Rollout held: ' + westTarget + ' needs passing shadow checks',
        waves: approvedWaves.map(({ releaseId, ...item }, index) => ({ ...item, id: releaseId,
          proposalSha256: hash(releaseId), workflowBinding: { retiredCaControls: input.waveRetiredCaControls[item.target],
            targetSha256: hash(item.target), version: index ? westVersion : eastWorkflow.version,
            policy: eastPolicy, retiredIdentity: eastRetired } })) };
      await route.fulfill({ json: plannedRollout });
      return;
    }
    assert.deepEqual(input.waveRetiredCaControls, caControls);
    assert.deepEqual(input.emergency, [
      { version: enrolled.workflows[0].version, policy: eastPolicy, retiredIdentity: eastRetired, consumerTargets: { 'checkout-bundle': eastReplacement } },
      { version: westVersion, policy: westPolicy, retiredIdentity: westRetired, consumerTargets: { 'west-bundle': westReplacement } },
    ]);
    emergencyPlan = { id: rotationId, workflowId: 'checkout', emergency: true, status: 'held', orderApproved: false,
      blockedReason: 'Rollout held: an independent, current emergency order approval is required',
      waves: approvedWaves.map(({ releaseId, ...item }, index) => ({ ...item, id: releaseId,
        rotation: { ...input.emergency[index], retiredCaControls: input.waveRetiredCaControls[item.target] } })) };
    await route.fulfill({ json: emergencyPlan });
  });
  await page.route('**/withdraw-wave', async route => {
    assert.deepEqual(route.request().postDataJSON(), { release: westRelease, operationId: westRelease + '-3' });
    plannedRollout.waves[1].status = 'expired';
    plannedRollout.status = 'expired';
    delete plannedRollout.queuedWithdrawal;
    delete plannedRollout.blockedReason;
    await route.fulfill({ json: plannedRollout });
  });
  await page.route('**/rotation-authorization*', async route => {
    const url = new URL(route.request().url());
    if (url.pathname.includes(plannedId)) {
      const request = caControlRequest(plannedRollout, plannedRollout.waves[1]);
      if (route.request().method() === 'GET') {
        assert.equal(url.searchParams.get('type'), 'ca-control');
        await route.fulfill({ json: request });
      } else {
        assert.equal(route.request().headers().authorization, 'Bearer ' + roles.approver);
        const now = new Date().toISOString();
        verifyRotationAuthorization({ actor: 'approver-console', receivedAt: now, document: route.request().postDataJSON() },
          request, { trust: { approvalKeys: [createPublicKey(reviewer.publicKey)] } }, now);
        caAuthorized = true;
        plannedRollout.status = 'deploying';
        delete plannedRollout.queuedWithdrawal;
        delete plannedRollout.blockedReason;
        await route.fulfill({ json: plannedRollout });
      }
      return;
    }
    if (route.request().method() === 'GET') await route.fulfill({ json: { rollout: rotationId, type: 'order' } });
    else {
      assert.deepEqual(route.request().postDataJSON(), { payload: 'synthetic browser upload' });
      authorized = true;
      emergencyPlan.orderApproved = true;
      emergencyPlan.blockedReason = 'Rollout held: checkout-bundle · loaded different digest';
      emergencyPlan.exposures = [{ consumer: 'checkout-bundle' }];
      await route.fulfill({ json: emergencyPlan });
    }
  });
  await openView(page, 'Trust health');
  const planned = page.locator('details').filter({ has: page.locator('summary').getByText('Planned rollout', { exact: true }) }).first();
  await planned.locator('summary').press('Enter');
  await planned.getByLabel('Rollout rehearsal started').fill('2026-11-29T18:00');
  await planned.getByLabel('Rollout policy SHA-256').fill(eastPolicy);
  await planned.getByRole('checkbox', { name: 'Require signed application outcomes for consumer use' }).check();
  await planned.getByLabel('Retired identity SHA-256 (optional)').fill(eastRetired);
  await planned.getByLabel('Replacement digest for checkout-bundle in ' + selected.targetId).fill(eastReplacement);
  const addWave = planned.getByRole('button', { name: 'Add wave' });
  await addWave.press('Enter');
  assert.equal(await planned.getByLabel('Wave release target').nth(1).evaluate(node => node === document.activeElement), true);
  await planned.getByRole('button', { name: 'Remove wave' }).press('Enter');
  assert.equal(await addWave.evaluate(node => node === document.activeElement), true);
  await addWave.press('Enter');
  await planned.getByLabel('Wave release target').nth(1).selectOption(westTarget);
  const westDigest = planned.getByLabel('Replacement digest for west-bundle in ' + westTarget);
  assert.equal(await westDigest.evaluate(node => node.required && !node.validity.valid), true);
  await westDigest.fill(westReplacement);
  await planned.getByRole('checkbox', { name: 'Require approved latest cryptographic selections' }).check();
  const requireCa = planned.getByRole('checkbox', { name: 'Require approved HTTPS CA controls' });
  await requireCa.check();
  assert.equal(await planned.getByLabel('Retired CA SHA-256').evaluate(node => node.required), true);
  const caSections = planned.locator('section').filter({ hasText: 'HTTPS CA controls for' });
  const eastEndpoint = caSections.first().getByLabel('Endpoint SHA-256').first();
  await eastEndpoint.fill('wrong digest');
  assert.equal(await eastEndpoint.evaluate(node => node.validity.patternMismatch), true);
  async function fillCaControls(planner) {
    for (const [target, controls] of Object.entries(caControls)) {
      const section = planner.locator('section').filter({ hasText: 'HTTPS CA controls for ' + target });
      assert.equal(await section.getByLabel('Endpoint SHA-256').count(), controls.length);
      for (const [position, control] of controls.entries()) {
        await section.getByLabel('Endpoint SHA-256').nth(position).fill(control.endpointSha256);
        await section.getByLabel('Served leaf SHA-256').nth(position).fill(control.leafSha256);
      }
    }
  }
  await fillCaControls(planned);
  await requireCa.uncheck();
  assert.equal(await eastEndpoint.isVisible(), false);
  assert.equal(await eastEndpoint.isDisabled(), true);
  await requireCa.check();
  assert.equal(await eastEndpoint.inputValue(), caControls[selected.targetId][0].endpointSha256);
  for (const width of [390, 768, 1440]) {
    await page.setViewportSize({ width, height: 980 });
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    if (process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR) await planned.screenshot({
      path: join(process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR, 'trustspan-planned-rollout-' + width + '.png'),
    });
  }
  await planned.getByRole('button', { name: 'Create gated rollout' }).click();
  await page.getByText('Rollout held: ' + westTarget + ' needs passing shadow checks', { exact: true }).waitFor();
  assert.ok(plannedRollout);
  const rolloutCard = page.getByRole('article').filter({ has: page.getByRole('heading', { name: 'checkout · held', exact: true }) });
  const timingScreenshots = process.env.TRUSTSPAN_ROLLOUT_TIMING_SCREENSHOTS;
  if (timingScreenshots) await rolloutCard.screenshot({ path: join(timingScreenshots, 'rollout-review-before.png') });
  await rolloutCard.getByRole('button', { name: 'Review signed rollout evidence' }).click();
  await rolloutCard.getByText('Evidence target · ' + selected.targetId + ' · live · consumer outcome', { exact: true }).filter({ visible: true }).waitFor();
  await rolloutCard.getByText('checkout-bundle · east-client · application outcome unverified', { exact: true }).filter({ visible: true }).waitFor();
  await rolloutCard.getByText('Probe receipt · Unknown', { exact: true }).filter({ visible: true }).waitFor();
  await rolloutCard.getByText('Recorded promotion holds', { exact: true }).waitFor();
  await rolloutCard.getByText('Recorded dispatch holds', { exact: true }).waitFor();
  await rolloutCard.getByText('Recorded completion holds', { exact: true }).waitFor();
  const eastTiming = rolloutCard.locator('summary').filter({ hasText: selected.targetId + ' · 2 consumers' });
  await eastTiming.press('Enter');
  assert.equal(await eastTiming.evaluate(element => element === document.activeElement), true);
  const timingDetails = eastTiming.locator('..');
  await rolloutCard.getByText('First observed use · 210 ms', { exact: false }).filter({ visible: true }).waitFor();
  await rolloutCard.getByText('First-use receipt · Unknown', { exact: true }).filter({ visible: true }).waitFor();
  await rolloutCard.getByText('Same-operation application outcome · Verified', { exact: true }).filter({ visible: true }).waitFor();
  await rolloutCard.getByText(hash('later acknowledged order'), { exact: true }).waitFor();
  for (const width of [390, 768, 1440]) {
    await page.setViewportSize({ width, height: 980 });
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    assert.ok(await timingDetails.evaluate(element => element.scrollWidth <= element.clientWidth));
    if (timingScreenshots) await timingDetails.screenshot({ path: join(timingScreenshots, 'rollout-review-' + width + '.png') });
  }
  await rolloutCard.locator('summary').filter({ hasText: /^completion · / }).first().click();
  await rolloutCard.getByText('Completion requested by · operator-console', { exact: true }).waitFor();
  await rolloutCard.locator('summary').filter({ hasText: /^promotion · / }).last().click();
  await rolloutCard.getByText('Promotion requested by · promotion-operator', { exact: true }).waitFor();
  const heldEvidenceDownload = page.waitForEvent('download');
  await rolloutCard.getByRole('button', { name: 'Download rollout evidence' }).click();
  const holdFile = await heldEvidenceDownload;
  assert.equal(holdFile.suggestedFilename(), 'checkout-rollout.json');
  assert.deepEqual(JSON.parse(readFileSync(await holdFile.path(), 'utf8')), signedRollout);
  assert.equal(rolloutEvidenceRequests, 1);
  await rolloutCard.getByText('HTTPS CA controls · ' + caControls[selected.targetId].length, { exact: true }).first().click();
  await rolloutCard.getByText('Endpoint SHA-256 · ' + caControls[selected.targetId][0].endpointSha256, { exact: true }).waitFor();
  await rolloutCard.getByRole('button', { name: 'Download HTTPS CA control request for ' + selected.targetId }).waitFor();
  assert.equal(await rolloutCard.getByRole('button', { name: 'Submit rotation authorization' }).count(), 0);
  plannedRollout.waves[0].status = 'verified';
  plannedRollout.waves[1].status = 'deploying';
  plannedRollout.blockedReason = 'The candidate observation is stale';
  plannedRollout.queuedWithdrawal = { release: westRelease, operationId: westRelease + '-3' };
  await page.locator('#refresh-trust-health').click();
  await page.getByText('The candidate observation is stale', { exact: true }).waitFor();
  await page.getByRole('button', { name: 'Withdraw queued wave' }).click();
  await page.getByRole('button', { name: 'Replace recovered wave' }).waitFor();
  assert.equal(await page.getByRole('button', { name: /Download HTTPS CA control request/ }).count(), 0);
  plannedRollout.waves[1].status = 'deploying';
  plannedRollout.status = 'held';
  plannedRollout.blockedReason = 'An independent CA control approval is required';
  plannedRollout.queuedWithdrawal = { release: westRelease, operationId: westRelease + '-5' };
  await page.locator('#refresh-trust-health').click();
  await rolloutCard.getByRole('button', { name: 'Download HTTPS CA control request for ' + westTarget }).waitFor();

  const planner = page.locator('details').filter({ has: page.locator('summary').getByText('Emergency rotation', { exact: true }) }).first();
  await planner.locator('summary').click();
  await planner.getByLabel('Shadow checks started').fill('2026-11-29T18:00');
  await planner.getByLabel('Candidate policy for ' + selected.targetId).fill(eastPolicy);
  await planner.getByLabel('Retired identity for ' + selected.targetId).fill(eastRetired);
  await planner.getByLabel('Replacement digest for checkout-bundle in ' + selected.targetId).fill(eastReplacement);
  await planner.getByRole('button', { name: 'Add wave' }).click();
  await planner.getByLabel('Wave release target').nth(1).selectOption(westTarget);
  await planner.getByLabel('Candidate policy for ' + westTarget).fill(westPolicy);
  await planner.getByLabel('Retired identity for ' + westTarget).fill(westRetired);
  await planner.getByLabel('Replacement digest for west-bundle in ' + westTarget).fill(westReplacement);
  await planner.getByRole('checkbox', { name: 'Require approved HTTPS CA controls' }).check();
  await fillCaControls(planner);
  await planner.getByRole('button', { name: 'Create emergency rotation' }).click();
  const rotation = page.getByRole('article').filter({ has: page.getByRole('heading', { name: 'checkout · Emergency rotation · held' }) });
  await rotation.getByRole('button', { name: 'Download HTTPS CA control request for ' + selected.targetId }).waitFor();
  const orderDownload = page.waitForEvent('download');
  await rotation.getByRole('button', { name: 'Download emergency order' }).click();
  assert.equal((await orderDownload).suggestedFilename(), 'trustspan-rotation-order.json');
  await page.getByLabel('Role token').fill(roles.approver);
  await page.getByRole('button', { name: 'Connect' }).click();
  await rolloutCard.getByLabel('Signed rotation authorization').waitFor();
  const transitionUpload = { protected: 'console-approval-fixture', payload: 'transition-criteria', signature: 'fixture' };
  await page.route('**/' + plannedId + '/transition-approval', async route => {
    assert.equal(route.request().headers().authorization, 'Bearer ' + roles.approver);
    assert.deepEqual(route.request().postDataJSON(), { target: selected.targetId, approval: transitionUpload });
    plannedRollout.transitionApprovals[selected.targetId] = { document: transitionUpload };
    await route.fulfill({ json: plannedRollout });
  });
  await rolloutCard.getByLabel('Signed transition approval for ' + selected.targetId).setInputFiles({
    name: 'transition-approval.json', mimeType: 'application/json', buffer: Buffer.from(JSON.stringify(transitionUpload)),
  });
  await rolloutCard.getByRole('button', { name: 'Enroll transition approval' }).click();
  await rolloutCard.getByText('Transition approval enrolled', { exact: true }).waitFor();
  const caFile = page.waitForEvent('download');
  await rolloutCard.getByRole('button', { name: 'Download HTTPS CA control request for ' + westTarget }).click();
  const caDownload = await caFile;
  assert.equal(caDownload.suggestedFilename(), 'trustspan-rotation-ca-control.json');
  const downloadedCaRequest = JSON.parse(readFileSync(await caDownload.path(), 'utf8'));
  assert.deepEqual(downloadedCaRequest, caControlRequest(plannedRollout, plannedRollout.waves[1]));
  const caApproval = signRotationAuthorization(downloadedCaRequest, 'Approve the retired CA check for the browser fixture',
    new Date().toISOString(), new Date(Date.now() + 300_000).toISOString(), reviewer.privateKey);
  await rolloutCard.getByText('HTTPS CA controls · ' + caControls[westTarget].length, { exact: true }).last().click();
  for (const width of [390, 1440]) {
    await page.setViewportSize({ width, height: 900 });
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    if (process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR) await rolloutCard.screenshot({
      path: join(process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR, 'trustspan-ca-control-approval-' + width + '.png'),
    });
  }
  await rolloutCard.getByLabel('Signed rotation authorization').setInputFiles({
    name: 'ca-control.json', mimeType: 'application/json', buffer: Buffer.from(JSON.stringify(caApproval)),
  });
  await rolloutCard.getByRole('button', { name: 'Submit rotation authorization' }).click();
  const admitted = page.getByRole('article').filter({ has: page.getByRole('heading', { name: 'checkout · deploying', exact: true }) });
  await admitted.waitFor();
  assert.equal(caAuthorized, true);
  assert.equal(await admitted.getByRole('button', { name: /Download HTTPS CA control request/ }).count(), 0);
  assert.equal(await rotation.getByRole('button', { name: 'Submit rotation authorization' }).count(), 1);
  await rotation.getByLabel('Signed rotation authorization').setInputFiles({
    name: 'authorization.json', mimeType: 'application/json', buffer: Buffer.from(JSON.stringify({ payload: 'synthetic browser upload' })),
  });
  await rotation.getByRole('button', { name: 'Submit rotation authorization' }).click();
  await rotation.getByText('Rollout held: checkout-bundle · loaded different digest').waitFor();
  assert.equal(authorized, true);
  for (const width of [390, 1440]) {
    await page.setViewportSize({ width, height: 900 });
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    if (process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR) await rotation.screenshot({
      path: join(process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR, 'trustspan-emergency-review-' + width + '.png'),
    });
  }
  const windowsHost = 'desktop-15000.corp.example';
  const directorySource = { id: 'desktop-29', domain: 'corp.example', searchBase: 'ou=desktop-29,dc=corp,dc=example',
    state: 'current', observedAt: new Date().toISOString(), revision: 'f'.repeat(64), signer: 'e'.repeat(64),
    maxAgeSeconds: 86400, hostCount: 500 };
  await page.route('**/windows-fleet?summary=1', route => route.fulfill({ json: { targetSha256: selected.targetSha256,
    revision: 'a'.repeat(64), services: [], enrolled: [], sources: [directorySource], keys: [] } }));
  const directoryCalls = [];
  await page.route('**/windows-fleet-search?*', route => {
    const params = new URL(route.request().url()).searchParams;
    directoryCalls.push({ search: params.get('search'), source: params.get('source') });
    return route.fulfill({ json: { offset: 0, next: null, results: [{ host: windowsHost, source: directorySource.id,
      domain: directorySource.domain, observedAt: directorySource.observedAt, state: 'current', candidates: [], enrolled: [] }] } });
  });
  await openView(page, 'Trust setup');
  await settingsView.selectOption('windows-fleet');
  await page.getByLabel('Search all Windows hostnames', { exact: true }).fill('desktop-15000');
  await page.getByRole('button', { name: 'Search Windows hosts' }).click();
  await page.getByRole('button', { name: windowsHost, exact: true }).click();
  const filter = page.getByLabel('Filter Windows hostnames', { exact: true });
  await filter.waitFor();
  assert.equal(await filter.inputValue(), windowsHost);
  await page.getByText(windowsHost, { exact: true }).nth(1).waitFor();
  assert.deepEqual(directoryCalls, [{ search: 'desktop-15000', source: '' },
    { search: windowsHost, source: directorySource.id }]);
  for (const width of [390, 1440]) {
    await page.setViewportSize({ width, height: 980 });
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    if (process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR) await page.locator('section.trust-settings-section').filter({ has: page.getByRole('heading', { name: 'Active Directory discovery', exact: true }) }).screenshot({
      path: join(process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR, 'trustspan-windows-fleet-search-' + width + '.png'),
    });
  }
  const { cirgAdvisory } = await import('../../src/trust-risk.mjs');
  const cirg = cirgAdvisory();
  const actionable = { ...cirg, id: 'fixture-actionable', title: 'Fixture key retirement',
    source: 'https://example.invalid/fixture-policy', disposition: 'actionable', urgency: 'urgent' };
  let reviewed = false;
  let notified = false;
  let holdAfterChange = false;
  await page.route('**/risk-advisories*', async route => {
    const query = new URL(route.request().url()).searchParams;
    if (query.get('operation') === 'review') {
      assert.equal(route.request().postDataJSON().id, cirg.id);
      reviewed = true;
      return route.fulfill({ json: { advisory: cirg } });
    }
    if (query.get('operation') === 'notify') {
      assert.deepEqual(route.request().postDataJSON(), { advisory: actionable.id, revision: 'fixture-review',
        workflow: 'checkout', notificationId: 'fixture-notification' });
      notified = true;
      return route.fulfill({ json: { id: 'fixture-notification' } });
    }
    if (query.has('notification')) {
      assert.equal(query.get('notification'), 'fixture-notification');
      return route.fulfill({ json: { fixture: 'signed notification' } });
    }
    const selected = query.get('advisory');
    if (!selected) return route.fulfill({ json: { reviewed: reviewed ? [{ advisory: cirg }, { advisory: actionable }] : [],
      reviewTemplate: cirg, notify: true } });
    const advisory = selected === cirg.id ? cirg : actionable;
    if (holdAfterChange && selected === actionable.id) {
      return route.fulfill({ json: { advisory, reviewer: 'operator', total: 0, next: null, offset: 0, results: [],
        priorNotifications: [{ name: 'Checkout', workflow: 'checkout', notificationId: 'fixture-notification', notification: 'Held',
          holdReason: 'fresh-match-required', at: '2026-01-01T00:00:00.000Z', notificationEvidence: true }] } });
    }
    return route.fulfill({ json: { advisory, reviewer: 'operator', total: 1, revision: 'fixture-review', next: null,
      offset: 0, results: [{ name: 'Checkout', workflow: 'checkout', operation: 'Settle the customer order',
        owner: { name: 'Payments support' }, recipients: [],
        priority: { score: 243, urgency: advisory.urgency, criticality: 'Critical', confidence: 'observed' },
        checks: [{ from: 'Customer', to: 'Checkout', purpose: 'key-establishment', algorithm: 'ML-KEM', parameter: '768', state: 'observed' },
          { from: 'Customer', to: 'Checkout', purpose: 'certificate-signature', algorithm: 'ML-DSA', state: 'coverage-gap', detail: 'Parameter unverified' }],
        declarations: [], action: advisory.action, verification: advisory.verification,
        canNotify: selected === actionable.id, notificationId: selected === actionable.id ? 'fixture-notification' : null,
        ...(notified && selected === actionable.id && { notification: 'Queued', notificationEvidence: true }),
      }] } });
  });
  await settingsView.selectOption('risk-advisories');
  const riskSection = page.locator('section.trust-settings-section').filter({ has: page.getByRole('heading', { name: 'Risk recommendations', exact: true }) });
  await riskSection.getByRole('button', { name: 'Load CIRG assessment' }).click();
  assert.match(await riskSection.getByLabel('Advisory JSON').inputValue(), /cirg-lattice-initial-assessment/);
  await riskSection.getByRole('button', { name: 'Save reviewed advisory' }).click();
  await riskSection.getByText('Owner · Payments support', { exact: true }).waitFor();
  await riskSection.getByText('Algorithm matches and coverage', { exact: true }).click();
  await riskSection.getByText(/ML-KEM.*768.*observed/).waitFor();
  await riskSection.getByText(/ML-DSA.*coverage gap.*Parameter unverified/).waitFor();
  assert.equal(await riskSection.getByRole('button', { name: 'Notify responsible team' }).count(), 0);
  assert.equal(await riskSection.getByRole('link', { name: cirg.title }).getAttribute('href'), cirg.source);
  for (const width of [390, 1440]) {
    await page.setViewportSize({ width, height: 980 });
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    if (process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR) await riskSection.screenshot({
      path: join(process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR, 'trustspan-risk-advisory-' + width + '.png'),
    });
  }
  await riskSection.getByLabel('Reviewed advisory', { exact: true }).selectOption(actionable.id);
  await riskSection.getByRole('button', { name: 'Notify responsible team' }).click();
  await riskSection.getByText('Owner notification · Queued', { exact: true }).waitFor();
  const riskDownload = page.waitForEvent('download');
  await riskSection.getByRole('button', { name: 'Download signed notification evidence' }).click();
  assert.match((await riskDownload).suggestedFilename(), /^risk-notification-.*\.json$/);
  holdAfterChange = true;
  const advisoryPicker = riskSection.getByLabel('Reviewed advisory', { exact: true });
  await advisoryPicker.selectOption(cirg.id);
  await advisoryPicker.selectOption(actionable.id);
  await riskSection.getByText('Earlier notifications', { exact: true }).waitFor();
  await riskSection.getByText(/Held · fresh match required/).waitFor();
  assert.equal(await riskSection.getByRole('button', { name: 'Notify responsible team' }).count(), 0);
  const earlierDownload = page.waitForEvent('download');
  await riskSection.getByRole('button', { name: 'Download signed notification evidence' }).click();
  assert.match((await earlierDownload).suggestedFilename(), /^risk-notification-.*\.json$/);
  assert.ok(reviewed && notified);

  const adapterVersion = await fetch(graphUrl, { headers: { authorization: 'Bearer ' + roles.operator } })
    .then(response => response.json());
  const adapterEndpoint = base + '/api/v1/trust-workflows/' + selected.targetId + '/checkout/graph-source';
  const adapterArchive = { kind: 'service', ref: 'settlement-archive', name: 'Settlement archive' };
  const adapterCall = { from: checkoutGraph, to: adapterArchive, relation: 'calls' };
  const optionalPathId = hash({ from: checkoutGraph.ref, to: adapterArchive.ref });
  let archiveSource = graphSource;
  const refreshAdapterCall = async (version, present = true) => {
    const snapshot = signGraphSnapshot({ ...adapterSnapshot, version, source: archiveSource.id, enrollment: archiveSource.enrollment,
      observedAt: new Date().toISOString(),
      edges: present ? [...adapterSnapshot.edges, adapterCall] : adapterSnapshot.edges }, graphObserver.privateKey);
    const response = await fetch(adapterEndpoint, { method: 'POST',
      headers: { authorization: 'Bearer ' + roles.collector, 'content-type': 'application/json' }, body: JSON.stringify(snapshot) });
    assert.equal(response.status, 200);
    assert.equal((await response.json()).disposition, 'applied');
  };
  await refreshAdapterCall(adapterVersion.version);
  const scopeRows = await fetch(base + '/api/v1/trust-workflows', { headers: { authorization: 'Bearer ' + roles.operator } })
    .then(response => response.json());
  const scopeWorkflow = scopeRows.targets.find(row => row.target === selected.targetId).workflows.find(item => item.id === 'checkout');
  const reviewCandidate = scopeWorkflow.graphPathReview.paths.find(path => path.id === optionalPathId);
  assert.ok(reviewCandidate?.reviewable && !reviewCandidate.reviewed, JSON.stringify(reviewCandidate));
  const optionalDescription = reviewCandidate.from.name + ' → ' + reviewCandidate.to.name;
  await page.unroute('**/api/v1/trust-workflows');
  await openView(page, 'Trust health');
  const externalPathsHeading = page.getByRole('heading', { name: 'Additional paths from the trust graph', exact: true, includeHidden: true });
  await externalPathsHeading.waitFor({ state: 'attached' });
  const scopePanel = externalPathsHeading.locator('xpath=ancestor::details[1]');
  await scopePanel.getByText(optionalDescription + ' · Review pending', { exact: true }).waitFor({ state: 'attached' });
  await page.getByLabel('Role token').fill(roles.operator);
  await page.getByRole('button', { name: 'Connect' }).click();
  await scopePanel.getByRole('button', { name: 'Confirm required paths', includeHidden: true }).waitFor({ state: 'attached' });
  if (!(await scopePanel.evaluate(details => details.open))) await scopePanel.locator(':scope > summary').click();
  const reviewPath = scopePanel.getByRole('checkbox', { name: 'Review as optional · ' + optionalDescription });
  assert.equal(await reviewPath.count(), 1, await scopePanel.locator('h4 ~ .trust-path').allTextContents());
  assert.equal(await reviewPath.isChecked(), false);
  await reviewPath.check();
  const reviewedPathResponse = confirmPaths();
  await page.getByRole('button', { name: 'Confirm required paths' }).click();
  const reviewedPathResult = await reviewedPathResponse;
  const reviewedPath = await reviewedPathResult.json();
  assert.equal(reviewedPathResult.status(), 200, reviewedPath.error);
  assert.notEqual(reviewedPath.version, adapterVersion.version);
  assert.deepEqual(reviewedPath.reviewedGraphPaths, [optionalPathId]);
  assert.ok(!reviewedPath.paths.some(path => path.id === optionalPathId));
  await refreshAdapterCall(reviewedPath.version);
  await page.locator('#refresh-trust-health').click();
  const reviewStatus = page.getByText(optionalDescription + ' · Reviewed as optional', { exact: true });
  await reviewStatus.waitFor({ state: 'attached' });
  assert.equal(await reviewPath.count(), 0);
  const previousGraphSettings = await fetch(graphUrl, { headers: { authorization: 'Bearer ' + roles.operator } })
    .then(response => response.json());
  const { kind, signer: graphSigner, maxAgeSeconds } = graphSource;
  const sourceUpdate = await fetch(graphUrl, { method: 'POST',
    headers: { authorization: 'Bearer ' + roles.operator, 'content-type': 'application/json' },
    body: JSON.stringify({ version: reviewedPath.version, revision: previousGraphSettings.configuration.revision, declared: [],
      sources: [{ id: 'settlement-trust', kind, signer: graphSigner, maxAgeSeconds }] }) });
  assert.equal(sourceUpdate.status, 200);
  archiveSource = (await sourceUpdate.json()).sources[0];
  await refreshAdapterCall(reviewedPath.version);
  await page.locator('#refresh-trust-health').click();
  const changedSources = scopePanel.getByRole('checkbox', { name: 'Review changed sources · ' + optionalDescription, includeHidden: true });
  await changedSources.waitFor({ state: 'attached' });
  if (!(await scopePanel.evaluate(details => details.open))) await scopePanel.locator(':scope > summary').click();
  await changedSources.check();
  const sourceReviewResponse = confirmPaths();
  await scopePanel.getByRole('button', { name: 'Confirm required paths' }).click();
  const sourceReviewResult = await sourceReviewResponse;
  const sourceReview = await sourceReviewResult.json();
  assert.equal(sourceReviewResult.status(), 200, sourceReview.error);
  assert.notEqual(sourceReview.version, reviewedPath.version);
  assert.deepEqual(sourceReview.reviewedPaths, reviewedPath.reviewedPaths);
  assert.deepEqual(sourceReview.reviewedGraphPathDetails[optionalPathId].origins, [{ id: archiveSource.id, signer: graphSigner }]);

  await refreshAdapterCall(sourceReview.version, false);
  await page.locator('#refresh-trust-health').click();
  const removePath = scopePanel.getByRole('checkbox', { name: 'Remove from reviewed scope · ' + optionalDescription, includeHidden: true });
  await removePath.waitFor({ state: 'attached' });
  if (!(await scopePanel.evaluate(details => details.open))) await scopePanel.locator(':scope > summary').click();
  await removePath.check();
  const removePathResponse = confirmPaths();
  await scopePanel.getByRole('button', { name: 'Confirm required paths' }).click();
  const removeResult = await removePathResponse;
  const removed = await removeResult.json();
  assert.equal(removeResult.status(), 200, removed.error);
  assert.notEqual(removed.version, sourceReview.version);
  assert.ok(!removed.reviewedPaths.includes(optionalPathId));
  assert.deepEqual(removed.paths.map(path => path.id), reviewedPath.paths.map(path => path.id));

  const issuerUrl = 'https://idp.fixture.test/OAuth/';
  const issuerDigest = hash(issuerUrl);
  const audienceClaim = 'urn:console:relying-party';
  const audienceDigest = hash(audienceClaim);
  const { targets: workflowTargets } = await fetch(base + '/api/v1/trust-workflows', { headers: { authorization: 'Bearer ' + roles.operator } })
    .then(response => response.json());
  const { snapshotHash } = workflowTargets.find(row => row.target === selected.targetId);
  const previousVerifier = removed.decisions[edges[0].id];
  const federationResponse = await send('operator', 'confirm', { snapshot: snapshotHash, requiredPaths: removed.paths.map(path => path.id),
    maxAgeSeconds: removed.maxAgeSeconds, successCriterion: removed.successCriterion, vantages: removed.vantages,
    outcomes: removed.outcomes, consumers: removed.consumers, telemetry: removed.telemetry,
    decisions: { ...removed.decisions, [edges[0].id]: { profile: 'federated-session', action: previousVerifier.action,
      source: previousVerifier.source, signer: previousVerifier.signer, retiredCredentialSha256: previousVerifier.retiredCredentialSha256,
      issuerSha256: issuerDigest, audienceSha256: audienceDigest } } });
  const federationSetup = await federationResponse.json();
  assert.equal(federationResponse.status, 200, federationSetup.error);
  await openView(page, 'Trust setup');
  await settingsView.selectOption('graph');
  await page.getByLabel('Start at', { exact: true }).selectOption(hash({ kind: 'audience', ref: audienceDigest }));
  await page.getByLabel('Trace', { exact: true }).selectOption('consumers');
  await page.getByLabel('Search scope', { exact: true }).selectOption('target');
  await page.getByRole('button', { name: 'Trace trust relationships' }).click();
  await page.getByRole('heading', { name: 'Unknown audience coverage' }).waitFor();
  await page.getByRole('heading', { name: 'Issuer and audience bindings' }).waitFor();
  const audienceBindings = page.locator('h4:has-text("Issuer and audience bindings") + details');
  await audienceBindings.locator('summary').click();
  await audienceBindings.getByText('checkout-verifier · east-client · Unknown', { exact: true }).waitFor();
  await audienceBindings.getByText('Customer browser → Checkout gateway', { exact: true }).first().waitFor();
  await audienceBindings.getByText('Enrolled issuer ' + issuerDigest.slice(0, 12) + ' · Enrolled audience ' + audienceDigest.slice(0, 12) + ' · Payments support',
    { exact: true }).first().waitFor();
  const audienceDownload = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Download signed graph report' }).click();
  const audienceReview = verifyTrustExport(JSON.parse(readFileSync(await (await audienceDownload).path(), 'utf8')), 'trust-target-graph-impact',
    verificationScope(verification));
  assert.deepEqual(audienceReview.federation[0].bindings.map(binding =>
    [binding.path, binding.vantage, binding.enrolledIssuerSha256, binding.enrolledAudienceSha256, binding.status]), [
    [edges[0].id, 'east-client', issuerDigest, audienceDigest, 'unknown'],
    [edges[0].id, 'west-client', issuerDigest, audienceDigest, 'unknown'],
  ]);

  const federationLookup = page.getByText('Find a federated issuer or audience', { exact: true });
  await federationLookup.press('Enter');
  const federationSearch = federationLookup.locator('..');
  const federationFormat = federationSearch.getByLabel('Search by', { exact: true });
  const federationValue = federationSearch.getByLabel('Issuer or audience value', { exact: true });
  const federationTrace = federationSearch.getByRole('button', { name: 'Trace verifier consumers', exact: true });
  const downloadFederationQuery = async () => {
    const pending = page.waitForEvent('download');
    await federationSearch.getByRole('button', { name: 'Download signed graph report' }).click();
    return JSON.parse(readFileSync(await (await pending).path(), 'utf8'));
  };
  await federationValue.fill('http://idp.fixture.test/OAuth/');
  await federationTrace.click();
  await federationSearch.getByText('Enter the exact HTTPS issuer URL without credentials, a query, or a fragment.', { exact: true }).waitFor();
  await federationValue.fill(issuerUrl.slice(0, -1));
  await federationTrace.click();
  await federationSearch.getByText('No workflows matched this issuer in the search.', { exact: true }).waitFor();
  const absentIssuer = verifyTrustExport(await downloadFederationQuery(), 'trust-target-graph-impact', verificationScope(verification));
  assert.equal(absentIssuer.matched, 0);
  const graphRequest = page.waitForRequest(request => request.method() === 'POST' && request.url().endsWith('/graph-impact'));
  await federationValue.fill(issuerUrl);
  await federationValue.press('Enter');
  const sent = (await graphRequest).postDataJSON();
  assert.deepEqual(sent, { issuerSha256: issuerDigest, direction: 'consumers', action: 'revoke', scope: 'target' });
  const issuerCoverage = federationSearch.getByRole('heading', { name: 'Unknown issuer coverage' });
  await issuerCoverage.waitFor();
  const directIssuerReport = await downloadFederationQuery();
  const directIssuer = verifyTrustExport(directIssuerReport, 'trust-target-graph-impact', verificationScope(verification));
  assert.equal(directIssuer.subject.ref, issuerDigest);
  assert.deepEqual(directIssuer.coverageWorkflows[0].gaps.map(gap => [gap.vantage, gap.owner.name]),
    [['east-client', 'Payments support'], ['west-client', 'Payments support']]);
  const federationResults = issuerCoverage.locator('..');
  await federationResults.getByText('Checkout', { exact: true }).first().press('Enter');
  for (const width of [390, 1440]) {
    await page.setViewportSize({ width, height: 900 });
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    if (process.env.TRUSTSPAN_FEDERATION_LOOKUP_SCREENSHOTS) {
      await federationSearch.locator('form').screenshot({ path: join(process.env.TRUSTSPAN_FEDERATION_LOOKUP_SCREENSHOTS, 'federation-lookup-' + width + '.png') });
      await federationResults.screenshot({ path: join(process.env.TRUSTSPAN_FEDERATION_LOOKUP_SCREENSHOTS, 'federation-coverage-' + width + '.png') });
    }
  }
  await federationFormat.selectOption('issuer-digest');
  assert.equal(await issuerCoverage.count(), 0);
  await federationValue.fill(issuerDigest.toUpperCase());
  await federationTrace.click();
  await issuerCoverage.waitFor();
  const issuerByDigest = verifyTrustExport(await downloadFederationQuery(), 'trust-target-graph-impact', verificationScope(verification));
  assert.deepEqual(issuerByDigest.workflowDependencies, directIssuer.workflowDependencies);
  await federationFormat.selectOption('audience-value');
  await federationValue.fill(audienceClaim);
  await federationTrace.click();
  await federationSearch.getByRole('heading', { name: 'Unknown audience coverage' }).waitFor();
  const directAudienceReport = await downloadFederationQuery();
  const directAudience = verifyTrustExport(directAudienceReport, 'trust-target-graph-impact', verificationScope(verification));
  assert.equal(directAudience.subject.ref, audienceDigest);
  assert.deepEqual(directAudience.federation[0].bindings, audienceReview.federation[0].bindings);
  if (process.env.TRUSTSPAN_FEDERATION_LOOKUP_SCREENSHOTS) {
    writeFileSync(join(process.env.TRUSTSPAN_FEDERATION_LOOKUP_SCREENSHOTS, 'issuer-impact.json'), JSON.stringify(directIssuerReport) + '\n');
    writeFileSync(join(process.env.TRUSTSPAN_FEDERATION_LOOKUP_SCREENSHOTS, 'audience-impact.json'), JSON.stringify(directAudienceReport) + '\n');
    writeFileSync(join(process.env.TRUSTSPAN_FEDERATION_LOOKUP_SCREENSHOTS, 'verification.json'), JSON.stringify(verification) + '\n');
  }
  console.log('Chrome verified direct issuer and audience lookup, digest-only requests, exact URL matching, Unknown coverage, and signed reports.');

  assert.equal((await send('operator', 'monitor', { version: federationSetup.version, policy })).status, 200);
  await wait(5);
  const unavailableBinding = { targetSha256: selected.targetSha256, workflow: 'checkout', version: federationSetup.version,
    path: edges[0].id, policy, lane: 'live', vantage: 'east-client', operationSha256: hash('console unavailable verifier') };
  const observedAt = new Date().toISOString();
  const unavailableReceipt = signDecision({ ...unavailableBinding, profile: 'federated-session', source: previousVerifier.source,
    action: previousVerifier.action, purpose: 'operation', observedAt, eventSha256: hash('console unavailable event'), result: 'unverified',
    reason: 'source-unavailable', credentialSha256: hash('console unknown credential'), issuerSha256: null, audienceSha256: null,
    tokenSignatureAlgorithm: null }, verifierObserver.privateKey);
  await wait(5);
  const recordedUnavailable = await send('operator', 'verifier', unavailableReceipt);
  assert.equal(recordedUnavailable.status, 200, await recordedUnavailable.text());
  const outcomeRequirement = federationSetup.outcomes[edges[0].id];
  const delayedOutcome = signWorkflowOutcome({ ...unavailableBinding, source: outcomeRequirement.source,
    assertion: outcomeRequirement.assertion, provenance: outcomeRequirement.provenance, observedAt,
    eventSha256: hash('console application receipt'), result: 'unverified' }, outcomeObserver.privateKey);
  const recordedOutcome = await send('operator', 'outcome', delayedOutcome);
  assert.equal(recordedOutcome.status, 200, await recordedOutcome.text());
  const transitionTopology = await fetch(base + topologyAPI, { headers: { authorization: 'Bearer ' + roles.operator } })
    .then(response => response.json());
  const dnsConfig = transitionTopology.corrections.find(item => item.kind === 'dns' && item.value.path === edges[0].id).value.config;
  const resolvedDnsPolicy = dnsPolicy(dnsConfig, dnsConfig.name);
  const transitionDns = { zone: resolvedDnsPolicy.zone, name: resolvedDnsPolicy.name, type: resolvedDnsPolicy.type,
    resolver: resolvedDnsPolicy.resolver, resolverSha256: resolvedDnsPolicy.resolverSha256,
    policySha256: resolvedDnsPolicy.policySha256, status: 'resolved',
    authenticated: false, addresses: ['192.0.2.10'], detail: 'Fixture hostname resolved' };
  const federationCheck = binding => seal({ ...binding, schemaVersion: 1, kind: 'workflow-check',
    observedAt: new Date().toISOString(), identitySha256: hash('test federation gateway'), trust: 'accepted',
    operation: 'failed', detail: 'A fixture verifier could not confirm the operation', dns: transitionDns }, observer.privateKey);
  const timedProbe = federationCheck(unavailableBinding);
  const observedUnavailable = await send('operator', 'check', timedProbe);
  assert.equal(observedUnavailable.status, 200, await observedUnavailable.text());
  await openView(page, 'Trust health');
  await page.getByText(/^Application outcome received · /u).waitFor();
  const cacheReceipt = signFederatedCache({ targetSha256: selected.targetSha256, workflow: 'checkout', version: federationSetup.version,
    path: edges[0].id, policy, lane: 'live', vantage: 'east-client', source: previousVerifier.source, action: previousVerifier.action,
    issuerSha256: issuerDigest, audienceSha256: audienceDigest, observedAt,
    credentials: [previousVerifier.retiredCredentialSha256] }, verifierObserver.privateKey);
  const cacheSubmission = await send('collector', 'federated-cache', cacheReceipt);
  assert.equal(cacheSubmission.status, 200);
  const collectorCacheRead = await fetch(workflowAPI + '/federated-cache', { headers: { authorization: 'Bearer ' + roles.collector } });
  assert.equal(collectorCacheRead.status, 403);
  const cacheDetails = page.getByText('Federated verifier caches', { exact: true });
  await cacheDetails.press('Enter');
  const cachePanel = cacheDetails.locator('..');
  await cachePanel.getByRole('button', { name: 'Review verifier cache evidence' }).click();
  await cachePanel.getByText(/1 cached key observed/).waitFor();
  await cachePanel.getByText(/Retired key in cache · present/).waitFor();
  await cachePanel.getByText(/Cache evidence Unknown/).waitFor();
  const pendingCacheDownload = page.waitForEvent('download');
  await cachePanel.getByRole('button', { name: 'Download signed verifier cache report' }).click();
  const cacheReport = verifyTrustExport(JSON.parse(readFileSync(await (await pendingCacheDownload).path(), 'utf8')),
    'trust-federated-cache-report', scope);
  const cacheRow = cacheReport.sources.find(item => item.observer === 'east-client');
  assert.equal(cacheRow.evidenceSha256, hash(cacheReceipt));
  assert.equal(cacheRow.businessOutcome, 'unverified');
  assert.equal(cacheReport.sources.find(item => item.observer === 'west-client').status, 'unobserved');
  console.log('Chrome verified scoped cache intake, observer coverage, and signed report download.');
  await page.getByText('Verifier decision · unverified · checkout-verifier', { exact: true }).click();
  await page.getByText(/^Verifier decision received · /u).waitFor({ state: 'visible' });
  const timedHealthDownload = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Download live workflow evidence' }).first().click();
  const timedHealth = JSON.parse(readFileSync(await (await timedHealthDownload).path(), 'utf8'));
  const timedHealthScope = verificationScope(verification);
  verifyTrustExport(timedHealth, 'workflow-health', timedHealthScope);
  const timedHealthPayload = openSignedEnvelope(timedHealth, 'workflow-health', [timedHealthScope.coordinator]).payload;
  const timedCheck = timedHealthPayload.paths.find(path => path.path.id === edges[0].id).locations.find(check => check.vantage === 'east-client');
  assert.equal(timedCheck.outcome.observedAt, observedAt);
  assert.equal(timedCheck.decisions[0].observedAt, observedAt);
  assert.ok(timedCheck.outcome.receivedAt > observedAt && timedCheck.decisions[0].receivedAt > observedAt);
  await openView(page, 'Trust setup');
  await settingsView.selectOption('graph');
  const keyFinder = page.getByText('Find a federated signing key', { exact: true });
  await keyFinder.press('Enter');
  const keySearch = keyFinder.locator('..');
  await keySearch.getByLabel('Federated key thumbprint', { exact: true }).fill(previousVerifier.retiredCredentialSha256.toUpperCase());
  await keySearch.getByRole('button', { name: 'Trace key consumers', exact: true }).click();
  const keyEvidence = keySearch.locator('h4:has-text("Federated signing key evidence") + details');
  await keyEvidence.locator('summary').click();
  await keyEvidence.getByText(/Cache present · Accepted use unknown/).waitFor();
  const downloadedKey = page.waitForEvent('download');
  await keySearch.getByRole('button', { name: 'Download signed graph report' }).click();
  const verifiedKey = verifyTrustExport(JSON.parse(readFileSync(await (await downloadedKey).path(), 'utf8')), 'trust-target-graph-impact', scope);
  const keyEvidenceRow = verifiedKey.federatedCredentials.find(item => item.workflow === 'checkout').bindings
    .find(item => item.vantage === 'east-client');
  assert.deepEqual([keyEvidenceRow.cache, keyEvidenceRow.accepted, keyEvidenceRow.cacheEvidenceSha256],
    ['present', 'unknown', hash(cacheReceipt)]);
  await keyFinder.press('Enter');
  console.log('Chrome verified exact federated key lookup and separately attributed cache and accepted-use coverage.');
  await wait(5);
  const missingVerifierProbe = federationCheck({ ...unavailableBinding, operationSha256: hash('console missing verifier') });
  assert.equal((await send('operator', 'check', missingVerifierProbe)).status, 200);
  await settingsView.selectOption('transitions');
  await page.getByLabel('Cryptographic purpose').selectOption('federation-token-signature');
  await page.getByRole('checkbox', { name: 'Include signed receipts' }).check();
  await page.getByRole('button', { name: 'Measure transition' }).click();
  await page.getByText('Verifier outcomes · 1 missing decision · 1 source unavailable', { exact: true }).first().waitFor();
  const outcomesDownload = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Download signed transition report' }).click();
  const verifierOutcomes = verifyTrustExport(JSON.parse(readFileSync(await (await outcomesDownload).path(), 'utf8')), 'trust-transition',
    verificationScope(verification));
  assert.deepEqual(verifierOutcomes.verifierOutcomes, { 'missing-decision': 1, 'source-unavailable': 1 });
  assert.equal(verifierOutcomes.verifierReceiptsVerified, 1);
  const clearFixtureProbeReceipt = probe => {
    const fixture = new DatabaseSync(join(dir, 'test.sqlite'));
    try {
      fixture.exec('PRAGMA busy_timeout=5000');
      const migrated = fixture.prepare('UPDATE trust_checks SET received_at=NULL WHERE scope=? AND workflow=? AND version=? AND document=?')
        .run(selected.targetSha256, 'checkout', federationSetup.version, JSON.stringify(probe));
      assert.equal(migrated.changes, 1);
    } finally {
      fixture.close();
    }
  };
  clearFixtureProbeReceipt(timedProbe);
  await page.getByRole('button', { name: 'Measure transition' }).click();
  await page.getByText('1 probe has an unknown receipt time', { exact: true }).waitFor();
  const legacyDownload = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Download signed transition report' }).click();
  const legacyTransition = verifyTrustExport(JSON.parse(readFileSync(await (await legacyDownload).path(), 'utf8')), 'trust-transition',
    verificationScope(verification));
  assert.equal(legacyTransition.probeReceiptCutoff, true);
  assert.equal(legacyTransition.probeReceiptTimeUnknown, 1);
  assert.equal(legacyTransition.totals.attempts, 1);
  assert.deepEqual(legacyTransition.verifierOutcomes, { 'missing-decision': 1 });

  clearFixtureProbeReceipt(missingVerifierProbe);
  await settingsView.selectOption('graph');
  await page.getByText(/Probe receipt time is Unknown/u).first().waitFor({ state: 'attached' });
  const certificate = hash({ kind: 'certificate', ref: hash('test federation gateway') });
  await page.getByLabel('Start at', { exact: true }).selectOption(certificate);
  await page.getByLabel('Trace', { exact: true }).selectOption('consumers');
  await page.getByRole('button', { name: 'Trace trust relationships' }).click();
  await page.getByRole('heading', { name: 'Affected consumers' }).waitFor();
  const timedImpactDownload = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Download signed graph report' }).click();
  const timedImpact = JSON.parse(readFileSync(await (await timedImpactDownload).path(), 'utf8'));
  const timedImpactReview = verifyTrustExport(timedImpact, 'trust-graph-impact', verificationScope(verification));
  assert.equal(timedImpactReview.workflowDependency.confidence, 'unknown');
  assert.equal(timedImpactReview.probeReceiptTimingGaps[0].evidenceSha256, hash(missingVerifierProbe));
  await settingsView.selectOption('cbom');
  await page.getByText('Probe receipt time is Unknown.', { exact: true }).waitFor();
  await openView(page, 'Trust health');
  const untimedCbomDownload = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Download workflow CBOM evidence' }).first().click();
  const untimedCbom = JSON.parse(readFileSync(await (await untimedCbomDownload).path(), 'utf8'));
  const untimedCoverage = verifyWorkflowCbomEvidence(untimedCbom, verificationScope(verification));
  assert.equal(untimedCoverage.unknownProbeReceiptPairs, 1);
  assert.equal(untimedCoverage.pairs.find(item => item.probeReceipt.probeSha256 === hash(missingVerifierProbe)).tlsCoverage, 'unknown');

  const importForm = page.locator('.trust-cbom-import');
  const importSummary = importForm.locator('summary');
  const importsStatus = importForm.getByRole('status');
  const candidateFileInput = importForm.getByLabel('CycloneDX 1.6 JSON file');
  const confirmWorkflow = page.getByRole('button', { name: 'Confirm required paths', exact: true });
  const openImport = async () => {
    const draft = importForm.locator('xpath=ancestor::details[1]');
    await draft.locator(':scope > summary').click();
    await importSummary.focus();
    await importSummary.press('Enter');
  };
  const uploadedBom = (version, asset, fingerprint) => ({
    bomFormat: 'CycloneDX', specVersion: '1.6', version, components: [{
      type: 'cryptographic-asset', 'bom-ref': asset, name: asset,
      cryptoProperties: asset === 'Checkout certificate' ?
        { assetType: 'certificate', certificateProperties: { certificateFormat: 'X.509' } } :
        { assetType: 'related-crypto-material', relatedCryptoMaterialProperties: { type: 'public-key' } },
      hashes: [{ alg: 'SHA-256', content: fingerprint }],
    }],
  });
  const certificateBom = uploadedBom(1, 'Checkout certificate', hash('declared checkout leaf'));
  const keyBom = uploadedBom(2, 'Checkout public key', hash('declared checkout key'));
  const loadInventory = async (bom, fileName) => {
    await candidateFileInput.setInputFiles({ name: fileName, mimeType: 'application/json', buffer: Buffer.from(JSON.stringify(bom)) });
    await importForm.getByRole('checkbox', { name: new RegExp(bom.components[0].name) }).check();
  };
  const stageInventory = () => importForm.getByRole('button', { name: 'Add declaration' }).click();
  const saveInventory = async () => {
    const previousSummary = await importSummary.elementHandle();
    const pending = confirmPaths();
    await confirmWorkflow.click();
    const response = await pending;
    assert.equal(response.status(), 200, await response.text());
    await page.waitForFunction(summary => !summary.isConnected, previousSummary);
    await importsStatus.getByText('CycloneDX declarations saved.', { exact: true }).waitFor();
    assert.equal(await importSummary.evaluate(el => document.activeElement === el), true);
    return response.json();
  };
  await openImport();
  await httpsEndpoint.fill(checkoutUrl);
  await candidateFileInput.setInputFiles({ name: 'invalid.json', mimeType: 'application/json', buffer: Buffer.from('{') });
  await importsStatus.getByText('Choose a valid JSON inventory.', { exact: true }).waitFor();
  await loadInventory(certificateBom, 'checkout-certificate.cdx.json');
  await confirmWorkflow.click();
  await page.getByText('Add the selected inventory as a declaration or clear the file before confirming.', { exact: true }).waitFor();
  await importForm.getByRole('button', { name: 'Clear file' }).click();
  await importsStatus.getByText('File cleared.', { exact: true }).waitFor();
  await loadInventory(certificateBom, 'checkout-certificate.cdx.json');
  for (const width of [390, 1440]) {
    await page.setViewportSize({ width, height: 900 });
    assert.ok(await importForm.evaluate(el => el.scrollWidth <= el.clientWidth && document.documentElement.scrollWidth <= innerWidth));
    if (process.env.TRUSTSPAN_CBOM_IMPORT_SCREENSHOTS) {
      await importForm.screenshot({ path: join(process.env.TRUSTSPAN_CBOM_IMPORT_SCREENSHOTS, 'cyclonedx-selection-' + width + '.png') });
    }
  }
  await stageInventory();
  await importsStatus.getByText('Declaration pending. Confirm required paths to save.', { exact: true }).waitFor();
  const importedCertificate = await saveInventory();
  assert.notEqual(importedCertificate.version, federationSetup.version);
  assert.deepEqual(importedCertificate.cbomDeclarations.map(({ path, bomSha256 }) => [path, bomSha256]),
    [[edges[0].id, hash(certificateBom)]]);
  await loadInventory(keyBom, 'checkout-key.cdx.json');
  await stageInventory();
  const importedBoth = await saveInventory();
  assert.notEqual(importedBoth.version, importedCertificate.version);
  assert.deepEqual(importedBoth.cbomDeclarations.map(item => item.bomSha256), [hash(certificateBom), hash(keyBom)].sort());

  const staleImport = await send('operator', 'confirm', { ...confirm, cbomImportReview: {
    revision: importedCertificate.version, keep: [], add: [],
  } });
  assert.equal(staleImport.status, 409);
  assert.match(await staleImport.text(), /Workflow changed; reload before reviewing CycloneDX imports/);

  const declaredCbomPending = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Download workflow CBOM evidence' }).first().click();
  const declaredCbom = JSON.parse(readFileSync(await (await declaredCbomPending).path(), 'utf8'));
  const declaredCoverage = verifyWorkflowCbomEvidence(declaredCbom, timedHealthScope);
  const declaredPair = declaredCoverage.pairs.find(pair => pair.path === edges[0].id);
  assert.equal(declaredPair.tlsCoverage, 'unknown');
  assert.equal(declaredPair.tlsServerKeyCoverage, 'unknown');
  assert.deepEqual(declaredPair.cbomDeclarations.map(item => item.bomSha256), [hash(certificateBom), hash(keyBom)].sort());
  if (process.env.TRUSTSPAN_CBOM_IMPORT_SCREENSHOTS) {
    writeFileSync(join(process.env.TRUSTSPAN_CBOM_IMPORT_SCREENSHOTS, 'workflow-cbom-evidence.json'), JSON.stringify(declaredCbom) + '\n');
    writeFileSync(join(process.env.TRUSTSPAN_CBOM_IMPORT_SCREENSHOTS, 'verification.json'), JSON.stringify(verification) + '\n');
    await importForm.screenshot({ path: join(process.env.TRUSTSPAN_CBOM_IMPORT_SCREENSHOTS, 'cyclonedx-saved-1440.png') });
  }

  await importForm.getByRole('checkbox', { name: new RegExp(hash(certificateBom).slice(0, 12)) }).uncheck();
  await importsStatus.getByText('Declaration changes pending. Confirm required paths to save.', { exact: true }).waitFor();
  const keptKey = await saveInventory();
  assert.deepEqual(keptKey.cbomDeclarations.map(item => item.bomSha256), [hash(keyBom)]);
  console.log('Chrome verified scoped CycloneDX import, signed offline coverage, stale revision rejection, and removal of a declaration.');

  const returnsSupport = { id: 'returns-support', name: 'Partner returns support' };
  const returnsService = { id: 'returns-service', name: 'Partner returns gateway',
    ci: { id: 'returns-ci', owner: { id: 'returns-owner', name: 'Returns owner' }, support: returnsSupport } };
  const returnsEntry = { id: 'entry:returns', name: 'Returns client' };
  const returnsPath = { id: hash({ from: returnsEntry.id, to: returnsService.id }), from: returnsEntry, to: returnsService,
    sources: ['configured-entry'], lastSeen: null };
  const fixtureDb = new DatabaseSync(join(dir, 'test.sqlite'));
  const scopedOperations = new TrustOperations(fixtureDb, new Map([[selected.targetId, { selected }]]));
  const currentTopology = scopedOperations.snapshot(selected.targetId);
  scopedOperations.discover(selected.targetId, { ...currentTopology, services: [...currentTopology.services, returnsService],
    workflows: [...currentTopology.workflows, { id: 'returns', name: 'Returns and partner refunds', entry: returnsService, edges: [returnsPath] }] });
  fixtureDb.close();
  const sendReturns = (action, value) => fetch(workflowAPI.replace(/\/checkout$/, '/returns') + '/' + action, {
    method: 'POST', headers: { authorization: 'Bearer ' + roles.operator, 'content-type': 'application/json' }, body: JSON.stringify(value),
  });
  const currentDiscovery = await fetch(workflowAPI.replace(/\/checkout$/, ''), { headers: { authorization: 'Bearer ' + roles.operator } })
    .then(response => response.json());
  const returnsEndpoint = { ...httpsPin, hostname: 'returns.corp.example' };
  const enrolledReturns = await sendReturns('confirm', { ...confirm, snapshot: currentDiscovery.snapshotHash,
    requiredPaths: [returnsPath.id], vantages: { [returnsPath.id]: [
      { id: 'returns-client', signer: evidenceKeyId(partnerObserver.publicKey), endpoint: returnsEndpoint },
    ] } });
  const returnsWorkflow = await enrolledReturns.json();
  assert.equal(enrolledReturns.status, 200, returnsWorkflow.error);
  assert.equal((await sendReturns('monitor', { version: returnsWorkflow.version, policy })).status, 200);
  const affectedKey = hash('reused fixture HTTPS peer key');
  const otherKey = hash('different fixture HTTPS peer key');
  const checkoutAuthority = 'fixture checkout authority';
  const affectedCertificate = hash(checkoutAuthority);
  const peerProbe = (binding, leaf, key, signer, anchor, keyExchange = 'X25519') => seal({ schemaVersion: 1, kind: 'workflow-check',
    targetSha256: selected.targetSha256, policy, lane: 'live', observedAt: new Date().toISOString(), identitySha256: hash(leaf),
    trust: 'accepted', operation: 'failed', operationSha256: hash({ binding, leaf, key, keyExchange }),
    detail: 'Synthetic order check did not pass',
    transport: { protocol: 'TLSv1.3', cipher: 'TLS_AES_256_GCM_SHA384', keyExchange, publicKeyAlgorithm: 'ec',
      rsaBits: null, curve: 'prime256v1', signatureOid: '1.2.840.10045.4.3.2', ...(key && { publicKeySha256: key }), ...(anchor && { trustAnchorSha256: anchor }) }, ...binding }, signer);
  for (const [vantage, key, signer] of [['east-client', affectedKey, observer.privateKey], ['west-client', otherKey, partnerObserver.privateKey]]) {
    const check = await send('operator', 'check', peerProbe({ workflow: 'checkout', version: keptKey.version, path: edges[0].id,
      vantage, endpoint: httpsPin, dns: transitionDns }, 'fixture checkout leaf ' + vantage, key, signer, affectedCertificate));
    assert.equal(check.status, 200, await check.text());
  }
  const checkReturns = async (key, leaf = 'a different fixture returns certificate', keyExchange) => {
    const check = await sendReturns('check', peerProbe({ workflow: 'returns', version: returnsWorkflow.version, path: returnsPath.id,
      vantage: 'returns-client', endpoint: returnsEndpoint }, leaf, key, partnerObserver.privateKey, undefined, keyExchange));
    assert.equal(check.status, 200, await check.text());
  };
  await checkReturns(null);
  await openView(page, 'Trust setup');
  await settingsView.selectOption('graph');
  const keyLookup = page.getByText('Find an HTTPS server key', { exact: true });
  await keyLookup.focus();
  await keyLookup.press('Enter');
  const fingerprint = page.getByLabel('Public key fingerprint', { exact: true });
  const find = page.getByRole('button', { name: 'Trace key consumers', exact: true });
  const downloadKeyReview = async () => {
    const pending = page.waitForEvent('download');
    await page.getByRole('button', { name: 'Download signed graph report' }).click();
    return JSON.parse(readFileSync(await (await pending).path(), 'utf8'));
  };
  await fingerprint.fill('incorrect');
  await find.click();
  await page.getByText('Enter a 64-character hexadecimal public key fingerprint.', { exact: true }).waitFor();
  const absentKey = hash('absent key');
  await fingerprint.fill(absentKey);
  await find.click();
  await page.getByText('No workflows matched this key in the search.', { exact: true }).waitFor();
  const absentKeyReport = await downloadKeyReview();
  const absentKeyReview = verifyTrustExport(absentKeyReport, 'trust-target-graph-impact', scope);
  assert.equal(absentKeyReview.subject.ref, absentKey);
  assert.equal(absentKeyReview.matched, 0);
  assert.equal(absentKeyReview.scanned, 2);
  assert.equal(absentKeyReview.coverageWorkflows[0].gaps[0].vantage, 'returns-client');
  await fingerprint.fill(affectedKey.toUpperCase());
  await fingerprint.press('Enter');
  const unknownKeyHeading = page.getByRole('heading', { name: 'Unknown HTTPS server key coverage' });
  await unknownKeyHeading.waitFor();
  const keyResults = unknownKeyHeading.locator('..');
  await keyResults.getByText('2 workflows searched · 1 workflow entry reached', { exact: true }).waitFor();
  await keyResults.locator('summary').getByText(/^Checkout · [0-9]+ relationships?$/).press('Enter');
  const affectedGateway = keyResults.locator('summary').getByText('Checkout gateway · service · confirmed', { exact: true });
  await affectedGateway.press('Enter');
  await affectedGateway.locator('..').getByText('Support group · Payments support', { exact: true }).waitFor({ state: 'visible' });
  await keyResults.locator('summary').getByText('Returns and partner refunds', { exact: true }).press('Enter');
  await keyResults.getByText('Partner returns gateway · returns-client', { exact: true }).waitFor();
  await keyResults.getByText('The signed probe did not identify the TLS server public key · Support group Partner returns support', { exact: true }).waitFor();
  const missingKeyReport = await downloadKeyReview();
  const keyReview = verifyTrustExport(missingKeyReport, 'trust-target-graph-impact', scope);
  assert.equal(keyReview.subject.ref, affectedKey);
  assert.equal(keyReview.coverageProtocol, 'tls-server-key');
  assert.equal(keyReview.affectedWorkflows, 1);
  assert.deepEqual(keyReview.coverageWorkflows[0].gaps.map(gap => [gap.vantage, gap.owner.id]), [['returns-client', returnsSupport.id]]);
  for (const width of [390, 1440]) {
    await page.setViewportSize({ width, height: 900 });
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    if (process.env.TRUSTSPAN_KEY_IMPACT_SCREENSHOTS) {
      await keyLookup.locator('..').locator('form').screenshot({ path: join(process.env.TRUSTSPAN_KEY_IMPACT_SCREENSHOTS, 'https-key-lookup-' + width + '.png') });
      await keyResults.screenshot({ path: join(process.env.TRUSTSPAN_KEY_IMPACT_SCREENSHOTS, 'https-key-coverage-' + width + '.png') });
    }
  }
  if (process.env.TRUSTSPAN_KEY_IMPACT_SCREENSHOTS) {
    writeFileSync(join(process.env.TRUSTSPAN_KEY_IMPACT_SCREENSHOTS, 'no-key-match.json'), JSON.stringify(absentKeyReport) + '\n');
    writeFileSync(join(process.env.TRUSTSPAN_KEY_IMPACT_SCREENSHOTS, 'key-impact.json'), JSON.stringify(missingKeyReport) + '\n');
    writeFileSync(join(process.env.TRUSTSPAN_KEY_IMPACT_SCREENSHOTS, 'verification.json'), JSON.stringify(verification) + '\n');
  }
  await checkReturns(affectedKey);
  await find.click();
  await page.getByText('2 workflows searched · 2 workflow entries reached', { exact: true }).waitFor();
  assert.equal(await unknownKeyHeading.count(), 0);
  const sharedKeyReview = verifyTrustExport(await downloadKeyReview(), 'trust-target-graph-impact', scope);
  assert.deepEqual(sharedKeyReview.workflowDependencies.map(item => item.workflow).sort(), ['checkout', 'returns']);
  await checkReturns(otherKey);
  await find.click();
  await page.getByText('2 workflows searched · 1 workflow entry reached', { exact: true }).waitFor();
  assert.equal(await unknownKeyHeading.count(), 0);
  console.log('Chrome verified exact HTTPS key lookup across certificates and workflows, attributed Unknown coverage, and signed impact export.');
  await keyLookup.press('Enter');
  const certLookup = page.getByText('Find an X.509 certificate', { exact: true });
  await certLookup.press('Enter');
  const certSearch = certLookup.locator('..');
  const certInput = certSearch.getByLabel('Certificate fingerprint', { exact: true });
  const certTrace = certSearch.getByRole('button', { name: 'Trace certificate consumers', exact: true });
  await certInput.fill('short fingerprint');
  await certTrace.click();
  await certSearch.getByText('Enter a 64-character hexadecimal certificate fingerprint.', { exact: true }).waitFor();
  const absentCertificate = hash('no known certificate for this graph');
  await certInput.fill(absentCertificate);
  await certTrace.click();
  await certSearch.getByText('No workflows matched this certificate in the search.', { exact: true }).waitFor();
  const downloadCertificateReport = async () => {
    const pending = page.waitForEvent('download');
    await certSearch.getByRole('button', { name: 'Download signed graph report' }).click();
    return JSON.parse(readFileSync(await (await pending).path(), 'utf8'));
  };
  const absentCertReport = await downloadCertificateReport();
  const absentCert = verifyTrustExport(absentCertReport, 'trust-target-graph-impact', scope);
  assert.equal(absentCert.subject.ref, absentCertificate);
  assert.equal(absentCert.matched, 0);
  assert.ok(absentCert.coverageWorkflows.find(item => item.workflow === 'returns').gaps.some(gap =>
    gap.certificateRole === 'trust-anchor' && gap.vantage === 'returns-client' && gap.owner.id === returnsSupport.id));
  await checkReturns(otherKey, checkoutAuthority);
  await certInput.fill(affectedCertificate.toUpperCase());
  await certInput.press('Enter');
  const certCoverage = certSearch.getByRole('heading', { name: 'Unknown certificate coverage' });
  await certCoverage.waitFor();
  await certSearch.getByText('2 workflows searched · 2 workflow entries reached', { exact: true }).waitFor();
  const certResult = certCoverage.locator('..');
  await certResult.locator('summary').getByText('Returns and partner refunds', { exact: true }).press('Enter');
  await certResult.getByText('TLS trust anchor · The signed probe did not identify the TLS trust anchor · Support group Partner returns support',
    { exact: true }).waitFor({ state: 'visible' });
  const matchedCertReport = await downloadCertificateReport();
  const matchedCert = verifyTrustExport(matchedCertReport, 'trust-target-graph-impact', scope);
  assert.equal(matchedCert.subject.ref, affectedCertificate);
  assert.deepEqual(matchedCert.workflowDependencies.map(item => item.workflow).sort(), ['checkout', 'returns']);
  assert.deepEqual(matchedCert.tlsCertificateRoles, ['trust-anchor', 'tls-server-certificate']);
  for (const width of [390, 1440]) {
    await page.setViewportSize({ width, height: 900 });
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    if (process.env.TRUSTSPAN_CERTIFICATE_LOOKUP_SCREENSHOTS) {
      await certSearch.locator('form').screenshot({ path: join(process.env.TRUSTSPAN_CERTIFICATE_LOOKUP_SCREENSHOTS, 'certificate-lookup-' + width + '.png') });
      await certResult.screenshot({ path: join(process.env.TRUSTSPAN_CERTIFICATE_LOOKUP_SCREENSHOTS, 'certificate-coverage-' + width + '.png') });
    }
  }
  if (process.env.TRUSTSPAN_CERTIFICATE_LOOKUP_SCREENSHOTS) {
    writeFileSync(join(process.env.TRUSTSPAN_CERTIFICATE_LOOKUP_SCREENSHOTS, 'matched-certificate.json'), JSON.stringify(matchedCertReport) + '\n');
    writeFileSync(join(process.env.TRUSTSPAN_CERTIFICATE_LOOKUP_SCREENSHOTS, 'absent-certificate.json'), JSON.stringify(absentCertReport) + '\n');
    writeFileSync(join(process.env.TRUSTSPAN_CERTIFICATE_LOOKUP_SCREENSHOTS, 'verification.json'), JSON.stringify(verification) + '\n');
  }
  console.log('Chrome verified fingerprint-only certificate lookup, shared trust-anchor and server-certificate use, Unknown coverage, and signed reports.');
  await certLookup.press('Enter');
  await checkReturns(otherKey, checkoutAuthority, null);
  const algorithmLookup = page.getByText('Find a cryptographic algorithm', { exact: true });
  await algorithmLookup.press('Enter');
  const algorithmSearch = algorithmLookup.locator('..');
  const algorithmInput = algorithmSearch.getByLabel('Algorithm', { exact: true });
  const algorithmTrace = algorithmSearch.getByRole('button', { name: 'Trace algorithm consumers', exact: true });
  const downloadAlgorithmReview = async () => {
    const pending = page.waitForEvent('download');
    await algorithmSearch.getByRole('button', { name: 'Download signed graph report' }).click();
    return JSON.parse(readFileSync(await (await pending).path(), 'utf8'));
  };
  await algorithmInput.fill('unsupported:colon');
  await algorithmTrace.click();
  await algorithmSearch.getByText(/Enter a supported algorithm reference/).waitFor();
  await algorithmInput.fill('X25519MLKEM768');
  await algorithmInput.press('Enter');
  await algorithmSearch.getByText('No workflows matched this algorithm in the search.', { exact: true }).waitFor();
  const algorithmGaps = algorithmSearch.getByRole('heading', { name: 'Unknown TLS coverage' });
  await algorithmGaps.waitFor();
  const algorithmResults = algorithmGaps.locator('..');
  await algorithmResults.locator('summary').getByText('Returns and partner refunds', { exact: true }).press('Enter');
  await algorithmResults.getByText('The signed probe did not identify the selected TLS algorithm · Support group Partner returns support',
    { exact: true }).waitFor({ state: 'visible' });
  const unknownAlgorithmReport = await downloadAlgorithmReview();
  const unknownAlgorithm = verifyTrustExport(unknownAlgorithmReport, 'trust-target-graph-impact', scope);
  assert.equal(unknownAlgorithm.matched, 0);
  assert.equal(unknownAlgorithm.subject.ref, 'key-establishment:x25519mlkem768');
  assert.ok(unknownAlgorithm.coverageWorkflows.find(item => item.workflow === 'returns').gaps.some(gap => gap.owner.id === returnsSupport.id));
  for (const width of [390, 1440]) {
    await page.setViewportSize({ width, height: 900 });
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    if (process.env.TRUSTSPAN_ALGORITHM_LOOKUP_SCREENSHOTS) {
      await algorithmSearch.locator('form').screenshot({ path: join(process.env.TRUSTSPAN_ALGORITHM_LOOKUP_SCREENSHOTS, 'algorithm-lookup-' + width + '.png') });
      await algorithmResults.screenshot({ path: join(process.env.TRUSTSPAN_ALGORITHM_LOOKUP_SCREENSHOTS, 'algorithm-coverage-' + width + '.png') });
    }
  }
  await checkReturns(otherKey, checkoutAuthority, 'x25519mlkem768');
  await algorithmTrace.click();
  await algorithmSearch.getByText('2 workflows searched · 1 workflow entry reached', { exact: true }).waitFor();
  const observedAlgorithmReport = await downloadAlgorithmReview();
  const observedAlgorithm = verifyTrustExport(observedAlgorithmReport, 'trust-target-graph-impact', scope);
  assert.deepEqual(observedAlgorithm.workflowDependencies.map(item => [item.workflow, item.confidence]), [['returns', 'confirmed']]);
  assert.ok(observedAlgorithm.coverageWorkflows.every(item => item.workflow !== 'returns'));
  if (process.env.TRUSTSPAN_ALGORITHM_LOOKUP_SCREENSHOTS) {
    writeFileSync(join(process.env.TRUSTSPAN_ALGORITHM_LOOKUP_SCREENSHOTS, 'unknown-algorithm.json'), JSON.stringify(unknownAlgorithmReport) + '\n');
    writeFileSync(join(process.env.TRUSTSPAN_ALGORITHM_LOOKUP_SCREENSHOTS, 'observed-algorithm.json'), JSON.stringify(observedAlgorithmReport) + '\n');
    writeFileSync(join(process.env.TRUSTSPAN_ALGORITHM_LOOKUP_SCREENSHOTS, 'verification.json'), JSON.stringify(verification) + '\n');
  }
  console.log('Chrome verified direct algorithm lookup, signed zero matches with attributed Unknown coverage, and a known hybrid match.');
  const coverageWorkflow = 'observer-freshness-checkout';
  const coverageEntry = { id: 'coverage-checkout-gateway', name: 'Coverage checkout gateway',
    ci: { id: 'coverage-checkout', owner, support: { id: 'coverage-support', name: 'Coverage support' } } };
  const coverageFrom = { id: 'entry:' + coverageWorkflow, name: 'Checkout automation' };
  const expiryCheckoutPath = { id: hash({ from: coverageFrom.id, to: coverageEntry.id }), from: coverageFrom, to: coverageEntry,
    sources: ['configured-entry'] };
  const ledgerEntry = { id: 'coverage-settlement-ledger', name: 'Coverage settlement ledger',
    ci: { id: 'coverage-ledger', owner, support: { id: 'coverage-ledger-support', name: 'Ledger support' } } };
  const ledgerPath = { id: hash({ from: coverageEntry.id, to: ledgerEntry.id }), from: coverageEntry, to: ledgerEntry, sources: ['cmdb'] };
  const ledgerOutcome = { assertion: 'order-recorded', source: 'coverage-ledger', provenance: 'application' };
  const ledgerVerifier = { profile: 'signed-webhook', source: 'coverage-order-verifier', action: 'verify-order',
    signer: evidenceKeyId(verifierObserver.publicKey), issuerSha256: null, audienceSha256: null,
    retiredCredentialSha256: hash('coverage-retired-publisher') };
  const seededAt = Date.now();
  const startedAt = seededAt - 120_000;
  const freshnessPolicy = hash('observer freshness policy');
  const coverageDb = new DatabaseSync(join(dir, 'test.sqlite'));
  try {
    coverageDb.exec('PRAGMA busy_timeout=5000');
    const workflows = new TrustOperations(coverageDb, new Map([[selected.targetId, { ...scope, privateKey: coordinator.privateKey }]]));
    const existing = workflows.snapshot(selected.targetId);
    workflows.discover(selected.targetId, { ...existing, workflows: [...existing.workflows,
      { id: coverageWorkflow, name: 'Checkout observer freshness', entry: coverageEntry, edges: [expiryCheckoutPath, ledgerPath] }],
      services: [...existing.services, coverageEntry, ledgerEntry] }, startedAt);
    const currentSnapshot = workflows.snapshot(selected.targetId);
    const enrollment = workflows.confirm(selected.targetId, coverageWorkflow, 'operator-console', {
      snapshot: hash(currentSnapshot), requiredPaths: [expiryCheckoutPath.id, ledgerPath.id], successCriterion: 'Observe checkout',
      maxAgeSeconds: 60, vantages: { [expiryCheckoutPath.id]: [{ id: 'expired-observer', signer: evidenceKeyId(observer.publicKey) },
        { id: 'current-observer', signer: evidenceKeyId(partnerObserver.publicKey) }] },
      outcomes: { [ledgerPath.id]: { ...ledgerOutcome, signer: evidenceKeyId(outcomeObserver.publicKey) } },
      decisions: { [ledgerPath.id]: ledgerVerifier },
    }, startedAt);
    workflows.monitor(selected.targetId, coverageWorkflow, 'operator-console', { version: enrollment.version, policy: freshnessPolicy }, startedAt);
    const { payload: firstProbe } = openSignedEnvelope(workflowCheck, 'workflow-check', scope.trust.evidenceKeys);
    for (const [vantage, key, time] of [['expired-observer', observer, seededAt - 61_000], ['current-observer', partnerObserver, seededAt]]) {
      const probe = seal({ ...firstProbe, workflow: coverageWorkflow, path: expiryCheckoutPath.id, version: enrollment.version,
        policy: freshnessPolicy, vantage, observedAt: new Date(time).toISOString() }, key.privateKey);
      workflows.observe(selected.targetId, coverageWorkflow, probe, time);
    }
    const ledgerBinding = { targetSha256: selected.targetSha256, workflow: coverageWorkflow, path: ledgerPath.id,
      version: enrollment.version, policy: freshnessPolicy, lane: 'live' };
    const ledgerProbe = (operationSha256, time) => workflows.observe(selected.targetId, coverageWorkflow, seal({
      ...firstProbe, ...ledgerBinding, operationSha256, observedAt: new Date(time).toISOString(),
    }, observer.privateKey), time);
    const earlierOrder = hash('earlier acknowledged order');
    const earlierTime = seededAt - 61_000;
    ledgerProbe(earlierOrder, earlierTime);
    workflows.observeOutcome(selected.targetId, coverageWorkflow, signWorkflowOutcome({ ...ledgerBinding, ...ledgerOutcome,
      operationSha256: earlierOrder, eventSha256: hash('earlier application result'), observedAt: new Date(earlierTime).toISOString(),
      result: 'passed' }, outcomeObserver.privateKey), earlierTime);
    for (const [purpose, result, reason, credentialSha256, offset] of [
      ['operation', 'accepted', 'authorized', hash('coverage-active-publisher'), 100],
      ['retirement', 'denied', 'revoked', ledgerVerifier.retiredCredentialSha256, 200],
    ]) {
      const time = earlierTime + offset;
      const decision = signDecision({ ...ledgerBinding, operationSha256: earlierOrder, profile: ledgerVerifier.profile,
        source: ledgerVerifier.source, action: ledgerVerifier.action, issuerSha256: null, audienceSha256: null,
        eventSha256: hash('earlier verifier result ' + purpose), observedAt: new Date(time).toISOString(), purpose, result, reason,
        credentialSha256 }, verifierObserver.privateKey);
      workflows.observeDecision(selected.targetId, coverageWorkflow, decision, time);
    }
    ledgerProbe(hash('new unacknowledged order'), seededAt);
  } finally {
    coverageDb.close();
  }
  await openView(page, 'Trust health');
  const freshnessCard = page.getByRole('article').filter({ has: page.getByRole('heading', { name: 'Checkout observer freshness', exact: true }) });
  const expiredObserver = freshnessCard.getByRole('listitem').filter({ hasText: /^expired-observer/ });
  const currentObserver = freshnessCard.getByRole('listitem').filter({ hasText: /^current-observer/ });
  await expiredObserver.getByText(/Probe expired/).waitFor();
  assert.match(await expiredObserver.innerText(), /Unverified/);
  assert.match(await currentObserver.innerText(), /Healthy/);
  assert.equal(await currentObserver.locator('time').count(), 0);
  await freshnessCard.getByText(/^Coverage support ·/).waitFor();
  const freshnessDownload = page.waitForEvent('download');
  await freshnessCard.getByRole('button', { name: 'Download live workflow evidence' }).click();
  const offlineHealth = JSON.parse(readFileSync(await (await freshnessDownload).path(), 'utf8'));
  const offlineCoverage = verifyWorkflowCoverage(offlineHealth, scope);
  const expired = offlineCoverage.pairs.find(pair => pair.observer === 'expired-observer');
  assert.equal(expired.status, 'unverified');
  assert.equal(expired.supportGroup.id, 'coverage-support');
  assert.equal(offlineCoverage.staleEvidencePairs, 1);
  assert.equal(await expiredObserver.locator('time').getAttribute('datetime'), expired.staleAt);
  const overdue = freshnessCard.getByText(/^Application coverage overdue/);
  const ledger = offlineCoverage.pairs.find(pair => pair.path === ledgerPath.id);
  assert.equal(offlineCoverage.applicationCoverageBasisVerified, true);
  assert.equal(offlineCoverage.verifierCoverageBasisVerified, true);
  assert.equal(ledger.status, 'unverified');
  assert.deepEqual(ledger.receipts.map(receipt => receipt.freshness), ['current', 'missing', 'missing', 'missing']);
  assert.equal(await overdue.locator('time').getAttribute('datetime'), ledger.receipts[1].coverageDeadline);
  for (const [purpose, label] of [['operation', 'Verifier decision'], ['retirement', 'Retired credential check']]) {
    const overdueDecision = freshnessCard.getByText(new RegExp('^' + label + ' coverage overdue'));
    assert.equal(await overdueDecision.locator('time').getAttribute('datetime'),
      ledger.receipts.find(receipt => receipt.purpose === purpose).coverageDeadline);
  }
  for (const width of [390, 1440]) {
    await page.setViewportSize({ width, height: 900 });
    assert.ok(await freshnessCard.evaluate(element => element.scrollWidth <= element.clientWidth));
  }
  console.log('Chrome verified the expired observer, support group, and probe cutoff against downloaded signed health.');
  await openView(page, 'Trust setup');
  await settingsView.selectOption('graph');
  await page.getByRole('heading', { name: 'Directed trust graph' }).waitFor();
  const webhookLookup = page.getByText('Find a webhook signing key', { exact: true });
  await webhookLookup.press('Enter');
  const webhookSearch = webhookLookup.locator('..');
  const retiredPublisher = ledgerVerifier.retiredCredentialSha256;
  await webhookSearch.getByLabel('Webhook signing key fingerprint', { exact: true }).fill(retiredPublisher.toUpperCase());
  const webhookRequest = page.waitForRequest(request => request.method() === 'POST' && request.url().endsWith('/graph-impact'));
  await webhookSearch.getByRole('button', { name: 'Trace webhook signer consumers', exact: true }).click();
  assert.deepEqual((await webhookRequest).postDataJSON(), {
    webhookSignerSha256: retiredPublisher, action: 'revoke', scope: 'target', direction: 'consumers',
  });
  const webhookEvidence = webhookSearch.getByRole('heading', { name: 'Webhook signing evidence', exact: true })
    .locator('xpath=following-sibling::details[1]');
  await webhookEvidence.locator('summary').getByText('Checkout observer freshness', { exact: true }).press('Enter');
  await webhookEvidence.getByText(/Accepted use Unknown · Retirement check Unknown/i).waitFor();
  await webhookEvidence.getByText(/coverage-order-verifier · Default observer · Ledger support/).waitFor();
  const webhookDownload = page.waitForEvent('download');
  await webhookSearch.getByRole('button', { name: 'Download signed graph report' }).click();
  const webhookProof = verifyTrustExport(JSON.parse(readFileSync(await (await webhookDownload).path(), 'utf8')), 'trust-target-graph-impact', scope);
  assert.equal(webhookProof.subject.ref, retiredPublisher);
  const [publisherScope] = webhookProof.webhookSigners.find(item => item.workflow === coverageWorkflow).bindings;
  assert.deepEqual([publisherScope.path, publisherScope.owner.id, publisherScope.accepted, publisherScope.retirement],
    [ledgerPath.id, 'coverage-ledger-support', 'unknown', 'unknown']);
  const webhookAlgorithmLookup = page.getByText('Find a cryptographic algorithm', { exact: true });
  await webhookAlgorithmLookup.press('Enter');
  const webhookAlgorithmForm = webhookAlgorithmLookup.locator('..');
  await webhookAlgorithmForm.getByLabel('Algorithm purpose', { exact: true }).selectOption('webhook-signature');
  await webhookAlgorithmForm.getByLabel('Algorithm', { exact: true }).fill('ED25519');
  const webhookAlgorithmRequest = page.waitForRequest(request => request.method() === 'POST' && request.url().endsWith('/graph-impact'));
  await webhookAlgorithmForm.getByRole('button', { name: 'Trace algorithm consumers', exact: true }).click();
  assert.deepEqual((await webhookAlgorithmRequest).postDataJSON(), {
    algorithmRef: 'webhook-signature:ED25519', action: 'change-policy', scope: 'target', direction: 'consumers',
  });
  const webhookAlgorithmCoverage = webhookAlgorithmForm.getByRole('heading', { name: 'Unknown webhook signature algorithm coverage' });
  await webhookAlgorithmCoverage.waitFor();
  const webhookCoverageGroup = webhookAlgorithmForm.locator('details').filter({
    has: page.locator('summary').filter({ hasText: /^Checkout observer freshness$/ }),
  });
  await webhookCoverageGroup.locator('summary').press('Enter');
  await webhookCoverageGroup.getByText(/coverage-order-verifier.*Support group Ledger support/).waitFor();
  const webhookAlgorithmDownload = page.waitForEvent('download');
  await webhookAlgorithmForm.getByRole('button', { name: 'Download signed graph report' }).click();
  const algorithmEvidence = JSON.parse(readFileSync(await (await webhookAlgorithmDownload).path(), 'utf8'));
  const webhookAlgorithmProof = verifyTrustExport(algorithmEvidence, 'trust-target-graph-impact', scope);
  assert.equal(webhookAlgorithmProof.subject.ref, 'webhook-signature:ed25519');
  assert.equal(webhookAlgorithmProof.matched, 0);
  const [signatureGap] = webhookAlgorithmProof.coverageWorkflows.find(item => item.workflow === coverageWorkflow).gaps;
  assert.deepEqual([signatureGap.path, signatureGap.vantage, signatureGap.owner.id], [ledgerPath.id, null, 'coverage-ledger-support']);
  console.log('Chrome verified exact webhook signer and algorithm lookups, scoped Unknowns, and the signed downloads.');
  await settingsView.selectOption('transitions');
  const webhookPurpose = page.getByRole('combobox', { name: 'Cryptographic purpose', exact: true });
  await webhookPurpose.waitFor();
  const webhookTransitionForm = webhookPurpose.locator('xpath=ancestor::form');
  await webhookTransitionForm.getByRole('combobox', { name: 'Workflow', exact: true }).selectOption(coverageWorkflow);
  await webhookPurpose.selectOption('webhook-signature');
  await webhookTransitionForm.getByLabel('Successor selections').fill('Ed25519');
  await webhookTransitionForm.getByRole('checkbox', { name: 'Include signed receipts' }).check();
  await webhookTransitionForm.getByRole('button', { name: 'Measure transition' }).click();
  await page.getByText(/^2 attempts ·.*2 unknown$/).waitFor();
  const webhookTransitionDownload = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Download signed transition report' }).click();
  const webhookTransition = verifyTrustExport(JSON.parse(readFileSync(await (await webhookTransitionDownload).path(), 'utf8')),
    'trust-transition', scope);
  assert.equal(webhookTransition.purpose, 'webhook-signature');
  assert.deepEqual([webhookTransition.totals.unknown, webhookTransition.verifierReceiptsVerified], [2, 1]);
  console.log('Chrome verified webhook signature transition counts and signed receipt replay.');
  console.log('Chrome verified optional adapter path review and removal, trust and source enrollment, advisory review, owner notification, graph queries, audience enrollment, issuer actions, signed reports, planned rollout destination bindings, HTTPS CA control approval, and emergency approval.');
} finally {
  await browser?.close();
  server.kill();
}
