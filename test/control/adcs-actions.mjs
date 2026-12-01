import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { generateKeyPairSync, randomBytes, X509Certificate } from 'node:crypto';
import { once } from 'node:events';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { DatabaseSync } from 'node:sqlite';
import { connect, createServer } from 'node:tls';
import { setTimeout as delay } from 'node:timers/promises';
import { digest, evidenceKeyId, openSignedEnvelope, seal, target as selection } from '../../src/operator-evidence.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { hash } from '../../src/release-state.mjs';
import { signAdcsInventory } from '../../src/trust-adcs.mjs';
import { AdcsActions, adcsApproval } from '../../src/trust-adcs-actions.mjs';
import { runAdcsEnrollment } from '../../src/trust-adcs-runner.mjs';
import { iisBindingId, iisDeploymentApproval, IisDeployments } from '../../src/trust-iis-deployment.mjs';
import { runIisDeployment } from '../../src/trust-iis-runner.mjs';
import { dnsPolicy } from '../../src/trust-dns.mjs';
import { fingerprint } from '../../src/trust-issuer-actions.mjs';
import { IssuerLifecycle } from '../../src/trust-issuers.mjs';
import { TrustOperations } from '../../src/trust-operations.mjs';
import { TrustSetup } from '../../src/trust-setup.mjs';
import { TrustTopology } from '../../src/trust-topology.mjs';
import { WindowsFleet } from '../../src/trust-windows-fleet.mjs';
import { signWindowsStores } from '../../src/trust-windows-store.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';

const dir = mkdtempSync(join(tmpdir(), 'trustspan-adcs-action-'));
const write = (name, value) => { const path = join(dir, name); writeFileSync(path, value); return path; };
const read = name => readFileSync(join(dir, name), 'utf8');
const openssl = (...args) => execFileSync('openssl', args, { cwd: dir, stdio: 'ignore' });
const key = () => generateKeyPairSync('ed25519', { privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  publicKeyEncoding: { type: 'spki', format: 'pem' } });
const [coordinator, approvalKey, observer, runner, intruder] = Array.from({ length: 5 }, key);
const manifest = { schemaVersion: 1, targetId: 'domain-stage', environment: 'stage', topology: 'operator-runner',
  profile: 'gateway-tls', policySha256: hash('domain CA fixture') };
const target = manifest.targetId;
const verification = { manifest, mode: 'report', deploymentBinding: null, coordinatorKey: coordinator.publicKey, trust: {
  schemaVersion: 1, environment: manifest.environment, targetSha256: selection(manifest).targetSha256, maxObservationAgeSeconds: 120,
  maxApprovalAgeSeconds: 120, approvalKeys: [approvalKey.publicKey], evidenceKeys: [observer.publicKey, runner.publicKey, intruder.publicKey],
} };
const scope = { ...verificationScope(verification), privateKey: coordinator.privateKey };
const targets = new Map([[target, scope]]);
const database = join(dir, 'coordinator.sqlite');
const db = new DatabaseSync(database);
db.exec('PRAGMA busy_timeout=5000');
const trust = new TrustOperations(db, targets);
const setup = new TrustSetup(db, targets, new Map(), { storageKey: 'a'.repeat(64) });
const topology = new TrustTopology(trust, () => null);
trust.topology = topology;
const lifecycle = new IssuerLifecycle(trust, setup, target => topology.map(target), () => true);
topology.issuerInventory = target => lifecycle.snapshots(target);
const actions = new AdcsActions(trust, setup, lifecycle, topology, () => true);
const operator = { id: 'domain-operator', role: 'operator' };
const approver = { id: 'domain-approver', role: 'approver', approvalKeyId: evidenceKeyId(approvalKey.publicKey) };
const host = 'checkout.ad.example';
const ca = 'ca.ad.example\\Trustspan Test CA';
const template = 'TrustspanTls';
const oid = '1.3.6.1.4.1.311.21.8.12345';
const config = { coordinatorOrigin: 'http://127.0.0.1:8788', tokenEnv: 'TRUSTSPAN_TEST_ADCS_TOKEN',
  verificationFile: write('verification.json', JSON.stringify(verification)), stateDirectory: join(dir, 'runner-state'),
  signingKeyFile: write('runner.pem', runner.privateKey), ca, template };
process.env[config.tokenEnv] = 'fixture-collector';
const at = () => new Date().toISOString();
const owner = { id: 'payments', name: 'Payments support' };
const from = { id: 'entry:checkout', name: 'Customer' };
const to = { id: 'gateway', name: 'Checkout gateway', ci: { id: 'gateway', owner, support: owner } };
const path = { id: hash({ from: from.id, to: to.id }), from, to, sources: ['configured-entry'] };
const workflow = 'checkout';
const policy = hash('approved checkout policy');
const namePolicy = { name: host, zone: 'ad.example', recordType: 'A', requireDnssec: false, resolverUrl: '', expectedAddresses: ['127.0.0.1'] };
const location = 'branch-office';
let submissions = 0;

async function incidentRollbackBrowser(origin, incident, operatorToken, approverToken) {
  const { chromium } = await import(pathToFileURL(process.env.TRUSTSPAN_PLAYWRIGHT).href);
  const browser = await chromium.launch({ channel: 'chrome', headless: true });
  try {
    const url = new URL('/incidents', origin);
    url.search = new URLSearchParams({ target, workflow, incident });
    async function open(token, width) {
      const page = await browser.newPage({ viewport: { width, height: 900 } });
      page.setDefaultTimeout(15_000);
      await page.goto(url.href);
      await page.getByLabel('Role token').fill(token);
      await page.getByRole('button', { name: 'Connect', exact: true }).click();
      const detail = page.locator('#incident-detail');
      await detail.getByRole('heading', { name: 'Windows rollback approval' }).waitFor();
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
      return { page, detail };
    }
    function posted(page, suffix) {
      return page.waitForResponse(response => response.request().method() === 'POST' && response.url().endsWith(suffix));
    }
    const requester = await open(operatorToken, 390);
    return {
      async propose(reason) {
        const { page, detail } = requester;
        await detail.getByText('IIS · ' + host + ' · Port 443', { exact: true }).click();
        await detail.getByLabel('Rollback reason').fill(reason);
        const response = posted(page, '/incident-rollback');
        await detail.getByRole('button', { name: 'Request rollback approval' }).click();
        const pending = await response;
        const result = await pending.json();
        assert.equal(pending.status(), 201, result.error);
        const downloaded = page.waitForEvent('download');
        await detail.getByRole('button', { name: 'Download rollback approval request' }).click();
        assert.deepEqual(JSON.parse(readFileSync(await (await downloaded).path(), 'utf8')), result.proposal);
        await detail.getByLabel('Mitigation note').fill('Draft notes for the Windows team');
        return result;
      },
      async approve(signed) {
        const { page, detail } = await open(approverToken, 1440);
        const changes = detail.locator('section').filter({ has: page.getByRole('heading', { name: 'Windows rollback approval' }) });
        const panel = changes.locator('details');
        const summary = panel.locator('summary');
        assert.equal(await summary.innerText(), host + ' · Awaiting independent approval');
        await summary.focus();
        await summary.press('Enter');
        const reviewFile = panel.getByLabel('Signed rollback approval');
        await reviewFile.setInputFiles({ name: 'signed-approval.json', mimeType: 'application/json',
          buffer: Buffer.from(JSON.stringify(signed)) });
        const response = posted(page, '&operation=approve');
        await panel.getByRole('button', { name: 'Submit signed rollback approval' }).click();
        const approved = await response;
        const result = await approved.json();
        assert.equal(approved.status(), 200, result.error);
        await panel.getByText('Independent approval recorded', { exact: true }).waitFor();
        assert.equal(await summary.innerText(), host + ' · Approved');
        assert.equal(await panel.getByRole('button', { name: 'Download rollback approval request' }).count(), 0);
        assert.ok(await summary.evaluate(node => node === document.activeElement));
        if (process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR) {
          for (const width of [390, 1440]) {
            await page.setViewportSize({ width, height: 900 });
            assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
            await detail.screenshot({ path: join(process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR, 'incident-approval-' + width + '.png') });
          }
        }
        const draft = requester.detail.getByLabel('Mitigation note');
        await requester.detail.getByText('Independent rollback approval received.', { exact: true }).waitFor();
        await requester.detail.getByText('Review the updated rollback status.', { exact: true }).waitFor();
        assert.equal(await draft.inputValue(), 'Draft notes for the Windows team');
        assert.ok(await draft.evaluate(node => node === document.activeElement));
        assert.equal(await requester.detail.getByRole('button', { name: 'Queue approved rollback', includeHidden: true }).count(), 0);
        if (process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR) {
          assert.ok(await requester.page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
          await requester.detail.screenshot({ path: join(process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR, 'incident-approval-notice-390.png') });
        }
        await requester.detail.getByRole('button', { name: 'Review rollback update' }).click();
        await requester.detail.getByText(host + ' · Approved', { exact: true }).waitFor();
        assert.equal(await draft.inputValue(), 'Draft notes for the Windows team');
        const heading = requester.detail.getByRole('heading', { name: 'Windows rollback approval' });
        assert.ok(await heading.evaluate(node => node === document.activeElement));
        assert.equal(await detail.getByRole('button', { name: 'Queue approved rollback', includeHidden: true }).count(), 0);
        return result;
      },
      async queue(rollback) {
        const { page, detail } = requester;
        await detail.getByText('Review and queue the approved rollback in this incident.', { exact: true }).waitFor();
        const summary = detail.getByText(host + ' · Approved', { exact: true });
        await summary.click();
        await detail.getByText('Rollback certificate · ' + rollback.after, { exact: true }).waitFor();
        const response = posted(page, '/incident-rollback-queue');
        await detail.getByRole('button', { name: 'Queue approved rollback', exact: true }).click();
        const queued = await response;
        const result = await queued.json();
        assert.equal(queued.status(), 200, result.error);
        await detail.getByText('Rollback queued for the pinned Windows runner', { exact: true }).waitFor();
        await detail.getByText('Ask the Windows team to run the queued rollback on the pinned Windows host.', { exact: true }).waitFor();
        const queuedSummary = detail.getByText(host + ' · Queued', { exact: true });
        assert.ok(await queuedSummary.evaluate(node => node === document.activeElement));
        if (process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR) {
          await detail.screenshot({ path: join(process.env.TRUSTSPAN_IMPACT_SCREENSHOT_DIR, 'incident-rollback-queued-390.png') });
        }
        return result;
      },
      close: () => browser.close(),
    };
  } catch (error) {
    await browser.close();
    throw error;
  }
}

async function approveIncidentRollbackOverHttp(input) {
  const operatorToken = randomBytes(32).toString('hex');
  const approverToken = randomBytes(32).toString('hex');
  const otherOperatorToken = randomBytes(32).toString('hex');
  const configPath = write('coordinator.json', JSON.stringify({ schemaVersion: 1,
    targets: [{ verification, coordinatorKeyPath: write('coordinator.pem', coordinator.privateKey), argo: null }],
    principals: [
      { ...operator, targets: [target], tokenSha256: digest(operatorToken), approvalKeyId: null },
      { ...operator, id: 'other-operator', targets: [target], tokenSha256: digest(otherOperatorToken), approvalKeyId: null },
      { ...approver, targets: [target], tokenSha256: digest(approverToken) },
    ] }));
  const kubeconfig = write('kubeconfig.json', JSON.stringify({ apiVersion: 'v1', kind: 'Config', clusters: [], contexts: [], users: [] }));
  const server = spawn(process.execPath, [fileURLToPath(new URL('../../src/release-server.mjs', import.meta.url)), configPath, database], {
    windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'],
    env: { ...process.env, TRUSTSPAN_HOST: '127.0.0.1', TRUSTSPAN_PORT: '0', TRUSTSPAN_TLS_CERT: '', TRUSTSPAN_TLS_KEY: '',
      TRUSTSPAN_INTEGRATIONS_CONFIG: '', TRUSTSPAN_INTEGRATIONS_STORAGE_KEY: 'a'.repeat(64), KUBECONFIG: kubeconfig },
  });
  const closed = once(server, 'close');
  let browser;
  let output = '';
  for (const stream of [server.stdout, server.stderr]) stream.on('data', chunk => { output = (output + chunk).slice(-2000); });
  try {
    let port;
    const deadline = Date.now() + 10_000;
    do {
      if (server.exitCode !== null || server.signalCode !== null) throw new Error('Fixture coordinator exited: ' + output);
      port = /listening on port (\d+)/.exec(output)?.[1];
      if (!port) await delay(25);
    } while (!port && Date.now() < deadline);
    assert.ok(port, 'The fixture coordinator did not report its loopback port');
    async function request(token, route, body, expected = 200) {
      const result = await fetch('http://127.0.0.1:' + port + '/api/v1/' + route, {
        headers: { authorization: 'Bearer ' + token, ...(body && { 'content-type': 'application/json' }) },
        ...(body && { method: 'POST', body: JSON.stringify(body) }),
        signal: AbortSignal.timeout(5_000),
      });
      const data = await result.json();
      assert.equal(result.status, expected, data.error);
      return data;
    }
    const workflowRoute = 'trust-workflows/' + target + '/' + workflow + '/';
    const incidentRoute = workflowRoute + 'incident?id=' + input.incident;
    const candidate = (await request(operatorToken, incidentRoute)).response.windowsRollbacks;
    assert.deepEqual(candidate.map(row => row.id), [input.deployment]);
    assert.equal((await request(approverToken, incidentRoute)).response.windowsRollbacks, undefined);
    await request(approverToken, workflowRoute + 'incident-rollback', input, 403);
    const unrelated = await request(operatorToken, workflowRoute + 'incident-rollback',
      { ...input, deployment: hash('unrelated deployment') }, 409);
    assert.match(unrelated.error, /affected path/);
    if (process.env.TRUSTSPAN_PLAYWRIGHT) {
      browser = await incidentRollbackBrowser('http://127.0.0.1:' + port, input.incident, operatorToken, approverToken);
    }
    const pending = browser ? await browser.propose(input.reason) : await request(operatorToken, workflowRoute + 'incident-rollback', input, 201);
    assert.equal(pending.status, 'pending');
    const rollback = pending.proposal;
    const staged = (await request(approverToken, incidentRoute)).response.rollbackRequests;
    assert.deepEqual(staged.map(row => [row.proposal.id, row.status]), [[rollback.id, 'pending']]);
    const changeRoute = 'trust-settings/' + target + '/iis-deployment?id=' + rollback.id + '&operation=';
    const queueRoute = workflowRoute + 'incident-rollback-queue';
    const queueInput = { incident: input.incident, request: rollback.id };
    const held = await request(operatorToken, queueRoute, queueInput, 409);
    assert.match(held.error, /Independently approve/);
    const payload = iisDeploymentApproval(rollback, at());
    const signed = seal(payload, approvalKey.privateKey);
    await request(operatorToken, changeRoute + 'approve', signed, 403);
    await request(approverToken, changeRoute + 'approve', seal(payload, intruder.privateKey), 409);
    const approved = browser ? await browser.approve(signed) : await request(approverToken, changeRoute + 'approve', signed);
    assert.equal(approved.status, 'approved');
    assert.equal(approved.approval.actor, approver.id);
    const recorded = (await request(operatorToken, incidentRoute)).response.rollbackRequests;
    assert.deepEqual(recorded.map(row => [row.proposal.id, row.status, row.canQueue]), [[rollback.id, 'approved', true]]);
    for (const roleToken of [approverToken, otherOperatorToken]) {
      const report = await request(roleToken, incidentRoute);
      assert.equal(report.response.rollbackRequests[0].canQueue, false);
    }
    const pollRoute = workflowRoute + 'incident-rollbacks?id=' + input.incident;
    assert.deepEqual(await request(operatorToken, pollRoute), { open: true, reconcileOnly: false,
      requests: [{ id: rollback.id, status: 'approved', canQueue: true }] });
    assert.equal((await request(otherOperatorToken, pollRoute)).requests[0].canQueue, false);
    await request(operatorToken, workflowRoute + 'incident-rollbacks?id=' + hash('unrelated incident'), undefined, 409);
    await request(approverToken, queueRoute, queueInput, 403);
    assert.match((await request(otherOperatorToken, queueRoute, queueInput, 409)).error, /requesting deployment operator/);
    assert.match((await request(operatorToken, queueRoute, { ...queueInput, request: input.deployment }, 409)).error, /different incident/);
    const queued = browser ? await browser.queue(rollback) : await request(operatorToken, queueRoute, queueInput);
    assert.equal(queued.status, 'queued');
    assert.equal((await request(operatorToken, incidentRoute)).response.rollbackRequests[0].canQueue, false);
    await request(operatorToken, queueRoute, queueInput, 409);
    return rollback;
  } finally {
    try {
      await browser?.close();
    } finally {
      if (server.exitCode === null && server.signalCode === null) server.kill();
      await closed;
    }
  }
}

function tlsProfile(name, certificateTemplate) {
  const profile = write(name + '.ext', '[tls]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n' +
    'extendedKeyUsage=serverAuth\nsubjectAltName=DNS:' + host + '\n1.3.6.1.4.1.311.21.7=ASN1:SEQUENCE:template\n' +
    '[template]\noid=OID:' + certificateTemplate + '\nmajor=INTEGER:2\nminor=INTEGER:1\n');
  openssl('x509', '-req', '-in', name + '.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-CAcreateserial', '-days', '1',
    '-extfile', profile, '-extensions', 'tls', '-out', name + '.pem');
}

function enrollmentResponse(url, input) {
  assert.equal(url.pathname, '/api/v1/trust-settings/domain-stage/adcs-runner');
  assert.equal(input.headers.authorization, 'Bearer fixture-collector');
  assert.equal(input.redirect, 'error');
  const operation = url.searchParams.get('operation');
  const document = JSON.parse(input.body);
  try {
    return Response.json(operation === 'result' ? actions.observe(target, document) : actions.grant(target, operation, document));
  } catch (error) {
    if (error.code !== 'ERR_ASSERTION') throw error;
    return Response.json({ error: error.message }, { status: 409 });
  }
}

async function serveLeaf(name, version, endpoint = null, binding = { workflow, path: path.id, policy, vantage: location }, passed = true) {
  const server = createServer({ key: read(name + '.key'), cert: read(name + '.pem') });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  try {
    const socket = connect({ port: server.address().port, host: '127.0.0.1', servername: host, ca: read('ca.pem') });
    await once(socket, 'secureConnect');
    assert.equal(socket.authorized, true);
    const presented = fingerprint(new X509Certificate(socket.getPeerCertificate().raw));
    socket.end();
    const { resolverSha256, policySha256 } = dnsPolicy(namePolicy, host);
    await delay(5);
    const observation = seal({ schemaVersion: 1, kind: 'workflow-check', targetSha256: scope.selected.targetSha256,
      ...binding, version, lane: 'live', observedAt: at(), identitySha256: presented,
      trust: 'accepted', operation: passed ? 'passed' : 'failed',
      detail: passed ? 'Local TLS exposed the exact leaf' : 'Checkout failed after the Windows deployment', ...(endpoint && { endpoint }),
      dns: { zone: 'ad.example', name: host, type: 'A', resolver: 'system', resolverSha256, policySha256,
        status: 'resolved', authenticated: false, addresses: ['127.0.0.1'], detail: 'Fixture loopback address' },
    }, observer.privateKey);
    trust.observe(target, binding.workflow, observation, Date.now());
  } finally {
    await new Promise(resolve => server.close(resolve));
  }
}

try {
  openssl('req', '-new', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-noenc', '-subj', '/CN=Fixture CA',
    '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign,cRLSign', '-days', '5', '-keyout', 'ca.key', '-out', 'ca.pem');
  for (const name of ['initial', 'renewed', 'wrong-template']) {
    openssl('req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-noenc', '-subj', '/CN=' + host,
      '-addext', 'subjectAltName=DNS:' + host, '-keyout', name + '.key', '-out', name + '.csr');
    tlsProfile(name, name === 'wrong-template' ? oid + '.1' : oid);
  }
  openssl('req', '-new', '-key', 'renewed.key', '-subj', '/CN=other.example',
    '-addext', 'subjectAltName=DNS:other.example', '-out', 'other.csr');
  trust.discover(target, { workflows: [{ id: workflow, name: 'Checkout', entry: to, edges: [path] }], unmatched: [] });
  const version = trust.confirm(target, workflow, operator.id, { snapshot: hash(trust.snapshot(target)), requiredPaths: [path.id],
    successCriterion: 'Checkout completes', maxAgeSeconds: 100, vantages: { [path.id]: [{ id: location, signer: evidenceKeyId(observer.publicKey) }] } }).version;
  trust.monitor(target, workflow, operator.id, { version, policy });
  topology.edit(target, operator.id, { revision: topology.map(target).revision, kind: 'dns', id: '',
    value: { workflow, path: path.id, config: namePolicy } });
  const provider = 'directory-ca';
  lifecycle.configure(target, 'admin', { id: provider, token: '', revision: null, provider: { kind: 'adcs', scope: ca,
    label: 'Checkout directory CA', namespace: '', origin: '', renewalDays: 14, intervalMinutes: 5 } });
  const inventoryConfig = { targetSha256: scope.selected.targetSha256, provider, revision: lifecycle.providers(target)[0].revision };
  const gather = records => lifecycle.publishAdcs(target,
    signAdcsInventory(inventoryConfig, { ca, directory: 'observed', templates: [template], complete: true, records }, observer.privateKey));
  gather([]);
  actions.configure(target, 'admin', { provider, revision: null, configuration: { template, templateOid: oid, suffix: 'ad.example',
    maxDays: 2, issuerCertificate: read('ca.pem'), runner: evidenceKeyId(runner.publicKey) } });
  const intent = { provider, reason: 'Enable checkout TLS in the branch domain', action: 'issue', csr: read('initial.csr'), predecessor: null };
  await assert.rejects(actions.propose(target, operator, { ...intent, csr: read('other.csr') }), /outside the enrolled/);
  const issue = (await actions.propose(target, operator, intent)).proposal;
  assert.equal(issue.impact[0].owner, owner.id);
  assert.equal(issue.impact[0].vantage, location);
  assert.throws(() => actions.control(target, issue.id, operator, 'queue'), /Independent approval/);
  const signApproval = proposal => seal(adcsApproval(proposal, at()), approvalKey.privateKey);
  assert.throws(() => actions.approve(target, issue.id, { ...approver, id: operator.id }, signApproval(issue)), /independent approval/);
  actions.approve(target, issue.id, approver, signApproval(issue));
  actions.control(target, issue.id, operator, 'queue');
  const makeClaim = (proposal, signingKey) => seal({ schemaVersion: 1, kind: 'adcs-runner-request', action: 'submit',
    id: proposal.id, targetSha256: proposal.targetSha256, at: at(), nonce: hash('manual claim'), requestId: null }, signingKey);
  assert.throws(() => actions.grant(target, 'submit', makeClaim(issue, intruder.privateKey)), /enrolled Windows action runner/);
  const run = (mode, id, requestId, enroll) => runAdcsEnrollment(mode, config, id, requestId, { fetcher: enrollmentResponse, enroll });
  assert.equal((await run('submit', issue.id, null, input => {
    assert.equal(input.ca, ca);
    assert.equal(input.template, template);
    assert.ok(input.csr);
    submissions++;
    return { status: 'pending', requestId: '42', certificate: null };
  })).status, 'provider-pending');
  await assert.rejects(run('submit', issue.id, null, () => assert.fail('A pending request cannot submit again')), /HTTP 409/);
  await assert.rejects(run('retrieve', issue.id, '43', () => assert.fail('The runner may only retrieve the pinned request')), /HTTP 409/);
  const verify = record => verifyTrustExport(record.evidence, 'adcs-action-report', scope);
  assert.equal(verify(actions.report(target, issue.id)).provider, 'provider-pending');
  await delay(5);
  assert.equal((await run('retrieve', issue.id, '42', input => {
    assert.equal(input.csr, null);
    assert.equal(input.requestId, '42');
    return { status: 'issued', requestId: '42', certificate: read('initial.pem') };
  })).status, 'provider-issued');
  const pending = actions.report(target, issue.id);
  assert.equal(verify(pending).client, 'unverified');
  await serveLeaf('initial', version);
  const issued = actions.report(target, issue.id);
  assert.equal(verify(issued).client, 'verified');
  const projected = openSignedEnvelope(issued.evidence, 'adcs-action-report', [scope.coordinator]).payload;
  projected.observations[0].paths[0].locations[0].identitySha256 = hash('fabricated client certificate');
  assert.throws(() => verifyTrustExport(seal(projected, coordinator.privateKey), 'adcs-action-report', scope), /identity differs from the signed probe/);
  gather([{ certificate: new X509Certificate(read('initial.pem')).raw.toString('base64'), requestId: 42,
    disposition: 'issued', template: oid, revokedAt: null, revocationReason: null }]);
  const renew = { ...intent, action: 'renew', predecessor: read('initial.pem'), csr: read('renewed.csr') };
  await assert.rejects(actions.propose(target, operator, { ...renew, csr: read('initial.csr') }), /requires a new key/);
  const renewal = (await actions.propose(target, operator, renew)).proposal;
  actions.approve(target, renewal.id, approver, signApproval(renewal));
  actions.control(target, renewal.id, operator, 'queue');
  assert.equal((await run('submit', renewal.id, null, () => {
    submissions++;
    return { status: 'uncertain', requestId: null, certificate: null };
  })).status, 'uncertain');
  await assert.rejects(run('submit', renewal.id, null, () => assert.fail('An uncertain submission cannot be repeated')), /HTTP 409/);
  await assert.rejects(run('retrieve', renewal.id, '55', () => ({ status: 'denied', requestId: '55', certificate: null })), /HTTP 409/);
  await assert.rejects(run('retrieve', renewal.id, '55', () =>
    ({ status: 'issued', requestId: '55', certificate: read('wrong-template.pem') })), /HTTP 409/);
  tlsProfile('renewed', oid + '.1');
  await assert.rejects(run('retrieve', renewal.id, '55', () =>
    ({ status: 'issued', requestId: '55', certificate: read('renewed.pem') })), /HTTP 409/);
  tlsProfile('renewed', oid);
  assert.equal((await run('retrieve', renewal.id, '55', () =>
    ({ status: 'issued', requestId: '55', certificate: read('renewed.pem') }))).status, 'provider-issued');
  await serveLeaf('initial', version);
  const previousStillServed = actions.report(target, renewal.id);
  assert.equal(verify(previousStillServed).client, 'unverified');
  await serveLeaf('renewed', version);
  const recovered = actions.report(target, renewal.id);
  assert.equal(verify(recovered).client, 'verified');
  assert.equal(submissions, 2);
  const fleet = new WindowsFleet(trust, setup, topology);
  const deployments = new IisDeployments(trust, topology, fleet, actions, () => true);
  const hostname = 'gateway-01.ad.example';
  topology.enrollWindowsBatch(target, 'operator', topology.map(target).revision,
    [{ host: hostname, service: to.id, signer: evidenceKeyId(runner.publicKey), maxAgeSeconds: 900 }]);
  const [enrolled] = topology.map(target).windowsStores;
  const binding = { site: 'Checkout', ip: '*', port: 443, hostname: host, mode: 'sni', store: 'My' };
  const winrmBinding = { site: 'WinRM HTTPS', ip: '*', port: 5986, hostname: host, mode: 'ip', store: 'My', listener: 'winrm' };
  const oldLeaf = new X509Certificate(read('initial.pem'));
  const newLeaf = new X509Certificate(read('renewed.pem'));
  let configured = oldLeaf;
  let serving = oldLeaf;
  let installed = [oldLeaf];
  let writes = 0;
  let dropReceipt = false;
  const oldDigest = fingerprint(oldLeaf);
  const nextDigest = fingerprint(newLeaf);
  let winrm = false;
  let winrmEnabled = true;
  const rawHost = () => ({ host: hostname, stores: [
    { name: 'My', state: 'current', certificates: installed.map(leaf => leaf.raw.toString('base64')) },
    { name: 'Root', state: 'current', certificates: [] },
  ], ...(winrm ? { winrm: { state: 'current', bindings: [{ site: winrmBinding.site, ip: winrmBinding.ip, port: winrmBinding.port,
    hostname: host, mode: 'ip', store: 'My', configured: configured.raw.toString('base64'), enabled: winrmEnabled,
    local: winrmEnabled ? serving.raw.toString('base64') : null, probeAddress: winrmEnabled ? '127.0.0.1' : null }] } } :
    { iis: { state: 'current', bindings: [{ ...binding, configured: configured.raw.toString('base64'), local: serving.raw.toString('base64') }] } }) });
  const publishHost = () => topology.publishWindowsStores(target, signWindowsStores({ targetSha256: scope.selected.targetSha256,
    enrollment: enrolled.id, revision: enrolled.revision }, rawHost(), runner.privateKey));
  publishHost();
  const runnerConfig = { coordinatorOrigin: config.coordinatorOrigin, tokenEnv: config.tokenEnv, verificationFile: config.verificationFile,
    stateDirectory: join(dir, 'iis-state'), signingKeyFile: config.signingKeyFile, hostname };
  const runIis = (operation, id, apply) => runIisDeployment(operation, runnerConfig, id, {
    collect: rawHost, apply,
    fetcher(url, input) {
      assert.equal(url.pathname, '/api/v1/trust-settings/domain-stage/iis-runner');
      const action = url.searchParams.get('operation');
      const document = JSON.parse(input.body);
      if (dropReceipt && action === 'result') throw new Error('Fixture drops the post-deploy receipt');
      try {
        return Response.json(action === 'result' ? deployments.observe(target, document) : deployments.grant(target, action, document));
      } catch (error) {
        if (error.code !== 'ERR_ASSERTION') throw error;
        return Response.json({ error: error.message }, { status: 409 });
      }
    },
  });
  const deployRequest = { host: enrolled.id, binding: iisBindingId(binding), issuance: renewal.id, rollbackOf: null, reason: 'Install the checkout replacement in IIS' };
  const approveDeployment = proposal => deployments.approve(target, proposal.id, approver,
    seal(iisDeploymentApproval(proposal, at()), approvalKey.privateKey));
  const iisVerify = report => verifyTrustExport(report.evidence, 'iis-deployment-report', scope);
  assert.throws(() => deployments.propose(target, operator, { ...deployRequest, issuance: issue.id }), /issued AD CS renewal/);
  const deploy = deployments.propose(target, operator, deployRequest).proposal;
  assert.equal(deploy.before, oldDigest);
  assert.equal(deploy.after, nextDigest);
  assert.equal(deploy.impact[0].owner, owner.id);
  assert.throws(() => deployments.control(target, deploy.id, operator, 'queue'), /Independently approve/);
  approveDeployment(deploy);
  deployments.control(target, deploy.id, operator, 'queue');
  const forgedClaim = seal({ schemaVersion: 1, kind: 'iis-deployment-request', actionId: deploy.id, operation: 'apply',
    nonce: hash('wrong host claim'), at: at(), targetSha256: scope.selected.targetSha256 }, intruder.privateKey);
  assert.throws(() => deployments.grant(target, 'apply', forgedClaim), /pinned host signing key/);
  dropReceipt = true;
  await assert.rejects(runIis('apply', deploy.id, intent => {
    writes++;
    assert.equal(intent.before, oldDigest);
    assert.equal(intent.after, nextDigest);
    assert.equal(intent.action, 'deploy');
    assert.equal(intent.certificate, newLeaf.raw.toString('base64'));
    installed = [oldLeaf, newLeaf];
    return { execution: 'uncertain' };
  }), /Saved the IIS receipt/);
  assert.equal(iisVerify(deployments.report(target, deploy.id)).provider, 'dispatching');
  dropReceipt = false;
  await assert.rejects(runIis('apply', deploy.id, () => assert.fail('A dropped result may not dispatch twice')), /HTTP 409/);
  const installedOnly = await runIis('inspect', deploy.id, () => assert.fail('Inspection must be read-only'));
  assert.ok(installedOnly.status === 'uncertain' && installedOnly.readback.installed && !installedOnly.readback.configured);
  const installationProof = deployments.report(target, deploy.id);
  assert.equal(iisVerify(installationProof).client, 'unverified');
  configured = newLeaf;
  await delay(5);
  assert.equal((await runIis('inspect', deploy.id, () => assert.fail('Inspection must be read-only'))).status, 'configured');
  const lagging = deployments.report(target, deploy.id);
  assert.equal(lagging.readback.boundFingerprint, nextDigest);
  assert.equal(lagging.readback.servedFingerprint, oldDigest);
  assert.deepEqual(iisVerify(lagging), { kind: 'iis-deployment-report', action: 'deploy', provider: 'configured',
    local: 'unverified', client: 'unverified', at: iisVerify(lagging).at });
  await serveLeaf('initial', version);
  assert.equal(iisVerify(deployments.report(target, deploy.id)).client, 'unverified');
  serving = newLeaf;
  await runIis('inspect', deploy.id);
  assert.equal(iisVerify(deployments.report(target, deploy.id)).local, 'verified');
  assert.equal(iisVerify(deployments.report(target, deploy.id)).client, 'unverified');
  await serveLeaf('renewed', version);
  const deploymentProof = deployments.report(target, deploy.id);
  assert.equal(iisVerify(deploymentProof).client, 'verified');
  const tampered = openSignedEnvelope(lagging.evidence, 'iis-deployment-report', [scope.coordinator]).payload;
  tampered.readback.local = 'verified';
  assert.throws(() => iisVerify({ evidence: seal(tampered, coordinator.privateKey) }), /differs from the signed host observation/);
  publishHost();
  await serveLeaf('renewed', version, null, undefined, false);
  await serveLeaf('renewed', version, null, undefined, false);
  const incident = trust.incidentInbox([target], { target, state: 'open', owner: '', search: workflow, offset: 0 }).incidents[0];
  assert.ok(incident);
  const report = trust.incident(target, workflow, incident.id);
  const [candidate] = deployments.incidentRollbackCandidates(target, workflow, report);
  assert.equal(candidate.id, deploy.id);
  assert.deepEqual(deployments.incidentRollbackCandidates(target, workflow, {
    events: [{ open: true, affected: [{ path: path.id, vantage: 'different-location' }] }],
  }), []);
  const input = { incident: incident.id, deployment: deploy.id, reason: 'Return the listener to the prior certificate' };
  const rollback = await approveIncidentRollbackOverHttp(input);
  assert.deepEqual(deployments.incidentRollbackRequests(target, incident.id).map(item => item.proposal.id), [rollback.id]);
  assert.deepEqual(deployments.incidentRollbackRequests(target, hash('unrelated incident')), []);
  assert.ok(rollback.reason.includes(incident.id));
  assert.deepEqual(deployments.incidentRollbackCandidates(target, workflow, report), []);
  assert.equal(rollback.before, nextDigest);
  assert.equal(rollback.after, oldDigest);
  await runIis('apply', rollback.id, intent => {
    writes++;
    assert.equal(intent.action, 'rollback');
    assert.equal(intent.certificate, oldLeaf.raw.toString('base64'));
    configured = serving = oldLeaf;
    return { execution: 'returned' };
  });
  await serveLeaf('initial', version);
  const rollbackProof = deployments.report(target, rollback.id);
  assert.equal(iisVerify(rollbackProof).client, 'verified');
  console.log('Verified real incident rollback API requests, independent approval and signed loopback client recovery.');
  assert.equal(writes, 2);
  assert.equal(installed.length, 2, 'Deployment and rollback must preserve both local keys');
  if (process.env.TRUSTSPAN_IIS_DEPLOYMENT_EVIDENCE) writeFileSync(process.env.TRUSTSPAN_IIS_DEPLOYMENT_EVIDENCE, JSON.stringify({
    source: 'Simulated AD CS and IIS mutations with pinned Windows runner claims and real loopback workflow TLS',
    verification, installedWithoutBinding: installationProof.evidence, bindingWithoutRecovery: lagging.evidence,
    deployment: deploymentProof.evidence, rollback: rollbackProof.evidence,
  }, null, 2) + '\n');
  winrm = true;
  winrmEnabled = false;
  publishHost();
  const winrmRequest = { ...deployRequest, binding: iisBindingId(winrmBinding), reason: 'Replace the WinRM HTTPS certificate' };
  assert.throws(() => deployments.propose(target, operator, winrmRequest), /enabled named WinRM/);
  winrmEnabled = true;
  await delay(5);
  publishHost();
  assert.ok(deployments.view(target).hosts[0].bindings.some(row => row.id === winrmRequest.binding && row.listener === 'winrm'));
  const winrmDeploy = deployments.propose(target, operator, winrmRequest).proposal;
  assert.equal(winrmDeploy.binding.listener, 'winrm');
  assert.throws(() => deployments.control(target, winrmDeploy.id, operator, 'queue'), /Independently approve/);
  approveDeployment(winrmDeploy);
  deployments.control(target, winrmDeploy.id, operator, 'queue');
  const checkWriter = (intent, drift = false) => {
    if (process.env.TRUSTSPAN_TEST_WINDOWS_TLS_HELPER !== '1') return;
    const script = fileURLToPath(new URL('../../src/trust-iis-deployment.ps1', import.meta.url));
    const fixture = write('winrm-write.ps1', `
      param($ScriptPath, $Trace, $Drift, $IntentPath)
      $ErrorActionPreference = 'Stop'
      $fixture = Get-Content -LiteralPath $IntentPath -Raw | ConvertFrom-Json
      function Get-WSManInstance {
        param($ResourceURI, [switch]$Enumerate)
        if ($ResourceURI -ne 'winrm/config/listener' -or -not $Enumerate) { throw 'Wrong listener scope' }
        [pscustomobject]@{ Address = '*'; Transport = 'HTTPS'; Port = '5986'; Enabled = 'true'; Hostname = $fixture.binding.hostname;
          CertificateThumbprint = $(if ($Drift -eq 'true') { 'c' * 40 } else { 'a' * 40 }) }
      }
      function Get-ChildItem {
        param($LiteralPath)
        if ($LiteralPath -ne 'Cert:\\LocalMachine\\My') { throw 'Wrong certificate store' }
        foreach ($leaf in @(@{ Hash = $fixture.before; Thumbprint = 'a' * 40 }, @{ Hash = $fixture.after; Thumbprint = 'b' * 40 })) {
          $storeEntry = [pscustomobject]@{ Hash = $leaf.Hash; Thumbprint = $leaf.Thumbprint; HasPrivateKey = $true }
          Add-Member -InputObject $storeEntry -MemberType ScriptMethod -Name GetCertHashString -Value { return $this.Hash }
          $storeEntry
        }
      }
      function Set-WSManInstance {
        param($ResourceURI, $SelectorSet, $ValueSet)
        if ($ResourceURI -ne 'winrm/config/listener' -or $SelectorSet.Count -ne 2 -or $SelectorSet.Address -ne '*' -or
            $SelectorSet.Transport -ne 'HTTPS' -or $ValueSet.Count -ne 1 -or $ValueSet.CertificateThumbprint -ne ('b' * 40)) {
          throw 'Unexpected WinRM write'
        }
        Add-Content -LiteralPath $Trace -Value 'thumbprint'
      }
      & $ScriptPath
      [IO.File]::WriteAllText($Trace + '.diagnostic', ($Error | Out-String))
    `);
    const actualHost = execFileSync('pwsh', ['-NoProfile', '-NonInteractive', '-Command',
      "$p=[Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties(); $n=$p.HostName.TrimEnd('.'); " +
      "$d=$p.DomainName.Trim('.'); if ($d -and -not $n.Contains('.')) { $n += '.'+$d }; $n.ToLowerInvariant()"
    ], { encoding: 'utf8', windowsHide: true }).trim();
    const body = JSON.stringify({ ...intent, hostname: actualHost });
    const intentFile = write('winrm-write-intent.json', body);
    const trace = write('winrm-writer-trace.txt', '');
    const output = execFileSync('pwsh', ['-NoProfile', '-NonInteractive', '-File', fixture, '-ScriptPath', script, '-Trace', trace,
      '-Drift', String(drift), '-IntentPath', intentFile], { input: body, encoding: 'utf8', windowsHide: true });
    assert.equal(JSON.parse(output).execution, drift ? 'held' : 'returned', read('winrm-writer-trace.txt.diagnostic'));
    assert.equal(read('winrm-writer-trace.txt').trim(), drift ? '' : 'thumbprint');
  };
  const writerIntent = { hostname, action: 'deploy', binding: winrmBinding, before: oldDigest, after: nextDigest,
    certificate: newLeaf.raw.toString('base64') };
  checkWriter(writerIntent, true);
  checkWriter(writerIntent);
  const winrmInstalled = await runIis('apply', winrmDeploy.id, intent => {
    assert.deepEqual(intent.binding, winrmBinding);
    assert.equal(intent.certificate, newLeaf.raw.toString('base64'));
    configured = newLeaf;
    return { execution: 'returned' };
  });
  assert.equal(winrmInstalled.status, 'configured');
  assert.equal(winrmInstalled.readback.servedFingerprint, oldDigest);
  serving = newLeaf;
  await runIis('inspect', winrmDeploy.id, () => assert.fail('Inspection must be read-only'));
  const exactEndpoint = { hostname: host, port: 5986, operation: 'wsman-identify' };
  await serveLeaf('renewed', version, { ...exactEndpoint, port: 443 });
  const wrongEndpoint = deployments.report(target, winrmDeploy.id);
  assert.equal(iisVerify(wrongEndpoint).client, 'unverified', 'Another HTTPS port cannot verify WinRM');
  const forged = openSignedEnvelope(wrongEndpoint.evidence, 'iis-deployment-report', [scope.coordinator]).payload;
  forged.observations[0].paths[0].locations[0].endpoint.port = 5986;
  assert.throws(() => iisVerify({ evidence: seal(forged, coordinator.privateKey) }), /HTTPS endpoint differs from the signed probe/);
  await serveLeaf('renewed', version, exactEndpoint);
  const winrmProof = deployments.report(target, winrmDeploy.id);
  assert.equal(iisVerify(winrmProof).client, 'verified');
  publishHost();
  const winrmRollback = deployments.propose(target, operator, { ...winrmRequest, rollbackOf: winrmDeploy.id,
    reason: 'Restore the previous WinRM HTTPS certificate' }).proposal;
  approveDeployment(winrmRollback);
  deployments.control(target, winrmRollback.id, operator, 'queue');
  await runIis('apply', winrmRollback.id, intent => {
    assert.equal(intent.action, 'rollback');
    assert.deepEqual(intent.binding, winrmBinding);
    checkWriter(intent);
    configured = serving = oldLeaf;
    return { execution: 'returned' };
  });
  await serveLeaf('initial', version, exactEndpoint);
  const winrmRollbackProof = deployments.report(target, winrmRollback.id);
  assert.equal(iisVerify(winrmRollbackProof).client, 'verified');
  assert.equal(installed.length, 2);
  winrmEnabled = false;
  await delay(5);
  assert.equal((await runIis('inspect', winrmRollback.id)).status, 'drifted');
  assert.equal(iisVerify(deployments.report(target, winrmRollback.id)).client, 'unverified');
  if (process.env.TRUSTSPAN_WINRM_DEPLOYMENT_EVIDENCE) writeFileSync(process.env.TRUSTSPAN_WINRM_DEPLOYMENT_EVIDENCE, JSON.stringify({
    source: 'Simulated AD CS and WinRM writes with signed runner claims and loopback TLS at a fixture-mapped workflow endpoint',
    verification, wrongEndpoint: wrongEndpoint.evidence, deployment: winrmProof.evidence, rollback: winrmRollbackProof.evidence,
  }, null, 2) + '\n');

  topology.enrollWindowsBatch(target, 'operator', topology.map(target).revision,
    [{ host, service: to.id, signer: evidenceKeyId(intruder.publicKey), maxAgeSeconds: 900 }]);
  const dc = topology.map(target).windowsStores.find(row => row.host === host);
  const endpoints = [[636, 'directory'], [3269, 'catalog']].map(([port, id]) => {
    const endpoint = { hostname: host, port, operation: 'ldaps-root-dse' };
    const from = { id: 'entry:' + id, name: 'Directory client' };
    const edge = { id: hash({ from: from.id, to: to.id }), from, to, sources: ['manual'] };
    return { id, endpoint, edge, policy: hash(id + ' client policy') };
  });
  const previousDiscovery = trust.snapshot(target).workflows;
  trust.discover(target, { workflows: [...previousDiscovery, ...endpoints.map(({ id, edge }) =>
    ({ id, name: 'AD DS ' + id, entry: to, edges: [edge] }))], unmatched: [] });
  const enrollEndpoint = item => {
    item.version = trust.confirm(target, item.id, operator.id, {
      snapshot: hash(trust.snapshot(target)), requiredPaths: [item.edge.id], successCriterion: 'Read the enrolled directory root DSE',
      maxAgeSeconds: 120, vantages: { [item.edge.id]: [{ id: location, signer: evidenceKeyId(observer.publicKey), endpoint: item.endpoint }] },
    }).version;
    trust.monitor(target, item.id, operator.id, { version: item.version, policy: item.policy });
  };
  enrollEndpoint(endpoints[0]);
  const adDsBinding = { site: 'AD DS NTDS', ip: '*', port: 636, hostname: host, mode: 'ip', store: 'NTDS-My', listener: 'ldaps' };
  const raw = leaf => leaf.raw.toString('base64');
  let ntds = [oldLeaf];
  let directoryLeaf = oldLeaf;
  let catalogLeaf = oldLeaf;
  const rawAdDs = () => ({ host, stores: [
    { name: 'My', state: 'current', certificates: [oldLeaf, newLeaf].map(raw) }, { name: 'Root', state: 'current', certificates: [] },
    { name: 'NTDS-My', state: 'current', certificates: ntds.map(raw) },
  ], ldaps: { state: 'current', bindings: [[636, 'AD DS LDAPS', directoryLeaf], [3269, 'AD DS Global Catalog', catalogLeaf]]
    .map(([port, site, leaf]) => ({ site, ip: '*', port, hostname: host, mode: 'ip', store: null, configured: null,
      local: raw(leaf), probeAddress: '127.0.0.1' })) } });
  const publishAdDs = () => topology.publishWindowsStores(target, signWindowsStores({ targetSha256: scope.selected.targetSha256,
    enrollment: dc.id, revision: dc.revision }, rawAdDs(), intruder.privateKey));
  publishAdDs();
  const adDsRequest = { host: dc.id, binding: iisBindingId(adDsBinding), issuance: renewal.id, rollbackOf: null, reason: 'Deploy the AD DS replacement certificate' };
  assert.throws(() => deployments.propose(target, operator, adDsRequest), /Enroll every observed AD DS TLS port/);
  enrollEndpoint(endpoints[1]);
  const adDsDeploy = deployments.propose(target, operator, adDsRequest).proposal;
  assert.deepEqual(adDsDeploy.impact.map(item => item.endpoint.port).sort((a, b) => a - b), [636, 3269]);
  assert.throws(() => deployments.control(target, adDsDeploy.id, operator, 'queue'), /Independently approve/);
  approveDeployment(adDsDeploy);
  deployments.control(target, adDsDeploy.id, operator, 'queue');
  const dcRunner = { ...runnerConfig, hostname: host, signingKeyFile: write('domain-controller.pem', intruder.privateKey) };
  const runAdDs = (operation, proposal, apply = () => assert.fail('Inspection must be read-only')) => runIisDeployment(operation, dcRunner, proposal.id, {
    collect: rawAdDs, apply, fetcher(url, input) {
      const action = url.searchParams.get('operation');
      const document = JSON.parse(input.body);
      return Response.json(action === 'result' ? deployments.observe(target, document) : deployments.grant(target, action, document));
    },
  });
  await runAdDs('apply', adDsDeploy, intent => {
    assert.deepEqual(intent.ports, [636, 3269]);
    assert.deepEqual(intent.binding, adDsBinding);
    assert.equal(intent.certificate, raw(newLeaf));
    ntds = [oldLeaf, newLeaf];
    return { execution: 'uncertain' };
  });
  const partialStore = deployments.report(target, adDsDeploy.id);
  assert.equal(iisVerify(partialStore).provider, 'uncertain');
  assert.equal(iisVerify(partialStore).client, 'unverified');
  await assert.rejects(runAdDs('apply', adDsDeploy, () => assert.fail('An uncertain store change cannot dispatch twice')), /only be claimed once/);
  ntds = [newLeaf];
  directoryLeaf = newLeaf;
  await runAdDs('inspect', adDsDeploy);
  const client = (item, leaf) => serveLeaf(leaf, item.version, item.endpoint,
    { workflow: item.id, path: item.edge.id, policy: item.policy, vantage: location });
  for (const item of endpoints) await client(item, 'renewed');
  const staleCatalog = deployments.report(target, adDsDeploy.id);
  assert.equal(iisVerify(staleCatalog).local, 'unverified');
  assert.equal(iisVerify(staleCatalog).client, 'unverified', 'Client checks cannot override stale local AD DS evidence');
  catalogLeaf = newLeaf;
  await runAdDs('inspect', adDsDeploy);
  const adDsProof = deployments.report(target, adDsDeploy.id);
  assert.equal(iisVerify(adDsProof).client, 'verified');
  publishAdDs();
  const adDsRollback = deployments.propose(target, operator, { ...adDsRequest, rollbackOf: adDsDeploy.id,
    reason: 'Restore the retained AD DS certificate' }).proposal;
  approveDeployment(adDsRollback);
  deployments.control(target, adDsRollback.id, operator, 'queue');
  await runAdDs('apply', adDsRollback, intent => {
    assert.equal(intent.action, 'rollback');
    assert.equal(intent.certificate, raw(oldLeaf));
    ntds = [oldLeaf];
    directoryLeaf = catalogLeaf = oldLeaf;
    return { execution: 'returned' };
  });
  await client(endpoints[0], 'initial');
  const incompleteRollback = deployments.report(target, adDsRollback.id);
  assert.equal(iisVerify(incompleteRollback).client, 'unverified', 'A fresh LDAPS result cannot prove a Global Catalog rollback');
  await client(endpoints[1], 'initial');
  const adDsRollbackProof = deployments.report(target, adDsRollback.id);
  assert.equal(iisVerify(adDsRollbackProof).client, 'verified');
  if (process.env.TRUSTSPAN_ADDS_DEPLOYMENT_EVIDENCE) writeFileSync(process.env.TRUSTSPAN_ADDS_DEPLOYMENT_EVIDENCE, JSON.stringify({
    source: 'Simulated AD CS and NTDS writes with signed runner claims and real TLS on fixture-mapped endpoints',
    verification, partialStore: partialStore.evidence, staleCatalog: staleCatalog.evidence, deployment: adDsProof.evidence,
    incompleteRollback: incompleteRollback.evidence, rollback: adDsRollbackProof.evidence,
  }, null, 2) + '\n');
  console.log('Verified approved IIS, WinRM, and AD DS installation, exact client endpoint proof, and independently approved rollback.');
  await assert.rejects(actions.propose(target, operator, intent), /already issued a certificate for the proposed key/);
  const heldIntent = { ...intent, csr: read('wrong-template.csr') };
  const held = (await actions.propose(target, operator, heldIntent)).proposal;
  actions.approve(target, held.id, approver, signApproval(held));
  actions.control(target, held.id, operator, 'queue');
  assert.equal((await run('submit', held.id, null, input => {
    assert.equal(input.issuer, held.issuer);
    return { status: 'blocked', requestId: null, certificate: null };
  })).status, 'provider-held');
  assert.equal(verify(actions.report(target, held.id)).provider, 'provider-held');
  const restored = (await actions.propose(target, operator, heldIntent)).proposal;
  actions.approve(target, restored.id, approver, signApproval(restored));
  actions.control(target, restored.id, operator, 'queue');
  db.prepare('INSERT INTO restore_guard VALUES (1,?,?,?,?,?)').run(hash('snapshot'), hash('new generation'), at(), at(), '{}');
  assert.throws(() => actions.grant(target, 'submit', makeClaim(restored, runner.privateKey)), /coordinator generation changed/);
  assert.equal(actions.control(target, restored.id, operator, 'cancel').status, 'cancelled');
  if (process.env.TRUSTSPAN_ADCS_ACTION_EVIDENCE) writeFileSync(process.env.TRUSTSPAN_ADCS_ACTION_EVIDENCE, JSON.stringify({
    source: 'Simulated AD CS dispositions, real PKCS #10 CSRs, issued X.509 certificates, and local TLS observations',
    verification, beforeClientProof: pending.evidence, issuance: issued.evidence,
    renewalWithPredecessorStillServed: previousStillServed.evidence, renewal: recovered.evidence,
  }, null, 2) + '\n');
  console.log('Verified delegated AD CS issuance and renewal, signed runner claims, pending and ambiguous retrieval, exact template and key checks, and live TLS recovery.');
} finally {
  db.close();
}
