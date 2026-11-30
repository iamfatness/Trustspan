import assert from 'node:assert/strict';
import { spawn, execFileSync } from 'node:child_process';
import { createPublicKey, generateKeyPairSync, randomBytes } from 'node:crypto';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { setTimeout as wait } from 'node:timers/promises';
import { pathToFileURL } from 'node:url';
import { inventoryStatement } from '../../src/release-inventory.mjs';
import { digest, measurement, nonce, seal, target } from '../../src/operator-evidence.mjs';

const dir = mkdtempSync(join(tmpdir(), 'trustspan-console-'));
const key = () => generateKeyPairSync('ed25519', { privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  publicKeyEncoding: { type: 'spki', format: 'pem' } });
const observer = key();
const reviewer = key();
const coordinator = key();
const roles = { operator: randomBytes(32).toString('hex'), approver: randomBytes(32).toString('hex') };
const manifest = { schemaVersion: 1, targetId: 'console-fixture', environment: 'staging-console', topology: 'operator-runner',
  profile: 'gateway-tls', policySha256: 'a'.repeat(64) };
const selected = target(manifest);
const trust = { schemaVersion: 1, environment: manifest.environment, targetSha256: selected.targetSha256,
  evidenceKeys: [observer.publicKey], approvalKeys: [reviewer.publicKey], maxObservationAgeSeconds: 600, maxApprovalAgeSeconds: 1200 };
const verification = { manifest, trust, mode: 'report', deploymentBinding: null, coordinatorKey: coordinator.publicKey };
function put(name, value) { const path = join(dir, name); writeFileSync(path, typeof value === 'string' ? value : JSON.stringify(value)); return path; }
const config = put('config.json', { schemaVersion: 1, principals: Object.entries(roles).map(([role, token]) => ({
  id: role + '-console', role, targets: [manifest.targetId], tokenSha256: digest(token), approvalKeyId:
    role === 'approver' ? digest(createPublicKey(reviewer.publicKey).export({ type: 'spki', format: 'der' })) : null,
})), targets: [{ verification, coordinatorKeyPath: put('coordinator.pem', coordinator.privateKey), argo: null }] });
const verify = put('verification.json', verification);
const approveKey = put('approve.pem', reviewer.privateKey);
const port = 35621;
const server = spawn(process.execPath, ['src/release-server.mjs', config, join(dir, 'test.sqlite')],
  { env: { ...process.env, TRUSTSPAN_PORT: String(port) }, windowsHide: true, stdio: ['ignore', 'ignore', 'inherit'] });
const base = 'http://127.0.0.1:' + port;
const until = async fn => {
  for (let attempt = 0; attempt < 100; attempt += 1) {
    const value = await fn();
    if (value) return value;
    await wait(150);
  }
  throw new Error('Timed out in console smoke test');
};
let browser;
try {
  await until(async () => (await fetch(base + '/health').catch(() => null))?.ok);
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
  const proposed = await fetch(endpoint, { method: 'POST', headers: { authorization: 'Bearer ' + roles.operator,
    'content-type': 'application/json', 'idempotency-key': digest(nonce()) },
    body: JSON.stringify({ target: selected.targetId, proposal: { baseline: observation('baseline'), candidate: observation('promotion'),
      baselineGit: source, candidateGit: source, sourceCommit: source, expectedRevision: revision } }) });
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
  await page.getByRole('button', { name: 'Certificate inventory' }).click();
  await page.getByRole('heading', { name: 'Certificate inventory' }).waitFor();
  assert.match(await page.locator('#inventory-targets').innerText(), /platform-team/);
  assert.match(await page.locator('#inventory-targets').innerText(), /hybrid served leaf\s+different/);
  await page.getByRole('button', { name: 'Releases' }).click();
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
  console.log('Chrome verified role login, signed approval, decision history, and mobile layout. The PR check verified the exact source revision.');
} finally {
  await browser?.close();
  server.kill();
}
