import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { freshness, openSignedEnvelope, seal } from './operator-evidence.mjs';
import { verificationScope } from './release-journal.mjs';
import { requireShape, sha256 } from './release-state.mjs';
import { dnsChangeApproval } from './trust-dns-actions.mjs';
import { windowsDnsChangeScope, windowsDnsReadback } from './trust-windows-dns.mjs';

function localChange(proposal, operation) {
  assert.equal(process.platform, 'win32', 'Run the action on the enrolled Windows DNS server');
  const file = fileURLToPath(new URL('./trust-windows-dns-action.ps1', import.meta.url));
  const result = spawnSync('pwsh.exe', ['-NoProfile', '-NonInteractive', '-File', file], {
    input: JSON.stringify({ operation, proposal }), timeout: 100_000, encoding: 'utf8', maxBuffer: 65536, windowsHide: true,
  });
  assert.ok(!result.error && result.status === 0, 'Windows DNS did not return a result');
  return JSON.parse(result.stdout.replace(/^\uFEFF/, ''));
}

export async function runWindowsDnsAction(operation, config, id, { fetcher = fetch, change = localChange } = {}) {
  assert.ok(['apply', 'inspect'].includes(operation), 'Choose apply or read-only inspection');
  assert.match(id, sha256);
  requireShape(config, ['coordinatorOrigin', 'tokenEnv', 'verificationFile', 'signingKeyFile', 'stateDirectory', 'server']);
  const origin = new URL(config.coordinatorOrigin);
  assert.ok(origin.href === origin.origin + '/' && (origin.protocol === 'https:' || origin.protocol === 'http:' && origin.hostname === '127.0.0.1'),
    'Use an HTTPS coordinator or loopback');
  const scope = verificationScope(JSON.parse(readFileSync(config.verificationFile, 'utf8')));
  const token = process.env[config.tokenEnv];
  assert.ok(token, 'Set the enrolled Windows DNS collector bearer');
  const key = readFileSync(config.signingKeyFile);
  const nonce = randomBytes(32).toString('hex');
  const targetSha256 = scope.selected.targetSha256;
  async function send(action, document) {
    const url = new URL('/api/v1/trust-settings/' + scope.selected.targetId + '/windows-dns-runner', origin);
    url.searchParams.set('operation', action);
    const response = await fetcher(url, { method: 'POST', redirect: 'error', signal: AbortSignal.timeout(15_000),
      headers: { authorization: 'Bearer ' + token, 'content-type': 'application/json' }, body: JSON.stringify(document) });
    assert.ok(response.ok, 'Coordinator rejected Windows DNS ' + action + ' with HTTP ' + response.status);
    return response.json();
  }
  const request = seal({ schemaVersion: 1, kind: 'windows-dns-runner-request', actionId: id, targetSha256,
    operation, nonce, at: new Date().toISOString() }, key);
  mkdirSync(config.stateDirectory, { recursive: true });
  const grant = await send(operation, request);
  const { payload } = openSignedEnvelope(grant, 'windows-dns-runner-grant', [scope.coordinator]);
  const { proposal } = payload;
  const { signer } = openSignedEnvelope(request, 'windows-dns-runner-request', scope.trust.evidenceKeys);
  freshness(payload.at, Date.now(), 45);
  assert.ok(payload.schemaVersion === 1 && payload.targetSha256 === targetSha256 && payload.nonce === nonce && payload.operation === operation &&
    proposal.id === id && proposal.provider === 'windows-dns' && proposal.targetSha256 === targetSha256 &&
    proposal.windows.server === config.server && proposal.windows.signer === signer, 'Grant is outside the enrolled Windows DNS server scope');
  windowsDnsChangeScope(proposal);
  dnsChangeApproval(proposal, proposal.at);
  if (operation === 'apply') {
    const { payload: approved, signer: approvalSigner } = openSignedEnvelope(payload.approval.document, 'dns-change-approval', scope.trust.approvalKeys);
    assert.ok(payload.approval.actor !== proposal.operator && approved.at >= proposal.at && approvalSigner !== signer &&
      Date.parse(proposal.at) + scope.trust.maxApprovalAgeSeconds * 1000 >= Date.parse(payload.at));
    freshness(approved.at, Date.parse(payload.at), scope.trust.maxApprovalAgeSeconds);
    assert.deepEqual(approved, dnsChangeApproval(proposal, approved.at));
    writeFileSync(join(config.stateDirectory, id + '.dispatch.json'), JSON.stringify(grant) + '\n', { flag: 'wx' });
  }
  let execution = operation === 'apply' ? 'uncertain' : 'read-only';
  let readback = null;
  try {
    const result = await change(proposal, operation);
    assert.ok(operation === 'apply' ? ['held', 'returned', 'uncertain'].includes(result.execution) : result.execution === 'read-only');
    windowsDnsReadback(proposal, result.readback);
    ({ execution, readback } = result);
  } catch {
    // A failed response may follow a completed write. Read back without dispatching again.
  }
  const receipt = seal({ schemaVersion: 1, kind: 'windows-dns-runner-receipt', actionId: id, targetSha256,
    request, execution, readback, at: new Date().toISOString() }, key);
  const receiptFile = join(config.stateDirectory, id + '.' + nonce + '.result.json');
  writeFileSync(receiptFile, JSON.stringify(receipt) + '\n', { flag: 'wx' });
  try {
    return { ...await send('result', receipt), receiptFile };
  } catch (error) {
    throw new Error('Saved the Windows DNS receipt at ' + receiptFile + '. ' + error.message);
  }
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  try {
    const [operation, file, id, ...extra] = process.argv.slice(2);
    assert.ok(operation && file && id && !extra.length, 'Usage: node src/trust-windows-dns-runner.mjs apply|inspect runner.json change-id');
    process.stdout.write(JSON.stringify(await runWindowsDnsAction(operation, JSON.parse(readFileSync(file, 'utf8')), id)) + '\n');
  } catch (error) {
    process.stderr.write(error.message.split('\n')[0] + '\n');
    process.exitCode = 2;
  }
}
