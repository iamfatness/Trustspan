import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { digest, freshness, openSignedEnvelope, seal } from './operator-evidence.mjs';
import { verificationScope } from './release-journal.mjs';
import { identifier, requireShape, sha256 } from './release-state.mjs';
import { adcsApproval } from './trust-adcs-actions.mjs';

function windowsEnrollment(intent) {
  assert.equal(process.platform, 'win32', 'Run the AD CS enrollment client on Windows');
  const script = fileURLToPath(new URL('./trust-adcs-enrollment.ps1', import.meta.url));
  const output = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-File', script],
    { input: JSON.stringify(intent), encoding: 'utf8', timeout: 60_000, maxBuffer: 128 * 1024, windowsHide: true });
  if (output.error || output.status !== 0) {
    // The CA can accept the request before the Windows client loses its response.
    return { status: 'uncertain', requestId: null, certificate: null };
  }
  return JSON.parse(output.stdout);
}

export async function runAdcsEnrollment(mode, config, id, requestId, { fetcher = fetch, enroll = windowsEnrollment } = {}) {
  assert.ok(['submit', 'retrieve'].includes(mode), 'Choose submission or read-only retrieval');
  assert.match(id, sha256);
  assert.ok(mode === 'submit' ? requestId === null : /^[1-9][0-9]{0,9}$/.test(requestId), 'Provide the existing CA request ID for retrieval');
  requireShape(config, ['coordinatorOrigin', 'tokenEnv', 'verificationFile', 'signingKeyFile', 'stateDirectory', 'ca', 'template']);
  const origin = new URL(config.coordinatorOrigin);
  assert.ok(origin.href === origin.origin + '/' &&
    (origin.protocol === 'https:' || (origin.protocol === 'http:' && origin.hostname === '127.0.0.1')), 'Use an HTTPS coordinator or loopback');
  const token = process.env[config.tokenEnv];
  assert.ok(token, 'Set the Windows action runner bearer token');
  const scope = verificationScope(JSON.parse(readFileSync(config.verificationFile, 'utf8')));
  assert.match(scope.selected.targetId, identifier);
  const privateKey = readFileSync(config.signingKeyFile);
  const nonce = randomBytes(32).toString('hex');
  const post = async (action, body) => {
    const endpoint = new URL('/api/v1/trust-settings/' + scope.selected.targetId + '/adcs-runner', origin);
    endpoint.searchParams.set('operation', action);
    const response = await fetcher(endpoint, { method: 'POST', redirect: 'error', signal: AbortSignal.timeout(15000),
      headers: { authorization: 'Bearer ' + token, 'content-type': 'application/json' }, body: JSON.stringify(body) });
    assert.ok(response.ok, 'Coordinator rejected AD CS ' + action + ' with HTTP ' + response.status);
    return response.json();
  };
  mkdirSync(config.stateDirectory, { recursive: true });
  const claim = { schemaVersion: 1, kind: 'adcs-runner-request', action: mode, id, targetSha256: scope.selected.targetSha256,
    at: new Date().toISOString(), nonce, requestId };
  const signedClaim = seal(claim, privateKey);
  const grant = await post(mode, signedClaim);
  const { payload } = openSignedEnvelope(grant, 'adcs-runner-grant', [scope.coordinator]);
  const { proposal } = payload;
  freshness(payload.at, Date.now(), 45);
  adcsApproval(proposal, proposal.at);
  assert.equal(proposal.id, id);
  assert.equal(proposal.targetSha256, scope.selected.targetSha256);
  assert.equal(payload.targetSha256, claim.targetSha256);
  assert.equal(payload.action, mode);
  assert.equal(payload.nonce, nonce);
  assert.equal(payload.requestId, requestId);
  assert.equal(proposal.ca.toLowerCase(), config.ca.toLowerCase(), 'Grant targets a different Windows CA');
  assert.equal(proposal.template, config.template, 'Grant targets a different Windows enrollment template');
  const signer = openSignedEnvelope(signedClaim, 'adcs-runner-request', scope.trust.evidenceKeys).signer;
  assert.equal(proposal.runner, signer, 'Grant targets another Windows runner');
  let csr = null;
  if (mode === 'submit') {
    const reviewed = openSignedEnvelope(payload.approval.document, 'adcs-action-approval', scope.trust.approvalKeys).payload;
    assert.ok(payload.approval.actor !== proposal.operator && reviewed.at >= proposal.at);
    freshness(reviewed.at, Date.parse(payload.at), scope.trust.maxApprovalAgeSeconds);
    assert.deepEqual(reviewed, adcsApproval(proposal, reviewed.at), 'The runner grant includes approval for a different request');
    csr = payload.csr.replace(/-----[^\n]+-----|\s/g, '');
    assert.equal(digest(Buffer.from(csr, 'base64')), proposal.replacement.csrSha256, 'Grant contains a different certificate request');
    writeFileSync(join(config.stateDirectory, id + '.dispatch.json'), JSON.stringify(grant) + '\n', { flag: 'wx' });
  }
  const result = await enroll({ ca: proposal.ca, issuer: proposal.issuer, template: proposal.template, mode, csr, requestId });
  const at = new Date().toISOString();
  requireShape(result, ['status', 'requestId', 'certificate']);
  const receipt = seal({ schemaVersion: 1, kind: 'adcs-runner-result', id, targetSha256: claim.targetSha256,
    at, mode, nonce, ...result }, privateKey);
  const receiptPath = join(config.stateDirectory, id + '.' + nonce + '.result.json');
  writeFileSync(receiptPath, JSON.stringify(receipt) + '\n', { flag: 'wx' });
  try {
    return { ...await post('result', receipt), receiptPath };
  } catch (error) {
    throw new Error('Saved Windows result at ' + receiptPath + (result.requestId ? ' for CA request ' + result.requestId : '') + '. ' + error.message);
  }
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  const [mode, file, id, requestId, ...extra] = process.argv.slice(2);
  try {
    assert.ok(mode && file && id && !extra.length, 'Usage: node src/trust-adcs-runner.mjs submit|retrieve runner.json action-id [ca-request-id]');
    const config = JSON.parse(readFileSync(file, 'utf8'));
    process.stdout.write(JSON.stringify(await runAdcsEnrollment(mode, config, id, requestId ?? null)) + '\n');
  } catch (error) {
    process.stderr.write(error.message.split('\n')[0] + '\n');
    process.exitCode = 2;
  }
}
