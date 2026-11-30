import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { freshness, openSignedEnvelope, seal } from './operator-evidence.mjs';
import { verificationScope } from './release-journal.mjs';
import { requireShape, sha256 } from './release-state.mjs';
import { certificate, fingerprint } from './trust-issuer-actions.mjs';
import { directoryLocalMatches, iisBindingId, iisDeploymentApproval, windowsBindings } from './trust-iis-deployment.mjs';
import { signWindowsStores, windowsHostname } from './trust-windows-store.mjs';

function powershell(script, args, input) {
  assert.equal(process.platform, 'win32', 'Run the certificate action on the enrolled Windows host');
  const file = fileURLToPath(new URL(script, import.meta.url));
  const result = spawnSync('pwsh.exe', ['-NoProfile', '-NonInteractive', '-File', file, ...args], {
    input, timeout: 100_000, encoding: 'utf8', maxBuffer: 12 * 1024 * 1024, windowsHide: true,
  });
  assert.ok(!result.error && result.status === 0, 'Windows certificate operation did not return a result');
  return JSON.parse(result.stdout.replace(/^\uFEFF/, ''));
}

function collectLocal(binding) {
  if (binding.listener === 'ldaps') return powershell('./trust-windows-store.ps1', ['-ProbeAdDs']);
  if (binding.listener === 'winrm') return powershell('./trust-windows-store.ps1', ['-ProbeWinRm']);
  return powershell('./trust-windows-store.ps1', ['-InspectIis', '-ProbeIis', '-IisSite', binding.site, '-IisHostname', binding.hostname]);
}

function applyLocal(intent) {
  return powershell('./trust-iis-deployment.ps1', [], JSON.stringify(intent));
}

export async function runIisDeployment(operation, config, id, { fetcher = fetch, collect = collectLocal, apply = applyLocal } = {}) {
  assert.ok(['apply', 'inspect'].includes(operation), 'Choose apply or read-only inspection');
  assert.match(id, sha256);
  requireShape(config, ['coordinatorOrigin', 'tokenEnv', 'verificationFile', 'signingKeyFile', 'stateDirectory', 'hostname']);
  assert.match(config.hostname, windowsHostname);
  const origin = new URL(config.coordinatorOrigin);
  assert.ok(origin.href === origin.origin + '/' && (origin.protocol === 'https:' || origin.protocol === 'http:' && origin.hostname === '127.0.0.1'),
    'Use an HTTPS coordinator or loopback');
  const scope = verificationScope(JSON.parse(readFileSync(config.verificationFile, 'utf8')));
  const token = process.env[config.tokenEnv];
  assert.ok(token, 'Set the enrolled IIS runner bearer');
  const key = readFileSync(config.signingKeyFile);
  const nonce = randomBytes(32).toString('hex');
  const targetSha256 = scope.selected.targetSha256;
  async function send(action, body) {
    const endpoint = new URL('/api/v1/trust-settings/' + scope.selected.targetId + '/iis-runner', origin);
    endpoint.searchParams.set('operation', action);
    const response = await fetcher(endpoint, { method: 'POST', redirect: 'error', signal: AbortSignal.timeout(15_000),
      headers: { authorization: 'Bearer ' + token, 'content-type': 'application/json' }, body: JSON.stringify(body) });
    assert.ok(response.ok, 'Coordinator rejected IIS ' + action + ' with HTTP ' + response.status);
    return response.json();
  }
  mkdirSync(config.stateDirectory, { recursive: true });
  const claim = seal({ schemaVersion: 1, kind: 'iis-deployment-request', actionId: id, operation, targetSha256, nonce, at: new Date().toISOString() }, key);
  const grant = await send(operation, claim);
  const { payload } = openSignedEnvelope(grant, 'iis-deployment-grant', [scope.coordinator]);
  const { proposal } = payload;
  freshness(payload.at, Date.now(), 45);
  iisDeploymentApproval(proposal, proposal.at);
  const { signer } = openSignedEnvelope(claim, 'iis-deployment-request', scope.trust.evidenceKeys);
  assert.ok(payload.nonce === nonce && payload.operation === operation && payload.targetSha256 === targetSha256 &&
    proposal.id === id && proposal.targetSha256 === targetSha256 && proposal.host.signer === signer && proposal.host.hostname === config.hostname &&
    iisBindingId(proposal.binding) === proposal.bindingId, 'Grant is outside the requested deployment and host scope');
  const hostConfig = { targetSha256, enrollment: proposal.host.id, revision: proposal.host.revision };
  async function observe() {
    try {
      const raw = await collect(proposal.binding);
      if (raw.host !== config.hostname) return null;
      return signWindowsStores(hostConfig, raw, key);
    } catch {
      return null;
    }
  }
  let execution = 'read-only';
  let evidence;
  if (operation === 'apply') {
    const { payload: signedApproval } = openSignedEnvelope(payload.approval.document, 'iis-deployment-approval', scope.trust.approvalKeys);
    assert.ok(payload.approval.actor !== proposal.operator && signedApproval.at >= proposal.at);
    freshness(signedApproval.at, Date.parse(payload.at), scope.trust.maxApprovalAgeSeconds);
    assert.deepEqual(signedApproval, iisDeploymentApproval(proposal, signedApproval.at));
    const leaf = certificate(payload.certificate);
    assert.equal(fingerprint(leaf), proposal.after);
    writeFileSync(join(config.stateDirectory, id + '.dispatch.json'), JSON.stringify(grant) + '\n', { flag: 'wx' });
    const preflight = await observe();
    const observed = preflight ? openSignedEnvelope(preflight, 'windows-stores', scope.trust.evidenceKeys).payload.inventory : null;
    const directory = proposal.binding.listener === 'ldaps';
    const row = observed && windowsBindings(observed).find(binding => iisBindingId(binding) === proposal.bindingId);
    const ports = directory ? [...new Set(proposal.impact.map(check => check.endpoint.port))].sort((a, b) => a - b) : null;
    execution = 'held';
    evidence = preflight;
    const directoryMatches = !directory || observed?.ldaps?.bindings.every(binding =>
      !binding.local || (ports.includes(binding.port) && [proposal.before, proposal.after].includes(binding.local.sha256)));
    if (row?.configured?.sha256 === proposal.before && row.store === proposal.binding.store && directoryMatches &&
        (proposal.action === 'rollback' || (directory ? directoryLocalMatches(observed.ldaps.bindings, proposal.impact, proposal.before) :
          row.local?.sha256 === proposal.before))) {
      try {
        const result = await apply({ hostname: config.hostname, action: proposal.action, binding: proposal.binding,
          before: proposal.before, after: proposal.after, certificate: leaf.raw.toString('base64'), ...(directory && { ports }) });
        assert.ok(['returned', 'held', 'uncertain'].includes(result.execution));
        execution = result.execution;
      } catch {
        execution = 'uncertain';
      }
      evidence = await observe();
    }
  } else evidence = await observe();
  const receipt = seal({ schemaVersion: 1, kind: 'iis-deployment-receipt', actionId: id, operation,
    targetSha256, nonce, execution, evidence, at: new Date().toISOString() }, key);
  const file = join(config.stateDirectory, id + '.' + nonce + '.result.json');
  writeFileSync(file, JSON.stringify(receipt) + '\n', { flag: 'wx' });
  try {
    return { ...await send('result', receipt), receiptFile: file };
  } catch (error) {
    throw new Error('Saved the IIS receipt at ' + file + '. ' + error.message);
  }
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  try {
    const [operation, file, id, ...extra] = process.argv.slice(2);
    assert.ok(operation && file && id && !extra.length, 'Usage: node src/trust-iis-runner.mjs apply|inspect runner.json deployment-id');
    process.stdout.write(JSON.stringify(await runIisDeployment(operation, JSON.parse(readFileSync(file, 'utf8')), id)) + '\n');
  } catch (error) {
    process.stderr.write(error.message.split('\n')[0] + '\n');
    process.exitCode = 2;
  }
}
