import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { promisify } from 'node:util';
import { digest, nonce, readJson } from '../../src/operator-evidence.mjs';
import { gitCommit, hash } from '../../src/release-state.mjs';
import { runOwnedArgoRollout } from './argo-rollout.mjs';

const run = promisify(execFile);
const [root, destination, ordinal, mode = 'all', selectedTarget] = process.argv.slice(2);
assert.ok(['1', '2', '3'].includes(ordinal));
assert.ok(selectedTarget === undefined || (mode === 'rsa' && ['stage-east', 'stage-west'].includes(selectedTarget)));
const sourceCommit = process.env.GITHUB_SHA ?? (await run('git', ['rev-parse', 'HEAD'])).stdout.trim();
assert.match(sourceCommit, gitCommit);
const location = resolve(root);
const output = resolve(destination);
mkdirSync(output, { recursive: true });
const context = process.env.TRUSTSPAN_CONTEXT ?? 'kind-trustspan-release';
const service = 'http://127.0.0.1:' + (process.env.TRUSTSPAN_PORT ?? '8788');
const reports = [];
const payload = document => JSON.parse(Buffer.from(document.payload, 'base64url'));
const continuity = {};
const git = variant => readFileSync(join(location, variant + '.git'), 'utf8').trim();
const stored = (target, name) => join(location, target, name);
let coordinator;
let forward;
const children = new Set();

function child(command, args, capture = false, env) {
  const process = spawn(command, args, { env, stdio: capture ? ['ignore', 'ignore', 'inherit'] : 'ignore' });
  children.add(process);
  process.once('exit', () => children.delete(process));
  process.once('error', () => children.delete(process));
  return process;
}

async function stop(process, signal = 'SIGTERM') {
  if (!process || process.exitCode !== null || process.signalCode !== null) return;
  const ended = once(process, 'exit');
  process.kill(signal);
  await ended;
}

async function until(label, check, timeout = 80000) {
  const end = Date.now() + timeout;
  while (Date.now() < end) {
    const found = await check();
    if (found) return found;
    await delay(300);
  }
  throw new Error('Timed out waiting for ' + label);
}

async function startCoordinator(database = 'release.sqlite') {
  const coordinatorSource = process.env.TRUSTSPAN_PACKAGED_COORDINATOR ?? '.';
  coordinator = child(process.execPath, [join(coordinatorSource, 'src/release-server.mjs'), join(location, 'coordinator.json'), join(location, database)], true,
    { ...process.env, KUBECONFIG: join(location, 'coordinator-kubeconfig') });
  await until('the release coordinator', async () => {
    const response = await fetch(service + '/health', { signal: AbortSignal.timeout(1200) }).catch(() => null);
    return response?.ok;
  }, 12000);
}

function kubectl(...args) {
  return run('kubectl', ['--context', context, ...args], { timeout: 100000, maxBuffer: 1024 * 1024 });
}

async function application(target) {
  return JSON.parse((await kubectl('-n', 'argocd', 'get', 'application', target, '-o', 'json')).stdout);
}

async function request(target, role, route = '', body, idempotency = hash(nonce()), status = 200) {
  const token = readFileSync(stored(target, role + '.token'), 'utf8').trim();
  const headers = { authorization: 'Bearer ' + token };
  if (body !== undefined) Object.assign(headers, { 'content-type': 'application/json', 'idempotency-key': idempotency });
  const response = await fetch(service + '/api/v1/releases' + route, { headers, method: body === undefined ? 'GET' : 'POST',
    body: body === undefined ? undefined : JSON.stringify(body), signal: AbortSignal.timeout(12000) });
  const data = await response.json();
  assert.equal(response.status, status, route + ': ' + (data.error ?? 'unexpected HTTP status'));
  return data;
}

async function approve(target, id) {
  const path = '/' + id;
  const req = await request(target, 'approver', path + '/approval-request');
  const file = join(location, 'approval-request.json');
  writeFileSync(file, JSON.stringify(req), { mode: 0o600 });
  const { stdout } = await run(process.execPath, ['src/release-cli.mjs', 'sign-approval', '--config',
    stored(target, 'verification.json'), '--request', file, '--key', stored(target, 'approver.key')]);
  return request(target, 'approver', path + '/approve', JSON.parse(stdout));
}

async function save(target, item, expected, label) {
  const id = item.releaseId;
  const exported = await request(target, 'reviewer', '/' + id + '/export');
  const verified = await request(target, 'reviewer', '/' + id);
  assert.equal(verified.status, expected);
  const prefix = target + '-' + label;
  const ready = stored(target, 'verification.json');
  const file = join(output, prefix + '.json');
  writeFileSync(file, JSON.stringify(exported, null, 2) + '\n');
  writeFileSync(join(output, target + '-trust.json'), readFileSync(ready));
  const { stdout } = await run(process.execPath, ['src/release-cli.mjs', 'verify', '--config', ready, '--bundle', file]);
  assert.equal(JSON.parse(stdout).status, expected);
  reports.push({ target, label, profile: verified.profile, status: verified.status, finding: verified.finding, verdict: verified.verdict });
}

async function collect(target, policy, phase, revision, adapter, args, workloadGit) {
  const { stdout } = await run(process.execPath, ['src/operator-stage.mjs', 'collect', '--manifest', stored(target, 'manifest.json'),
    '--policy', policy, '--source-commit', sourceCommit, '--phase', phase, '--revision', revision, '--key', stored(target, 'observer.key'),
    '--adapter', process.execPath, '--adapter-arg=' + resolve(adapter), ...args.map(value => '--adapter-arg=' + value),
    ...(workloadGit ? ['--workload-git', workloadGit] : [])],
  { timeout: 195000, maxBuffer: 2 * 1024 * 1024 });
  return JSON.parse(stdout);
}

const propose = (target, proposal, idem) => request(target, 'operator', '', { target, proposal }, idem);
const revisionFor = (target, name) => readFileSync(stored(target, name + '.rev'), 'utf8').trim();

async function gatewayObserve(target, workload, variant, phase, omit = false, onObserved) {
  let forwardTarget = 'deployment/' + workload;
  if (mode === 'rollout') {
    const pod = await until('the staged gateway pod for ' + variant, async () => {
      try {
        const { stdout } = await kubectl('--request-timeout=8s', '-n', target, 'get', 'pods', '-l', 'app=' + workload, '-o', 'json');
        return JSON.parse(stdout).items.find(item => !item.metadata.deletionTimestamp &&
          item.spec.volumes.some(volume => volume.configMap?.name === workload + '-' + variant) &&
          item.status.conditions?.some(condition => condition.type === 'Ready' && condition.status === 'True'));
      } catch (error) {
        if (error.killed || /timeout|deadline exceeded|connection reset by peer/i.test(error.stderr ?? '')) return false;
        throw error;
      }
    }, 120_000);
    forwardTarget = 'pod/' + pod.metadata.name;
  } else {
    await kubectl('-n', target, 'rollout', 'status', 'deployment/' + workload, '--timeout=70s');
  }
  const forwardArgs = ['--context', context, '-n', target, 'port-forward', forwardTarget];
  let gatewayPort = 28444;
  let adminPort = 29901;
  let forwarded = '';
  let diagnostic = '';
  async function startRolloutForward() {
    forwarded = '';
    diagnostic = '';
    forward = spawn('kubectl', [...forwardArgs, '--address', '127.0.0.1', ':8444', ':9901'], { stdio: ['ignore', 'pipe', 'pipe'] });
    forward.on('error', error => { diagnostic = error.message; });
    forward.stdout.on('data', chunk => { forwarded += chunk; });
    forward.stderr.on('data', chunk => { diagnostic = (diagnostic + chunk).slice(-1200); });
    await until('the allocated gateway and admin ports', () => {
      if (forward.exitCode !== null || forward.signalCode) throw new Error('Gateway port-forward ended: ' + diagnostic.trim());
      gatewayPort = forwarded.match(/Forwarding from 127\.0\.0\.1:(\d+) -> 8444\b/)?.[1];
      adminPort = forwarded.match(/Forwarding from 127\.0\.0\.1:(\d+) -> 9901\b/)?.[1];
      return gatewayPort && adminPort;
    }, 30_000);
  }
  async function withGateway(request) {
    for (let attempt = 0; ; attempt++) {
      try {
        return await request(Number(gatewayPort));
      } catch (error) {
        const disconnected = forward.exitCode !== null || forward.signalCode ||
          ['ECONNREFUSED', 'ECONNRESET', 'EPIPE'].includes(error.code);
        if (attempt === 2 || !disconnected) throw error;
        await stop(forward);
        await startRolloutForward();
      }
    }
  }
  try {
    if (mode === 'rollout') await startRolloutForward();
    else forward = child('kubectl', [...forwardArgs, '28444:8444', '29901:9901']);
    const admin = 'http://127.0.0.1:' + adminPort + '/';
    await until('the loopback gateway observer port', async () => {
      if (mode === 'rollout' && (forward.exitCode !== null || forward.signalCode)) throw new Error('Gateway port-forward ended: ' + diagnostic.trim());
      const res = await fetch(admin + 'ready', { signal: AbortSignal.timeout(1200) }).catch(() => null);
      return res?.ok;
    }, mode === 'rollout' ? 30_000 : 10_000);
    const strict = mode === 'rsa';
    if (strict && workload === 'gateway') {
      const app = await application(target);
      assert.equal(app.spec.source.targetRevision, git(variant), 'The requested live Git revision differs');
      assert.equal(app.status?.sync?.revision, git(variant), 'The observed live Git revision differs');
    }
    const policy = strict ? 'policies/operator-rsa-retirement.v1.json' : 'policies/operator-gateway.v1.json';
    const observation = await collect(target, policy, phase, revisionFor(target, variant), 'src/operator-envoy.mjs',
      ['--endpoint', 'https://127.0.0.1:' + gatewayPort + '/fixture', '--admin', admin, '--gateway-ca',
        stored(target, 'pki/gateway.pem'), '--log-program', 'kubectl', '--log-arg=--context', '--log-arg=' + context,
        '--log-arg=-n', '--log-arg=' + target, '--log-arg=logs', '--log-arg=--tail=300', '--log-arg=' + forwardTarget,
        ...(omit ? ['--omit-upstream'] : []), ...(strict ? ['--rsa-retirement'] : [])], strict ? git(variant) : undefined);
    if (onObserved) await onObserved(observation, withGateway);
    return observation;
  } finally {
    await stop(forward);
    forward = null;
  }
}

async function waitRelease(target, id, desired) {
  return until(desired, async () => {
    const record = await request(target, 'reviewer', '/' + id);
    if (record.status === 'rollback-required' && desired !== 'rollback-required') throw new Error('Argo CD reported ' + record.finding);
    return record.status === desired ? record : null;
  });
}

async function restartAfterSubmission(target, id, action, sequence, idempotency, data = {}) {
  await until('the durable Argo CD submission marker', async () => {
    const app = await application(target);
    return app.metadata.annotations?.['trustspan.iamfatness.us/operation'] === id + '-' + sequence;
  });
  await stop(coordinator, 'SIGKILL');
  await startCoordinator();
  assert.equal((await request(target, 'operator', '/' + id + '/' + action, data, idempotency)).releaseId, id);
}

async function gateway(target) {
  const started = Date.now();
  const namespace = JSON.parse((await kubectl('get', 'namespace', target, '-o', 'json')).stdout);
  const initial = await request(target, 'reviewer');
  assert.equal(initial.releases.length, (Number(ordinal) - 1) * 3, 'Release history must persist between rehearsals');
  continuity[target] = { namespace: digest(namespace.metadata.uid), priorReleases: initial.releases.length };
  await until('Argo synchronizes the baseline', async () => {
    const app = await application(target);
    return app.status?.sync?.revision === git('baseline') && app.status.sync.status === 'Synced';
  });
  await kubectl('-n', target, 'rollout', 'restart', 'deployment/preview-candidate', 'deployment/preview-missing', 'deployment/preview-stale');
  const baseline = await gatewayObserve(target, 'gateway', 'baseline', 'baseline');
  expectPassingObservation(baseline, target + ' live baseline');
  const proposeVariant = async (variant, omit) => propose(target, {
    baseline, sourceCommit, baselineGit: git('baseline'), candidateGit: git(variant), expectedRevision: revisionFor(target, variant),
    candidate: await gatewayObserve(target, omit ? 'preview-missing' : 'preview-' + variant, variant, 'promotion', omit),
  });
  const blocked = await proposeVariant('stale');
  assert.equal(blocked.verdict, 'fail');
  assert.equal(blocked.finding, 'upstream-tls');
  await request(target, 'operator', '/' + blocked.releaseId + '/promote', {}, undefined, 409);
  await save(target, blocked, 'blocked', 'stale');
  const missing = await proposeVariant('candidate', true);
  assert.equal(missing.verdict, 'unknown');
  await save(target, missing, 'blocked', 'missing');
  const candidate = await proposeVariant('candidate');
  const id = candidate.releaseId;
  const proposalRoute = '/' + id;
  assert.equal(candidate.status, 'awaiting-approval', target + ' corrected preview: ' + candidate.verdict + ' at ' + candidate.finding);
  const other = target === 'stage-east' ? 'stage-west' : 'stage-east';
  const hidden = await request(other, 'reviewer', proposalRoute, undefined, undefined, 404);
  assert.equal(hidden.error, 'Unknown release');
  assert.equal((await approve(target, id)).status, 'approved');

  const count = (app, commit) => (app.status?.history ?? []).filter(row => row.revision === commit).length;
  const beforePromotion = count(await application(target), git('candidate'));
  const idem = digest(id + '/promote');
  const start = await request(target, 'operator', proposalRoute + '/promote', {}, idem);
  assert.equal(start.status, 'deploying');
  await restartAfterSubmission(target, id, 'promote', 3, idem);
  await waitRelease(target, id, 'awaiting-observation');
  assert.equal(count(await application(target), git('candidate')), beforePromotion + 1);

  const observe = async (variant, phase) => request(target, 'operator', proposalRoute + '/observe',
    { observation: await gatewayObserve(target, 'gateway', variant, phase) });
  assert.equal((await observe('candidate', 'deployment')).status, 'monitoring');
  const disrupted = Date.now();
  await kubectl('-n', target, 'scale', 'deployment/origin-b', '--replicas=0');
  try {
    await until('the upstream replica is removed', async () => {
      const list = JSON.parse((await kubectl('-n', target, 'get', 'pods', '-l', 'app=origin-b', '-o', 'json')).stdout);
      return list.items.length === 0;
    });
    const fail = await observe('candidate', 'deployment');
    assert.equal(fail.status, 'rollback-required');
    assert.equal(fail.verdict, 'fail');
    const previous = count(await application(target), git('baseline'));
    const rollbackIdempotency = digest(id + '/rollback');
    await request(target, 'operator', proposalRoute + '/rollback', {}, rollbackIdempotency);
    await restartAfterSubmission(target, id, 'rollback', 7, rollbackIdempotency);
    await waitRelease(target, id, 'awaiting-observation');
    assert.equal(count(await application(target), git('baseline')), previous + 1);
    assert.equal((await observe('baseline', 'rollback')).status, 'rolled-back');
  } finally {
    await kubectl('-n', target, 'scale', 'deployment/origin-b', '--replicas=1');
    await kubectl('-n', target, 'rollout', 'status', 'deployment/origin-b', '--timeout=70s');
  }
  await save(target, candidate, 'rolled-back', 'lifecycle');
  await until('the Argo CD rollback revision', async () => {
    const app = await application(target);
    return app.status?.sync?.revision === git('baseline') && app.status.sync.status === 'Synced';
  });
  console.log(target + ' rolled back after a live regression and recovered duplicate delivery after coordinator restart');
  reports.at(-1).recoveryMs = Date.now() - disrupted;
  reports.at(-1).rehearsalMs = Date.now() - started;
}

async function rsaGateway(target) {
  const namespace = JSON.parse((await kubectl('get', 'namespace', target, '-o', 'json')).stdout);
  const cluster = JSON.parse((await kubectl('get', 'namespace', 'kube-system', '-o', 'json')).stdout);
  const { releases } = await request(target, 'reviewer');
  assert.equal(releases.length, (Number(ordinal) - 1) * 3, 'RSA release history did not persist between rehearsals');
  continuity[target] = { namespace: digest(namespace.metadata.uid), cluster: digest(cluster.metadata.uid), priorReleases: releases.length };
  const count = (app, revision) => (app.status?.history ?? []).filter(item => item.revision === revision).length;
  const baseline = async () => {
    const observation = await gatewayObserve(target, 'gateway', 'baseline', 'baseline');
    assert.equal(payload(observation).verdict, 'fail');
    assert.equal(payload(observation).checks.find(check => check.id === 'upstream-rsa-retirement').reason, 'rsa-key-observed');
    return observation;
  };
  const preview = async (variant, phase) => {
    const observation = await gatewayObserve(target, 'preview-' + variant, variant, phase);
    if (variant !== 'affected' && variant !== 'stale') expectPassingObservation(observation, target + ' ' + variant + ' preview');
    return observation;
  };
  const candidate = async (variant, recovery = 'recovery') => ({
    baseline: await baseline(), sourceCommit, baselineGit: git('baseline'), candidateGit: git(variant),
    policyEpoch: JSON.parse(readFileSync(stored(target, 'verification.json'), 'utf8')).policyEpoch,
    expectedRevision: revisionFor(target, variant), candidate: await preview(variant, 'promotion'),
    recoveryGit: git(recovery), recoveryRevision: revisionFor(target, recovery), recovery: await preview(recovery, 'recovery-preview'),
  });

  const staleEpoch = { ...await candidate('candidate'), policyEpoch: 0 };
  await request(target, 'operator', '', { target, proposal: staleEpoch }, undefined, 409);
  const blocked = await propose(target, await candidate('affected'));
  assert.equal(blocked.status, 'blocked');
  assert.equal(blocked.finding, 'upstream-rsa-retirement');
  await request(target, 'operator', '/' + blocked.releaseId + '/promote', {}, undefined, 409);
  await save(target, blocked, 'blocked', 'rsa-blocked');
  const stale = await candidate('stale');
  assert.equal(payload(stale.candidate).checks.find(check => check.id === 'upstream-tls').reason, 'untrusted-chain');
  const staleClient = await propose(target, stale);
  assert.equal(staleClient.status, 'blocked');
  assert.equal(staleClient.finding, 'upstream-tls');
  await request(target, 'operator', '/' + staleClient.releaseId + '/promote', {}, undefined, 409);
  assert.equal((await application(target)).spec.source.targetRevision, git('baseline'));
  await save(target, staleClient, 'blocked', 'rsa-stale-client');
  const unsafe = await candidate('candidate', 'affected');
  await request(target, 'operator', '', { target, proposal: unsafe }, undefined, 409);

  const correct = await propose(target, await candidate('candidate'));
  assert.equal(correct.status, 'awaiting-approval', correct.finding ?? 'expected approval');
  const id = correct.releaseId;
  const route = '/' + id;
  assert.equal((await approve(target, id)).status, 'approved');
  const previous = count(await application(target), git('candidate'));
  const promotionKey = digest(id + '/promote');
  await request(target, 'operator', route + '/promote', {}, promotionKey);
  await restartAfterSubmission(target, id, 'promote', 3, promotionKey);
  await waitRelease(target, id, 'awaiting-observation');
  assert.equal(count(await application(target), git('candidate')), previous + 1);

  const live = async (variant, phase) => request(target, 'operator', route + '/observe',
    { observation: await gatewayObserve(target, 'gateway', variant, phase) });
  assert.equal((await live('candidate', 'deployment')).status, 'monitoring');
  await kubectl('-n', target, 'scale', 'deployment/origin-b', '--replicas=0');
  try {
    await until('the controlled origin regression', async () => {
      const data = JSON.parse((await kubectl('-n', target, 'get', 'pods', '-l', 'app=origin-b', '-o', 'json')).stdout);
      return data.items.length === 0;
    });
    assert.equal((await live('candidate', 'deployment')).status, 'rollback-required');
    const failed = await preview('affected', 'recovery-preview');
    await request(target, 'operator', route + '/rollback', { recovery: failed }, undefined, 409);
    assert.equal((await application(target)).spec.source.targetRevision, git('candidate'));
    const recovery = { recovery: await preview('recovery', 'recovery-preview') };
    const beforeRecovery = count(await application(target), git('recovery'));
    const rollbackKey = digest(id + '/rollback');
    await request(target, 'operator', route + '/rollback', recovery, rollbackKey);
    await restartAfterSubmission(target, id, 'rollback', 7, rollbackKey, recovery);
    await waitRelease(target, id, 'awaiting-observation');
    assert.equal(count(await application(target), git('recovery')), beforeRecovery + 1);
    assert.equal((await live('recovery', 'rollback')).status, 'rolled-back');
  } finally {
    await kubectl('-n', target, 'scale', 'deployment/origin-b', '--replicas=1');
    await kubectl('-n', target, 'rollout', 'status', 'deployment/origin-b', '--timeout=70s');
  }
  await save(target, correct, 'rolled-back', 'rsa-recovered');
  console.log(target + ' recovered to a separately qualified Git revision with no observed RSA dependency');
}

async function restoreRehearsal() {
  const cli = async (script, args, env = process.env) => {
    const { stdout } = await run(process.execPath, ['src/' + script + '.mjs', ...args], { env, timeout: 30000 });
    return JSON.parse(stdout);
  };
  const snapshot = join(location, 'restore-proof.sqlite');
  const restored = join(location, 'restored.sqlite');
  const { sha256 } = await cli('backup', ['snapshot', '--database', join(location, 'release.sqlite'), '--output', snapshot]);
  await stop(coordinator);
  await cli('backup', ['restore', '--snapshot', snapshot, '--sha256', sha256, '--output', restored]);
  await startCoordinator('restored.sqlite');
  const health = await (await fetch(service + '/health')).json();
  assert.equal(health.status, 'reconcile-only');
  const shared = ['--config', join(location, 'coordinator.json'), '--database', restored];
  const env = { ...process.env, KUBECONFIG: join(location, 'coordinator-kubeconfig') };
  const evidence = [];
  for (const target of ['stage-east', 'stage-west']) {
    const observation = await gatewayObserve(target, 'gateway', 'recovery', 'rollback');
    expectPassingObservation(observation, target + ' after restore');
    const observationFile = join(location, target + '-restore-observation.json');
    const requestFile = join(location, target + '-restore-request.json');
    writeFileSync(observationFile, JSON.stringify(observation), { mode: 0o600 });
    const record = await cli('restore', ['request', ...shared, '--target', target, '--observation', observationFile], env);
    writeFileSync(requestFile, JSON.stringify(record), { mode: 0o600 });
    const approval = await cli('restore', ['sign', '--key', stored(target, 'approver.key'), '--request', requestFile]);
    evidence.push({ target, observation, approval });
  }
  const evidenceFile = join(location, 'restoration-confirmations.json');
  writeFileSync(evidenceFile, JSON.stringify(evidence), { mode: 0o600 });
  const result = await cli('restore', ['resume', ...shared, '--evidence', evidenceFile], env);
  assert.deepEqual(result.targets, ['stage-east', 'stage-west']);
  assert.equal(result.status, 'ready');
  assert.equal((await (await fetch(service + '/health')).json()).status, 'ready');
  console.log('The restored coordinator resumed after both live Argo operations and independent confirmations matched.');
}

function expectPassingObservation(document, scope) {
  const observed = payload(document);
  const diagnostic = observed.checks.filter(item => item.verdict !== 'pass').map(item => item.id + ':' + item.reason).join(', ');
  assert.equal(observed.verdict, 'pass', scope + ': ' + diagnostic);
}

async function native(target, policy, rejected) {
  const sample = async (fixture, phase, omit = false) => {
    const args = ['--policy', policy, '--source-commit', sourceCommit, '--fixture', fixture];
    const command = 'src/operator-native.mjs';
    const rev = (await run(process.execPath, [command, ...args, '--show-revision'])).stdout.trim();
    const observation = await collect(target, policy, phase, rev, command, [...args, ...(omit ? ['--omit-required'] : [])]);
    return { observation, rev };
  };
  const baseline = (await sample('reference', 'baseline')).observation;
  expectPassingObservation(baseline, target + ' baseline');
  for (const [label, fixture, verdict, omit] of [
    ['passing', 'reference', 'pass', false], ['rejected', rejected, 'fail', false], ['missing', 'reference', 'unknown', true],
  ]) {
    const { observation, rev } = await sample(fixture, 'promotion', omit);
    const item = await propose(target, { baseline, candidate: observation, baselineGit: sourceCommit, candidateGit: sourceCommit,
      sourceCommit, expectedRevision: rev });
    assert.equal(item.verdict, verdict);
    if (verdict === 'pass') assert.equal((await approve(target, item.releaseId)).status, 'report-verified');
    await save(target, item, verdict === 'pass' ? 'report-verified' : 'blocked', label);
  }
}

async function rehearseReleaseControl() {
  await startCoordinator();
  if (mode === 'all') {
    const target = 'stage-east';
    const token = readFileSync(stored(target, 'reviewer.token'), 'utf8').trim();
    const headers = { authorization: 'Bearer ' + token };
    await until('the enrolled Argo CD deployment in the estate inventory', async () => {
      const endpoint = '/api/v1/estate?target=' + target + '&kind=kubernetes&search=Deployment';
      const reply = await fetch(service + endpoint, { headers, signal: AbortSignal.timeout(1200) });
      assert.equal(reply.status, 200);
      const { results } = await reply.json();
      return results.some(row => row.name === 'gateway' && row.source === target && row.observed &&
        row.details.startsWith('Deployment · ' + target));
    }, 20_000);
    const forbidden = await fetch(service + '/api/v1/estate?target=stage-west&kind=kubernetes', { headers });
    assert.equal(forbidden.status, 403);
    console.log('Live Argo CD deployment inventory verified with target-scoped reviewer access.');
  }
  if (mode === 'rsa') {
    for (const target of selectedTarget ? [selectedTarget] : ['stage-east', 'stage-west']) await rsaGateway(target);
  } else {
    await gateway('stage-east');
    await gateway('stage-west');
  }
  if (mode === 'all') {
    await native('upload-staging', 'policies/upload-rotation.v1.json', 'retired-credential-accepted');
    await native('payment-staging', 'policies/payment-signing-cutover.v1.json', 'retired-key-accepted');
  }
  if (process.env.TRUSTSPAN_RESTORE_DRILL === 'true') {
    assert.ok(mode === 'rsa' && !selectedTarget, 'Restore rehearsal needs both settled test targets');
    await restoreRehearsal();
  }
  const version = async (command, args) => (await run(command, args)).stdout.trim();
  const java = mode === 'rsa' ? null : await run('java', ['-version']);
  const runtime = { node: process.version, openssl: await version('openssl', ['version']),
    java: java?.stderr.split('\n')[0] ?? null, argoCD: '3.5.8',
    kubernetes: JSON.parse(await version('kubectl', ['--context', context, 'version', '-o', 'json'])).serverVersion.gitVersion };
  writeFileSync(join(output, 'matrix.json'), JSON.stringify({ ordinal: Number(ordinal), sourceCommit, reports, continuity, runtime }, null, 2) + '\n');
}

try {
  if (mode === 'rollout') {
    const packet = await runOwnedArgoRollout({ location, source: sourceCommit, observeGateway: gatewayObserve,
      baselineGit: git('baseline'), candidateGit: git('candidate') });
    writeFileSync(join(output, 'argo-rollout.json'), JSON.stringify(packet, null, 2) + '\n');
    console.log('Owned staging verified a manual consumer hold, a held Argo dispatch, and the two-wave rollout.');
  } else {
    await rehearseReleaseControl();
  }
} finally {
  await stop(forward);
  await stop(coordinator);
}
