import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { measurement, openSignedEnvelope, seal } from '../../src/operator-evidence.mjs';
import { verificationScope, verifyReleaseExport } from '../../src/release-journal.mjs';
import { gitCommit, hash } from '../../src/release-state.mjs';

const read = file => JSON.parse(readFileSync(file, 'utf8'));
const nonce = () => randomBytes(32).toString('hex');
const [command, ...args] = process.argv.slice(2);

async function seed(directory, sourceCommit) {
  assert.match(sourceCommit, gitCommit);
  const { verification } = read(join(directory, 'config.json')).targets[0];
  const { selected } = verificationScope(verification);
  const operator = readFileSync(join(directory, 'fixture-operator.token'), 'utf8');
  const reviewer = readFileSync(join(directory, 'fixture-reviewer.token'), 'utf8');
  const privateKey = readFileSync(join(directory, 'observer-signing.key'), 'utf8');
  const proof = (phase, revision) => {
    const challenge = randomBytes(16).toString('hex');
    const checks = ['hybrid-transport', 'interrupted-cleanly', 'committed-once', 'retired-denied', 'digest-verified']
      .map(id => ({ id, verdict: phase === 'promotion' && id === 'interrupted-cleanly' ? 'fail' : 'pass' }));
    const raw = { schemaVersion: 1, targetSha256: selected.targetSha256, challenge, revision, checks };
    return seal(measurement(raw, selected, challenge, revision, new Date().toISOString(), sourceCommit, phase), privateKey);
  };
  const expectedRevision = nonce();
  const body = JSON.stringify({ target: selected.targetId, proposal: { sourceCommit, expectedRevision,
    baselineGit: sourceCommit, candidateGit: sourceCommit,
    baseline: proof('baseline', nonce()), candidate: proof('promotion', expectedRevision) } });
  const request = async (route, access, options = {}) => {
    const res = await fetch('https://localhost:28789/api/v1/releases' + route, { ...options, signal: AbortSignal.timeout(10_000),
      headers: { authorization: 'Bearer ' + access, ...options.headers } });
    const json = await res.json();
    assert.ok(res.ok, json.error ?? 'Upgrade fixture request failed');
    return json;
  };
  const { releaseId } = await request('', operator, { method: 'POST', body,
    headers: { 'content-type': 'application/json', 'idempotency-key': nonce() } });
  return request('/' + releaseId + '/export', reviewer);
}

function verify(verification, evidence, sourceCommit) {
  assert.match(sourceCommit, gitCommit);
  const scope = verificationScope(verification);
  const { payload } = openSignedEnvelope(evidence, 'coordinator-upgrade', [scope.coordinator]);
  assert.equal(payload.evidenceClass, 'owned-staging');
  assert.equal(payload.sourceRevision, sourceCommit);
  assert.match(payload.previousRevision, gitCommit);
  assert.notEqual(payload.sourceRevision, payload.previousRevision);
  assert.ok(payload.claim && payload.previousPod && payload.nextPod);
  assert.notEqual(payload.previousPod, payload.nextPod);
  assert.deepEqual(payload.before, payload.after, 'Upgrade changed the original signed release history or checkpoint');
  const journals = [payload.before, payload.newHistory].map(bundle => verifyReleaseExport(bundle, scope));
  const [before, created] = journals;
  assert.ok(journals.every(row => row.status === 'blocked' && row.finding === 'interrupted-cleanly'));
  assert.ok(before.exportedAt < created.exportedAt);
  assert.notEqual(before.releaseId, created.releaseId);
  for (const [history, revision] of [[payload.before, payload.previousRevision], [payload.newHistory, sourceCommit]]) {
    const { payload: event } = openSignedEnvelope(history.events[0], 'release-event', [scope.coordinator]);
    assert.equal(event.data.sourceCommit, revision);
  }
  return { evidenceClass: payload.evidenceClass, previousRevision: payload.previousRevision, sourceRevision: payload.sourceRevision,
    claim: payload.claim, historySha256: hash(payload.before.events), verifiedPostUpgradeWrite: true };
}

if (command === 'seed') {
  assert.equal(args.length, 2);
  console.log(JSON.stringify(await seed(...args)));
} else if (command === 'record') {
  const [directory, previousRevision, sourceRevision, claim, previousPod, nextPod] = args;
  assert.equal(args.length, 6);
  const { verification } = read(join(directory, 'config.json')).targets[0];
  const histories = Object.fromEntries(['before', 'after', 'newHistory'].map(name => [name, read(join(directory, name + '.json'))]));
  const evidence = seal({ schemaVersion: 1, kind: 'coordinator-upgrade', evidenceClass: 'owned-staging',
    previousRevision, sourceRevision, claim, previousPod, nextPod, ...histories },
  readFileSync(join(directory, 'coordinator-signing.key'), 'utf8'));
  verify(verification, evidence, sourceRevision);
  console.log(JSON.stringify({ verification, evidence }));
} else {
  assert.equal(command, 'verify', 'Use seed, record, or verify');
  assert.equal(args.length, 2);
  const { verification, evidence } = read(args[0] === '-' ? 0 : args[0]);
  console.log(JSON.stringify(verify(verification, evidence, args[1])));
}
