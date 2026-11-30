import assert from 'node:assert/strict';
import { join } from 'node:path';
import { readJson, rsaRetirementProfile } from '../../src/operator-evidence.mjs';
import { verificationScope, verifyReleaseExport } from '../../src/release-journal.mjs';

const [folder, sourceCommit] = process.argv.slice(2);
assert.match(sourceCommit, /^[a-f0-9]{40}$/);
const ids = ['stage-east', 'stage-west'];
const clusters = new Set();
const trust = new Set();
const challenges = new Set();
const revisions = new Set();
const anchors = new Set();
for (const target of ids) {
  let independent;
  for (const ordinal of [1, 2, 3]) {
    const path = join(folder, target, String(ordinal));
    const matrix = readJson(join(path, 'matrix.json'));
    assert.equal(matrix.ordinal, ordinal);
    assert.equal(matrix.sourceCommit, sourceCommit);
    assert.deepEqual(Object.keys(matrix.continuity), [target]);
    const { namespace, cluster, priorReleases } = matrix.continuity[target];
    assert.match(namespace, /^[a-f0-9]{64}$/);
    assert.match(cluster, /^[a-f0-9]{64}$/);
    assert.equal(priorReleases, (ordinal - 1) * 2);
    const scope = verificationScope(readJson(join(path, target + '-trust.json')));
    assert.equal(scope.selected.targetId, target);
    assert.equal(scope.selected.profile, rsaRetirementProfile);
    const identity = { namespace, cluster, target: scope.selected.targetSha256, coordinator: scope.verification.coordinatorKey };
    independent ??= identity;
    assert.deepEqual(identity, independent, 'The staging system or its enrolled identity changed between runs');
    const records = ['blocked', 'recovered'].map(status => verifyReleaseExport(
      readJson(join(path, target + '-rsa-' + status + '.json')), scope));
    assert.equal(records[0].status, 'blocked');
    assert.equal(records[0].finding, 'upstream-rsa-retirement');
    assert.equal(records[1].status, 'rolled-back');
    assert.deepEqual(records[1].timeline.map(({ action }) => action),
      ['propose', 'approve', 'promote', 'receipt', 'observe', 'observe', 'rollback', 'receipt', 'observe']);
  }
  verifyOverlap(target, independent.target);
  clusters.add(independent.cluster);
  trust.add(independent.coordinator);
}
assert.equal(clusters.size, ids.length, 'The targets share a Kubernetes control plane');
assert.equal(trust.size, ids.length, 'The targets share a signing identity');

function verifyOverlap(target, targetSha256) {
  const overlaps = join(folder, target, 'trust-overlap');
  const roots = new Map();
  for (const [phase, authentication, cohort] of [
    ['initial', 'rsa-observed', 'old'],
    ['overlap-old', 'rsa-observed', 'old'],
    ['overlap-new', 'no-rsa-observed', 'new'],
    ['retired-origin', null, null],
    ['retired-trust', 'no-rsa-observed', 'new'],
  ]) {
    const evidence = readJson(join(overlaps, phase + '.json'));
    assert.equal(evidence.schemaVersion, 1);
    assert.equal(evidence.targetSha256, targetSha256);
    assert.match(evidence.challenge, /^[a-f0-9]{32}$/);
    assert.match(evidence.revision, /^[a-f0-9]{64}$/);
    assert.ok(!challenges.has(evidence.challenge), target + ' reused an observation challenge');
    assert.ok(!revisions.has(evidence.revision), target + ' reused a route or trust bundle revision');
    challenges.add(evidence.challenge);
    revisions.add(evidence.revision);
    const checks = new Map(evidence.checks.map(check => [check.id, check]));
    assert.equal(checks.get('client-tls')?.verdict, 'pass');
    if (authentication === null) {
      assert.equal(checks.get('upstream-tls')?.verdict, 'fail');
      assert.equal(checks.get('upstream-tls')?.reason, 'untrusted-chain');
      assert.equal(checks.get('workload')?.verdict, 'fail');
    } else {
      assert.equal(checks.get('upstream-tls')?.verdict, 'pass');
      assert.equal(checks.get('workload')?.verdict, 'pass');
      const observed = evidence.authentication.upstream;
      assert.equal(observed.status, authentication);
      assert.equal(observed.complete, true);
      const anchor = observed.chain.find(entry => entry.role === 'anchor')?.sha256;
      assert.match(anchor, /^(?:[A-F0-9]{2}:){31}[A-F0-9]{2}$/);
      if (roots.has(cohort)) assert.equal(anchor, roots.get(cohort));
      else roots.set(cohort, anchor);
    }
  }
  assert.notEqual(roots.get('old'), roots.get('new'), 'Trust retirement requires a distinct replacement anchor');
  for (const anchor of roots.values()) {
    assert.ok(!anchors.has(anchor), target + ' reused the other staging cluster’s trust anchor');
    anchors.add(anchor);
  }
}

console.log('Verified three signed rehearsals and five live trust-overlap observations per independent staging cluster.');
