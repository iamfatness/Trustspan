import assert from 'node:assert/strict';
import { join } from 'node:path';
import { readJson, rsaRetirementProfile } from '../../src/operator-evidence.mjs';
import { verificationScope, verifyReleaseExport } from '../../src/release-journal.mjs';

const [folder, sourceCommit] = process.argv.slice(2);
assert.match(sourceCommit, /^[a-f0-9]{40}$/);
const ids = ['stage-east', 'stage-west'];
const clusters = new Set();
const trust = new Set();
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
  clusters.add(independent.cluster);
  trust.add(independent.coordinator);
}
assert.equal(clusters.size, ids.length, 'The targets share a Kubernetes control plane');
assert.equal(trust.size, ids.length, 'The targets share a signing identity');
console.log('Three distinct clean-runner rehearsals per independent cluster passed offline verification.');
