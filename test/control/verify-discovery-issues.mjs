import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { openSignedEnvelope } from '../../src/operator-evidence.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';

const [directory] = process.argv.slice(2);
assert.ok(directory, 'Usage: node test/control/verify-discovery-issues.mjs evidence-directory');
const read = name => JSON.parse(readFileSync(join(directory, name + '.json'), 'utf8'));
const scope = verificationScope(read('verification'));
const health = name => verifyTrustExport(read(name), 'trust-discovery-health', scope);
const before = health('before-failure');
const failed = health('failed');
const restarted = health('restarted');
const denied = health('topology-denied');
const restored = health('restored');

assert.equal(before.coverage.status, 'current');
for (const checkpoint of [failed, restarted, denied, restored]) {
  assert.equal(checkpoint.configurationSha256, before.configurationSha256, 'Keep the configured connectors fixed during the drill');
  assert.deepEqual(checkpoint.coordinatorBuild, before.coordinatorBuild);
}
for (const checkpoint of [failed, restarted, denied]) {
  assert.deepEqual(checkpoint.coverage, { status: 'stale', reason: 'refresh-failed' });
  assert.equal(checkpoint.lastAttempt, checkpoint.failure.at);
  assert.equal(checkpoint.snapshotAt, before.snapshotAt);
  assert.deepEqual(checkpoint.success, before.success, 'A failed refresh must retain the earlier successful snapshot');
}
assert.ok(before.at <= failed.at && failed.at <= restarted.at && restarted.at < denied.at && denied.at < restored.at);
assert.deepEqual(restarted, { ...failed, at: restarted.at }, 'Reopening the coordinator must retain the failed connector step');
assert.deepEqual(failed.failure.issues, [{ stage: 'servicenow-cmdb', reason: 'unavailable' }]);
assert.deepEqual(denied.failure.issues, [{ stage: 'dynatrace-topology', reason: 'access-denied' }]);
assert.deepEqual(restored.coverage, { status: 'current', reason: null });
assert.deepEqual(restored.failure, denied.failure, 'Keep the last failure after a successful refresh');
assert.ok(restored.snapshotAt > denied.snapshotAt);

for (const [name, checkpoint] of [['stale-impact', failed], ['topology-denied-impact', denied], ['restored-impact', restored]]) {
  const document = read(name);
  const report = verifyTrustExport(document, 'trust-graph-impact', scope);
  const { payload } = openSignedEnvelope(document, 'trust-graph-impact', [scope.coordinator]);
  const { discoveryHealth } = payload.graph;
  assert.equal(discoveryHealth.snapshotAt, checkpoint.snapshotAt);
  assert.equal(discoveryHealth.configurationSha256, checkpoint.configurationSha256);
  assert.deepEqual(discoveryHealth.failure, checkpoint.failure);
  assert.deepEqual(report.discoveryCoverage, checkpoint.coverage);
  assert.deepEqual(report.discoveryFailureIssues, checkpoint.lastResult === 'failed' ? checkpoint.failure.issues : undefined);
}
console.log(JSON.stringify({ evidenceClass: 'fixture', target: scope.selected.targetId, retainedFailureAfterRestart: true,
  connectorAttributionVerified: true, discoveryRestored: true }));
