import assert from 'node:assert/strict';
import { appendFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { readJson } from '../../src/operator-evidence.mjs';
import { verificationScope, verifyReleaseExport } from '../../src/release-journal.mjs';
import { gitCommit } from '../../src/release-state.mjs';

const [root, source] = process.argv.slice(2);
assert.match(source, gitCommit, 'Specify the exact source commit');
const allReleases = new Set();
const namespaces = new Map();
const expected = {
  'stage-east': { lifecycle: ['rolled-back', 'pass'], stale: ['blocked', 'fail'], missing: ['blocked', 'unknown'] },
  'stage-west': { lifecycle: ['rolled-back', 'pass'], stale: ['blocked', 'fail'], missing: ['blocked', 'unknown'] },
  'upload-staging': { passing: ['report-verified', 'pass'], rejected: ['blocked', 'fail'], missing: ['blocked', 'unknown'] },
  'payment-staging': { passing: ['report-verified', 'pass'], rejected: ['blocked', 'fail'], missing: ['blocked', 'unknown'] },
};
const envelope = value => JSON.parse(Buffer.from(value.payload, 'base64url'));
for (const ordinal of [1, 2, 3]) {
  const dir = join(root, String(ordinal));
  const matrix = readJson(join(dir, 'matrix.json'));
  assert.equal(matrix.ordinal, ordinal);
  assert.equal(matrix.sourceCommit, source);
  assert.ok(matrix.runtime.node && matrix.runtime.java && matrix.runtime.kubernetes && matrix.runtime.argoCD);
  for (const target of ['stage-east', 'stage-west']) {
    const marker = matrix.continuity[target];
    assert.equal(marker.priorReleases, (ordinal - 1) * 3);
    assert.match(marker.namespace, /^[a-f0-9]{64}$/);
    if (namespaces.has(target)) assert.equal(marker.namespace, namespaces.get(target), 'Staging was recreated between rehearsals');
    else namespaces.set(target, marker.namespace);
  }
  assert.notEqual(namespaces.get('stage-east'), namespaces.get('stage-west'));
  const allowed = ['matrix.json'];
  for (const [target, results] of Object.entries(expected)) {
    const trust = target + '-trust.json';
    allowed.push(trust);
    const scope = verificationScope(readJson(join(dir, trust)));
    assert.equal(scope.selected.targetId, target);
    for (const [label, [status, verdict]] of Object.entries(results)) {
      const file = target + '-' + label + '.json';
      allowed.push(file);
      const bundle = readJson(join(dir, file));
      const result = verifyReleaseExport(bundle, scope);
      assert.equal(result.status, status);
      assert.equal(result.verdict, verdict);
      assert.ok(!allReleases.has(result.releaseId), 'A rehearsal reused release history');
      allReleases.add(result.releaseId);
      const reported = matrix.reports.filter(row => row.target === target && row.label === label);
      assert.equal(reported.length, 1);
      for (const key of ['status', 'verdict', 'finding', 'profile']) assert.equal(reported[0][key], result[key]);
      assert.equal(envelope(bundle.events[0]).data.sourceCommit, source);
      if (label === 'lifecycle') {
        assert.deepEqual(result.timeline.map(event => event.status), ['awaiting-approval', 'approved', 'deploying',
          'awaiting-observation', 'monitoring', 'rollback-required', 'deploying', 'awaiting-observation', 'rolled-back']);
        assert.ok(Number.isInteger(reported[0].recoveryMs) && reported[0].recoveryMs > 0);
      }
    }
  }
  assert.equal(matrix.reports.length, 12);
  assert.deepEqual(readdirSync(dir).sort(), allowed.sort(), 'The public export contains unexpected files');
  console.log('Rehearsal ' + ordinal + ' verified 12 distinct releases across three profiles.');
  if (process.env.GITHUB_STEP_SUMMARY) {
    const rows = matrix.reports.map(item => '| ' + item.target + ' | ' + item.label + ' | ' + item.status + ' | ' + (item.finding ?? '—') + ' |');
    appendFileSync(process.env.GITHUB_STEP_SUMMARY, '### Staging rehearsal ' + ordinal +
      '\n\n| Target | Case | Decision | Blocking check |\n| --- | --- | --- | --- |\n' + rows.join('\n') + '\n\n');
  }
}
