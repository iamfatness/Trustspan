import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const read = path => JSON.parse(readFileSync(path, 'utf8'));
const scratch = mkdtempSync(join(tmpdir(), 'trustspan-adapter-contract-'));
try {
  const policy = read('policies/trust-chain-cutover.v1.json');
  policy.targetId = 'operator-contract';
  policy.topology.id = 'operator-loopback';
  const observations = read('artifacts/release-check/cutover/baseline/cutover.json');
  const policyPath = join(scratch, 'policy.json');
  const adapter = join(scratch, 'adapter.mjs');
  writeFileSync(policyPath, JSON.stringify(policy));
  writeFileSync(join(scratch, 'observations.json'), JSON.stringify(observations));
  // This fixture tests the adapter protocol using observations from the preceding reference run.
  writeFileSync(adapter, `#!/usr/bin/env node
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
assert.equal(process.argv[2], 'collect');
const policy = JSON.parse(readFileSync(process.argv[3]));
console.log(JSON.stringify({ schemaVersion: 1, profile: policy.profile, targetId: policy.targetId,
  topologyId: policy.topology.id, cutover: JSON.parse(readFileSync('observations.json')),
  runChallenge: process.env.TEST_REPLAY ? 'stale-envelope' : process.env.TRUSTSPAN_RUN_CHALLENGE }));
`, { mode: 0o700 });
  const run = (name, expected, replay = '') => {
    const outputDir = join(scratch, name);
    const result = spawnSync(process.execPath, ['src/release-check.mjs', '--policy', policyPath, '--output-dir', outputDir],
      { env: { ...process.env, TRUSTSPAN_RELEASE_ADAPTER: adapter, TEST_REPLAY: replay }, encoding: 'utf8' });
    assert.equal(result.status, expected, result.stderr || result.stdout);
    return read(join(outputDir, 'release-check.json'));
  };
  assert.equal(run('current', 0).adapter, 'operator');
  assert.equal(run('replay', 2, '1').firstFinding.id, 'release.execution');
} finally {
  rmSync(scratch, { recursive: true, force: true });
}
