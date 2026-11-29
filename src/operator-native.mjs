import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs, promisify } from 'node:util';
import { digest, readJson } from './operator-evidence.mjs';

const run = promisify(execFile);
const { values: args } = parseArgs({ options: {
  policy: { type: 'string' }, fixture: { type: 'string', default: 'reference' },
  'omit-required': { type: 'boolean' }, 'source-commit': { type: 'string' }, 'show-revision': { type: 'boolean' },
} });
const bytes = readFileSync(args.policy);
const policy = JSON.parse(bytes);
const upload = policy.profile === 'upload-rotation';
const payment = policy.profile === 'payment-signing-cutover';
assert.ok(upload || payment, 'This adapter requires the upload or payment policy');
const source = args['source-commit'] ?? process.env.GITHUB_SHA;
assert.match(source, /^[a-f0-9]{40}$/);
const expectedFixture = upload ? 'retired-credential-accepted' : 'retired-key-accepted';
assert.ok(['reference', expectedFixture].includes(args.fixture), 'Unsupported staging fixture');
const revision = report => digest([report.sourceCommit, report.policySha256, report.fixture].join('\n'));
if (args['show-revision']) {
  console.log(revision({ sourceCommit: source, policySha256: digest(bytes), fixture: args.fixture }));
} else {
  assert.equal(process.env.TRUSTSPAN_STAGE_POLICY_SHA256, digest(bytes), 'Adapter policy differs from the target manifest');
  const challenge = process.env.TRUSTSPAN_STAGE_CHALLENGE;
  assert.match(challenge, /^[a-f0-9]{32}$/);
  const directory = mkdtempSync(join(tmpdir(), 'trustspan-native-stage-'));
  try {
    const cli = fileURLToPath(new URL('./release-check.mjs', import.meta.url));
    const env = { ...process.env, GITHUB_SHA: source };
    delete env.TRUSTSPAN_RELEASE_ADAPTER;
    try {
      await run(process.execPath, [cli, '--policy', args.policy, '--fixture', args.fixture, '--output-dir', directory],
        { env, timeout: 145000, maxBuffer: 2 * 1024 * 1024 });
    } catch (err) {
      if (![1, 2].includes(err.code)) throw err;
    }
    const report = readJson(join(directory, 'release-check.json'));
    assert.equal(report.sourceCommit, source);
    assert.equal(report.policySha256, digest(bytes));
    assert.equal(report.fixture, args.fixture);
    const verdicts = ids => {
      const found = ids.map(id => report.rules.filter(row => row.id === id));
      if (found.some(rows => rows.length === 1 && rows[0].verdict === 'fail')) return 'fail';
      return found.every(rows => rows.length === 1 && rows[0].verdict === 'pass') ? 'pass' : 'unknown';
    };
    const both = suffix => ['payment.openssl.', 'payment.bouncy-castle.'].map(prefix => prefix + suffix);
    const rules = upload ? {
      'hybrid-transport': ['rotation.required-tls'],
      'interrupted-cleanly': ['rotation.incomplete-not-committed'],
      'committed-once': ['rotation.retry-committed-once', 'rotation.replay-and-conflict', 'rotation.concurrent-and-lost-response'],
      'retired-denied': ['rotation.retired-credential-denied'],
      'digest-verified': ['rotation.readback-integrity'],
    } : {
      'hybrid-transport': ['payment.hybrid-transport'],
      'overlap-accepted': [...both('overlap.current-accepted'), ...both('overlap.traffic')],
      'replacement-accepted': [...both('retired.traffic'), ...both('revoked.traffic')],
      'retired-denied': both('retired.old-key-rejected'),
      'revoked-denied': both('revoked.old-key-rejected'),
      'restart-replay-denied': both('restart.replay-rejected'),
    };
    const omit = upload ? 'digest-verified' : 'restart-replay-denied';
    const checks = Object.entries(rules).filter(([id]) => !args['omit-required'] || id !== omit)
      .map(([id, nativeRules]) => ({ id, verdict: verdicts(nativeRules) }));
    console.log(JSON.stringify({ schemaVersion: 1, challenge, targetSha256: process.env.TRUSTSPAN_STAGE_TARGET,
      revision: revision(report), checks }));
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}
