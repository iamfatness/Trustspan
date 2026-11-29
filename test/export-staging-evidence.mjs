import assert from 'node:assert/strict';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const [profile, directory, output] = process.argv.slice(2);
assert.ok(['envoy-trust-chain-cutover', 'upload-rotation', 'payment-signing-cutover'].includes(profile));
const policy = JSON.parse(readFileSync(new URL('../policies/' + profile + '.v1.json', import.meta.url)));
const verdicts = new Set(['pass', 'fail', 'unknown']);
const comparisons = new Set(['compatible', 'incompatible']);
const textValues = new Set([
  'verified', 'untrusted-chain', 'identity-mismatch', 'certificate-rejected', 'disallowed-group',
  'delivered', 'gateway-error', 'access-denied', 'integrity-failed', 'no-response', 'unexpected-status',
  'X25519MLKEM768', 'X25519', 'TLSv1.3', 'A', 'B', 'a-only', 'a-and-b', 'b-only',
  'duplicate', 'accepted', 'rejected', 'origin.trustspan.test', 'proxy.trustspan.test',
]);
const valueKeys = new Set([
  'outcome', 'identity', 'tlsVersion', 'group', 'fresh', 'anchor', 'httpStatus', 'status', 'commits',
  'receiptVerified', 'bytes', 'sha256', 'integrityMismatch', 'replay', 'next', 'groups', 'versions',
  'verdict', 'httpOutcome', 'edgeGroup', 'originGroup', 'transit',
]);
const expectedRules = new Set(['release.execution', 'baseline.comparison']);
let selected;
if (profile === 'envoy-trust-chain-cutover') {
  selected = 'trust-chain.cutover-b.proxy-to-origin';
  for (const s of policy.scenarios) {
    for (const rule of ['client-to-proxy', 'proxy-to-origin', 'trust-revision', 'workload']) {
      expectedRules.add('trust-chain.' + s.id + '.' + rule);
    }
  }
  expectedRules.add('trust-chain.cutover-b.recovery');
} else if (profile === 'upload-rotation') {
  selected = 'rotation.retired-credential-denied';
  for (const id of policy.scenarios.rotation) expectedRules.add(id);
  for (const s of policy.scenarios.https) expectedRules.add('https.' + s.id);
  expectedRules.add('rotation.required-tls');
} else {
  selected = 'payment.openssl.retired.old-key-rejected';
  expectedRules.add('payment.hybrid-transport');
  for (const receiver of policy.application.receivers) {
    const prefix = 'payment.' + receiver.toLowerCase() + '.';
    for (const stage of ['before', 'overlap', 'retired', 'revoked']) expectedRules.add(prefix + stage + '.traffic');
    for (const suffix of ['before.replacement-rejected', 'overlap.current-accepted', 'retired.old-key-rejected',
      'revoked.old-key-rejected', 'restart.replay-rejected']) expectedRules.add(prefix + suffix);
  }
}

const hash = (value, count) => typeof value === 'string' && value.length === count && /^[a-f0-9]+$/.test(value) ? value : null;
const id = value => typeof value === 'string' && /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/.test(value) ? value : null;
const decision = value => verdicts.has(value) ? value : 'unknown';

function publicValue(value, key = '') {
  if (typeof value === 'boolean' || Number.isSafeInteger(value)) return value;
  if (typeof value === 'string') return textValues.has(value) || verdicts.has(value) ? value : key === 'sha256' ? hash(value, 64) : null;
  if (Array.isArray(value)) return value.map(item => publicValue(item, key));
  if (value && typeof value === 'object') {
    return Object.fromEntries(Object.entries(value).filter(([k]) => valueKeys.has(k)).map(([k, v]) => [k, publicValue(v, k)]));
  }
  return null;
}

function expose(report, label) {
  assert.equal(report.profile, policy.profile);
  const rules = report.rules.filter(item => expectedRules.has(item.id)).map(item => ({
    rule: item.id, verdict: decision(item.verdict), expected: publicValue(item.expected), observed: publicValue(item.observed),
  }));
  const comparison = comparisons.has(report.comparison?.status) ? {
    status: report.comparison.status, baselineRunId: id(report.comparison.baselineRunId),
    changes: report.comparison.differences.filter(item => expectedRules.has(item.id)).map(item => ({
      rule: item.id,
      before: decision(item.previous.verdict), after: decision(item.current.verdict),
      previous: publicValue(item.previous.observed), current: publicValue(item.current.observed),
    })),
  } : null;
  const first = rules.find(item => item.verdict === 'fail') ?? rules.find(item => item.verdict === 'unknown');
  return { case: label, sourceCommit: hash(report.sourceCommit, 40), runId: id(report.runId),
    policySha256: hash(report.policySha256, 64), fixtureSha256: hash(report.fixtureSha256, 64),
    verdict: decision(report.verdict), firstFinding: first?.rule ?? null,
    comparison, rules };
}

// Exercise the export boundary with representative private inputs.
const privateValue = 'https://private.example/path?token=long-lived-credential';
assert.deepEqual(publicValue({ identity: privateValue, payload: privateValue, authorization: privateValue, path: privateValue }),
  { identity: null });
const cases = ['baseline', 'candidate', 'failure', 'recovery', 'unknown'].flatMap(label => {
  try {
    const report = JSON.parse(readFileSync(join(directory, label, 'release-check.json')));
    return [expose(report, label)];
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
    return [];
  }
});
assert.ok(cases.some(item => item.case === 'candidate'), 'Missing candidate release report');
mkdirSync(output, { recursive: true });
const approvedPath = process.env.TRUSTSPAN_APPROVED_BASELINE;
const approvedBaseline = approvedPath ? expose(JSON.parse(readFileSync(approvedPath)), 'approved-baseline') : null;
if (approvedBaseline) {
  assert.ok(approvedBaseline.runId && approvedBaseline.sourceCommit && approvedBaseline.verdict === 'pass');
  const candidate = cases.find(item => item.case === 'candidate');
  assert.equal(candidate.comparison?.baselineRunId, approvedBaseline.runId, 'Candidate comparison used a different baseline');
}
writeFileSync(join(output, 'report.json'), JSON.stringify({ schemaVersion: 1, profile, approvedBaseline, cases }, null, 2) + '\n');
const summary = [
  '## Trustspan staging release gate', '',
  'Profile · ' + profile, '',
  '| Case | Verdict | Baseline | First finding |',
  '| --- | --- | --- | --- |',
  ...cases.map(item => '| ' + [item.case, item.verdict, item.comparison?.status ?? '—', item.firstFinding ?? '—'].join(' | ') + ' |'),
  '', 'Key policy rule · ' + selected, '',
  'Download the sanitized JSON for observed and expected results, source revision, and baseline differences.', '',
];
writeFileSync(join(output, 'summary.md'), summary.join('\n'));
