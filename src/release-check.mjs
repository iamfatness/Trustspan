import { isDeepStrictEqual, parseArgs, promisify } from 'node:util';
import { execFile } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { runDataRotation, rotationFixture } from './data-rotation.mjs';
import { saveReport } from './profile-report.mjs';
import { writeEvidence } from './evidence.mjs';
import { compareReports } from './release-comparison.mjs';
import { cutoverEvidence, cutoverFixtures, cutoverRules } from './release-cutover.mjs';
import { paymentEvidence, paymentRules } from './release-payment.mjs';

const run = promisify(execFile);
const checkout = fileURLToPath(new URL('..', import.meta.url));
const goRoot = join(checkout, 'staging', 'https-gate');
const defaultPolicy = join(checkout, 'policies', 'upload-rotation.v1.json');
const cutoverPolicy = join(checkout, 'policies', 'trust-chain-cutover.v1.json');
const envoyPolicy = join(checkout, 'policies', 'envoy-trust-chain-cutover.v1.json');
const paymentPolicy = join(checkout, 'policies', 'payment-signing-cutover.v1.json');
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const statusCodes = { pass: 0, fail: 1, unknown: 2 };
const artifact = (folder, name) => join(folder, name);
const safeName = /^[a-z][a-z0-9._-]{0,79}$/;
const fixtures = new Set(['reference', 'retired-credential-accepted', 'missing-origin-evidence']);

function loadPolicy(path) {
  const bytes = readFileSync(path);
  const policy = JSON.parse(bytes);
  if (policy?.profile === 'payment-signing-cutover') {
    if (!isDeepStrictEqual(policy, JSON.parse(readFileSync(paymentPolicy)))) throw new Error('Unsupported payment policy');
    return { policy, digest: sha256(bytes) };
  }
  if (policy?.profile === 'trust-chain-cutover') {
    if (policy.targetId === 'trustspan-envoy') {
      if (!isDeepStrictEqual(policy, JSON.parse(readFileSync(envoyPolicy)))) throw new Error('Unsupported Envoy policy');
      return { policy, digest: sha256(bytes) };
    }
    const reference = JSON.parse(readFileSync(cutoverPolicy));
    const { targetId, topology, timingBudgetMs, ...rules } = policy;
    const { targetId: _, topology: expectedTopology, ...expectedRules } = reference;
    const hops = topology?.hops;
    const dns = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$/;
    if ((timingBudgetMs !== undefined && (!Number.isSafeInteger(timingBudgetMs) || timingBudgetMs < 1)) ||
      typeof targetId !== 'string' || !safeName.test(targetId) ||
      typeof topology?.id !== 'string' || !safeName.test(topology.id) ||
      !isDeepStrictEqual(rules, expectedRules) || !isDeepStrictEqual(Object.keys(hops ?? {}).sort(), Object.keys(expectedTopology.hops).sort()) ||
      Object.values(hops).some(hop => typeof hop !== 'string' || !dns.test(hop)) || new Set(Object.values(hops)).size !== 2 ||
      (targetId === reference.targetId && !isDeepStrictEqual(topology, expectedTopology))) {
      throw new Error('Unsupported trust-chain cutover policy or topology');
    }
    return { policy, digest: sha256(bytes) };
  }
  const reference = JSON.parse(readFileSync(defaultPolicy));
  if (policy.schemaVersion !== 1 || policy.profile !== reference.profile ||
    policy.scenarioVersion !== 1 || !safeName.test(policy.targetId ?? '') || !safeName.test(policy.topology?.id ?? '') ||
    !isDeepStrictEqual(policy.topology.httpsHops, reference.topology.httpsHops) ||
    !isDeepStrictEqual(policy.topology.uploadHops, reference.topology.uploadHops) ||
    !isDeepStrictEqual(policy.application, rotationFixture) || !isDeepStrictEqual(policy.transport, reference.transport) ||
    !isDeepStrictEqual(policy.identity, reference.identity) || !isDeepStrictEqual(policy.scenarios, reference.scenarios)) {
    throw new Error('Unsupported policy or scenario configuration');
  }
  return { policy, digest: sha256(bytes) };
}

async function sourceCommit() {
  if (/^[a-f0-9]{40}$/.test(process.env.GITHUB_SHA ?? '')) return process.env.GITHUB_SHA;
  try {
    const { stdout } = await run('git', ['rev-parse', 'HEAD'], { cwd: checkout, timeout: 3000 });
    return stdout.trim();
  } catch { return null; }
}

async function readGate(args) {
  const scratch = mkdtempSync(join(tmpdir(), 'trustspan-https-reference-'));
  const configured = process.env.TRUSTSPAN_HTTPS_GATE;
  try {
    const binary = configured || join(scratch, process.platform === 'win32' ? 'https-gate.exe' : 'https-gate');
    if (!configured) await run('go', ['build', '-o', binary, '.'], { cwd: goRoot, timeout: 90000 });
    const { stdout } = await run(binary, args, { cwd: goRoot, timeout: args.includes('--envoy') ? 180_000 : 30_000, maxBuffer: 1024 * 1024 });
    return JSON.parse(stdout);
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
}

function httpsRules(cases, policies) {
  return policies.map(expected => {
    const matches = cases.filter(item => item.id === expected.id);
    const report = matches.length === 1 ? matches[0].report : null;
    const observed = report?.schemaVersion === 1 ? {
      id: expected.id,
      verdict: report.verdict, httpOutcome: report.httpOutcome,
      edgeGroup: report.clientToEdge.keyExchangeGroup ?? null,
      originGroup: report.originTLS.keyExchangeGroup ?? null,
      ...(report.cdnTunnelTransit ? { transit: report.cdnTunnelTransit.verdict } : {}),
    } : null;
    const attested = observed && (!expected.edgeGroup || report.clientToEdge?.certificateSha256) &&
      (!expected.originGroup || report.originTLS?.certificateSha256);
    const conforms = attested && isDeepStrictEqual(expected, observed) &&
      (expected.id !== 'strict-classical-rejected' || report.connectionError?.includes('remote error: tls: handshake failure'));
    return { id: 'https.' + expected.id, scenarioId: expected.id, hopIds: ['edge', 'origin'],
      verdict: !attested ? 'unknown' : conforms ? 'pass' : 'fail',
      reason: !attested ? 'missing-https-evidence' : conforms ? 'matched' : 'https-outcome-changed',
      expected, observed, evidence: report ? ['https.json#' + expected.id] : [] };
  });
}

function rotationRules(report, policy) {
  const normalized = policy.scenarios.rotation.map(id => {
    const matches = report?.rules?.filter(rule => rule.id === id) ?? [];
    const rule = matches.length === 1 ? matches[0] : null;
    const attempts = report?.attempts ?? [];
    const observations = rule?.evidence?.every(attempt => attempts.some(e => e.attempt === attempt && e.observed));
    const usable = rule && rule.evidence?.length > 0 && observations && Object.hasOwn(statusCodes, rule.verdict);
    return usable
      ? { ...rule, scenarioId: 'upload-rotation', hopIds: policy.topology.uploadHops,
        reason: rule.verdict === 'pass' ? 'matched' : 'upload-outcome-changed',
        evidence: rule.evidence.map(attempt => 'rotation.json#' + attempt) }
      : { id, scenarioId: 'upload-rotation', hopIds: policy.topology.uploadHops, verdict: 'unknown', reason: 'missing-upload-evidence', evidence: [] };
  });
  const attempts = report?.attempts ?? [];
  const requiredGroup = policy.transport.requiredGroup;
  const versions = [...new Set(attempts.map(attempt => attempt.tlsVersion ?? null))].sort();
  const groups = [...new Set(attempts.map(attempt => attempt.group ?? null))].sort();
  const observed = { groups, versions };
  const expected = { groups: [requiredGroup], versions: [policy.transport.tlsVersion] };
  const disallowed = groups.some(group => group !== null && group !== requiredGroup) ||
    versions.some(version => version !== null && version !== policy.transport.tlsVersion);
  const missing = attempts.length === 0 || groups.includes(null) || versions.includes(null) ||
    attempts.some(attempt => !policy.topology.uploadHops.includes(attempt.hopId));
  normalized.push({ id: 'rotation.required-tls', scenarioId: 'upload-rotation', hopIds: policy.topology.uploadHops,
    verdict: disallowed ? 'fail' : missing ? 'unknown' : 'pass',
    reason: disallowed ? 'tls-outside-policy' : missing ? 'missing-tls-evidence' : 'matched',
    expected, observed, evidence: attempts.map(attempt => 'rotation.json#' + attempt.attempt) });
  return normalized;
}

async function collect(policy, policyPath, fixture) {
  const adapter = process.env.TRUSTSPAN_RELEASE_ADAPTER;
  if (adapter && fixture !== 'reference') throw new Error('Fixture variants are limited to the local reference lab');
  if (!adapter) {
    const [rotation, https] = await Promise.allSettled([
      runDataRotation({ policy: policy.application, variant: fixture }), readGate(['reference']),
    ]);
    const observations = https.status === 'fulfilled' ? https.value : [];
    if (fixture === 'missing-origin-evidence') {
      const hybrid = observations.find(item => item.id === 'hybrid');
      if (hybrid) {
        hybrid.report.verdict = 'unknown';
        hybrid.report.originTLS = { verdict: 'unknown', detail: 'Origin observation omitted in the reference fixture' };
      }
    }
    return { rotation: rotation.status === 'fulfilled' ? rotation.value : null,
      https: observations, adapter: 'reference' };
  }
  if (!/^(?:[A-Za-z]:[\\/]|\/)/.test(adapter) || policy.targetId === 'trustspan-reference') {
    throw new Error('An external adapter needs an absolute executable path and distinct targetId');
  }
  const { stdout } = await run(adapter, ['collect', policyPath], { cwd: dirname(policyPath), timeout: 180000,
    maxBuffer: 512 * 1024, windowsHide: true });
  const observations = JSON.parse(stdout);
  if (observations.schemaVersion !== 1 || observations.targetId !== policy.targetId ||
    observations.topologyId !== policy.topology.id || !Array.isArray(observations.https) ||
    observations.rotation?.schemaVersion !== 1 || !Array.isArray(observations.rotation.attempts) ||
    !Array.isArray(observations.rotation.rules)) throw new Error('External evidence does not match the policy contract');
  return { ...observations, adapter: 'operator' };
}

async function collectCutover(policy, policyPath, fixture, runId) {
  const adapter = process.env.TRUSTSPAN_RELEASE_ADAPTER;
  if (policy.targetId === 'trustspan-envoy') {
    if (adapter) throw new Error('The Envoy reference topology uses its built-in collector');
    return { rows: await readGate(['cutover', '-fixture', fixture, '--envoy']), adapter: 'envoy' };
  }
  if (!adapter) return { rows: await readGate(['cutover', '-fixture', fixture]), adapter: 'reference' };
  if (fixture !== 'reference' || !/^(?:[A-Za-z]:[\\/]|\/)/.test(adapter) || policy.targetId === 'trustspan-reference') {
    throw new Error('An external adapter needs reference mode, an absolute executable path, and a distinct targetId');
  }
  const { stdout } = await run(adapter, ['collect', policyPath], { cwd: dirname(policyPath), timeout: 180000,
    maxBuffer: 512 * 1024, windowsHide: true, env: { ...process.env, TRUSTSPAN_RUN_CHALLENGE: runId } });
  const evidence = JSON.parse(stdout);
  if (evidence.schemaVersion !== 1 || evidence.profile !== policy.profile || evidence.targetId !== policy.targetId ||
    evidence.topologyId !== policy.topology.id || evidence.runChallenge !== runId || !Array.isArray(evidence.cutover)) {
    throw new Error('External cutover evidence does not match the current run and policy');
  }
  return { rows: evidence.cutover, adapter: 'operator' };
}

async function collectPayment(policy, fixture) {
  if (process.env.TRUSTSPAN_RELEASE_ADAPTER) throw new Error('The payment profile uses its built-in reference receivers');
  const omit = fixture === 'missing-payment-evidence';
  const { stdout } = await run(process.execPath, [join(checkout, 'src', 'load.mjs'),
    '--payments-per-stage', String(policy.application.samplesPerStage),
    '--release-fixture', omit ? 'reference' : fixture], { cwd: checkout, timeout: 150_000, maxBuffer: 1024 * 1024 });
  const raw = JSON.parse(stdout);
  if (omit) {
    const receiver = raw.receivers.find(row => row.receiver === 'Bouncy-Castle');
    if (receiver) delete receiver.restart;
  }
  return paymentEvidence(raw, policy);
}

function releaseSummary(report) {
  const first = report.rules.find(rule => rule.verdict === 'fail') ?? report.rules.find(rule => rule.verdict === 'unknown');
  const baseline = report.comparison;
  return [
    '# Trustspan release check', '', '**' + report.verdict + '**', '',
    ...(first ? ['First finding · ' + first.id + ' · ' + first.reason, '',
      'Expected ' + JSON.stringify(first.expected ?? null), 'Observed ' + JSON.stringify(first.observed ?? null),
      ...(first.timing ? ['Timing · ' + JSON.stringify(first.timing)] : []), '',
      'Evidence · ' + first.evidence.join(', '), ''] : []),
    ...(baseline ? ['## Baseline comparison', '', 'Status · ' + baseline.status,
      'Baseline run · ' + (baseline.baselineRunId ?? 'unavailable'), ...(baseline.reason ? ['Reason · ' + baseline.reason] : []), '',
      ...baseline.differences.flatMap(change => [
        '- **' + change.id + '** · ' + change.hopIds.join(', ') + ' · ' + change.previous.verdict + ' → ' + change.current.verdict,
        '  - Previous ' + JSON.stringify(change.previous.observed),
        '  - Current ' + JSON.stringify(change.current.observed),
        '  - Evidence ' + change.evidence.join(', '),
      ]), ''] : []),
    '| Rule | Verdict | Reason |', '| --- | --- | --- |',
    ...report.rules.map(rule => '| ' + rule.id + ' | ' + rule.verdict + ' | ' + rule.reason + ' |'),
  ].join('\n');
}

let values;
try {
  ({ values } = parseArgs({ options: {
  policy: { type: 'string', default: defaultPolicy },
  'output-dir': { type: 'string', default: 'artifacts/release-check' },
    fixture: { type: 'string', default: 'reference' },
    baseline: { type: 'string' },
    'require-baseline': { type: 'boolean', default: false },
  } }));
} catch {
  values = { 'output-dir': 'artifacts/release-check', fixture: null };
}
const folder = resolve(values['output-dir']);
const report = { schemaVersion: 1, runId: randomUUID(), recordedAt: new Date().toISOString(),
  sourceCommit: await sourceCommit(), tools: { node: process.version }, rules: [] };
try {
  mkdirSync(folder, { recursive: true });
  const policyPath = resolve(values.policy);
  const { policy, digest } = loadPolicy(policyPath);
  const cutover = policy.profile === 'trust-chain-cutover';
  const payment = policy.profile === 'payment-signing-cutover';
  const variants = payment ? new Set(['reference', 'retired-key-accepted', 'missing-payment-evidence'])
    : cutover ? cutoverFixtures : fixtures;
  if (!variants.has(values.fixture)) throw new Error('Unknown reference fixture variant');
  if (!payment && !['trustspan-reference', 'trustspan-envoy'].includes(policy.targetId) && !process.env.TRUSTSPAN_RELEASE_ADAPTER) {
    throw new Error('The selected target needs an operator adapter');
  }
  Object.assign(report, { profile: policy.profile, scenarioVersion: policy.scenarioVersion,
    targetId: policy.targetId, topologyId: policy.topology.id, policySha256: digest,
    fixtureSha256: payment ? sha256(readFileSync(join(checkout, 'fixtures', 'payment.xml'))) : policy.application.sha256,
    fixture: values.fixture });
  if (cutover) {
    const native = await collectCutover(policy, policyPath, values.fixture, report.runId);
    const rows = cutoverEvidence(native.rows, policy);
    report.adapter = native.adapter;
    const goVersions = new Set(rows.map(row => row.goVersion));
    if (['reference', 'envoy'].includes(native.adapter) && goVersions.size === 1 && rows[0].goVersion) report.tools.go = rows[0].goVersion;
    writeEvidence(artifact(folder, 'cutover.json'), JSON.stringify(rows, null, 2) + '\n');
    report.rules = cutoverRules(rows, policy, values.fixture);
  } else if (payment) {
    const evidence = await collectPayment(policy, values.fixture);
    report.adapter = 'reference';
    report.tools.openssl = process.versions.openssl;
    writeEvidence(artifact(folder, 'payment.json'), JSON.stringify(evidence, null, 2) + '\n');
    report.rules = paymentRules(evidence, policy);
  } else {
    const native = await collect(policy, policyPath, values.fixture);
    report.adapter = native.adapter;
    report.tools = { ...report.tools, ...native.rotation?.stacks };
    writeEvidence(artifact(folder, 'rotation.json'), JSON.stringify(native.rotation, null, 2) + '\n');
    writeEvidence(artifact(folder, 'https.json'), JSON.stringify(native.https, null, 2) + '\n');
    report.rules = [...rotationRules(native.rotation, policy), ...httpsRules(native.https, policy.scenarios.https)];
  }
} catch (error) {
  if (process.env.TRUSTSPAN_RELEASE_DEBUG === '1') console.error(error.stderr || error.message);
  report.rules.push({ id: 'release.execution', verdict: 'unknown', reason: 'configuration-or-execution-error',
    observed: 'Check the versioned policy, adapter, and runner prerequisites.', evidence: [] });
}
if (values.baseline || values['require-baseline']) {
  try {
    if (!values.baseline) throw new Error('No baseline was supplied');
    report.comparison = compareReports(JSON.parse(readFileSync(resolve(values.baseline))), report);
  } catch {
    report.comparison = { status: 'incompatible', reason: 'baseline-missing-or-unreadable', baselineRunId: null, differences: [] };
  }
  const compatible = report.comparison.status === 'compatible';
  report.rules.push({ id: 'baseline.comparison', verdict: compatible ? 'pass' : 'unknown',
    reason: compatible ? 'matched' : report.comparison.reason, evidence: [] });
}
report.verdict = report.rules.find(rule => rule.verdict === 'fail') ? 'fail'
  : report.rules.find(rule => rule.verdict === 'unknown') ? 'unknown' : 'pass';
if (['trust-chain-cutover', 'payment-signing-cutover'].includes(report.profile)) {
  report.firstFinding = report.verdict === 'pass' ? null : report.rules.find(rule => rule.verdict === report.verdict);
}
saveReport(report, releaseSummary(report), { output: artifact(folder, 'release-check.json'), summary: artifact(folder, 'summary.md') });
process.exitCode = statusCodes[report.verdict];
