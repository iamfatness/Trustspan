import assert from 'node:assert/strict';
import { createHash, createPrivateKey, createPublicKey, randomBytes, sign, verify } from 'node:crypto';
import { readFileSync } from 'node:fs';

export const rsaRetirementProfile = 'gateway-rsa-retirement';
const rsaChecks = ['client-rsa-retirement', 'upstream-rsa-retirement'];
const rsaKeyTypes = new Set(['rsa', 'rsa-pss']);
const sha = /^[a-f0-9]{64}$/;
const identifier = /^[a-z][a-z0-9-]{0,62}$/;
const challenge = /^[a-f0-9]{32}$/;
const profiles = Object.freeze({
  'gateway-tls': ['client-tls', 'upstream-tls', 'workload'],
  [rsaRetirementProfile]: ['client-tls', 'upstream-tls', 'workload', ...rsaChecks],
  'upload-rotation': ['hybrid-transport', 'interrupted-cleanly', 'committed-once', 'retired-denied', 'digest-verified'],
  'payment-signing': ['hybrid-transport', 'overlap-accepted', 'replacement-accepted', 'retired-denied', 'revoked-denied', 'restart-replay-denied'],
});
const outcomes = new Set(['verified', 'untrusted-chain', 'identity-mismatch', 'tls-policy-mismatch',
  'gateway-error', 'missing-observation', 'unexpected-result', 'rsa-key-observed']);
const decisions = new Set(['pass', 'fail', 'unknown']);
const topologies = new Set(['standalone-envoy', 'kubernetes-envoy', 'operator-runner']);

export const readJson = path => JSON.parse(readFileSync(path, 'utf8'));
export const digest = data => createHash('sha256').update(data).digest('hex');
export const nonce = () => randomBytes(16).toString('hex');

function canonical(value) {
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
  if (value && typeof value === 'object') {
    return '{' + Object.keys(value).sort().map(key => JSON.stringify(key) + ':' + canonical(value[key])).join(',') + '}';
  }
  return JSON.stringify(value);
}

function shape(value, keys, message) {
  assert.ok(value && typeof value === 'object' && !Array.isArray(value), message);
  assert.deepEqual(Object.keys(value).sort(), [...keys].sort(), message);
}

export function target(manifest) {
  shape(manifest, ['schemaVersion', 'environment', 'targetId', 'topology', 'profile', 'policySha256'], 'Invalid target manifest');
  assert.equal(manifest.schemaVersion, 1, 'Unsupported target manifest version');
  assert.match(manifest.environment, identifier, 'Invalid environment ID');
  assert.match(manifest.targetId, identifier, 'Invalid target ID');
  assert.ok(topologies.has(manifest.topology), 'Unsupported topology');
  assert.ok(Object.hasOwn(profiles, manifest.profile), 'Unsupported profile');
  assert.match(manifest.policySha256, sha, 'Invalid policy digest');
  return { ...manifest, targetSha256: digest(canonical(manifest)) };
}

function timed(value, label) {
  assert.ok(typeof value === 'string', 'Invalid ' + label);
  const time = Date.parse(value);
  assert.ok(Number.isFinite(time) && new Date(time).toISOString() === value, 'Invalid ' + label);
  return time;
}

export function freshness(observedAt, now, maxAgeSeconds) {
  const time = timed(observedAt, 'observation timestamp');
  const age = now - time;
  assert.ok(age >= -5000 && age <= maxAgeSeconds * 1000, 'Stale or future evidence');
  return time;
}

function revisionCheck(observed, expected) {
  return { id: 'applied-revision', verdict: !observed ? 'unknown' : observed === expected ? 'pass' : 'fail',
    reason: !observed ? 'missing-observation' : observed === expected ? 'verified' : 'unexpected-result' };
}

function totalVerdict(checks) {
  if (checks.some(item => item.verdict === 'fail')) return 'fail';
  if (checks.some(item => item.verdict === 'unknown')) return 'unknown';
  return 'pass';
}

function observationPhase(phase, profile) {
  return ['baseline', 'promotion', 'deployment', 'rollback'].includes(phase) ||
    (profile === rsaRetirementProfile && phase === 'recovery-preview');
}

function authenticationPath(value) {
  const empty = { complete: false, chain: [] };
  if (!value || typeof value.complete !== 'boolean' || !Array.isArray(value.chain) || value.chain.length > 12) return empty;
  const chain = [];
  for (const [index, cert] of value.chain.entries()) {
    const fingerprint = typeof cert?.sha256 === 'string' ? cert.sha256.replaceAll(':', '').toLowerCase() : '';
    if (!sha.test(fingerprint) || !/^[a-z0-9-]{1,24}$/.test(cert.keyType) ||
        (index === 0 ? cert.role !== 'leaf' : cert.role !== 'issuer' && cert.role !== 'anchor')) return empty;
    if (cert.role === 'anchor' && index !== value.chain.length - 1) return empty;
    const rsaBits = rsaKeyTypes.has(cert.keyType) && Number.isInteger(cert.rsaBits) && cert.rsaBits > 0 && cert.rsaBits <= 32768
      ? cert.rsaBits : null;
    chain.push({ role: cert.role, sha256: fingerprint, keyType: cert.keyType, rsaBits });
  }
  if (new Set(chain.map(cert => cert.sha256)).size !== chain.length) return empty;
  const complete = value.complete && (chain.length === 1 || chain.at(-1)?.role === 'anchor');
  return { complete, chain };
}

function rsaCheck(id, path) {
  if (path.chain.some(cert => rsaKeyTypes.has(cert.keyType))) return { id, verdict: 'fail', reason: 'rsa-key-observed' };
  return path.complete ? { id, verdict: 'pass', reason: 'verified' } : { id, verdict: 'unknown', reason: 'missing-observation' };
}

export function measurement(raw, selected, requestId, revision, observedAt, sourceCommit, phase, workloadGit) {
  assert.match(requestId, challenge, 'Invalid request challenge');
  assert.match(revision, sha, 'Invalid expected revision');
  assert.ok(observationPhase(phase, selected.profile), 'Invalid observation phase');
  assert.match(sourceCommit, /^[0-9a-f]{40}$/, 'Invalid source commit');
  assert.equal(raw?.schemaVersion, 1, 'Invalid adapter output');
  assert.equal(raw.challenge, requestId, 'Adapter response does not match the run challenge');
  assert.equal(raw.targetSha256, selected.targetSha256, 'Adapter response does not match target');
  const incident = selected.profile === rsaRetirementProfile;
  const authentication = incident && {
    client: authenticationPath(raw.authentication?.client),
    upstream: authenticationPath(raw.authentication?.upstream),
  };
  if (incident) assert.match(workloadGit, /^[0-9a-f]{40}$/, 'Expected the observed workload Git revision');
  const checks = profiles[selected.profile].map(name => {
    if (incident && name === rsaChecks[0]) return rsaCheck(name, authentication.client);
    if (incident && name === rsaChecks[1]) return rsaCheck(name, authentication.upstream);
    const matches = Array.isArray(raw.checks) ? raw.checks.filter(row => row?.id === name) : [];
    const item = matches.length === 1 ? matches[0] : null;
    if (!item || !decisions.has(item.verdict)) return { id: name, verdict: 'unknown', reason: 'missing-observation' };
    return { id: name, verdict: item.verdict,
      reason: item.verdict === 'pass' ? 'verified' : outcomes.has(item.reason) && item.reason !== 'verified' ? item.reason : 'unexpected-result' };
  });
  const observedRevision = typeof raw.revision === 'string' && sha.test(raw.revision) ? raw.revision : null;
  checks.unshift(revisionCheck(observedRevision, revision));
  const verdict = totalVerdict(checks);
  return { schemaVersion: 1, kind: 'observation', environment: selected.environment, targetSha256: selected.targetSha256,
    policySha256: selected.policySha256, profile: selected.profile, sourceCommit, recordedAt: observedAt,
    requestId, phase, expectedRevision: revision, observedRevision, verdict, checks, ...(incident && { workloadGit, authentication }) };
}

const b64 = bytes => Buffer.from(bytes).toString('base64url');
function decode(part) {
  assert.ok(typeof part === 'string' && /^[A-Za-z0-9_-]+$/.test(part), 'Invalid JWS segment');
  const bytes = Buffer.from(part, 'base64url');
  assert.equal(b64(bytes), part, 'Noncanonical JWS segment');
  return bytes;
}
const typeFor = kind => 'trustspan-' + kind + '+jws';
const keyId = key => digest(key.export({ format: 'der', type: 'spki' }));

export const evidenceKeyId = key => keyId(key.type === 'public' ? key : createPublicKey(key));

export function seal(payload, pem) {
  const key = createPrivateKey(pem);
  assert.equal(key.asymmetricKeyType, 'ed25519', 'Signing requires an Ed25519 key');
  const protectedPart = b64(JSON.stringify({ alg: 'EdDSA', typ: typeFor(payload.kind), kid: keyId(createPublicKey(key)) }));
  const payloadPart = b64(canonical(payload));
  const signature = b64(sign(null, Buffer.from(protectedPart + '.' + payloadPart), key));
  return { protected: protectedPart, payload: payloadPart, signature };
}

function open(document, kind, keys) {
  shape(document, ['protected', 'payload', 'signature'], 'Invalid signed document');
  const header = JSON.parse(decode(document.protected));
  shape(header, ['alg', 'typ', 'kid'], 'Invalid protected header');
  assert.equal(header.alg, 'EdDSA', 'Unsupported JWS algorithm');
  assert.equal(header.typ, typeFor(kind), 'Signature has the wrong role');
  const key = keys.find(item => keyId(item) === header.kid);
  assert.ok(key, 'Untrusted signer for ' + kind);
  assert.ok(verify(null, Buffer.from(document.protected + '.' + document.payload), key, decode(document.signature)), 'Invalid signature');
  const payload = JSON.parse(decode(document.payload));
  assert.equal(payload.kind, kind, 'Wrong signed document kind');
  assert.equal(payload.schemaVersion, 1, 'Unsupported signed document schema');
  return payload;
}

export function trustPolicy(config, selected) {
  shape(config, ['schemaVersion', 'environment', 'targetSha256', 'maxObservationAgeSeconds', 'maxApprovalAgeSeconds',
    'evidenceKeys', 'approvalKeys'], 'Invalid trust policy');
  assert.equal(config.schemaVersion, 1, 'Unsupported trust policy version');
  assert.equal(config.environment, selected.environment, 'Trust policy has the wrong environment');
  assert.equal(config.targetSha256, selected.targetSha256, 'Trust policy has the wrong target');
  const keys = (list, limit) => {
    assert.ok(Array.isArray(list) && list.length > 0 && list.length <= limit, 'Invalid signer list');
    return list.map(pem => {
      assert.match(pem, /^-----BEGIN PUBLIC KEY-----\r?\n/, 'Trust policy requires public keys');
      const key = createPublicKey(pem);
      assert.equal(key.asymmetricKeyType, 'ed25519', 'Trust policy requires Ed25519 keys');
      return key;
    });
  };
  const evidenceKeys = keys(config.evidenceKeys, 128);
  const approvalKeys = keys(config.approvalKeys, 8);
  const age = value => Number.isInteger(value) && value >= 1 && value <= 30 * 86400;
  assert.ok(age(config.maxObservationAgeSeconds) && age(config.maxApprovalAgeSeconds), 'Invalid freshness limits');
  assert.ok(approvalKeys.every(key => !evidenceKeys.some(other => keyId(key) === keyId(other))), 'Publisher and approver must use different keys');
  return { ...config, evidenceKeys, approvalKeys };
}

function checkTarget(payload, selected) {
  assert.equal(payload.environment, selected.environment, 'Wrong evidence environment');
  assert.equal(payload.targetSha256, selected.targetSha256, 'Wrong evidence target');
  assert.equal(payload.policySha256, selected.policySha256, 'Wrong evidence policy');
}

export function validateObservation(document, selected, trust, now, maxAge = trust.maxObservationAgeSeconds) {
  const payload = open(document, 'observation', trust.evidenceKeys);
  shape(payload, ['schemaVersion', 'kind', 'environment', 'targetSha256', 'policySha256', 'profile', 'sourceCommit',
    'recordedAt', 'requestId', 'phase', 'expectedRevision', 'observedRevision', 'verdict', 'checks',
    ...(selected.profile === rsaRetirementProfile ? ['workloadGit', 'authentication'] : [])], 'Invalid observation fields');
  checkTarget(payload, selected);
  freshness(payload.recordedAt, now, maxAge);
  assert.match(payload.requestId, challenge, 'Invalid observation ID');
  assert.equal(payload.profile, selected.profile, 'Wrong evidence profile');
  assert.match(payload.sourceCommit, /^[0-9a-f]{40}$/, 'Invalid source commit');
  assert.ok(observationPhase(payload.phase, selected.profile), 'Invalid observation phase');
  assert.ok(decisions.has(payload.verdict), 'Invalid observation verdict');
  assert.match(payload.expectedRevision, sha, 'Invalid expected configuration revision');
  assert.ok(payload.observedRevision === null || sha.test(payload.observedRevision), 'Invalid observed configuration revision');
  const required = ['applied-revision', ...profiles[selected.profile]];
  assert.ok(Array.isArray(payload.checks), 'Missing observation checks');
  payload.checks.forEach(item => {
    shape(item, ['id', 'verdict', 'reason'], 'Invalid observation check');
    assert.ok(decisions.has(item.verdict) && outcomes.has(item.reason) &&
      (item.verdict === 'pass') === (item.reason === 'verified'), 'Inconsistent observation check');
  });
  assert.deepEqual(payload.checks.map(item => item.id), required, 'Missing or unexpected observation checks');
  assert.deepEqual(payload.checks[0], revisionCheck(payload.observedRevision, payload.expectedRevision), 'Inconsistent revision check');
  if (selected.profile === rsaRetirementProfile) {
    assert.match(payload.workloadGit, /^[0-9a-f]{40}$/, 'Invalid observed workload Git revision');
    shape(payload.authentication, ['client', 'upstream'], 'Invalid authentication evidence');
    for (const [index, path] of ['client', 'upstream'].entries()) {
      const observed = payload.authentication[path];
      assert.deepEqual(observed, authenticationPath(observed), 'Invalid certificate path evidence');
      assert.deepEqual(payload.checks.at(index - 2), rsaCheck(rsaChecks[index], observed), 'Inconsistent RSA retirement verdict');
    }
  }
  assert.equal(payload.verdict, totalVerdict(payload.checks), 'Inconsistent observation verdict');
  return payload;
}

export function approvalFor(baselineDoc, selected, trust, now) {
  const baseline = validateObservation(baselineDoc, selected, trust, now);
  assert.equal(baseline.verdict, 'pass', 'Baseline must pass');
  assert.equal(baseline.phase, 'baseline', 'Approval requires a baseline observation');
  return { schemaVersion: 1, kind: 'approval', environment: selected.environment, targetSha256: selected.targetSha256,
    policySha256: selected.policySha256, approvedAt: new Date(now).toISOString(),
    baselineSha256: digest(canonical(baselineDoc)), revision: baseline.observedRevision };
}

export function compare({ baseline, approval, candidate }, selected, trust, now, phase = 'promotion', expectedRevision) {
  const approved = open(approval, 'approval', trust.approvalKeys);
  shape(approved, ['schemaVersion', 'kind', 'environment', 'targetSha256', 'policySha256', 'approvedAt', 'baselineSha256', 'revision'],
    'Invalid approval fields');
  checkTarget(approved, selected);
  const approvedTime = freshness(approved.approvedAt, now, trust.maxApprovalAgeSeconds);
  const before = validateObservation(baseline, selected, trust, now, trust.maxApprovalAgeSeconds);
  const after = validateObservation(candidate, selected, trust, now);
  assert.equal(before.verdict, 'pass', 'The approved baseline must pass');
  assert.equal(before.phase, 'baseline', 'The approved measurement must be a baseline');
  assert.equal(after.phase, phase, 'Evidence was collected for a different phase');
  if (expectedRevision !== undefined) assert.equal(after.expectedRevision, expectedRevision, 'Evidence was collected for a different candidate revision');
  assert.equal(approved.baselineSha256, digest(canonical(baseline)), 'Approval refers to different evidence');
  assert.equal(approved.revision, before.observedRevision, 'Approval refers to a different revision');
  assert.ok(timed(before.recordedAt, 'baseline timestamp') <= approvedTime, 'Baseline was observed after approval');
  assert.ok(timed(after.recordedAt, 'candidate timestamp') >= approvedTime && after.requestId !== before.requestId, 'Replayed evidence');
  assert.ok(['promotion', 'deployment', 'rollback'].includes(phase), 'Unknown decision phase');
  const matchingRollback = phase !== 'rollback' || after.observedRevision === approved.revision;
  const verdict = matchingRollback ? after.verdict : after.observedRevision ? 'fail' : 'unknown';
  const finding = after.checks.find(item => item.verdict === 'fail') ?? after.checks.find(item => item.verdict === 'unknown');
  return { phase, verdict, approvedRevision: approved.revision, observedRevision: after.observedRevision,
    finding: matchingRollback ? finding?.id ?? null : 'restored-revision', sourceCommit: after.sourceCommit };
}

export function verifyBundle(bundle, selected, trust, now) {
  shape(bundle, ['schemaVersion', 'baseline', 'approval', 'blocked', 'deployment', 'unknown', 'rollback'], 'Invalid evidence bundle');
  assert.equal(bundle.schemaVersion, 1, 'Unsupported bundle version');
  assert.equal(selected.profile, 'gateway-tls', 'Gateway bundle requires the gateway profile');
  const labels = ['blocked', 'deployment', 'unknown', 'rollback'];
  const measurements = labels.map(key => validateObservation(bundle[key], selected, trust, now));
  const decisions = labels.map(key => compare({
    baseline: bundle.baseline, approval: bundle.approval, candidate: bundle[key],
  }, selected, trust, now, ['blocked', 'unknown'].includes(key) ? 'promotion' : key));
  assert.equal(new Set(measurements.map(item => item.requestId)).size, labels.length, 'Replayed observations');
  const times = measurements.map(item => timed(item.recordedAt, 'observation timestamp'));
  assert.ok(times.every((time, index) => index === 0 || time >= times[index - 1]), 'Out-of-order observations');
  assert.deepEqual(decisions.map(item => item.verdict), ['fail', 'pass', 'unknown', 'pass'], 'Unverified gateway outcomes');
  assert.notEqual(measurements[1].observedRevision, decisions[1].approvedRevision, 'Deployment must demonstrate a configuration change');
  return { environment: selected.environment, targetSha256: selected.targetSha256,
    decisions: labels.map((name, index) => ({ case: name, ...decisions[index] })) };
}

export function verifyProfileBundle(bundle, selected, trust, now) {
  shape(bundle, ['schemaVersion', 'kind', 'baseline', 'approval', 'candidate', 'blocked', 'unknown'], 'Invalid profile bundle');
  assert.equal(bundle.schemaVersion, 1, 'Unsupported profile bundle version');
  assert.equal(bundle.kind, 'profile-matrix', 'Unknown profile bundle type');
  assert.notEqual(selected.profile, 'gateway-tls', 'The gateway profile must verify the full release lifecycle');
  const labels = ['candidate', 'blocked', 'unknown'];
  const measurements = labels.map(key => validateObservation(bundle[key], selected, trust, now));
  assert.equal(new Set(measurements.map(item => item.requestId)).size, labels.length, 'Replayed profile observations');
  const decisions = labels.map(key => compare({
    baseline: bundle.baseline, approval: bundle.approval, candidate: bundle[key],
  }, selected, trust, now));
  assert.deepEqual(decisions.map(item => item.verdict), ['pass', 'fail', 'unknown'], 'Unverified profile outcomes');
  assert.notEqual(measurements[0].observedRevision, measurements[1].observedRevision, 'Regression must use a different revision');
  return { environment: selected.environment, targetSha256: selected.targetSha256,
    decisions: labels.map((name, index) => ({ case: name, ...decisions[index] })) };
}

export { canonical as canonicalJSON };

export function openSignedEnvelope(document, kind, keys) {
  const payload = open(document, kind, keys);
  const { kid } = JSON.parse(decode(document.protected));
  return { payload, signer: kid };
}
