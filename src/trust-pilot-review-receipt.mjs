import assert from 'node:assert/strict';
import { createPublicKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';
import { openSignedEnvelope, seal } from './operator-evidence.mjs';
import { verificationScope } from './release-journal.mjs';
import { gitCommit, hash, requireShape } from './release-state.mjs';
import { legacyIncidentDeadlineMetrics } from './trust-incident-metrics.mjs';
import { assertPilotCbomImports, assertPilotIncidentWindowCheckpoints, assertPilotRoutingPreflight, assertPilotWebhookRuntime, assertReviewedPilotPaths,
  verifyPilotReviewBundle } from './trust-pilot-review.mjs';

const kind = 'trust-pilot-review-receipt';
const defaults = { requireLiveEvidence: false, requireNoticeSequence: false, sourceCommit: null };

function validateRequirements(requirements) {
  const scopeRequirement = Object.hasOwn(requirements, 'requireReviewedPaths') ? ['requireReviewedPaths'] : [];
  const discoveryRequirement = Object.hasOwn(requirements, 'requireDiscoveryCheckpoints') ? ['requireDiscoveryCheckpoints'] : [];
  const webhookRequirement = Object.hasOwn(requirements, 'requireWebhookRuntime') ? ['requireWebhookRuntime'] : [];
  const importRequirement = Object.hasOwn(requirements, 'requireCbomImports') ? ['requireCbomImports'] : [];
  const routingRequirement = Object.hasOwn(requirements, 'requireRoutingPreflight') ? ['requireRoutingPreflight'] : [];
  const incidentWindowRequirement = Object.hasOwn(requirements, 'requireIncidentWindowCheckpoints') ? ['requireIncidentWindowCheckpoints'] : [];
  const recoveryCertificateRequirement = Object.hasOwn(requirements, 'requireRecoveryCertificateContinuity') ? ['requireRecoveryCertificateContinuity'] : [];
  requireShape(requirements, ['requireLiveEvidence', 'requireNoticeSequence', 'sourceCommit',
    ...scopeRequirement, ...discoveryRequirement, ...webhookRequirement, ...importRequirement, ...routingRequirement,
    ...incidentWindowRequirement, ...recoveryCertificateRequirement]);
  if (recoveryCertificateRequirement.length) assert.equal(typeof requirements.requireRecoveryCertificateContinuity, 'boolean');
  if (incidentWindowRequirement.length) assert.equal(typeof requirements.requireIncidentWindowCheckpoints, 'boolean');
  if (routingRequirement.length) assert.equal(typeof requirements.requireRoutingPreflight, 'boolean');
  if (importRequirement.length) assert.equal(typeof requirements.requireCbomImports, 'boolean');
  if (webhookRequirement.length) assert.equal(typeof requirements.requireWebhookRuntime, 'boolean');
  if (discoveryRequirement.length) assert.equal(typeof requirements.requireDiscoveryCheckpoints, 'boolean');
  if (scopeRequirement.length) assert.equal(typeof requirements.requireReviewedPaths, 'boolean');
  assert.equal(typeof requirements.requireLiveEvidence, 'boolean');
  assert.equal(typeof requirements.requireNoticeSequence, 'boolean');
  if (requirements.sourceCommit !== null) assert.match(requirements.sourceCommit, gitCommit, 'Supply a full lowercase Git source commit');
}

function completedPilotEvidenceAt(bundle, scope, review) {
  const { payload: incident } = openSignedEnvelope(bundle.evidence.recovery, 'trust-incident', [scope.coordinator]);
  const captures = [incident.at, review.dependencyQueries.recovery.at, review.cbomCoverage.at, review.cbomCoverage.healthAt,
    review.certificateImpact.at];
  if (review.incidentWindow) captures.push(review.incidentWindow.at);
  if (review.webhookRuntime) captures.push(review.webhookRuntime.recovered.at);
  return new Date(Math.max(...captures.map(Date.parse))).toISOString();
}

function receiptFor(bundle, scope, key, requirements, signedAt, includesEvidenceCutoff) {
  validateRequirements(requirements);
  assert.equal(key.asymmetricKeyType, 'ed25519', 'Expected an Ed25519 pilot reviewer key');
  assert.ok(![scope.coordinator, ...scope.trust.approvalKeys, ...scope.trust.evidenceKeys].some(participant => key.equals(participant)),
    'The pilot reviewer requires a separate signing key');
  const review = verifyPilotReviewBundle(bundle, scope, requirements.requireLiveEvidence, Date.parse(signedAt),
    { requireRecoveryCertificateContinuity: requirements.requireRecoveryCertificateContinuity });
  if (requirements.requireReviewedPaths) assertReviewedPilotPaths(review.pathReview);
  if (requirements.requireCbomImports) assertPilotCbomImports(review);
  if (requirements.requireRoutingPreflight) assertPilotRoutingPreflight(review);
  if (requirements.requireIncidentWindowCheckpoints) assertPilotIncidentWindowCheckpoints(review);
  if (requirements.requireDiscoveryCheckpoints) {
    const { baseline, pending, recovery } = review.dependencyQueries;
    assert.ok(baseline?.discovery && pending?.discovery && recovery.discovery && review.certificateImpact?.discovery,
      'Pilot review requires verified connector discovery at every graph checkpoint');
  }
  assert.ok(review.recoveryVerifiedAt <= signedAt && review.cbomCoverage.at <= signedAt && review.certificateImpact.at <= signedAt,
    'The reviewer receipt must follow the completed pilot evidence');
  if (requirements.requireWebhookRuntime) assertPilotWebhookRuntime(review);
  if (review.webhookRuntime) assert.ok(review.webhookRuntime.recovered.at <= signedAt, 'The reviewer receipt must follow the recovered webhook runtime');
  if (requirements.requireNoticeSequence) assert.equal(review.noticeSequenceVerified, true,
    'Pilot review requires complete signed incident notice sequences');
  if (requirements.sourceCommit !== null) assert.equal(review.coordinatorBuild?.sourceRevision, requirements.sourceCommit,
    'The pilot bundle belongs to another coordinator source commit');
  const completedEvidenceAt = includesEvidenceCutoff ? completedPilotEvidenceAt(bundle, scope, review) : null;
  if (completedEvidenceAt) assert.ok(completedEvidenceAt <= signedAt,
    'The reviewer receipt must follow the last completed pilot evidence capture');
  const payload = { schemaVersion: 1, kind, signedAt, requirements, evidenceClass: review.evidenceClass,
    verificationSha256: hash(scope.verification), bundleSha256: review.bundleSha256, reviewSha256: hash(review),
    ...(completedEvidenceAt && { completedEvidenceAt }) };
  return { payload, review };
}

export function signPilotReviewReceipt(bundle, scope, reviewerPrivateKey, options = {}, now = Date.now()) {
  const requirements = { ...defaults, ...options };
  const { payload } = receiptFor(bundle, scope, createPublicKey(reviewerPrivateKey), requirements, new Date(now).toISOString(), true);
  return seal(payload, reviewerPrivateKey);
}

export function verifyPilotReviewReceipt(document, bundle, scope, reviewerPublicKey, options = {}, now = Date.now()) {
  const expected = { ...defaults, ...options };
  validateRequirements(expected);
  assert.match(reviewerPublicKey, /^-----BEGIN PUBLIC KEY-----\r?\n/, 'Supply the trusted pilot reviewer public key');
  const key = createPublicKey(reviewerPublicKey);
  const { payload, signer } = openSignedEnvelope(document, kind, [key]);
  const includesEvidenceCutoff = Object.hasOwn(payload, 'completedEvidenceAt');
  requireShape(payload, ['schemaVersion', 'kind', 'signedAt', 'requirements', 'evidenceClass',
    'verificationSha256', 'bundleSha256', 'reviewSha256', ...(includesEvidenceCutoff ? ['completedEvidenceAt'] : [])]);
  const signedAt = Date.parse(payload.signedAt);
  assert.ok(Number.isFinite(signedAt) && new Date(signedAt).toISOString() === payload.signedAt && signedAt <= now,
    'Pilot review signature is dated in the future or invalid');
  assert.equal(payload.verificationSha256, hash(scope.verification), 'Target verification differs from the signed review receipt');
  assert.equal(payload.bundleSha256, hash(bundle), 'Pilot bundle differs from the signed review receipt');
  const { requirements } = payload;
  validateRequirements(requirements);
  if (expected.requireLiveEvidence) assert.equal(requirements.requireLiveEvidence, true, 'The receipt did not require live-customer evidence');
  if (expected.requireNoticeSequence) assert.equal(requirements.requireNoticeSequence, true, 'The receipt did not require signed notice sequencing');
  if (expected.requireIncidentWindowCheckpoints) assert.equal(requirements.requireIncidentWindowCheckpoints, true,
    'The receipt did not require verified incident window checkpoints');
  if (expected.requireRecoveryCertificateContinuity) assert.equal(requirements.requireRecoveryCertificateContinuity, true,
    'The receipt did not require the recovery certificate to match the impact evidence');
  if (expected.requireRoutingPreflight) assert.equal(requirements.requireRoutingPreflight, true, 'The receipt did not require the baseline routing preflight');
  if (expected.requireReviewedPaths) assert.equal(requirements.requireReviewedPaths, true, 'The receipt did not require reviewed workflow paths');
  if (expected.requireDiscoveryCheckpoints) assert.equal(requirements.requireDiscoveryCheckpoints, true,
    'The receipt did not require connector discovery checkpoints');
  if (expected.requireWebhookRuntime) assert.equal(requirements.requireWebhookRuntime, true, 'The receipt did not require approved webhook runtime');
  if (expected.requireCbomImports) assert.equal(requirements.requireCbomImports, true, 'The receipt did not require verified CycloneDX import sources');
  if (expected.sourceCommit !== null) assert.equal(requirements.sourceCommit, expected.sourceCommit,
    'The receipt did not require the expected coordinator source commit');
  let { payload: replayed, review } = receiptFor(bundle, scope, key, requirements, payload.signedAt, includesEvidenceCutoff);
  if (payload.reviewSha256 !== replayed.reviewSha256 && review.incidentMetrics.openingCoverageDeadlines) {
    review = { ...review, incidentMetrics: legacyIncidentDeadlineMetrics(review.incidentMetrics) };
    replayed = { ...replayed, reviewSha256: hash(review) };
  }
  assert.deepEqual(payload, replayed, 'Signed pilot review receipt differs from the recomputed review');
  return { signer, receiptSha256: hash(document), ...replayed, review };
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  try {
    const { positionals, values } = parseArgs({ allowPositionals: true, options: {
      'require-live-evidence': { type: 'boolean' }, 'require-notice-sequence': { type: 'boolean' },
      'require-routing-preflight': { type: 'boolean' }, 'require-incident-window-checkpoints': { type: 'boolean' },
      'require-reviewed-paths': { type: 'boolean' }, 'require-discovery-checkpoints': { type: 'boolean' },
      'require-webhook-runtime': { type: 'boolean' }, 'require-cbom-imports': { type: 'boolean' },
      'require-recovery-certificate': { type: 'boolean' }, 'require-completed-evidence': { type: 'boolean' }, 'source-commit': { type: 'string' },
    } });
    const [mode, ...files] = positionals;
    assert.ok((mode === 'sign' && files.length === 3) || (mode === 'verify' && files.length === 4),
      'Usage: node src/trust-pilot-review-receipt.mjs sign bundle.json verification.json reviewer-private.pem [requirements]\n' +
      '       node src/trust-pilot-review-receipt.mjs verify bundle.json verification.json receipt.json reviewer-public.pem [requirements] [--require-completed-evidence]\n' +
      'Requirements: --require-live-evidence --require-notice-sequence --require-routing-preflight --require-reviewed-paths ' +
      '--require-discovery-checkpoints --require-incident-window-checkpoints --require-webhook-runtime --require-cbom-imports ' +
      '--require-recovery-certificate --source-commit COMMIT');
    const read = file => JSON.parse(readFileSync(file, 'utf8'));
    assert.ok(!values['require-completed-evidence'] || mode === 'verify', 'Use --require-completed-evidence when verifying a review receipt');
    const [bundleFile, verificationFile, receiptOrKey, publicKey] = files;
    const bundle = read(bundleFile);
    const scope = verificationScope(read(verificationFile));
    const requirements = { requireLiveEvidence: values['require-live-evidence'] ?? false,
      requireNoticeSequence: values['require-notice-sequence'] ?? false, sourceCommit: values['source-commit'] ?? null,
      ...(values['require-routing-preflight'] && { requireRoutingPreflight: true }),
      ...(values['require-incident-window-checkpoints'] && { requireIncidentWindowCheckpoints: true }),
      ...(values['require-recovery-certificate'] && { requireRecoveryCertificateContinuity: true }),
      ...(values['require-reviewed-paths'] && { requireReviewedPaths: true }),
      ...(values['require-discovery-checkpoints'] && { requireDiscoveryCheckpoints: true }),
      ...(values['require-webhook-runtime'] && { requireWebhookRuntime: true }),
      ...(values['require-cbom-imports'] && { requireCbomImports: true }) };
    const result = mode === 'sign'
      ? signPilotReviewReceipt(bundle, scope, readFileSync(receiptOrKey, 'utf8'), requirements)
      : verifyPilotReviewReceipt(read(receiptOrKey), bundle, scope, readFileSync(publicKey, 'utf8'), requirements);
    if (values['require-completed-evidence']) assert.ok(result.completedEvidenceAt, 'The receipt did not bind the completed pilot evidence time');
    console.log(JSON.stringify(result));
  } catch (error) {
    console.error(error.message.split('\n')[0]);
    process.exitCode = 2;
  }
}
