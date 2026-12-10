import assert from 'node:assert/strict';
import { validateCbomDeclarations } from './trust-cbom-import.mjs';
import { X509Certificate } from 'node:crypto';
import { validateCoordinatorBuild } from './coordinator-build.mjs';
import { discoveryHealthKind, verifyDiscoveryHealth } from './trust-discovery-health.mjs';
import { validateCurrentOwnership } from './trust-discovery.mjs';
import { integrationHistoryKind, verifyIntegrationHistory } from './trust-integration-history.mjs';
import { accessSessionKind, verifyAccessSession } from './release-identity.mjs';
import { verifyGoogleCaReport } from './trust-google-ca.mjs';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { openSignedEnvelope } from './operator-evidence.mjs';
import { replay, verificationScope, verifyReleaseExport } from './release-journal.mjs';
import { verifyIncidentDeploymentContext } from './trust-incident-deployments.mjs';
import { hash, identifier, requireShape, sha256, validateApproval } from './release-state.mjs';
import { pathChecks, summaryState, validateHttpsEndpointPin, validateRetiredCaControls, validateVantages, verifiedRetirement,
  verifyHttpsEndpointPin, verifyLdapsAnchorEnrollment, workflowProbeState } from './trust-vantages.mjs';
import { matchOutcomeRule, validateOutcome, validateOutcomeRequirements } from './trust-outcomes.mjs';
import { evaluateDecision, matchDecisionRule, summarizeDecisions, validateDecision, validateDecisionRequirements } from './trust-decisions.mjs';
import { verifyTransition } from './trust-transitions.mjs';
import { rolloutTransitionBlocker } from './trust-transition-coverage.mjs';
import { incidentBackupRouteId, isIncidentCheckpointNotice, isIncidentNotice, validateIncidentBackup, verifyIncidentDestinations,
  notificationHealthKind, verifyIncidentRouteStates, verifyNotificationHealth } from './trust-notification-status.mjs';
import { verifyIncidentActions, verifyOpeningOwnership } from './trust-incident-assignment.mjs';
import { incidentStateNotice, verifyIncidentNoticeSequence } from './trust-incident-notices.mjs';
import { verifyCbom } from './trust-cbom.mjs';
import { consumerAssociation, consumerOutcomeBlocker, unknownConsumerImpact, verifyConsumerProof, verifyConsumerReport } from './trust-consumers.mjs';
import { caControlRequest, compliantRotationLive, exceptionRequest, orderRequest, rotationExposures,
  rolloutProbeReceiptHoldReason, verifyRotationAuthorization, waveEvidenceHoldReason } from './trust-emergency.mjs';
import { completionConsumerOutcomeHold, completionHoldId, completionReceiptHold, completionTransitionHold, measureWaveHold, measureWavePaths,
  matchesCompletionHoldReason, unresolvedWaveConsumers } from './trust-wave-hold.mjs';
import { validateTelemetryRules, verifyPeerAssociation, verifyRuntimeReport } from './trust-telemetry.mjs';
import { graphSourceReceiptKind, verifyGraphImpact, verifyGraphSourceReceipt, verifyTargetGraphImpact } from './trust-graph.mjs';
import { federatedCacheReportKind, verifyFederatedCacheReport } from './trust-federated-cache.mjs';
import { azureVersionClients, issuerClientState, issuerImpactCheck, issuerRenewalReceiptBlocker, verifiedIssuerRenewalCheck,
  verifyIssuerApproval } from './trust-issuer-actions.mjs';
import { verifyCertificateTransparencyReport } from './trust-certificate-transparency.mjs';
import { keyPreparationSince, managedKeyClient, readyToRetire, retiresKey, verifyManagedKeyAction } from './trust-managed-key-actions.mjs';
import { dnsChangeClient, verifyDnsChangeRecord } from './trust-dns-actions.mjs';
import { adcsClient, verifyAdcsAction } from './trust-adcs-actions.mjs';
import { verifyWindowsFleetReport } from './trust-windows-fleet.mjs';
import { verifyWindowsDnsReport } from './trust-windows-dns.mjs';
import { iisDeploymentClient, verifyIisDeployment } from './trust-iis-deployment.mjs';
import { validateDnsPolicy, validateEffectiveCaa, validateZoneAudit } from './trust-dns.mjs';
import { validateTlsAnchorObservation } from './trust-bundles.mjs';
import { ldapsOperation } from './trust-ldaps.mjs';
import { sshOperation, validateSshObservation } from './trust-ssh.mjs';
import { incidentWindowKind, verifyIncidentWindow } from './trust-incident-window.mjs';
import { incidentPairKey, verifyIncidentFailureCutoffs } from './trust-incident-scope.mjs';
import { certificateLifetimeSeconds, renewalEscalation, validateRenewalLifetimeLimit } from './trust-certificate-renewals.mjs';

function renewalTiming({ at, approval, providerResult, proposal, observations, requireClientReceiptTiming }) {
  const issuerConfirmedAt = providerResult.at;
  const issuerConfirmed = Date.parse(issuerConfirmedAt);
  const advanced = Date.parse(at);
  const approvalAccepted = Date.parse(approval.at);
  const checks = proposal.impact.map(item => issuerImpactCheck(item, observations));
  const probes = checks.map(check => check.observedAt);
  const outcomes = checks.flatMap(check => check.outcome ? [check.outcome.receivedAt] : []);
  const decisions = checks.flatMap(check => (check.decisions ?? []).map(receipt => receipt.receivedAt));
  const probeReceipts = requireClientReceiptTiming ? checks.map(check => check.probeReceivedAt).sort() : [];
  const timestamps = [...probes, ...probeReceipts, ...outcomes, ...decisions];
  const withinWindow = time => Date.parse(time) >= issuerConfirmed && Date.parse(time) <= advanced;
  const firstRetainedProbeAt = probes.every(withinWindow) ? [...probes].sort()[0] : null;
  const lastRequiredApplicationReceiptAt = outcomes.every(withinWindow) ? [...outcomes].sort().at(-1) ?? null : null;
  const latestRequiredEvidenceAt = timestamps.every(withinWindow) ? timestamps.sort().at(-1) : null;
  const sinceIssuer = time => time ? Date.parse(time) - issuerConfirmed : null;
  return { approvalAcceptedAt: approval.at, issuerConfirmedAt, firstRetainedProbeAt, lastRequiredApplicationReceiptAt, latestRequiredEvidenceAt,
    requiredClientChecks: probes.length, requiredApplicationReceipts: outcomes.length, requiredVerifierReceipts: decisions.length,
    approvalToIssuerConfirmationMs: approvalAccepted <= issuerConfirmed ? issuerConfirmed - approvalAccepted : null,
    issuerToFirstRetainedProbeMs: sinceIssuer(firstRetainedProbeAt),
    ...(requireClientReceiptTiming && { firstRequiredProbeReceiptAt: probeReceipts[0],
      lastRequiredProbeReceiptAt: probeReceipts.at(-1), issuerToFirstRequiredProbeReceiptMs: sinceIssuer(probeReceipts[0]) }),
    issuerToLatestRequiredEvidenceMs: sinceIssuer(latestRequiredEvidenceAt), issuerToScheduleAdvancementMs: sinceIssuer(at) };
}

function renewalClientBlocker(check, probe, issuance) {
  const { at, providerResult } = issuance;
  if (verifiedIssuerRenewalCheck(check, issuance)) return null;
  if (!check) return 'approved-scope-unavailable';
  if (!probe) return 'probe-missing';
  if (probe.observedAt <= providerResult.at || probe.observedAt > at) return 'probe-outside-issuance-window';
  if (check.expiresAt <= at) return 'probe-stale';
  if (probe.dns && probe.dns.status !== 'resolved') return 'probe-dns-unverified';
  if (probe.trust !== 'accepted') return probe.trust === 'unknown' ? 'probe-trust-unverified' : 'probe-trust-failed';
  if (probe.identitySha256 !== providerResult.fingerprint) return 'replacement-not-observed';
  if (probe.operation !== 'passed') return 'probe-operation-' + probe.operation;
  if (probe.retirement?.outcome === 'accepted') return 'retired-trust-still-accepted';
  if (check.outcome?.status && check.outcome.status !== 'passed') return 'application-outcome-' + check.outcome.status;
  if (check.outcome?.observedAt <= providerResult.at) return 'application-outcome-outside-issuance-window';
  if (check.decisions?.length && (summarizeDecisions(check.decisions) !== 'healthy' ||
      check.decisions.some(decision => decision.observedAt <= providerResult.at))) return 'verifier-decision-unverified';
  return issuerRenewalReceiptBlocker(check, issuance) ?? 'required-check-unverified';
}

function verifyRenewalScheduleWindow(schedule) {
  const expiry = Date.parse(schedule.expiresAt);
  const { leadHours, escalationHours } = schedule;
  assert.ok(Number.isSafeInteger(leadHours) && leadHours >= 2 && leadHours <= 2160 &&
    Number.isSafeInteger(escalationHours) && escalationHours >= 1 && escalationHours < leadHours,
    'Invalid renewal schedule window');
  assert.equal(schedule.dueAt, new Date(expiry - leadHours * 3_600_000).toISOString(), 'Renewal due time differs from scheduled lead time');
  assert.equal(schedule.escalationAt, new Date(expiry - escalationHours * 3_600_000).toISOString(),
    'Renewal escalation differs from the scheduled window');
}

function verifyReceiptTime(subject, observedAt, receivedAt, at, strict) {
  const received = Date.parse(receivedAt);
  const validReceipt = Number.isFinite(received) && receivedAt <= at;
  if (!strict) {
    assert.ok(validReceipt, subject + ' receipt is outside the evidence window');
    return;
  }
  assert.ok(validReceipt && receivedAt === new Date(received).toISOString() && Date.parse(observedAt) <= received + 5000,
    subject + ' receipt is outside the workflow evidence cutoff');
}

function verifyWorkflowObservation(subject, observedAt, receivedAt, expected, strict) {
  assert.ok(observedAt >= expected.since && Date.parse(observedAt) <= Date.parse(expected.at) + (strict ? 0 : 5000),
    subject + ' was outside the evidence window');
  verifyReceiptTime(subject, observedAt, receivedAt, expected.at, strict);
}

function verifyDecisions(item, path, probe, location, rule, scope, expected, reservedProbeSigners) {
  if (!rule) {
    assert.equal(item.decisions, undefined, 'Unexpected verifier evidence without a signed requirement');
    return;
  }
  assert.deepEqual(item.decisions?.map(record => record.purpose), rule.retiredCredentialSha256 ? ['operation', 'retirement'] : ['operation'],
    'Verifier evidence omits a required decision or negative control');
  const binding = { path, location, rule, reservedProbeSigners };
  for (const record of item.decisions) {
    if (!record.evidence) {
      assert.equal(record.status, 'missing');
      assert.equal(record.decision, null);
      if (Object.hasOwn(item, 'probeReceivedAt')) {
        assert.equal(record.observedAt, null, 'A missing verifier decision cannot have an observation time');
        assert.equal(record.receivedAt, null, 'A missing verifier decision cannot have a receipt time');
      }
      verifyCoverageBasis(record, null, probe, scope, expected, binding);
      continue;
    }
    const { payload, signer } = openSignedEnvelope(record.evidence, 'workflow-verifier', scope.trust.evidenceKeys);
    validateDecision(payload);
    matchDecisionRule(payload, signer, rule);
    assert.equal(payload.purpose, record.purpose);
    assert.ok(probe?.operationSha256, 'Verifier evidence has no matching probe operation');
    assert.equal(payload.operationSha256, probe.operationSha256, 'Verifier decision refers to another operation');
    for (const field of ['targetSha256', 'workflow', 'version', 'path', 'policy', 'lane', 'vantage']) {
      assert.equal(payload[field], probe[field], 'Verifier decision scope differs from its probe');
    }
    assert.equal(record.observedAt, payload.observedAt);
    assert.equal(hash(record.decision), hash(payload), 'Verifier projection differs from the signed decision');
    verifyWorkflowObservation('Verifier decision', payload.observedAt, record.receivedAt, expected, Object.hasOwn(item, 'probeReceivedAt'));
    assert.equal(record.expiresAt, new Date(Date.parse(payload.observedAt) + expected.maxAgeSeconds * 1000).toISOString());
    assert.equal(record.status, evaluateDecision(rule, payload, Date.parse(expected.at), expected.maxAgeSeconds));
    verifyCoverageBasis(record, payload, probe, scope, expected, binding);
  }
  if (item.status === 'healthy') assert.equal(summarizeDecisions(item.decisions), 'healthy', 'Required verifier decisions did not pass');
}

function verifyCoverageBasis(record, current, currentProbe, scope, expected, { path, location, rule, reservedProbeSigners }) {
  const isDecision = record.purpose !== undefined;
  if (!(isDecision ? expected.verifierCoverageBasis : expected.applicationCoverageBasis)) return;
  const subject = isDecision ? 'Verifier' : 'Application';
  const kind = isDecision ? 'decision' : 'outcome';
  const { coverageBasis: basis } = record;
  if (!current) assert.equal(record.expiresAt, null, 'A missing ' + kind + ' cannot have a receipt expiry');
  let observedAt = expected.since;
  if (current && current.result !== 'unverified') {
    assert.equal(basis, undefined, 'A terminal ' + kind + ' supplies its own deadline basis');
    observedAt = current.observedAt;
  } else {
    assert.ok(Object.hasOwn(record, 'coverageBasis'), subject + ' coverage omitted its signed deadline basis');
  }
  if (basis !== undefined && basis !== null) {
    assert.ok(currentProbe, subject + ' deadline basis requires a current workflow probe');
    const received = kind + 'ReceivedAt';
    requireShape(basis, ['probe', 'probeReceivedAt', kind, received]);
    const { payload: probe, signer: probeSigner } = openSignedEnvelope(basis.probe, 'workflow-check', scope.trust.evidenceKeys);
    const { payload: prior, signer } = openSignedEnvelope(basis[kind], isDecision ? 'workflow-verifier' : 'workflow-outcome', scope.trust.evidenceKeys);
    if (isDecision) {
      validateDecision(prior);
      assert.equal(prior.purpose, record.purpose, 'Verifier deadline basis differs from the required decision purpose');
      matchDecisionRule(prior, signer, rule);
    } else {
      validateOutcome(prior);
      matchOutcomeRule(prior, signer, rule);
    }
    assert.notEqual(prior.result, 'unverified', subject + ' deadline basis requires a terminal result');
    assert.ok(!reservedProbeSigners.has(probeSigner), 'An application or verifier key signed the coverage basis probe');
    assert.deepEqual([probe.targetSha256, probe.workflow, probe.version, probe.policy, probe.lane, probe.path, probe.vantage],
      [scope.selected.targetSha256, expected.workflow, expected.version, expected.policy, expected.lane, path.id, location?.id],
      subject + ' deadline basis probe belongs to another enrolled workflow location');
    for (const field of ['targetSha256', 'workflow', 'version', 'policy', 'lane', 'path', 'vantage', 'operationSha256']) {
      assert.equal(prior[field], probe[field], subject + ' deadline basis refers to another probe operation');
    }
    assert.notEqual(prior.operationSha256, currentProbe.operationSha256, 'The coverage basis cannot replace the current operation ' + kind);
    verifyHttpsEndpointPin(probe, probeSigner, location);
    if (location) {
      assert.equal(probeSigner, location.signer, subject + ' deadline basis probe signer differs from enrollment');
      if (location.endpoint) assert.deepEqual(probe.endpoint, location.endpoint, subject + ' deadline basis probe differs from the enrolled endpoint');
    }
    const probeTime = Date.parse(probe.observedAt);
    assert.ok(Number.isFinite(probeTime) && new Date(probeTime).toISOString() === probe.observedAt &&
      probe.observedAt >= expected.since && probe.observedAt <= expected.at,
      subject + ' deadline basis probe is outside the signed window');
    if (basis.probeReceivedAt !== null) verifyReceiptTime('Deadline basis probe', probe.observedAt, basis.probeReceivedAt, expected.at, true);
    verifyWorkflowObservation('Deadline basis ' + kind, prior.observedAt, basis[received], expected, true);
    observedAt = prior.observedAt;
  }
  assert.equal(record.coverageExpiresAt, new Date(Date.parse(observedAt) + expected.maxAgeSeconds * 1000).toISOString(),
    subject + ' coverage deadline differs from its signed basis');
}

function verifyOutcome(item, path, probe, location, rule, scope, expected, reservedProbeSigners) {
  if (!rule) {
    assert.equal(item.outcome, undefined, 'Unexpected application outcome without a signed requirement');
    return;
  }
  const outcome = item.outcome;
  const binding = { path, location, rule, reservedProbeSigners };
  assert.ok(outcome && outcome.source === rule.source && outcome.assertion === rule.assertion && outcome.provenance === rule.provenance,
    'Application outcome projection is missing or differs from the signed requirement');
  if (!outcome.evidence) {
    assert.equal(outcome.status, 'missing');
    assert.equal(outcome.observedAt, null);
    if (Object.hasOwn(item, 'probeReceivedAt')) {
      assert.equal(outcome.receivedAt, null, 'A missing application outcome cannot have a receipt time');
    }
    assert.notEqual(item.status, 'healthy', 'A required application outcome is missing');
    verifyCoverageBasis(outcome, null, probe, scope, expected, binding);
    return;
  }
  const { payload, signer } = openSignedEnvelope(outcome.evidence, 'workflow-outcome', scope.trust.evidenceKeys);
  validateOutcome(payload);
  matchOutcomeRule(payload, signer, rule);
  assert.ok(probe?.operationSha256, 'Application outcome has no matching probe operation');
  assert.equal(payload.operationSha256, probe.operationSha256, 'Application outcome refers to another operation');
  for (const field of ['targetSha256', 'workflow', 'version', 'path', 'policy', 'lane', 'vantage']) {
    assert.equal(payload[field], probe[field], 'Application outcome scope differs from its probe');
  }
  assert.equal(payload.path, path.id);
  assert.equal(outcome.observedAt, payload.observedAt);
  verifyWorkflowObservation('Application outcome', payload.observedAt, outcome.receivedAt, expected, Object.hasOwn(item, 'probeReceivedAt'));
  const expiresAt = new Date(Date.parse(payload.observedAt) + expected.maxAgeSeconds * 1000).toISOString();
  assert.equal(outcome.expiresAt, expiresAt, 'Application outcome freshness deadline differs from the workflow policy');
  assert.equal(outcome.status, expiresAt <= expected.at ? 'stale' : payload.result);
  verifyCoverageBasis(outcome, payload, probe, scope, expected, binding);
  if (item.status === 'healthy') assert.equal(outcome.status, 'passed', 'A required application assertion did not pass');
}

function verifyPrecedingTransportProbe(priorTransportFailure, payload, location, scope, expected, reservedSigners) {
  requireShape(priorTransportFailure, ['evidence', 'receivedAt',
    ...(Object.hasOwn(priorTransportFailure, 'dnsEnrollment') ? ['dnsEnrollment'] : [])]);
  const { evidence, receivedAt, dnsEnrollment } = priorTransportFailure;
  const { payload: prior, signer: priorSigner } = openSignedEnvelope(evidence, 'workflow-check', scope.trust.evidenceKeys);
  for (const field of ['targetSha256', 'workflow', 'version', 'path', 'policy', 'lane', 'vantage']) {
    assert.equal(prior[field], payload[field], 'Transport confirmation probe is outside the same workflow path and observer');
  }
  assert.ok(!reservedSigners.has(priorSigner),
    'An outcome or verifier key signed the preceding workflow probe');
  verifyHttpsEndpointPin(prior, priorSigner, location);
  verifyLdapsAnchorEnrollment(prior, priorSigner, location);
  if (location) {
    assert.equal(priorSigner, location.signer, 'Preceding probe signer differs from the location enrollment');
    if (location.endpoint) assert.deepEqual(prior.endpoint, location.endpoint, 'Preceding probe endpoint differs from the enrollment');
  }
  if (prior.endpoint?.operation === sshOperation) {
    assert.equal(location?.endpoint?.operation, sshOperation, 'SSH evidence requires an enrolled endpoint');
    validateSshObservation(prior);
  }
  const priorAt = Date.parse(prior.observedAt);
  assert.ok(Number.isFinite(priorAt) && prior.observedAt === new Date(priorAt).toISOString() &&
    prior.observedAt >= expected.since && prior.observedAt < payload.observedAt,
  'Transport confirmation requires an earlier failed probe from the same monitoring session');
  if (prior.operationSha256 && payload.operationSha256) {
    assert.notEqual(prior.operationSha256, payload.operationSha256, 'Transport confirmation requires separate operations');
  }
  if (dnsEnrollment) {
    requireShape(dnsEnrollment, ['workflow', 'path', 'config', 'updatedAt']);
    assert.equal(dnsEnrollment.workflow, payload.workflow);
    assert.equal(dnsEnrollment.path, payload.path);
    validateDnsPolicy(dnsEnrollment.config);
    assert.ok(Number.isFinite(Date.parse(dnsEnrollment.updatedAt)), 'Invalid DNS enrollment timestamp');
  }
  const at = Date.parse(expected.at);
  assert.ok([prior, payload].every(probe => workflowProbeState(probe, at, expected.maxAgeSeconds, dnsEnrollment) === 'broken'),
    'Transport confirmation requires two fresh failed probes');
  if (receivedAt !== null) verifyReceiptTime('Preceding probe', prior.observedAt, receivedAt, expected.at, true);
  return { priorObservedAt: prior.observedAt, priorReceivedAt: receivedAt, priorProbeSha256: hash(evidence) };
}

function verifyPaths(paths, scope, expected) {
  const cutoff = Object.hasOwn(expected, 'probeReceiptCutoff');
  if (cutoff) assert.equal(expected.probeReceiptCutoff, true, 'Invalid workflow probe receipt policy');
  if (Object.hasOwn(expected, 'applicationCoverageBasis')) {
    assert.ok(expected.applicationCoverageBasis === true && cutoff && expected.requiredOutcomes,
      'Application coverage basis requires scoped outcomes and probe receipt cutoffs');
  }
  if (Object.hasOwn(expected, 'verifierCoverageBasis')) {
    assert.ok(expected.verifierCoverageBasis === true && cutoff && expected.requiredDecisions,
      'Verifier coverage basis requires scoped decisions and probe receipt cutoffs');
  }
  const incidentCoverage = Object.hasOwn(expected, 'incidentCoverageBasis');
  if (incidentCoverage) {
    assert.ok(expected.incidentCoverageBasis === true && cutoff &&
      (!expected.requiredOutcomes || expected.applicationCoverageBasis === true) &&
      (!expected.requiredDecisions || expected.verifierCoverageBasis === true),
    'Incident coverage basis requires its enrolled receipt proofs');
  }
  let probeReceiptTimesVerified = 0;
  let probeReceiptTimeUnknown = 0;
  const hasTransportConfirmation = Object.hasOwn(expected, 'transportFailureConfirmation');
  if (hasTransportConfirmation) assert.equal(expected.transportFailureConfirmation, true, 'Invalid incident transport confirmation policy');
  const transportConfirmations = [];
  assert.ok(paths.length && new Set(paths.map(item => item.path.id)).size === paths.length,
    'Export must contain distinct required paths');
  const vantages = expected.requiredLocations ? validateVantages(expected.requiredLocations, paths.map(item => item.path), scope.trust.evidenceKeys) : {};
  const outcomes = expected.requiredOutcomes ? validateOutcomeRequirements(expected.requiredOutcomes, paths.map(item => item.path),
    scope.trust.evidenceKeys, vantages) : {};
  const decisions = expected.requiredDecisions ? validateDecisionRequirements(expected.requiredDecisions, paths.map(item => item.path),
    scope.trust.evidenceKeys, vantages, outcomes) : {};
  const reservedProbeSigners = new Set([...Object.values(outcomes), ...Object.values(decisions)].map(rule => rule.signer));
  if (Object.hasOwn(expected, 'requiredTelemetry')) {
    const reserved = new Set([...Object.values(vantages).flat().map(item => item.signer),
      ...Object.values(decisions).map(item => item.signer), ...Object.values(outcomes).map(item => item.signer)]);
    validateTelemetryRules(expected.requiredTelemetry, paths.map(item => item.path), scope.trust.evidenceKeys, vantages, reserved);
  }
  function verifyCheck(item, path, location) {
    assert.equal(item.vantage, location?.id, 'Location projection differs from the required location');
    const hasReceiptTime = Object.hasOwn(item, 'probeReceivedAt');
    if (cutoff) assert.ok(hasReceiptTime, 'Workflow coverage omitted a probe receipt time');
    if (!item.evidence) {
      assert.equal(item.priorTransportFailure, undefined, 'Transport confirmation requires a current probe');
      if (hasReceiptTime) assert.equal(item.probeReceivedAt, null, 'A missing probe cannot have a receipt time');
      if (incidentCoverage) assert.equal(item.expiresAt, new Date(Date.parse(expected.since) + expected.maxAgeSeconds * 1000).toISOString(),
        'Missing probe deadline differs from the monitoring session');
      assert.equal(item.status, 'unverified');
      verifyOutcome(item, path, null, location, outcomes[path.id], scope, expected, reservedProbeSigners);
      verifyDecisions(item, path, null, location, decisions[path.id], scope, expected, reservedProbeSigners);
      return;
    }
    const { payload, signer } = openSignedEnvelope(item.evidence, 'workflow-check', scope.trust.evidenceKeys);
    assert.equal(payload.targetSha256, scope.selected.targetSha256, 'Probe targeted another environment');
    assert.equal(payload.workflow, expected.workflow);
    assert.equal(payload.version, expected.version);
    assert.equal(payload.path, path.id);
    assert.equal(payload.operationSha256, item.operationSha256);
    assert.ok(!Object.values(outcomes).some(rule => rule.signer === signer), 'An outcome key signed the workflow probe');
    assert.ok(!Object.values(decisions).some(rule => rule.signer === signer), 'A verifier key signed the workflow probe');
    assert.ok(!(expected.consumerProof ?? []).some(({ rule }) => [rule.issuer, rule.distribution, rule.runtime].includes(signer)),
      'A consumer evidence key signed the workflow probe');
    assert.equal(payload.vantage, location?.id);
    verifyHttpsEndpointPin(payload, signer, location);
    if (location) {
      assert.equal(signer, location.signer, 'Probe signer differs from the location enrollment');
      if (location.endpoint) assert.deepEqual(payload.endpoint, location.endpoint, 'Probe endpoint differs from the enrollment');
    }
    if (location || incidentCoverage) {
      assert.equal(item.expiresAt, new Date(Date.parse(payload.observedAt) + expected.maxAgeSeconds * 1000).toISOString(),
        'Probe freshness deadline differs from the workflow policy');
    }
    assert.equal(payload.policy, expected.policy);
    assert.equal(payload.lane, expected.lane);
    assert.equal(payload.observedAt, item.observedAt);
    if (hasReceiptTime) {
      assert.ok(payload.observedAt <= expected.at, 'Probe observation is after the workflow evidence cutoff');
      if (item.probeReceivedAt === null) probeReceiptTimeUnknown++;
      else {
        verifyReceiptTime('Probe', payload.observedAt, item.probeReceivedAt, expected.at, true);
        probeReceiptTimesVerified++;
      }
    }
    if (Object.hasOwn(item, 'trust')) assert.equal(payload.trust, item.trust, 'Trust status differs from the signed probe');
    if (Object.hasOwn(item, 'identitySha256')) {
      assert.equal(payload.identitySha256 ?? null, item.identitySha256 ?? null, 'Certificate identity differs from the signed probe');
    }
    assert.equal(hash(payload.dns ?? null), hash(item.dns ?? null), 'DNS result differs from the signed probe');
    if (payload.dns?.effectiveCaa) validateEffectiveCaa(payload.dns.effectiveCaa, payload.dns.name);
    if (payload.dns?.zoneAudit) validateZoneAudit(payload.dns.zoneAudit, payload.dns.zone, payload.observedAt, payload.dns);
    assert.equal(hash(payload.transport ?? null), hash(item.transport ?? null), 'TLS metadata differs from the signed probe');
    validateTlsAnchorObservation(payload);
    verifyLdapsAnchorEnrollment(payload, signer, location);
    assert.equal(hash(payload.endpoint ?? null), hash(item.endpoint ?? null),
      location?.endpoint ? 'Enrolled endpoint differs from the signed probe' : 'HTTPS endpoint differs from the signed probe');
    assert.equal(hash(payload.ssh ?? null), hash(item.ssh ?? null), 'SSH evidence differs from the signed probe');
    if (payload.endpoint?.operation === sshOperation) {
      assert.equal(location?.endpoint?.operation, sshOperation, 'SSH evidence requires an enrolled endpoint');
      validateSshObservation(payload);
    }
    assert.equal(hash(payload.retirement ?? null), hash(item.retirement), 'Retirement result differs from the signed probe');
    assert.ok(payload.observedAt >= expected.since && Date.parse(payload.observedAt) <= Date.parse(expected.at) + 5000,
      'Probe was outside the evidence window');
    verifyOutcome(item, path, payload, location, outcomes[path.id], scope, expected, reservedProbeSigners);
    verifyDecisions(item, path, payload, location, decisions[path.id], scope, expected, reservedProbeSigners);
    if (Object.hasOwn(item, 'priorTransportFailure') && hasTransportConfirmation) {
      const { priorTransportFailure } = item;
      assert.equal(item.status, 'broken', 'Transport confirmation requires a broken current observation');
      const preceding = verifyPrecedingTransportProbe(priorTransportFailure, payload, location, scope, expected, reservedProbeSigners);
      transportConfirmations.push({ path: path.id, observer: location?.id ?? null, ...preceding,
        confirmedObservedAt: payload.observedAt, confirmedReceivedAt: item.probeReceivedAt ?? null,
        receiptTimingVerified: preceding.priorReceivedAt !== null && typeof item.probeReceivedAt === 'string' });
    }
    if (item.status === 'healthy') {
      assert.ok(Date.parse(expected.at) - Date.parse(payload.observedAt) < expected.maxAgeSeconds * 1000,
        'Passing evidence had expired');
      assert.equal(payload.trust, 'accepted');
      assert.equal(payload.operation, 'passed');
      if (payload.dns) assert.equal(payload.dns.status, 'resolved');
      assert.notEqual(payload.retirement?.outcome, 'accepted');
    }
  }
  for (const item of paths) {
    assert.equal(item.path.id, hash({ from: item.path.from.id, to: item.path.to.id }), 'Required path identifier changed');
    if (Object.hasOwn(item, 'ownershipIssue')) {
      assert.ok(['ambiguous-ci', 'missing-owner-or-support', 'unmatched-ci'].includes(item.ownershipIssue), 'Unknown discovery ownership issue');
      if (item.ownershipIssue === 'ambiguous-ci') assert.equal(item.ownerSource, 'workflow-fallback', 'Ambiguous ownership requires workflow fallback');
    }
    if (Object.hasOwn(item, 'currentOwnership')) {
      validateCurrentOwnership(item.currentOwnership);
      if (item.ownershipIssue === 'ambiguous-ci') assert.equal(item.currentOwnership, null, 'Ambiguous ownership cannot resolve a CI');
      if (item.currentOwnership?.supportGroupId) assert.equal(item.owner?.id, item.currentOwnership.supportGroupId,
        'Current discovery support group differs from path routing');
    }
    const required = vantages[item.path.id];
    if (!required) {
      assert.equal(item.locations, undefined, 'Unexpected location projection without a signed requirement');
      verifyCheck(item, item.path);
      continue;
    }
    assert.deepEqual(item.locations?.map(check => check.vantage), required.map(location => location.id),
      'Export must include every required observer location');
    for (const [index, check] of item.locations.entries()) verifyCheck(check, item.path, required[index]);
    assert.equal(item.status, summaryState(item.locations), 'Path summary disagrees with its observer locations');
    if (cutoff) assert.equal(item.probeReceivedAt, item.locations.find(check => check.status === item.status).probeReceivedAt,
      'Path summary receipt time differs from its observer');
  }
  return cutoff || hasTransportConfirmation ? {
    ...(cutoff && { probeReceiptTimesVerified, probeReceiptTimeUnknown }),
    ...(hasTransportConfirmation && { transportConfirmations }),
  } : null;
}

export function verifyTrustExport(document, kind, scope, waveScopes = new Map(), now = Date.now()) {
  assert.ok(['workflow-rehearsal', 'workflow-health', 'trust-rollout', 'trust-impact', 'trust-incident', 'trust-transition', 'trust-runtime-report',
    'trust-consumer-report', 'trust-graph-impact', 'trust-target-graph-impact', 'issuer-action-report', 'managed-key-action-report', 'dns-change-report',
    'adcs-action-report', 'windows-fleet-report', 'windows-dns-report', 'iis-deployment-report', 'certificate-transparency-report', 'google-ca-report',
    'trust-cbom', 'certificate-renewal-completion', 'certificate-renewal-progress', incidentWindowKind, graphSourceReceiptKind, discoveryHealthKind, integrationHistoryKind,
    accessSessionKind, federatedCacheReportKind, notificationHealthKind].includes(kind),
    'Unknown trust export kind');
  const { payload } = openSignedEnvelope(document, kind, [scope.coordinator]);
  assert.ok(Number.isFinite(Date.parse(payload.at)) && Date.parse(payload.at) <= now + 5000, 'Export time is invalid');
  if (kind === 'trust-cbom') return verifyCbom(payload, scope);
  if (kind === discoveryHealthKind) return verifyDiscoveryHealth(payload, scope);
  if (kind === notificationHealthKind) return verifyNotificationHealth(payload, scope);
  if (kind === integrationHistoryKind) return verifyIntegrationHistory(payload, scope);
  if (kind === accessSessionKind) return verifyAccessSession(payload, scope);
  if (kind === incidentWindowKind) return verifyIncidentWindow(payload, scope);
  if (kind === 'certificate-transparency-report') return verifyCertificateTransparencyReport(payload, scope);
  if (kind === 'google-ca-report') return verifyGoogleCaReport(payload, scope);
  if (kind === 'trust-transition') return verifyTransition(payload, scope);
  if (kind === 'trust-runtime-report') return verifyRuntimeReport(payload, scope);
  if (kind === federatedCacheReportKind) return verifyFederatedCacheReport(payload, scope, now);
  if (kind === 'trust-consumer-report') return verifyConsumerReport(payload, scope);
  if (kind === graphSourceReceiptKind) return verifyGraphSourceReceipt(payload, scope);
  if (kind === 'trust-graph-impact') return verifyGraphImpact(payload, scope);
  if (kind === 'certificate-renewal-completion' || kind === 'certificate-renewal-progress') {
    const completed = kind === 'certificate-renewal-completion';
    requireShape(payload, ['schemaVersion', 'kind', 'at', 'targetSha256', 'jobId', 'issuerEvidence',
      ...(completed ? ['priorSchedule', 'nextSchedule'] : ['schedule'])]);
    const { at, jobId, nextSchedule: next, issuerEvidence, targetSha256 } = payload;
    const prior = completed ? payload.priorSchedule : payload.schedule;
    assert.equal(payload.schemaVersion, 1);
    assert.equal(targetSha256, scope.selected.targetSha256);
    assert.equal(jobId, hash({ scope: targetSha256, lineage: prior.lineage, expiresAt: prior.expiresAt }));
    const verified = verifyTrustExport(issuerEvidence, 'issuer-action-report', scope, waveScopes, now);
    const { payload: issuance } = openSignedEnvelope(issuerEvidence, 'issuer-action-report', [scope.coordinator]);
    const { proposal, providerResult } = issuance;
    assert.ok(verified.action === 'renew' && verified.issuer === 'provider-applied' && verified.at === at,
      'Renewal evidence requires a confirmed issuance at the captured checkpoint');
    assert.equal(proposal.provider, prior.provider, 'The verified action belongs to another issuer');
    assert.equal(proposal.operator, prior.owner, 'The verified action belongs to another operator');
    assert.equal(proposal.fingerprint, prior.fingerprint, 'The verified action belongs to another predecessor');
    const predecessor = new X509Certificate(providerResult.originalCertificate);
    const replacement = new X509Certificate(providerResult.certificate);
    const replacementValiditySeconds = certificateLifetimeSeconds(replacement);
    const maximumReplacementLifetimeHours = prior.maximumReplacementLifetimeHours;
    validateRenewalLifetimeLimit(maximumReplacementLifetimeHours);
    const replacementLifetimeLimitMet = maximumReplacementLifetimeHours === undefined ? undefined :
      replacementValiditySeconds <= maximumReplacementLifetimeHours * 3600;
    const predecessorExpiresAt = predecessor.validToDate.toISOString();
    const replacementExpiresAt = replacement.validToDate.toISOString();
    assert.equal(prior.expiresAt, predecessorExpiresAt, 'Predecessor schedule expiry differs from the signed certificate');
    verifyRenewalScheduleWindow(prior);
    const summary = { kind, jobId, lineage: prior.lineage, owner: prior.owner, issuerActionId: proposal.id,
      predecessorFingerprint: prior.fingerprint, replacementFingerprint: providerResult.fingerprint, predecessorExpiresAt,
      replacementExpiresAt,
      predecessorValiditySeconds: certificateLifetimeSeconds(predecessor), replacementValiditySeconds,
      ...(maximumReplacementLifetimeHours !== undefined && { maximumReplacementLifetimeHours, replacementLifetimeLimitMet }) };
    if (!completed) {
      assert.equal(at, new Date(at).toISOString(), 'Invalid renewal progress capture time');
      assert.match(prior.revision, sha256, 'Invalid renewal schedule revision');
      const status = replacementLifetimeLimitMet === false ? 'replacement-lifetime-exceeded' :
        verified.client === 'verified' ? 'client-verified' : 'issued-awaiting-client';
      const unresolved = new Set(issuance.unresolved.map(hash));
      const clientChecks = proposal.impact.map(item => {
        const check = unresolved.has(hash(item)) ? null : issuerImpactCheck(item, issuance.observations);
        const probe = check?.evidence ? openSignedEnvelope(check.evidence, 'workflow-check', scope.trust.evidenceKeys).payload : null;
        return { workflow: item.workflow, path: item.path, observer: item.vantage, supportGroup: item.owner,
          pathStatus: check?.status ?? 'unverified', observedAt: check?.observedAt ?? null,
          ...(issuance.requireClientReceiptTiming && { probeReceivedAt: check?.probeReceivedAt ?? null }),
          probeSha256: check?.evidence ? hash(check.evidence) : null,
          operationSha256: probe?.operationSha256 ?? null,
          observedIdentitySha256: probe?.identitySha256 ?? null,
          replacementObserved: Boolean(check?.evidence && check.identitySha256 === providerResult.fingerprint &&
            check.observedAt > providerResult.at && check.observedAt <= at && check.expiresAt > at),
          applicationOutcome: check?.outcome?.status ?? null, blocker: renewalClientBlocker(check, probe, issuance) };
      });
      return { ...summary, status, client: verified.client, at, scheduleRevision: prior.revision, clientChecks,
        escalation: renewalEscalation(prior, Date.parse(at), status === 'client-verified'),
        ...(clientChecks.length === 0 && { clientBlocker: 'approved-scope-unavailable' }) };
    }
    assert.equal(verified.client, 'verified', 'Renewal completion requires verified replacement use at schedule advancement');
    const { revision, ...value } = next;
    assert.equal(revision, hash({ value, prior: prior.revision }), 'Renewal schedule revision does not follow its predecessor');
    for (const field of ['lineage', 'provider', 'owner']) {
      assert.equal(next[field], prior[field], 'Renewal completion changed the enrolled lineage, issuer, or owner');
    }
    assert.ok(next.fingerprint !== prior.fingerprint &&
      Date.parse(next.expiresAt) > Math.max(Date.parse(prior.expiresAt), Date.parse(at)),
      'Renewal completion requires a replacement that extends the expiry');
    assert.equal(providerResult.fingerprint, next.fingerprint, 'The verified action issued a different replacement');
    assert.equal(next.maximumReplacementLifetimeHours, maximumReplacementLifetimeHours,
      'Renewal completion changed the enrolled replacement lifetime limit');
    assert.ok(replacementLifetimeLimitMet !== false, 'Signed replacement exceeds the enrolled replacement lifetime limit');
    assert.equal(next.expiresAt, replacementExpiresAt, 'Replacement schedule expiry differs from the signed certificate');
    verifyRenewalScheduleWindow(next);
    return { ...summary,
      completedAt: at, deadlineMet: Date.parse(at) < Date.parse(predecessorExpiresAt), nextScheduleRevision: revision,
      timing: renewalTiming(issuance) };
  }
  if (kind === 'trust-target-graph-impact') return verifyTargetGraphImpact(payload, scope);
  if (kind === 'windows-fleet-report') return verifyWindowsFleetReport(payload, scope);
  if (kind === 'windows-dns-report') return verifyWindowsDnsReport(payload, scope);
  if (kind === 'iis-deployment-report') {
    verifyIisDeployment(payload, scope);
    const seen = new Set();
    for (const proof of payload.observations) {
      assert.ok(payload.result && proof.at === payload.at && proof.since >= payload.result.at && proof.lane === 'live' &&
        !seen.has(proof.workflow) && payload.proposal.impact.some(row =>
          row.workflow === proof.workflow && row.version === proof.version && row.policy === proof.policy),
      'IIS report contains an unapproved workflow or observation period');
      seen.add(proof.workflow);
      verifyPaths(proof.paths, scope, proof);
    }
    assert.equal(payload.client, iisDeploymentClient(payload, payload.observations), 'IIS client status differs from signed workflow evidence');
    return { kind, action: payload.proposal.action, provider: payload.status, local: payload.result?.local ?? 'unverified', client: payload.client, at: payload.at };
  }
  if (kind === 'adcs-action-report') {
    verifyAdcsAction(payload, scope);
    const seen = new Set();
    for (const proof of payload.observations) {
      assert.ok(payload.result && proof.at === payload.at && proof.since >= payload.result.at && proof.lane === 'live' &&
        !seen.has(proof.workflow) && payload.proposal.impact.some(row =>
          row.workflow === proof.workflow && row.version === proof.version && row.policy === proof.policy),
      'AD CS report contains an unapproved workflow or observation period');
      seen.add(proof.workflow);
      verifyPaths(proof.paths, scope, proof);
    }
    assert.equal(payload.client, adcsClient(payload, payload.observations), 'AD CS client status differs from signed workflow evidence');
    return { kind, action: payload.proposal.action, provider: payload.status, client: payload.client, at: payload.at };
  }
  if (kind === 'dns-change-report') {
    verifyDnsChangeRecord(payload, scope);
    const validateObservations = (observations, at, since, proposal = payload.proposal) => {
      const seen = new Set();
      for (const proof of observations) {
        assert.ok(since && proof.at === at && proof.since >= since && proof.lane === 'live' &&
          !seen.has(proof.workflow) && proposal.impact.some(row =>
            row.workflow === proof.workflow && row.version === proof.version && row.policy === proof.policy),
        'DNS change evidence is outside the approved workflow or observation period');
        seen.add(proof.workflow);
        verifyPaths(proof.paths, scope, proof);
      }
    };
    const verifyAlgorithmPublication = record => {
      const { proposal, approval, dispatchedAt, approvalProof, dispatchProof } = record;
      if (!proposal.algorithmChange) return;
      const { timing, readyAt, initial } = proposal.algorithmChange;
      validateObservations(initial, proposal.at, timing.keysAt, proposal);
      if (approval) validateObservations(approvalProof, approval.at, readyAt, proposal);
      if (dispatchedAt) validateObservations(dispatchProof, dispatchedAt, readyAt, proposal);
    };
    validateObservations(payload.observations, payload.at, payload.result?.at);
    verifyAlgorithmPublication(payload);
    const retirement = payload.proposal.retirement;
    if (retirement) {
      const { publication, checkpoint, review } = retirement;
      verifyAlgorithmPublication(publication);
      validateObservations(checkpoint.initial, checkpoint.at, publication.result.at);
      validateObservations(review, payload.proposal.at, checkpoint.readyAt);
      if (payload.approvalProof) validateObservations(payload.approvalProof, payload.approval.at, checkpoint.readyAt);
      if (payload.dispatchedAt) validateObservations(payload.dispatchProof, payload.dispatchedAt, checkpoint.readyAt);
    }
    assert.equal(payload.client, dnsChangeClient(payload, payload.observations, scope), 'DNS client result differs from signed workflow evidence');
    return { kind, provider: payload.status, client: payload.client, at: payload.at };
  }
  if (kind === 'managed-key-action-report') {
    verifyManagedKeyAction(payload, scope);
    function verifyKeyPaths(proofs, since, at) {
      const seen = new Set();
      for (const proof of proofs) {
        assert.ok(at && proof.at === at && proof.since >= since && proof.lane === 'live', 'Key action evidence is outside its observation window');
        assert.ok(!seen.has(proof.workflow) && payload.proposal.impact.some(item =>
          item.workflow === proof.workflow && item.version === proof.version && item.policy === proof.policy), 'Unexpected key action evidence scope');
        seen.add(proof.workflow);
        verifyPaths(proof.paths, scope, proof);
      }
    }
    verifyKeyPaths(payload.preparation ?? [], keyPreparationSince(payload.proposal), payload.dispatchedAt);
    if (payload.dispatchedAt && retiresKey(payload.proposal.action)) {
      assert.ok(readyToRetire(payload.proposal, payload.preparation, scope), 'Retirement lacks fresh successor admission proof');
    }
    verifyKeyPaths(payload.observations, payload.result?.at, payload.result ? payload.at : null);
    assert.equal(payload.client, managedKeyClient(payload, payload.observations, scope), 'Managed key client result differs from signed workflow evidence');
    return { kind, action: payload.proposal.action, provider: payload.status, client: payload.client, at: payload.at };
  }
  if (kind === 'issuer-action-report') {
    verifyIssuerApproval(payload, scope);
    if (Object.hasOwn(payload, 'requireClientReceiptTiming')) {
      assert.ok(payload.requireClientReceiptTiming === true && payload.proposal.action === 'renew', 'Invalid issuer client receipt policy');
    }
    const trackedDigiRetirement = payload.proposal.providerKind === 'digicert' && payload.proposal.replacementIssuedAt;
    if ((payload.proposal.action === 'disable-version' || trackedDigiRetirement ||
        ['aws-acm-public', 'acme', 'google-ca'].includes(payload.proposal.providerKind)) && payload.dispatchedAt) {
      const approved = new Set();
      for (const proof of payload.preparation ?? []) {
        assert.ok(proof.at === payload.dispatchedAt && proof.lane === 'live' && !approved.has(proof.workflow) &&
          payload.proposal.impact.some(row => row.workflow === proof.workflow && row.version === proof.version && row.policy === proof.policy),
        'Issuer preparation contains an unapproved workflow or observation period');
        approved.add(proof.workflow);
        verifyPaths(proof.paths, scope, proof);
      }
      assert.ok(azureVersionClients(payload.proposal, payload.preparation ?? [], payload.dispatchedAt, payload.proposal.replacementIssuedAt ?? ''),
        'Issuer dispatch lacks fresh, signed replacement evidence');
    }
    if (payload.proposal.providerKind === 'aws-pca' && payload.dispatchedAt) {
      assert.equal(verifyTrustExport(payload.replacementProof, 'issuer-action-report', scope, waveScopes, now).client, 'verified',
        'The Private CA predecessor has no independently verified replacement');
    }
    const seen = new Set();
    for (const proof of payload.observations) {
      assert.ok(payload.providerResult && proof.since >= payload.providerResult.at && proof.at === payload.at && proof.lane === 'live');
      assert.ok(!seen.has(proof.workflow), 'Issuer evidence repeats a workflow');
      if (payload.requireClientReceiptTiming) assert.equal(proof.probeReceiptCutoff, true, 'Renewal requires signed probe receipt coverage');
      seen.add(proof.workflow);
      verifyPaths(proof.paths, scope, proof);
    }
    assert.equal(payload.client, issuerClientState(payload, payload.observations, payload.unresolved),
      'Issuer client status differs from the signed workflow evidence');
    return { kind, action: payload.proposal.action, issuer: payload.status, client: payload.client, at: payload.at };
  }
  if (kind === 'trust-incident') {
    if (Object.hasOwn(payload, 'coordinatorBuild')) validateCoordinatorBuild(payload.coordinatorBuild);
    assert.equal(payload.targetSha256, scope.selected.targetSha256);
    assert.ok(payload.events.length > 0 && payload.events[0].open && payload.events.length === payload.checks.length,
      'Incident timeline is incomplete');
    for (const delivery of payload.deliveries ?? []) {
      if (delivery.kind !== 'trust-incident-reassigned' && (Object.hasOwn(delivery, 'acceptedDestinations') || Object.hasOwn(delivery, 'routeStates'))) {
        const event = delivery.kind === 'trust-incident-opened' ? payload.events[0] : payload.events.at(-1);
        assert.ok(isIncidentCheckpointNotice(delivery.kind) &&
          (delivery.kind === 'trust-incident-opened' ? event.open : !event.open), 'Destination receipt is outside an incident checkpoint');
        assert.equal(delivery.id, hash(incidentStateNotice(scope.selected.targetId, delivery.kind, event)),
          'Destination receipt belongs to another incident notice');
        verifyIncidentDestinations(delivery, event, payload.at, scope);
        verifyIncidentRouteStates(delivery, event, payload.at);
      }
      if (Object.hasOwn(delivery, 'backup')) {
        const { backup } = delivery;
        requireShape(backup, ['route', 'type', 'deliveryId', 'reason']);
        validateIncidentBackup([{ id: backup.route, type: backup.type, backup: true }]);
        assert.ok(isIncidentNotice(delivery.kind) && delivery.confirmedAt &&
          ['primary-unavailable', 'incident-follow-up'].includes(backup.reason), 'Invalid incident backup confirmation');
        assert.equal(backup.deliveryId, hash({ event: delivery.id, destination: incidentBackupRouteId(backup.type, backup.route) }),
          'Incident backup confirmation differs from its notification');
      }
      if (!Object.hasOwn(delivery, 'confirmedAt')) continue;
      assert.ok(Number.isSafeInteger(delivery.attempts) && delivery.attempts > 0 &&
        Number.isFinite(Date.parse(delivery.deliveredAt)) && Number.isFinite(Date.parse(delivery.confirmedAt)) &&
        delivery.deliveredAt <= delivery.confirmedAt && delivery.confirmedAt <= payload.at, 'Invalid notification confirmation time');
    }
    let previous = '';
    let openingCutoffVerified = false;
    let openingTransportConfirmations;
    let recoveryProbeTiming;
    const affectedPairs = new Map();
    const tracksIncidentScope = payload.events.filter(event => event.open).every(event => Array.isArray(event.affected));
    for (const [index, event] of payload.events.entries()) {
      assert.equal(event.id, payload.id);
      assert.equal(event.workflow, payload.workflow);
      assert.ok(event.at >= previous && event.at <= payload.at, 'Incident timeline is out of order');
      assert.ok(event.open || index === payload.events.length - 1, 'Incident was already closed');
      previous = event.at;
      const check = payload.checks[index];
      if (check) {
        const timing = verifyPaths(check.paths, scope, { ...check, workflow: payload.workflow, lane: 'live', at: event.at });
        if (!event.open && timing) recoveryProbeTiming = { ...timing,
          recoveryProbeTimingVerified: timing.probeReceiptTimesVerified > 0 && timing.probeReceiptTimeUnknown === 0 };
        if (event.open && Array.isArray(event.affected) && (index === 0 || tracksIncidentScope)) {
          verifyIncidentFailureCutoffs(event, check, affectedPairs);
          if (index === 0) {
            openingCutoffVerified = true;
            openingTransportConfirmations = timing?.transportConfirmations;
          }
        }
      }
      const eventPairs = new Set();
      for (const affected of event.affected ?? []) {
        const key = incidentPairKey(affected);
        assert.ok(!eventPairs.has(key), 'Incident repeats an affected path or location');
        eventPairs.add(key);
        if (event.open) {
          assert.ok(!affectedPairs.has(key) || affected.since >= affectedPairs.get(key).since, 'Incident moved the failure cutoff backwards');
          affectedPairs.set(key, affected);
        }
        else if (tracksIncidentScope) assert.deepEqual(affected, affectedPairs.get(key), 'Recovery scope changed');
      }
      if (!check) continue;
      if (!event.open) {
        assert.ok(check.state === 'healthy' && check.paths.every(item => item.status === 'healthy'),
          'Recovery requires fresh, passing live checks for every required path');
        if (tracksIncidentScope) assert.equal(event.affected.length, affectedPairs.size, 'Recovery omitted affected paths or locations');
        for (const affected of event.affected ?? []) {
          const path = check.paths.find(item => item.path.id === affected.path);
          assert.ok(path && pathChecks(path).some(item => item.vantage === affected.vantage && item.observedAt > affected.since &&
            (!item.outcome || item.outcome.observedAt > affected.since) &&
            (item.decisions ?? []).every(decision => decision.observedAt > affected.since)),
            'Recovery evidence predates an affected location or path');
        }
      }
    }
    const openingOwners = verifyOpeningOwnership(payload.events[0], payload.checks[0]);
    const responseAssignments = verifyIncidentActions(payload, scope);
    const noticeSequence = verifyIncidentNoticeSequence(payload, scope);
    const deploymentContext = Object.hasOwn(payload, 'deploymentEvidence')
      ? verifyIncidentDeploymentContext(payload.deploymentEvidence, payload, scope, now) : undefined;
    const closed = !payload.events.at(-1).open;
    return { kind, workflow: payload.workflow, incident: payload.id, status: closed ? 'recovered' : 'open',
      recoveryVerified: closed && Boolean(payload.checks.at(-1)), openingCutoffVerified, actions: payload.actions.length,
      ...(openingOwners.length && { openingOwners }),
      ...(openingTransportConfirmations && { openingTransportConfirmations }),
      ...(responseAssignments.length && { responseAssignments }),
      ...(noticeSequence && { noticeSequence }),
      ...(deploymentContext && { deploymentContext }),
      ...recoveryProbeTiming,
      missingEvidenceEvents: payload.checks.filter(item => !item).length, at: payload.at };
  }
  if (kind === 'trust-impact') {
    const coordinatorBuild = Object.hasOwn(payload, 'coordinatorBuild') ? validateCoordinatorBuild(payload.coordinatorBuild) : undefined;
    const verifyImpactConsumer = report => {
      const consumer = verifyConsumerReport(report, scope);
      if (coordinatorBuild && consumer.coordinatorBuild) {
        assert.deepEqual(consumer.coordinatorBuild, coordinatorBuild, 'Impact and consumer evidence identify different coordinator builds');
      }
    };
    assert.equal(payload.targetSha256, scope.selected.targetSha256);
    assert.match(payload.revision, /^[a-f0-9]{64}$/);
    let observed = 0;
    let runtimeObserved = 0;
    let consumerObserved = 0;
    const consumerReports = new Map();
    for (const { workflow, version, matches, consumerEvidence } of payload.workflows) {
      const consumer = consumerEvidence ? openSignedEnvelope(consumerEvidence, 'trust-consumer-report', [scope.coordinator]).payload : null;
      if (consumer) {
        verifyImpactConsumer(consumer);
        assert.equal(consumer.workflow, workflow);
        assert.equal(consumer.version, version);
        assert.equal(consumer.at, payload.at);
        consumerReports.set(workflow, consumer);
      }
      for (const match of matches) {
        assert.ok(['observed', 'runtime-observed', 'consumer-observed', 'potential'].includes(match.confidence));
        const links = match.consumerAssociations ?? [];
        if (consumer || links.length) {
          assert.ok(['certificate', 'consumer-digest'].includes(payload.subject.kind));
          assert.ok(Array.isArray(links) && links.length <= 50);
          if (consumer) {
            const associations = consumer.consumers.filter(({ rule }) => rule.path === match.path.id &&
              rule.vantage === (match.vantage ?? null))
              .map(row => consumerAssociation(row, payload.subject.id, consumer, payload.subject.kind)).filter(Boolean);
            assert.deepEqual(links, associations, 'Consumer associations disagree with stage receipts');
          } else {
            assert.ok(links.every(link => link.declared && !link.observed && !link.matching.length &&
              [link.load, link.use].every(status => ['missing', 'source-unenrolled'].includes(status))),
              'Observed consumer stages require a signed report');
          }
        }
        if (match.confidence === 'consumer-observed') {
          assert.ok(consumer && match.consumerAssociations?.some(link => link.observed) && match.chain.fromEntry && match.evidence === null);
          consumerObserved++;
        }
        if (match.runtimeAssociations) {
          assert.equal(payload.subject.kind, 'certificate');
          assert.ok(Array.isArray(match.runtimeAssociations) && match.runtimeAssociations.length > 0 && match.runtimeAssociations.length <= 100);
          assert.match(match.runtimePolicy, /^[a-f0-9]{64}$/);
          for (const proof of match.runtimeAssociations) {
            verifyPeerAssociation(proof, { targetSha256: payload.targetSha256, workflow, version, path: match.path.id,
              policy: match.runtimePolicy, vantage: match.vantage ?? null }, payload.subject.id, scope, payload.at);
            assert.ok(match.basis.includes('mtls-' + proof.role));
          }
        }
        if (match.confidence === 'runtime-observed') {
          assert.ok(match.runtimeAssociations?.length && match.chain.fromEntry && match.evidence === null);
          runtimeObserved++;
        }
        const hasAnchorRole = Object.hasOwn(match, 'certificateRole');
        if (hasAnchorRole) assert.ok(payload.subject.kind === 'certificate' && match.confidence === 'observed' &&
          match.certificateRole === 'trust-anchor' && match.basis.includes('tls-trust-anchor'), 'Invalid certificate impact role');
        if (match.confidence !== 'observed') continue;
        const { payload: check, signer: probeSigner } = openSignedEnvelope(match.evidence, 'workflow-check', scope.trust.evidenceKeys);
        assert.equal(check.targetSha256, payload.targetSha256);
        assert.equal(check.workflow, workflow);
        assert.equal(check.version, version);
        assert.equal(check.path, match.path.id);
        assert.equal(check.vantage, match.vantage);
        if (Object.hasOwn(match, 'httpsLocation')) {
          requireShape(match.httpsLocation, ['id', 'signer', 'endpoint']);
          validateHttpsEndpointPin(match.httpsLocation.endpoint);
        }
        verifyHttpsEndpointPin(check, probeSigner, match.httpsLocation);
        if (Object.hasOwn(match, 'ldapsLocation')) {
          assert.ok(hasAnchorRole && check.endpoint?.operation === ldapsOperation, 'LDAPS anchor enrollment requires an LDAPS trust-anchor match');
          requireShape(match.ldapsLocation, ['id', 'signer', 'endpoint']);
        }
        assert.equal(check.lane, 'live');
        assert.equal(check.observedAt, match.observedAt);
        assert.ok(Date.parse(check.observedAt) <= Date.parse(payload.at) + 5000);
        if (payload.subject.kind === 'certificate') {
          validateTlsAnchorObservation(check);
          if (hasAnchorRole) verifyLdapsAnchorEnrollment(check, probeSigner, match.ldapsLocation);
          assert.equal(hasAnchorRole ? check.transport?.trustAnchorSha256 : check.identitySha256, payload.subject.id);
          assert.equal(check.trust, 'accepted');
        }
        if (payload.subject.kind === 'dns') assert.equal(check.dns?.name, payload.subject.id);
        if (payload.subject.kind === 'service') assert.equal(match.path.to.id, payload.subject.id);
        if (payload.subject.kind === 'credential') {
          const { payload: decision, signer } = openSignedEnvelope(match.verifierReceipt, 'workflow-verifier', scope.trust.evidenceKeys);
          validateDecision(decision);
          matchDecisionRule(decision, signer, match.verifierRule);
          assert.notEqual(signer, probeSigner, 'Credential evidence requires a separate verifier signer');
          assert.equal(decision.purpose, 'operation');
          assert.equal(decision.credentialSha256, payload.subject.id);
          for (const field of ['targetSha256', 'workflow', 'version', 'path', 'policy', 'lane', 'vantage', 'operationSha256']) {
            assert.equal(decision[field], check[field], 'Credential verifier observation differs from its probe scope');
          }
          const at = Date.parse(payload.at);
          assert.ok(Number.isSafeInteger(match.maxAgeSeconds) && match.maxAgeSeconds >= 60 && match.maxAgeSeconds <= 86400);
          assert.ok(at - Date.parse(check.observedAt) < match.maxAgeSeconds * 1000 && Date.parse(decision.observedAt) <= at + 5000,
            'Credential probe or verifier time is outside the evidence window');
          assert.ok(['accepted', 'denied', 'policy-violation'].includes(match.verifierStatus));
          assert.equal(match.verifierStatus, evaluateDecision(match.verifierRule, decision, at, match.maxAgeSeconds));
        }
        observed++;
      }
    }
    const consumerGaps = payload.gaps.filter(gap => Object.hasOwn(gap, 'consumer'));
    if (consumerGaps.length || Object.hasOwn(payload, 'consumerCoverage')) {
      assert.ok(['certificate', 'consumer-digest'].includes(payload.subject.kind), 'Consumer coverage requires a cryptographic subject');
      assert.ok(Array.isArray(payload.consumerCoverage) && payload.consumerCoverage.length <= consumerGaps.length,
        'Consumer coverage requires signed reports');
      for (const document of payload.consumerCoverage) {
        const { payload: report } = openSignedEnvelope(document, 'trust-consumer-report', [scope.coordinator]);
        verifyImpactConsumer(report);
        assert.equal(report.at, payload.at, 'Consumer coverage belongs to another observation time');
        assert.ok(!consumerReports.has(report.workflow), 'Duplicate consumer coverage report');
        consumerReports.set(report.workflow, report);
      }
      const gapsByConsumer = new Map(consumerGaps.map(gap => [gap.workflow + ':' + gap.consumer.id, gap]));
      assert.equal(gapsByConsumer.size, consumerGaps.length, 'Duplicate unknown consumer scope');
      for (const report of consumerReports.values()) {
        for (const row of report.consumers) {
          const expected = unknownConsumerImpact(row, report, payload.subject);
          if (!expected) continue;
          const key = report.workflow + ':' + expected.id;
          const gap = gapsByConsumer.get(key);
          assert.ok(gap, 'Missing unknown consumer scope');
          assert.equal(gap.version, report.version, 'Consumer coverage belongs to another workflow revision');
          assert.equal(gap.path.id, expected.path, 'Consumer coverage belongs to another path');
          assert.equal(gap.vantage ?? null, expected.observer, 'Consumer coverage belongs to another observer');
          assert.deepEqual(gap.consumer, expected, 'Consumer coverage disagrees with signed stage receipts');
          assert.ok(gap.supportGroup === null || typeof gap.supportGroup === 'string', 'Invalid consumer coverage support group');
          const support = gap.supportGroup ? ' · Support group ' + gap.supportGroup : '';
          assert.equal(gap.reason, 'Consumer ' + expected.id + ' has unknown trust material' + support,
            'Consumer coverage reason differs from signed scope');
          gapsByConsumer.delete(key);
        }
      }
      assert.equal(gapsByConsumer.size, 0, 'Unknown consumer coverage has no signed stage report');
    }
    return { kind, subject: payload.subject, revision: payload.revision, workflows: payload.workflows.length,
      observed, ...(runtimeObserved && { runtimeObserved }), ...(consumerObserved && { consumerObserved }),
      ...(consumerGaps.length && { unknownConsumerCoverage: consumerGaps.length }), gaps: payload.gaps.length, at: payload.at,
      ...(coordinatorBuild && { coordinatorBuild }) };
  }
  if (kind === 'workflow-rehearsal') {
    if (Object.hasOwn(payload, 'coordinatorBuild')) validateCoordinatorBuild(payload.coordinatorBuild);
    assert.equal(payload.targetSha256, scope.selected.targetSha256);
    const timing = verifyPaths(payload.paths, scope, { ...payload, lane: 'rehearsal' });
    if (payload.state === 'healthy') assert.ok(payload.paths.every(item => item.status === 'healthy'), 'A required rehearsal path did not pass');
    return { kind, workflow: payload.workflow, status: payload.state, at: payload.at, ...timing };
  }
  if (kind === 'workflow-health') {
    const coordinatorBuild = Object.hasOwn(payload, 'coordinatorBuild') ? validateCoordinatorBuild(payload.coordinatorBuild) : undefined;
    if (Object.hasOwn(payload, 'reviewedPathsSha256')) assert.match(payload.reviewedPathsSha256, sha256);
    if (Object.hasOwn(payload, 'reviewedGraphPathDetailsSha256')) assert.match(payload.reviewedGraphPathDetailsSha256, sha256);
    assert.equal(payload.schemaVersion, 1);
    assert.equal(payload.targetSha256, scope.selected.targetSha256);
    assert.match(payload.version, /^[a-f0-9]{64}$/);
    assert.match(payload.policy, /^[a-f0-9]{64}$/);
    assert.ok(Number.isFinite(Date.parse(payload.since)) && payload.since <= payload.at &&
      Number.isSafeInteger(payload.maxAgeSeconds) && payload.maxAgeSeconds >= 60 && payload.maxAgeSeconds <= 86400);
    if (Object.hasOwn(payload, 'consumerRulesSha256')) assert.match(payload.consumerRulesSha256, sha256, 'Invalid workflow consumer enrollment digest');
    const timing = verifyPaths(payload.paths, scope, { ...payload, lane: 'live' });
    if (Object.hasOwn(payload, 'cbomDeclarations')) {
      validateCbomDeclarations(payload.cbomDeclarations, new Set(payload.paths.map(({ path }) => path.id)));
    }
    assert.equal(payload.state, summaryState(payload.paths), 'Workflow health disagrees with the required paths');
    if (payload.incident !== null) {
      assert.match(payload.incident.id, /^[a-f0-9]{64}$/);
      assert.equal(typeof payload.incident.open, 'boolean');
    }
    return { kind, workflow: payload.workflow, status: payload.state, incident: payload.incident, at: payload.at, ...timing,
      ...(coordinatorBuild && { coordinatorBuild }) };
  }
  assert.equal(payload.scope, scope.selected.targetSha256);
  const scopedWaves = payload.waves.some(wave => wave.workflowBinding);
  const caControlRollout = payload.waves.some(wave => Object.hasOwn(wave.rotation ?? wave.workflowBinding ?? {}, 'retiredCaControls'));
  const { requireConsumerOutcomes, requireLatestTransition, probeReceiptTimingRequired, consumerReceiptTimingRequired } = payload;
  if (consumerReceiptTimingRequired !== undefined) {
    assert.ok(consumerReceiptTimingRequired === true && requireConsumerOutcomes === true,
      'Consumer receipt timing requires a rollout outcome gate');
  }
  if (Object.hasOwn(payload, 'completionReceiptScan')) {
    assert.ok(requireConsumerOutcomes && payload.completionReceiptScan === 'all-consumers', 'Invalid completion receipt scan');
  }
  if (probeReceiptTimingRequired !== undefined) assert.equal(probeReceiptTimingRequired, true, 'Invalid rollout probe receipt requirement');
  if (requireLatestTransition !== undefined) {
    assert.ok(requireLatestTransition === true && scopedWaves && !payload.emergency && payload.dispatchApprovalRequired === true,
      'Latest transition checks require scoped planned waves and signed dispatch rechecks');
  }
  if (caControlRollout) assert.ok(payload.dispatchApprovalRequired === true && payload.dispatchEvidence === true &&
    (scopedWaves || payload.emergency), 'Approved CA controls require scoped waves with signed dispatch rechecks');
  if (requireConsumerOutcomes !== undefined) {
    assert.ok(requireConsumerOutcomes === true && (scopedWaves || payload.emergency) && payload.dispatchApprovalRequired === true,
      'Consumer outcome gates require bound releases and signed dispatch rechecks');
  }
  if (scopedWaves) {
    assert.ok(!payload.emergency && payload.waves.length >= (requireConsumerOutcomes || caControlRollout || requireLatestTransition ? 1 : 2) &&
      new Set(payload.waves.map(wave => wave.target)).size === payload.waves.length);
    assert.equal(payload.target, payload.waves[0].target);
    assert.equal(payload.version, payload.waves[0].workflowBinding?.version);
  }
  if (payload.emergency) {
    assert.ok(payload.waves.length >= 2 && new Set(payload.waves.map(wave => wave.target)).size === payload.waves.length);
    assert.equal(payload.target, payload.waves[0].target);
    assert.equal(payload.version, payload.waves[0].rotation.version);
    assert.equal(payload.policy, payload.waves[0].rotation.policy);
    assert.equal(payload.retiredIdentity, payload.waves[0].rotation.retiredIdentity);
  } else assert.ok(payload.waves.every(wave => !wave.rotation), 'Emergency wave metadata requires emergency verification');
  assert.equal(payload.waves.length, payload.releaseExports.length);
  assert.equal(payload.waves.length, payload.promotionDecisions.length);
  const confirmed = [];
  const usedExceptions = [];
  function verifyBoundWave(wave, enrolled) {
    const binding = wave.rotation ?? wave.workflowBinding;
    if (requireConsumerOutcomes) assert.ok(Object.keys(binding?.consumerTargets ?? {}).length,
      'Consumer outcome gates require enrolled replacements on each wave');
    if (caControlRollout) validateRetiredCaControls(binding?.retiredCaControls, binding?.retiredIdentity);
    else assert.ok(!Object.hasOwn(binding ?? {}, 'retiredCaControls'), 'Archived CA controls require a scoped CA rollout');
    if (!scopedWaves) return;
    requireShape(binding, ['targetSha256', 'version', 'policy', 'retiredIdentity', 'consumerTargets',
      ...(caControlRollout ? ['retiredCaControls'] : [])]);
    assert.equal(binding.targetSha256, enrolled.selected.targetSha256);
    assert.match(binding.version, /^[a-f0-9]{64}$/);
    assert.equal(binding.policy, payload.policy);
    assert.equal(binding.retiredIdentity, payload.retiredIdentity);
    assert.ok(binding.consumerTargets && typeof binding.consumerTargets === 'object' && !Array.isArray(binding.consumerTargets));
    for (const replacement of Object.values(binding.consumerTargets)) {
      assert.match(replacement, /^[a-f0-9]{64}$/);
      assert.notEqual(replacement, binding.retiredIdentity);
    }
  }
  function liveEvidenceSince(monitoringSince, deploymentAt, at) {
    assert.ok(typeof monitoringSince === 'string' && Number.isFinite(Date.parse(monitoringSince)) &&
      new Date(Date.parse(monitoringSince)).toISOString() === monitoringSince && monitoringSince <= at,
    'Invalid rollout monitoring session start');
    return monitoringSince > deploymentAt ? monitoringSince : deploymentAt;
  }

  function verifyRolloutReceiptPolicy(evidence) {
    if (probeReceiptTimingRequired || Object.hasOwn(evidence, 'probeReceiptTimingRequired')) {
      assert.equal(evidence.probeReceiptTimingRequired, true, 'Wave evidence omits the rollout probe receipt requirement');
      assert.equal(evidence.probeReceiptCutoff, true, 'Rollout requires signed probe receipt coverage');
    }
  }
  function verifyWaveProof(proof, wave, at, lane, since, baseline = false) {
    const binding = wave.rotation ?? wave.workflowBinding;
    const enrolled = waveScopes.get(wave.target);
    assert.ok(enrolled, 'Supply trusted verification for ' + wave.target);
    assert.equal(proof.target, wave.target);
    assert.equal(proof.targetSha256, enrolled.selected.targetSha256);
    assert.equal(proof.targetSha256, binding.targetSha256);
    assert.equal(proof.workflow, payload.workflowId);
    assert.equal(proof.version, binding.version);
    if (!baseline) assert.equal(proof.policy, binding.policy);
    else assert.notEqual(proof.policy, binding.policy);
    assert.match(proof.policy, /^[a-f0-9]{64}$/);
    assert.equal(proof.lane, lane);
    assert.equal(proof.at, at);
    if (lane === 'live' && !baseline) {
      assert.equal(proof.since, liveEvidenceSince(proof.monitoringSince, since, at));
    } else assert.equal(proof.since, since);
    assert.ok(Number.isSafeInteger(proof.maxAgeSeconds) && proof.maxAgeSeconds >= 60 && proof.maxAgeSeconds <= 86400);
    const { evidence, consumerProof } = proof;
    verifyRolloutReceiptPolicy(evidence);
    if ((!baseline && consumerReceiptTimingRequired) || Object.hasOwn(evidence, 'consumerReceiptTimingRequired')) {
      assert.ok(!baseline && requireConsumerOutcomes === true && evidence.consumerReceiptTimingRequired === true,
        'Wave evidence omits the consumer receipt timing requirement');
      assert.equal(evidence.probeReceiptCutoff, true, 'Consumer outcomes require signed probe receipt coverage');
    }
    if (baseline && evidence.probeReceiptTimingRequired) {
      assert.equal(proof.since, liveEvidenceSince(proof.monitoringSince, proof.monitoringSince, at),
        'Baseline evidence must bind the live monitoring session');
    }
    const context = { ...proof, requiredLocations: evidence.requiredLocations,
      requiredDecisions: evidence.requiredDecisions, requiredOutcomes: evidence.requiredOutcomes,
      ...(Object.hasOwn(evidence, 'probeReceiptCutoff') && { probeReceiptCutoff: evidence.probeReceiptCutoff }) };
    verifyPaths(evidence.paths, enrolled, context);
    assert.equal(evidence.state, summaryState(evidence.paths), 'Wave workflow state disagrees with path evidence');
    if (!baseline && Object.keys(binding.consumerTargets).length) {
      if (Object.hasOwn(proof, 'firstUseOrder')) assert.equal(proof.firstUseOrder, 'state-time', 'Unsupported first-use ordering');
      verifyConsumerProof(consumerProof, binding.consumerTargets, evidence.paths, enrolled, context);
    } else {
      assert.equal(consumerProof, null);
      assert.ok(!Object.hasOwn(proof, 'firstUseOrder'), 'First-use evidence requires enrolled replacement consumers');
    }
    if (requireLatestTransition && lane === 'live' && !baseline) return rolloutTransitionBlocker(proof, enrolled, payload.actor);
    assert.ok(!Object.hasOwn(proof, 'transition'), 'Transition evidence requires an enrolled live rollout gate');
    return null;
  }
  function verifyConsumerOutcomes(proof) {
    if (!requireConsumerOutcomes) return;
    const reason = consumerOutcomeBlocker(proof, waveScopes.get(proof.target));
    assert.ok(!reason, reason && proof.target + ' · ' + reason);
  }

  function verifyDestinationGate(decision, wave) {
    assert.equal(decision.requireConsumerOutcomes, requireConsumerOutcomes, 'The signed wave must bind the rollout consumer outcome requirement');
    assert.equal(decision.consumerReceiptTimingRequired, consumerReceiptTimingRequired,
      'The signed wave must bind the rollout consumer receipt policy');
    assert.equal(decision.requireLatestTransition, requireLatestTransition, 'The signed wave must bind the rollout transition requirement');
    const since = (payload.recoveries ?? []).filter(item => item.position === wave.position && item.replacedAt <= decision.at)
      .reduce((latest, item) => item.recoveredAt > latest ? item.recoveredAt : latest, payload.since);
    verifyWaveProof(decision.shadow, wave, decision.at, 'rehearsal', since);
    assert.equal(decision.shadow.evidence.state, 'healthy', 'Destination rehearsal failed');
    const shadowReceiptHold = rolloutProbeReceiptHoldReason(decision.shadow.target, decision.shadow.evidence);
    assert.ok(!shadowReceiptHold, shadowReceiptHold);
    verifyConsumerOutcomes(decision.shadow);
    const { retiredIdentity, retiredCaControls } = wave.rotation ?? wave.workflowBinding;
    if (retiredCaControls) {
      assert.ok(decision.approvedCaControl && decision.approvedCaControl.actor !== payload.actor,
        'CA control approval must be independent');
      verifyRotationAuthorization(decision.approvedCaControl, caControlRequest(payload, wave), scope, decision.at);
    } else assert.ok(!Object.hasOwn(decision, 'approvedCaControl'), 'Unexpected CA control approval');
    if (retiredIdentity !== null) assert.ok(verifiedRetirement(decision.shadow.evidence.paths, retiredIdentity, retiredCaControls),
      'Destination rehearsal retirement test failed');
    if (decision.baseline) {
      verifyWaveProof(decision.baseline, wave, decision.at, 'live', decision.baseline.since, true);
      assert.equal(decision.baseline.evidence.state, 'healthy', 'Destination baseline workflow failed');
      const baselineReceiptHold = rolloutProbeReceiptHoldReason(decision.baseline.target, decision.baseline.evidence);
      assert.ok(!baselineReceiptHold, baselineReceiptHold);
    }
    assert.equal(decision.preceding.length, wave.position, 'Preceding live evidence is missing');
    for (const [index, proof] of decision.preceding.entries()) {
      const earlier = confirmed[index];
      const previous = payload.waves[index];
      assert.equal(earlier.status, 'verified');
      const transitionReason = verifyWaveProof(proof, previous, decision.at, 'live', earlier.timeline.at(-1).at);
      assert.ok(!transitionReason, transitionReason);
      assert.ok(compliantRotationLive(proof, previous.rotation ?? previous.workflowBinding),
        'Preceding recovery or retirement is unverified');
      verifyConsumerOutcomes(proof);
    }
  }
  function verifyPlannedGate(decision, wave) {
    verifyDestinationGate(decision, wave);
    assert.ok(!decision.shadow.consumerProof || decision.shadow.consumerProof.every(row => row.status === 'ready'),
      'A destination consumer did not verify the replacement in rehearsal');
  }

  function verifyEmergencyGate(decision, wave) {
    assert.notEqual(decision.approvedOrder.actor, payload.actor, 'The emergency order must be approved independently');
    verifyRotationAuthorization(decision.approvedOrder, orderRequest(payload), scope, decision.at);
    verifyDestinationGate(decision, wave);
    if (!rotationExposures(decision.shadow.consumerProof).length) {
      assert.equal(decision.exception, null, 'Unneeded emergency exception at this gate');
      return null;
    }
    assert.ok(decision.exception, 'Emergency override approval is missing');
    assert.notEqual(decision.exception.actor, payload.actor, 'The emergency exception must be approved independently');
    const request = exceptionRequest(payload, wave, decision.shadow.consumerProof);
    const approval = verifyRotationAuthorization(decision.exception, request, scope, decision.at);
    return { release: wave.id, target: wave.target, actor: decision.exception.actor, reason: approval.reason,
      expiresAt: approval.expiresAt, exposures: request.exposures };
  }

  function verifyDispatch(document, promotionDecision, wave, release, journal, enrolled) {
    const promoted = release.timeline.find(event => event.action === 'promote');
    const withdrawn = release.timeline.find(event => event.action === 'withdraw');
    if (withdrawn) assert.equal(document, null, 'A withdrawn operation cannot have signed dispatch evidence');
    const receipt = promoted && release.timeline.find(event => event.sequence > promoted.sequence && event.action === 'receipt');
    if (!document) {
      assert.ok(!receipt, 'Signed dispatch evidence is missing for a deployed wave');
      return;
    }
    assert.ok(promoted, 'Dispatch evidence requires a signed promotion');
    const { payload: dispatch } = openSignedEnvelope(document, 'trust-wave-dispatch', [scope.coordinator]);
    assert.equal(dispatch.schemaVersion, 1);
    assert.equal(dispatch.rollout, payload.id);
    assert.equal(dispatch.release, wave.id);
    assert.equal(dispatch.proposalSha256, wave.proposalSha256);
    assert.equal(dispatch.position, wave.position);
    assert.equal(dispatch.operationId, wave.id + '-' + promoted.sequence, 'Dispatch belongs to a different deployment operation');
    assert.ok(Number.isFinite(Date.parse(dispatch.at)) && new Date(Date.parse(dispatch.at)).toISOString() === dispatch.at &&
      dispatch.at >= promoted.at && dispatch.at <= payload.at && (!receipt || dispatch.at <= receipt.at),
      'Dispatch evidence is outside the promotion and receipt window');
    if (payload.dispatchApprovalRequired) {
      const { state } = replay(journal.events.slice(0, promoted.sequence), enrolled);
      validateApproval(state, state.approval, enrolled, Date.parse(dispatch.at));
    }
    if (payload.emergency) {
      verifyEmergencyGate(dispatch, wave);
      if (dispatch.exception) {
        const { payload: original } = openSignedEnvelope(promotionDecision, 'trust-wave-decision', [scope.coordinator]);
        assert.deepEqual(dispatch.exception, original.exception, 'Dispatch must use the original wave exception');
      }
    } else verifyPlannedGate(dispatch, wave);
  }

  function verifyWave(wave, document, release) {
    if (release.artifact) {
      assert.equal(release.artifact.workflow.id, payload.workflowId, 'Artifact is bound to another rollout workflow');
      if (wave.target === payload.target) assert.equal(release.artifact.workflow.version, payload.version, 'Artifact workflow revision changed');
      if (payload.emergency) assert.equal(release.artifact.workflow.version, wave.rotation.version);
      if (scopedWaves) assert.equal(release.artifact.workflow.version, wave.workflowBinding.version);
    }
    const promoted = release.timeline.find(event => event.action === 'promote');
    if (!document) {
      assert.ok(!promoted, 'Signed workflow evidence for a promoted wave is missing');
      return;
    }
    const { payload: decision } = openSignedEnvelope(document, 'trust-wave-decision', [scope.coordinator]);
    assert.equal(decision.rollout, payload.id);
    assert.equal(decision.release, wave.id);
    assert.equal(decision.proposalSha256, wave.proposalSha256);
    assert.equal(decision.position, wave.position);
    assert.equal(decision.at, promoted?.at);
    if (scopedWaves) {
      verifyPlannedGate(decision, wave);
      return;
    }
    if (payload.emergency) {
      const exception = verifyEmergencyGate(decision, wave);
      if (exception) usedExceptions.push(exception);
      return;
    }
    assert.equal(decision.workflow, payload.workflowId);
    assert.equal(decision.version, payload.version);
    assert.equal(decision.policy, payload.policy);
    assert.equal(decision.targetSha256, payload.scope);
    assert.equal(decision.lane, wave.position === 0 ? 'rehearsal' : 'live');
    verifyRolloutReceiptPolicy(decision);
    verifyPaths(decision.paths, scope, decision);
    assert.ok(decision.paths.every(path => path.status === 'healthy'), 'A required wave check did not pass');
    const receiptHold = rolloutProbeReceiptHoldReason(wave.target, { ...decision, state: 'healthy' });
    assert.ok(!receiptHold, receiptHold);
    assert.ok(payload.retiredIdentity === null || !decision.paths.some(item => pathChecks(item).some(check =>
      check.retirement?.identitySha256 === payload.retiredIdentity && check.retirement?.anchorControl)),
    'Typed CA retirement requires approved controls in a scoped wave');
    if (payload.consumerTargets) {
      verifyConsumerProof(decision.consumerProof, payload.consumerTargets, decision.paths, scope, decision);
      assert.ok(decision.consumerProof.every(row => row.status === 'ready'), 'A required consumer did not verify the replacement');
    }
  }
  if (Object.hasOwn(payload, 'dispatchApprovalRequired')) {
    assert.ok(payload.dispatchEvidence && payload.dispatchApprovalRequired === true, 'Dispatch approval requires signed dispatch evidence');
  }
  if (Object.hasOwn(payload, 'dispatchEvidence')) {
    assert.ok((scopedWaves || payload.emergency) && payload.dispatchEvidence === true, 'Dispatch evidence requires scoped waves');
    assert.equal(payload.waveDispatches.length, payload.waves.length);
    assert.equal(payload.recoveryDispatches.length, (payload.recoveries ?? []).length);
  }
  const released = payload.waves.map((wave, index) => {
    const enrolled = waveScopes.get(wave.target);
    assert.ok(enrolled, 'Supply trusted verification for ' + wave.target);
    verifyBoundWave(wave, enrolled);
    const release = verifyReleaseExport(payload.releaseExports[index], enrolled, now);
    assert.equal(release.releaseId, wave.id);
    assert.equal(release.proposalSha256, wave.proposalSha256);
    assert.equal(release.status, wave.status);
    const positioned = { ...wave, position: index };
    verifyWave(positioned, payload.promotionDecisions[index], release);
    if (payload.dispatchEvidence) verifyDispatch(payload.waveDispatches[index], payload.promotionDecisions[index], positioned, release, payload.releaseExports[index], enrolled);
    confirmed.push(release);
    return release;
  });
  if (payload.queuedWithdrawal) {
    requireShape(payload.queuedWithdrawal, ['release', 'operationId']);
    const index = payload.waves.findIndex(wave => wave.id === payload.queuedWithdrawal.release);
    assert.ok(payload.dispatchEvidence && released[index]?.status === 'deploying' && !payload.waveDispatches[index],
      'Withdrawal requires a queued wave without a dispatch decision');
    const promoted = released[index].timeline.at(-1);
    assert.equal(promoted.action, 'promote');
    assert.equal(payload.queuedWithdrawal.operationId, released[index].releaseId + '-' + promoted.sequence);
  }
  function verifyActiveHold(hold) {
    assert.ok((scopedWaves || payload.emergency) && payload.status === 'held' && (!payload.emergency || payload.orderAuthorization),
      'Evidence hold requires a held, scoped rollout with any applicable emergency authorization');
    const next = released.findIndex(release => release.status !== 'verified');
    const destination = payload.waves[next];
    assert.ok(destination?.id === hold.release && (destination.status === 'approved' || payload.queuedWithdrawal?.release === hold.release),
      'Evidence hold must belong to the wave awaiting promotion or dispatch');
    const { proof } = hold;
    const index = payload.waves.findIndex(wave => wave.target === proof.target);
    const wave = payload.waves[index];
    assert.ok(index >= 0 && index <= next, 'Evidence hold is from outside the active rollout gate');
    const since = index < next ? released[index].timeline.at(-1).at :
      (payload.recoveries ?? []).filter(item => item.position === next)
        .reduce((latest, item) => item.recoveredAt > latest ? item.recoveredAt : latest, payload.since);
    const baseline = hold.criterion === 'baseline-live';
    assert.ok(!baseline || index === next, 'Baseline hold must belong to the destination awaiting promotion');
    const lane = index < next || baseline ? 'live' : 'rehearsal';
    const transitionReason = verifyWaveProof(proof, wave, payload.at, lane, baseline ? proof.since : since, baseline);
    return { proof, wave, lane, transitionReason };
  }
  const consumerOutcomeHoldVerified = Object.hasOwn(payload, 'consumerOutcomeHold');
  const waveEvidenceHoldVerified = Object.hasOwn(payload, 'waveEvidenceHold');
  const transitionHoldVerified = Object.hasOwn(payload, 'transitionHold');
  assert.ok([consumerOutcomeHoldVerified, waveEvidenceHoldVerified, transitionHoldVerified].filter(Boolean).length <= 1,
    'Rollout records competing evidence holds');
  if (transitionHoldVerified) {
    requireShape(payload.transitionHold, ['release', 'proof']);
    const { lane, transitionReason } = verifyActiveHold(payload.transitionHold);
    assert.ok(requireLatestTransition && lane === 'live' && transitionReason && payload.blockedReason === transitionReason,
      'Rollout transition hold does not match its signed evidence');
    const { proof } = payload.transitionHold;
    assert.deepEqual(proof.transition?.approval, payload.transitionApprovals?.[proof.target],
      'The open transition hold must use the enrolled approval');
  }
  if (waveEvidenceHoldVerified) {
    const hold = payload.waveEvidenceHold;
    requireShape(hold, ['release', 'criterion', 'proof']);
    const { proof, wave, lane } = verifyActiveHold(hold);
    assert.equal(['preceding-live', 'baseline-live'].includes(hold.criterion), lane === 'live', 'Rollout hold criterion differs from its evidence lane');
    assert.ok(hold.criterion !== 'shadow-consumers' || scopedWaves && !payload.emergency,
      'This rollout uses an emergency exception for rehearsal consumer exposures');
    const reason = waveEvidenceHoldReason(hold.criterion, proof, wave.rotation ?? wave.workflowBinding);
    assert.ok(reason && payload.blockedReason === reason, 'Rollout evidence hold does not match its signed proof');
  }
  if (consumerOutcomeHoldVerified) {
    requireShape(payload.consumerOutcomeHold, ['release', 'proof']);
    assert.ok(requireConsumerOutcomes, 'Consumer outcome hold requires an approved outcome gate');
    const { proof, wave, lane } = verifyActiveHold(payload.consumerOutcomeHold);
    if (lane === 'live') {
      assert.ok(compliantRotationLive(proof, wave.rotation ?? wave.workflowBinding),
        'Preceding consumer outcome hold requires verified replacement and retirement');
    } else assert.equal(proof.evidence.state, 'healthy', 'Consumer outcome hold requires otherwise passing rehearsal checks');
    const reason = consumerOutcomeBlocker(proof, waveScopes.get(proof.target));
    assert.ok(reason && payload.blockedReason === 'Rollout held: ' + proof.target + ' · ' + reason,
      'Consumer outcome hold does not match the signed runtime and application receipts');
  }
  const hold = measureWaveHold(payload, waveScopes);
  const recoveries = payload.recoveries ?? [];
  const historicalWaves = new Map(released.map((release, position) => [release.releaseId, {
    release, wave: payload.waves[position], position, journal: payload.releaseExports[position],
  }]));
  assert.equal(recoveries.length, payload.recoveryExports.length);
  assert.equal(recoveries.length, payload.recoveryDecisions.length);
  for (const [index, wave] of recoveries.entries()) {
    const enrolled = waveScopes.get(wave.target);
    assert.ok(enrolled, 'Supply trusted verification for ' + wave.target);
    verifyBoundWave(wave, enrolled);
    const recovered = verifyReleaseExport(payload.recoveryExports[index], enrolled, now);
    assert.equal(recovered.releaseId, wave.id);
    assert.equal(recovered.proposalSha256, wave.proposalSha256);
    assert.equal(recovered.status, wave.status);
    assert.ok(['rolled-back', 'expired'].includes(recovered.status));
    assert.equal(recovered.timeline.at(-1).at, wave.recoveredAt);
    historicalWaves.set(recovered.releaseId, { release: recovered, wave, position: wave.position, journal: payload.recoveryExports[index] });
    verifyWave(wave, payload.recoveryDecisions[index], recovered);
    if (payload.dispatchEvidence) verifyDispatch(payload.recoveryDispatches[index], payload.recoveryDecisions[index], wave, recovered, payload.recoveryExports[index], enrolled);
  }
  function verifyRecordedWaveHolds(field, gate) {
    if (!Object.hasOwn(payload, field)) return [];
    assert.ok(payload.dispatchEvidence && Array.isArray(payload[field]), 'Recorded holds require signed rollout dispatch tracking');
    const promotion = gate === 'promotion';
    const recorded = new Set();
    return payload[field].map(document => {
      const { payload: entry } = openSignedEnvelope(document, 'trust-wave-' + gate + '-hold', [scope.coordinator]);
      requireShape(entry, ['schemaVersion', 'kind', 'at', 'rollout', 'release', 'proposalSha256', 'position',
        ...(promotion ? ['actor', 'checkpoint'] : ['operationId']), 'criterion', 'reason', 'proof']);
      assert.equal(entry.schemaVersion, 1);
      assert.equal(entry.rollout, payload.id);
      const history = historicalWaves.get(entry.release);
      assert.ok(history && history.position === entry.position && history.wave.proposalSha256 === entry.proposalSha256,
        'The recorded ' + gate + ' hold is outside the signed rollout wave');
      const { release, wave, position, journal } = history;
      const at = Date.parse(entry.at);
      assert.ok(Number.isFinite(at) && new Date(at).toISOString() === entry.at && entry.at <= payload.at,
        'Recorded ' + gate + ' hold is outside the rollout evidence window');
      const enrolled = waveScopes.get(wave.target);
      if (promotion) {
        assert.match(entry.actor, identifier);
        requireShape(entry.checkpoint, ['sequence', 'head']);
        const { sequence, head } = entry.checkpoint;
        assert.ok(Number.isSafeInteger(sequence) && sequence > 0 && sequence <= release.timeline.length,
          'Invalid recorded promotion sequence');
        const approved = release.timeline[sequence - 1];
        const nextEvent = release.timeline[sequence];
        assert.ok(approved.status === 'approved' && approved.at <= entry.at && payload.createdAt <= entry.at &&
          (!nextEvent || entry.at <= nextEvent.at) &&
          hash(journal.events[sequence - 1]) === head, 'Recorded promotion hold requires the approved release checkpoint at its cutoff');
        const { state } = replay(journal.events.slice(0, sequence), enrolled);
        validateApproval(state, state.approval, enrolled, at);
      } else {
        const promoted = release.timeline.find(event => event.action === 'promote');
        assert.ok(promoted && entry.operationId === release.releaseId + '-' + promoted.sequence,
          'The recorded dispatch hold belongs to a different deployment operation');
        const resolved = release.timeline.find(event => event.sequence > promoted.sequence && ['receipt', 'withdraw'].includes(event.action));
        assert.ok(promoted.at <= entry.at && (!resolved || entry.at <= resolved.at), 'A recorded hold is outside the queued dispatch window');
        if (payload.dispatchApprovalRequired) {
          const { state } = replay(journal.events.slice(0, promoted.sequence), enrolled);
          validateApproval(state, state.approval, enrolled, at);
        }
      }
      const { proof, criterion } = entry;
      const affected = payload.waves.findIndex(item => item.target === proof.target);
      assert.ok(affected >= 0 && affected <= position, 'Recorded hold evidence is outside the pending wave and its predecessors');
      const baseline = criterion === 'baseline-live';
      assert.ok(!baseline || affected === position, 'Recorded baseline hold must use the destination workflow');
      const preceding = affected < position;
      const lane = preceding || baseline ? 'live' : 'rehearsal';
      const predecessor = released[affected];
      const affectedWave = preceding ? payload.waves[affected] : wave;
      if (preceding) assert.ok(predecessor.status === 'verified' && predecessor.timeline.at(-1).at <= entry.at,
        'The affected predecessor had not verified deployment when ' + gate + ' was held');
      const since = preceding ? predecessor.timeline.at(-1).at : recoveries
        .filter(item => item.position === position && item.replacedAt <= entry.at)
        .reduce((latest, item) => item.recoveredAt > latest ? item.recoveredAt : latest, payload.since);
      const transitionReason = verifyWaveProof(proof, affectedWave, entry.at, lane, baseline ? proof.since : since, baseline);
      const binding = affectedWave.rotation ?? affectedWave.workflowBinding;
      let reason;
      if (criterion === 'latest-transition') {
        assert.ok(requireLatestTransition && lane === 'live' && compliantRotationLive(proof, binding));
        verifyConsumerOutcomes(proof);
        reason = transitionReason;
      } else if (criterion === 'consumer-outcome') {
        assert.ok(requireConsumerOutcomes && (lane === 'live' ? compliantRotationLive(proof, binding) : proof.evidence.state === 'healthy'));
        const blocker = consumerOutcomeBlocker(proof, waveScopes.get(proof.target));
        reason = blocker && 'Rollout held: ' + proof.target + ' · ' + blocker;
      } else {
        assert.equal(['preceding-live', 'baseline-live'].includes(criterion), lane === 'live', 'Recorded hold criterion differs from its evidence lane');
        assert.ok(criterion !== 'shadow-consumers' || scopedWaves && !payload.emergency,
          'This rollout uses an emergency exception for rehearsal consumer exposures');
        reason = waveEvidenceHoldReason(criterion, proof, binding);
      }
      assert.ok(reason && entry.reason === reason, 'Recorded ' + gate + ' hold does not match its signed proof');
      const key = promotion ? hash(entry) : hash([entry.operationId, criterion, proof.target]);
      assert.ok(!recorded.has(key), 'The rollout repeats a recorded ' + gate + ' hold');
      recorded.add(key);
      const coverageBinding = baseline ? { retiredIdentity: null, consumerTargets: {} } : binding;
      return { at: entry.at, release: entry.release, target: wave.target,
        ...(promotion ? { actor: entry.actor, checkpoint: entry.checkpoint } : { operationId: entry.operationId }),
        affectedTarget: proof.target, lane, criterion, reason, proofSha256: hash(proof),
        pairs: measureWavePaths(proof, coverageBinding),
        unresolvedConsumers: unresolvedWaveConsumers(proof, coverageBinding, requireConsumerOutcomes, waveScopes.get(proof.target)) };
    });
  }
  const promotionHoldHistory = verifyRecordedWaveHolds('promotionHolds', 'promotion');
  const dispatchHoldHistory = verifyRecordedWaveHolds('dispatchHolds', 'dispatch');
  const completionHoldHistory = [];
  if (Object.hasOwn(payload, 'completionHolds')) {
    assert.ok((scopedWaves || payload.emergency) && Array.isArray(payload.completionHolds),
      'Recorded completion holds require scoped rollout evidence');
    const recorded = new Set();
    for (const document of payload.completionHolds) {
      const { payload: entry } = openSignedEnvelope(document, 'trust-rollout-completion-hold', [scope.coordinator]);
      requireShape(entry, ['schemaVersion', 'kind', 'rollout', 'at', 'actor', 'waves', 'release', 'proposalSha256', 'criterion', 'reason', 'proof',
        ...(Object.hasOwn(entry, 'completionReceiptScan') ? ['completionReceiptScan'] : [])]);
      if (Object.hasOwn(entry, 'completionReceiptScan')) {
        assert.equal(entry.completionReceiptScan, 'all-consumers', 'Invalid recorded completion receipt scan');
        assert.equal(entry.completionReceiptScan, payload.completionReceiptScan, 'Recorded completion receipt scan differs from the rollout');
      }
      assert.equal(entry.schemaVersion, 1);
      assert.equal(entry.rollout, payload.id);
      assert.match(entry.actor, identifier);
      assert.ok(Number.isFinite(Date.parse(entry.at)) && new Date(Date.parse(entry.at)).toISOString() === entry.at && entry.at <= payload.at,
        'Recorded completion hold is outside the rollout evidence window');
      assert.ok(Array.isArray(entry.waves) && entry.waves.length === payload.waves.length,
        'Recorded completion hold must account for every wave');
      const verifiedAt = new Map(entry.waves.map((checkpoint, position) => {
        requireShape(checkpoint, ['release', 'sequence']);
        const history = historicalWaves.get(checkpoint.release);
        assert.equal(history?.position, position, 'Recorded completion hold belongs to a different wave');
        const event = history.release.timeline.findLast(item => item.at < entry.at ||
          item.at === entry.at && item.sequence <= checkpoint.sequence);
        assert.ok(event?.status === 'verified' && event.sequence === checkpoint.sequence,
          'Recorded completion hold requires a verified deployment in each wave');
        return [checkpoint.release, event.at];
      }));
      assert.ok(verifiedAt.has(entry.release), 'Recorded completion hold is outside the attempted wave set');
      const { wave } = historicalWaves.get(entry.release);
      assert.equal(entry.proposalSha256, wave.proposalSha256, 'Recorded completion hold belongs to a different proposal');
      const transitionReason = verifyWaveProof(entry.proof, wave, entry.at, 'live', verifiedAt.get(entry.release));
      const scopeForTarget = target => waveScopes.get(target);
      const hold = completionReceiptHold([entry.proof], scopeForTarget, { scanAllConsumers: entry.completionReceiptScan === 'all-consumers' }) ??
        (requireConsumerOutcomes ? completionConsumerOutcomeHold([entry.proof], scopeForTarget) : null) ??
        (transitionReason && compliantRotationLive(entry.proof, wave.workflowBinding) &&
          { criterion: 'latest-transition', reason: transitionReason });
      assert.ok(hold && hold.reason === entry.reason && hold.criterion === entry.criterion,
        'Recorded completion hold differs from signed live evidence');
      const id = completionHoldId(entry);
      assert.ok(!recorded.has(id), 'The rollout repeats a recorded completion hold');
      recorded.add(id);
      const binding = wave.rotation ?? wave.workflowBinding;
      completionHoldHistory.push({ at: entry.at, actor: entry.actor, gate: 'completion', release: entry.release, target: wave.target,
        destination: wave.target, lane: 'live', criterion: hold.criterion, reason: hold.reason, proofSha256: hash(entry.proof),
        pairs: measureWavePaths(entry.proof, binding),
        unresolvedConsumers: unresolvedWaveConsumers(entry.proof, binding, requireConsumerOutcomes, waveScopes.get(wave.target)) });
    }
  }
  const holdHistory = { ...(promotionHoldHistory.length && { promotionHoldHistory }), ...(dispatchHoldHistory.length && { dispatchHoldHistory }),
    ...(completionHoldHistory.length && { completionHoldHistory }) };
  function verifyCompletionHold(proofs = []) {
    if (!released.every(release => release.status === 'verified')) return;
    const scopeForTarget = target => waveScopes.get(target);
    const receiptHold = completionReceiptHold(proofs, scopeForTarget, { scanAllConsumers: payload.completionReceiptScan === 'all-consumers' });
    if (receiptHold) {
      assert.equal(payload.status, 'held', 'Completion requires eligible probe and consumer receipt times');
      assert.equal(payload.blockedReason, receiptHold.reason, 'Completion receipt hold differs from signed live evidence');
      return;
    }
    const outcomeHold = requireConsumerOutcomes && completionConsumerOutcomeHold(proofs, scopeForTarget);
    if (outcomeHold) {
      assert.ok(['held', 'awaiting-final-evidence'].includes(payload.status), 'Completion requires matching signed consumer outcomes');
      assert.ok(matchesCompletionHoldReason(payload, outcomeHold), 'Completion outcome hold differs from signed live evidence');
      return;
    }
    if (requireLatestTransition && proofs.length === payload.waves.length &&
        proofs.every((proof, index) => compliantRotationLive(proof, payload.waves[index].workflowBinding))) {
      const transitionHold = completionTransitionHold(proofs, scopeForTarget, payload.actor);
      if (transitionHold) {
        assert.equal(payload.status, 'held', 'Completion requires the approved latest transition');
        assert.equal(payload.blockedReason, transitionHold.reason, 'Completion transition hold differs from signed live evidence');
      }
    }
  }
  if (payload.emergency) {
    const byRelease = rows => [...rows].sort((a, b) => a.release.localeCompare(b.release));
    assert.deepEqual(byRelease(payload.usedExceptions), byRelease(usedExceptions), 'Emergency exception summary differs from signed wave evidence');
    assert.equal(payload.orderApproved, Boolean(payload.orderAuthorization), 'Emergency order status disagrees with its authorization');
    if (payload.orderAuthorization) {
      assert.notEqual(payload.orderAuthorization.actor, payload.actor);
      verifyRotationAuthorization(payload.orderAuthorization, orderRequest(payload), scope, payload.at);
    }
    if (payload.shadow) {
      const index = released.findIndex(release => release.status !== 'verified');
      const wave = payload.waves[index];
      assert.equal(wave?.status, 'approved');
      const since = (payload.recoveries ?? []).filter(item => item.position === index)
        .reduce((latest, item) => item.recoveredAt > latest ? item.recoveredAt : latest, payload.since);
      verifyWaveProof(payload.shadow, wave, payload.at, 'rehearsal', since);
      assert.deepEqual(payload.exposures ?? [], rotationExposures(payload.shadow.consumerProof));
    }
    if (payload.rotationLive) {
      const pending = released.findIndex(release => release.status !== 'verified');
      assert.equal(payload.rotationLive.length, pending < 0 ? released.length : pending);
      for (const [index, proof] of payload.rotationLive.entries()) {
        assert.equal(released[index].status, 'verified');
        verifyWaveProof(proof, payload.waves[index], payload.at, 'live', released[index].timeline.at(-1).at);
      }
    }
    if (payload.status === 'verified') {
      assert.ok(payload.retired && payload.rotationLive?.length === released.length &&
        payload.rotationLive.every((proof, index) => compliantRotationLive(proof, payload.waves[index].rotation)),
        'Emergency retirement requires current verified live evidence in every wave target');
      payload.rotationLive.forEach(verifyConsumerOutcomes);
    } else assert.equal(payload.retired, false, 'Emergency retirement is unverified');
    verifyCompletionHold(payload.rotationLive ?? []);
    return { kind, workflow: payload.workflowId, status: payload.status, retired: payload.retired, at: payload.at,
      ...holdHistory, ...(consumerOutcomeHoldVerified && { consumerOutcomeHoldVerified }),
      ...(waveEvidenceHoldVerified && { waveEvidenceHoldVerified }),
      ...(hold && { hold }),
      ...(payload.blockedReason && { blockedReason: payload.blockedReason }),
      ...(payload.status === 'verified' && payload.dispatchEvidence && { waveDispatchesVerified: payload.waves.length,
        ...(caControlRollout && { caRetirementControlsVerified: true }) }) };
  }
  if (scopedWaves) {
    if (payload.waveLive) {
      const pending = released.findIndex(release => release.status !== 'verified');
      assert.equal(payload.waveLive.length, pending < 0 ? released.length : pending,
        'Planned live evidence must cover the deployed wave prefix');
      for (const [index, proof] of payload.waveLive.entries()) {
        assert.equal(released[index].status, 'verified');
        const transitionReason = verifyWaveProof(proof, payload.waves[index], payload.at, 'live', released[index].timeline.at(-1).at);
        if (requireLatestTransition) assert.deepEqual(proof.transition?.approval, payload.transitionApprovals?.[proof.target],
          'Current wave transition evidence must use the enrolled approval');
        if (payload.status === 'verified') assert.ok(!transitionReason, transitionReason);
      }
    }
    if (payload.status === 'verified') {
      assert.ok(payload.waveLive?.length === released.length &&
        payload.waveLive.every((proof, index) => compliantRotationLive(proof, payload.waves[index].workflowBinding)),
        'Completion requires current verified live evidence in every wave target');
      payload.waveLive.forEach(verifyConsumerOutcomes);
    }
    assert.equal(payload.retired, payload.status === 'verified' && payload.retiredIdentity !== null);
    verifyCompletionHold(payload.waveLive ?? []);
    return { kind, workflow: payload.workflowId, status: payload.status, retired: payload.retired, at: payload.at,
      ...holdHistory, ...(consumerOutcomeHoldVerified && { consumerOutcomeHoldVerified }),
      ...(waveEvidenceHoldVerified && { waveEvidenceHoldVerified }), ...(transitionHoldVerified && { transitionHoldVerified }),
      ...(hold && { hold }),
      ...(payload.blockedReason && { blockedReason: payload.blockedReason }),
      ...(payload.status === 'verified' && { waveTargetsVerified: payload.waves.length,
        ...(requireLatestTransition && { transitionGateVerified: true }),
        ...(caControlRollout && { caRetirementControlsVerified: true }),
        ...(payload.dispatchEvidence && { waveDispatchesVerified: payload.waves.length }) }) };
  }
  if (payload.evidence) {
    verifyRolloutReceiptPolicy(payload.evidence);
    const deploymentAt = released.at(-1).timeline.at(-1).at;
    const since = Object.hasOwn(payload, 'monitoringSince') ? liveEvidenceSince(payload.monitoringSince, deploymentAt, payload.at) : deploymentAt;
    const context = { ...payload, requiredLocations: payload.evidence.requiredLocations,
      requiredOutcomes: payload.evidence.requiredOutcomes, requiredDecisions: payload.evidence.requiredDecisions,
      ...(Object.hasOwn(payload.evidence, 'probeReceiptCutoff') && { probeReceiptCutoff: payload.evidence.probeReceiptCutoff }),
      workflow: payload.workflowId, lane: 'live', consumerProof: payload.consumerReadiness, since };
    verifyPaths(payload.evidence.paths, scope, context);
    if (payload.consumerTargets) verifyConsumerProof(payload.consumerReadiness, payload.consumerTargets, payload.evidence.paths, scope, context);
  }
  if (payload.status === 'verified') {
    assert.ok(released.every(release => release.status === 'verified') &&
      payload.evidence?.paths.every(path => path.status === 'healthy'), 'A required rollout check did not pass');
    if (payload.retiredIdentity) assert.ok(verifiedRetirement(payload.evidence.paths, payload.retiredIdentity),
      'Retirement was not verified at each required observer location and path');
    if (payload.consumerTargets) assert.ok(payload.consumerReadiness?.every(row => row.status === 'ready'),
      'Required consumer retirement evidence is incomplete');
  }
  verifyCompletionHold([{ target: payload.target, evidence: payload.evidence }]);
  if (payload.retired) assert.equal(payload.status, 'verified', 'Retirement requires a verified rollout');
  return { kind, workflow: payload.workflowId, status: payload.status, retired: payload.retired, at: payload.at };
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  try {
    const [kind, bundle, verification, ...waves] = process.argv.slice(2);
    assert.ok(kind && bundle && verification, 'Usage: node src/trust-verify.mjs kind bundle.json verification.json [wave-verification.json ...]');
    const read = file => JSON.parse(readFileSync(file, 'utf8'));
    const scope = verificationScope(read(verification));
    const waveScopes = new Map([[scope.selected.targetId, scope]]);
    for (const file of waves) {
      const enrolled = verificationScope(read(file));
      waveScopes.set(enrolled.selected.targetId, enrolled);
    }
    process.stdout.write(JSON.stringify(verifyTrustExport(read(bundle), kind, scope, waveScopes)) + '\n');
  } catch (error) {
    process.stderr.write(error.message.split('\n')[0] + '\n');
    process.exitCode = 2;
  }
}
