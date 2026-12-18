import assert from 'node:assert/strict';
import { createPublicKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';
import { openSignedEnvelope, seal } from './operator-evidence.mjs';
import { verificationScope } from './release-journal.mjs';
import { hash, identifier, requireShape, sha256 } from './release-state.mjs';
import { verifyIncidentMetrics } from './trust-incident-metrics.mjs';
import { incidentWindowKind, verifyIncidentWindowCheckpoints } from './trust-incident-window.mjs';
import { openTransitionApproval, verifyApprovedTransitionCoverage, verifyTransitionCoverage } from './trust-transition-coverage.mjs';
import { verifyTrustExport } from './trust-verify.mjs';
import { verifyWorkflowCoverage } from './trust-workflow-coverage.mjs';

const evidenceClasses = ['fixture', 'owned-staging', 'live-customer'];
const countFields = ['attempts', 'legacy', 'successor', 'hybrid', 'other', 'unknown', 'succeeded', 'failed', 'inconclusive'];
const optionalWorkflowFields = ['incidents', 'incidentWindow', 'transition', 'transitionApproval'];
const isoTime = value => typeof value === 'string' && Number.isFinite(Date.parse(value)) &&
  new Date(Date.parse(value)).toISOString() === value;
const workflowKey = row => row.targetSha256 + ':' + row.workflow;

function validatePortfolioWindow({ evidenceClass, from, to }, now) {
  assert.ok(evidenceClasses.includes(evidenceClass), 'Specify fixture, owned-staging, or live-customer evidence');
  assert.ok(isoTime(from) && isoTime(to) && from < to && Date.parse(to) <= now, 'Select a valid portfolio observation window');
}

function verifyRoster(roster, evidenceClass, { from, to }, workflows) {
  const hasCheckpointPolicy = Object.hasOwn(roster, 'requireIncidentCheckpoints');
  requireShape(roster, ['schemaVersion', 'evidenceClass', 'from', 'to', 'workflows',
    ...(hasCheckpointPolicy ? ['requireIncidentCheckpoints'] : [])]);
  if (hasCheckpointPolicy) assert.equal(roster.requireIncidentCheckpoints, true, 'Set requireIncidentCheckpoints to true or omit it');
  assert.equal(roster.schemaVersion, 1, 'Unsupported portfolio roster version');
  assert.equal(roster.evidenceClass, evidenceClass, 'Portfolio evidence class differs from the reviewer roster');
  assert.ok(roster.from === from && roster.to === to, 'Portfolio window differs from the reviewer roster');
  assert.ok(Array.isArray(roster.workflows) && roster.workflows.length >= 2, 'The reviewer roster requires at least two workflows');
  const expected = new Map();
  for (const row of roster.workflows) {
    const pinsApproval = Object.hasOwn(row, 'transitionApprovalSha256');
    requireShape(row, ['targetSha256', 'workflow', 'verificationSha256', ...(pinsApproval ? ['transitionApprovalSha256'] : [])]);
    assert.match(row.targetSha256, sha256);
    assert.match(row.workflow, identifier);
    assert.match(row.verificationSha256, sha256);
    if (pinsApproval) assert.match(row.transitionApprovalSha256, sha256);
    const key = workflowKey(row);
    assert.ok(!expected.has(key), 'Duplicate target and workflow in reviewer roster');
    expected.set(key, row);
  }
  const submitted = new Map(workflows.map(row => [workflowKey(row), row]));
  const missing = [...expected.keys()].filter(key => !submitted.has(key));
  const unexpected = [...submitted.keys()].filter(key => !expected.has(key));
  assert.ok(!missing.length && !unexpected.length,
    'Portfolio differs from the reviewer roster. Missing workflows ' + (missing.join(', ') || 'none') +
    '. Unexpected workflows ' + (unexpected.join(', ') || 'none'));
  for (const [key, row] of expected) {
    const actual = submitted.get(key);
    assert.equal(actual.verificationSha256, row.verificationSha256, 'Verification file differs from the reviewer roster for ' + key);
    if (row.transitionApprovalSha256 !== undefined) {
      assert.equal(actual.transitionApprovalSha256, row.transitionApprovalSha256,
        'Transition approval differs from the reviewer roster for ' + key);
    }
  }
  return { source: 'reviewer-roster', workflowCount: expected.size, rosterSha256: hash(roster),
    ...(hasCheckpointPolicy && { requireIncidentCheckpoints: true }) };
}

function verifyIncidentScope(payload, coverage, incidentWindow, to) {
  const sameRevision = check => check?.version === coverage.workflowRevision && check.policy === coverage.policy;
  if (!incidentWindow?.includesEarlierSessions) {
    assert.ok(payload.checks.every(sameRevision), 'Incident evidence must use the health snapshot’s workflow revision and policy');
    if (incidentWindow) assert.ok(payload.at >= to && payload.checks.every(check => check.since === incidentWindow.monitoringSince),
      'Incident evidence must cover the signed window in the same monitoring session');
    return false;
  }

  assert.ok(payload.at >= to, 'Incident evidence must cover the signed window');
  const { monitoringSince } = incidentWindow;
  let previousSince = '';
  for (const [index, check] of payload.checks.entries()) {
    const { at } = payload.events[index];
    assert.ok(isoTime(check?.since) && check.since >= previousSince && check.since <= at,
      'Incident monitoring sessions are out of order');
    assert.match(check.version, sha256);
    assert.match(check.policy, sha256);
    if (check.since === monitoringSince || (at > monitoringSince && at <= to)) {
      assert.ok(check.since === monitoringSince && sameRevision(check),
        'Incident checkpoint in the reporting session differs from signed workflow health');
    }
    previousSince = check.since;
  }
  return payload.checks[0].since < monitoringSince;
}

function reviewIncidents(documents, coverage, scope, { from, to }, incidentWindow, now, includeResponseHandoffs) {
  if (documents === undefined && !incidentWindow) return null;
  if (documents === undefined) documents = [];
  assert.ok(Array.isArray(documents), 'Supply incident evidence as an array');
  const ids = new Set();
  return documents.map(document => {
    const incident = verifyIncidentMetrics(document, scope, now, { asOf: to, includeResponseHandoffs });
    const { payload } = openSignedEnvelope(document, 'trust-incident', [scope.coordinator]);
    assert.equal(incident.workflow, coverage.workflow, 'Incident belongs to another workflow');
    const fromEarlierSession = verifyIncidentScope(payload, coverage, incidentWindow, to);
    const carriedIn = incident.openedAt < from;
    assert.ok(incident.openedAt < to && (!carriedIn || (incidentWindow?.includesCarryIn &&
      (incidentWindow.includesEarlierSessions || incident.openedAt >= incidentWindow.monitoringSince) &&
      (!incident.verifiedRecoveryAt || incident.verifiedRecoveryAt > from))),
    'Incident is outside the portfolio window');
    const record = incidentWindow?.incidents.find(item => item.id === incident.incident);
    if (carriedIn) assert.ok(record, 'Carry-in incident is missing from the signed window');
    if (incidentWindow?.includesCheckpoints && record) verifyIncidentWindowCheckpoints(record, payload);
    assert.ok(!ids.has(incident.incident), 'Duplicate incident evidence');
    ids.add(incident.incident);
    const recovered = Boolean(incident.verifiedRecoveryAt && incident.verifiedRecoveryAt <= to);
    return { id: incident.incident, openedAt: incident.openedAt, recovered,
      ...(incidentWindow?.includesCarryIn && { carriedIn }),
      ...(incidentWindow?.includesEarlierSessions && { fromEarlierSession }),
      verifiedRecoveryAt: recovered ? incident.verifiedRecoveryAt : null,
      openingCutoffVerified: incident.openingCutoffVerified,
      recoveryMs: recovered && incident.openingCutoffVerified ? incident.recoveryMs : null,
      measurements: incident.measurements, evidenceSha256: incident.evidenceSha256 };
  }).sort((a, b) => a.openedAt.localeCompare(b.openedAt) || a.id.localeCompare(b.id));
}

function reviewWorkflow(entry, window, now, { includeResponseHandoffs, requireIncidentCheckpoints }) {
  requireShape(entry, ['verification', 'health', ...optionalWorkflowFields.filter(field => Object.hasOwn(entry, field))]);
  assert.ok(entry.transitionApproval === undefined || entry.transition !== undefined, 'An approved transition requires its signed report');
  const scope = verificationScope(entry.verification);
  const coverage = verifyWorkflowCoverage(entry.health, scope, now, { windowEnd: window.to });

  let incidentWindow;
  if (entry.incidentWindow !== undefined) {
    incidentWindow = verifyTrustExport(entry.incidentWindow, incidentWindowKind, scope, new Map(), now);
    assert.ok(incidentWindow.workflow === coverage.workflow && incidentWindow.version === coverage.workflowRevision &&
      incidentWindow.policy === coverage.policy && incidentWindow.monitoringSince === coverage.monitoringSince,
    'Incident window differs from the signed workflow health');
    assert.ok(incidentWindow.from === window.from && incidentWindow.to === window.to, 'Incident window differs from the portfolio window');
  }
  if (requireIncidentCheckpoints) assert.ok(incidentWindow?.includesCheckpoints && incidentWindow.includesEarlierSessions,
    'Every workflow requires a signed incident window with checkpoint digests and carry-in across monitoring sessions');
  const incidents = reviewIncidents(entry.incidents, coverage, scope, window, incidentWindow, now, includeResponseHandoffs);
  if (incidentWindow) {
    assert.deepEqual(incidents.map(({ id, openedAt, verifiedRecoveryAt }) => ({ id, openedAt, closedAt: verifiedRecoveryAt })),
      incidentWindow.incidents.map(({ id, openedAt, closedAt }) => ({ id, openedAt, closedAt })),
      'Supplied incident exports differ from the signed window');
  }
  let transition = null;
  if (entry.transition !== undefined) {
    const measured = entry.transitionApproval === undefined ? verifyTransitionCoverage(entry.transition, entry.health, scope, now) :
      verifyApprovedTransitionCoverage(entry.transition, entry.health, entry.transitionApproval, scope, now, { assessAtWindowEnd: true });
    assert.ok(measured.from === window.from && measured.lowerBound === window.from && measured.to === window.to,
      'Transition evidence must cover the full portfolio window');
    transition = { purpose: measured.purpose, selections: measured.selections, totals: measured.totals,
      ...(measured.excludedSshPaths?.length && { excludedSshPaths: measured.excludedSshPaths }),
      ...(measured.approval && { approval: measured.approval, readiness: measured.readiness }),
      observerCoverage: measured.observerCoverage, evidenceSha256: measured.evidenceSha256.transition };
  }

  const { targetSha256, environment, workflow, workflowRevision, policy, pairs, ...summary } = coverage;
  const gaps = pairs.filter(pair => pair.missingEvidence || pair.staleEvidence || pair.inconclusive || !pair.ownerRecorded ||
    pair.ownershipIssue || pair.ownerFallback);
  return { target: scope.selected.targetId, targetSha256, environment, workflow, workflowRevision, policy,
    verificationSha256: hash(entry.verification),
    coverage: { ...summary, gaps },
    incidents, ...(incidentWindow && { incidentWindow: { at: incidentWindow.at, evidenceSha256: hash(entry.incidentWindow),
      ...(incidentWindow.includesCarryIn && { includesCarryIn: true }),
      ...(incidentWindow.includesEarlierSessions && { includesEarlierSessions: true }),
      ...(requireIncidentCheckpoints && { checkpointsVerified: true }) } }), transition };
}

function timing(values) {
  const samples = values.filter(value => value !== null).sort((a, b) => a - b);
  const mid = Math.floor(samples.length / 2);
  return { samples: samples.length, medianMs: !samples.length ? null : samples.length % 2 ? samples[mid] :
    (samples[mid - 1] + samples[mid]) / 2 };
}

function summarizeNotices(notices) {
  const recipients = notices.flatMap(notice => notice.recipients);
  return { records: notices.length, confirmed: notices.filter(notice => notice.status === 'confirmed').length,
    unconfirmedAtCutoff: notices.filter(notice => notice.status === 'unconfirmed-at-cutoff').length,
    unknown: notices.filter(notice => ['unknown', 'confirmation-time-unknown'].includes(notice.status)).length,
    recipientGroupNotices: recipients.length, confirmedRecipientGroupNotices: recipients.filter(row => row.status === 'confirmed').length,
    noticesWithBackupAcceptance: notices.filter(notice => notice.backupAcceptedAt !== null).length,
    noticesWithSharedAcceptance: notices.filter(notice => notice.sharedAcceptedAt !== null).length,
    timing: timing(notices.map(notice => notice.elapsedMs)) };
}

export function verifyWorkflowPortfolio(packet, now = Date.now(), { requireIncidentWindows = false, requireCarryIn = false,
  requireEarlierSessions = false, roster } = {}) {
  const hasHandoffOption = Object.hasOwn(packet ?? {}, 'includeResponseHandoffs');
  requireShape(packet, ['schemaVersion', 'evidenceClass', 'from', 'to', 'workflows',
    ...(hasHandoffOption ? ['includeResponseHandoffs'] : [])]);
  if (hasHandoffOption) assert.equal(packet.includeResponseHandoffs, true, 'Set includeResponseHandoffs to true or omit it');
  assert.equal(packet.schemaVersion, 1, 'Unsupported portfolio input version');
  const { evidenceClass, from, to } = packet;
  validatePortfolioWindow(packet, now);
  assert.ok(Array.isArray(packet.workflows) && packet.workflows.length >= 2, 'Supply at least two signed workflow baselines');

  const window = { from, to };
  const workflows = packet.workflows.map(entry => reviewWorkflow(entry, window, now, {
    includeResponseHandoffs: hasHandoffOption, requireIncidentCheckpoints: roster?.requireIncidentCheckpoints === true,
  }))
    .sort((a, b) => a.targetSha256.localeCompare(b.targetSha256) || a.workflow.localeCompare(b.workflow));
  assert.equal(new Set(workflows.map(workflowKey)).size, workflows.length,
    'Supply each target and workflow only once');
  const scope = roster === undefined ? { source: 'submitted-workflows', workflowCount: workflows.length } :
    verifyRoster(roster, evidenceClass, window,
      workflows.map(row => ({ ...row, transitionApprovalSha256: row.transition?.approval?.sha256 })));
  const requiredPairs = workflows.reduce((total, row) => total + row.coverage.requiredPairs, 0);
  const coveredPairs = workflows.reduce((total, row) => total + row.coverage.coveredPairs, 0);
  const verifiedWindows = workflows.filter(row => row.incidentWindow).length;
  if (requireIncidentWindows) assert.equal(verifiedWindows, workflows.length, 'Every workflow requires a verified incident window');
  const carryInWindows = workflows.filter(row => row.incidentWindow?.includesCarryIn).length;
  if (requireCarryIn) assert.equal(carryInWindows, workflows.length, 'Every workflow requires signed carry-in coverage');
  const earlierSessionWindows = workflows.filter(row => row.incidentWindow?.includesEarlierSessions).length;
  if (requireEarlierSessions) assert.equal(earlierSessionWindows, workflows.length, 'Every workflow requires signed carry-in coverage across monitoring sessions');
  const incidents = workflows.flatMap(row => row.incidents ?? []);
  const verifiedIncidents = incidents.filter(incident => incident.recovered);
  const unresolvedInSubmittedEvidence = incidents.length - verifiedIncidents.length;
  const recoveryTiming = timing(verifiedIncidents.map(incident => incident.recoveryMs));
  const windowOpenings = incidents.filter(incident => incident.openedAt >= from);
  const detections = windowOpenings.flatMap(incident => incident.measurements.detection ?? []);
  const measurements = {
    detection: {
      failure: timing(detections.filter(sample => sample.basis === 'opening-failure-cutoff').map(sample => sample.elapsedMs)),
      coverageGap: timing(detections.filter(sample => sample.basis === 'coverage-gap-deadline').map(sample => sample.elapsedMs)),
      unknown: windowOpenings.length - detections.length,
    },
    openingNotice: summarizeNotices(windowOpenings.map(incident => incident.measurements.opening)),
    recoveryNotice: summarizeNotices(verifiedIncidents.map(incident => incident.measurements.recovery)),
  };
  if (hasHandoffOption) {
    const handoffs = incidents.flatMap(incident => incident.measurements.handoffs)
      .filter(handoff => handoff.eventAt >= from && handoff.eventAt < to);
    measurements.handoffNotice = summarizeNotices(handoffs);
  }

  const transitions = workflows.flatMap(row => row.transition ? [row.transition] : []);
  let transition = null;
  if (transitions.length) {
    const { purpose, selections } = transitions[0];
    for (const row of transitions) {
      assert.equal(row.purpose, purpose, 'Transition evidence must use the same cryptographic purpose');
      assert.deepEqual(row.selections, selections, 'Transition evidence must classify the same cryptographic selections');
      if (row.approval) assert.equal(row.approval.evidenceClass, evidenceClass, 'Transition approval has a different portfolio evidence class');
    }
    const readiness = { meetsCriteria: 0, held: 0, notApplicable: 0, unknown: workflows.length };
    for (const row of transitions) {
      if (!row.readiness) continue;
      readiness.unknown--;
      if (row.readiness.status === 'meets-criteria') readiness.meetsCriteria++;
      else if (row.readiness.status === 'hold') readiness.held++;
      else readiness.notApplicable++;
    }
    transition = { purpose, selections, reportingWorkflows: transitions.length,
      measuredWorkflows: transitions.filter(row => row.totals.attempts > 0).length, readiness,
      totals: Object.fromEntries(countFields.map(field => [field, transitions.reduce((sum, row) => sum + row.totals[field], 0)])) };
  }
  return { schemaVersion: 1, kind: 'workflow-portfolio-review', evidenceClass, evidenceClassSource: 'reviewer-declared', window, scope,
    coverage: { requiredPairs, coveredPairs, coveredPercent: coveredPairs * 100 / requiredPairs },
    incidents: { reportingWorkflows: workflows.filter(row => row.incidents !== null).length, verifiedWindows, carryInWindows,
      earlierSessionWindows, records: incidents.length,
      ...(carryInWindows > 0 && { carriedIn: incidents.filter(row => row.carriedIn).length,
        openedWithinWindow: incidents.filter(row => !row.carriedIn).length }),
      ...(earlierSessionWindows > 0 && { fromEarlierSessions: incidents.filter(row => row.fromEarlierSession).length }),
      recoveredWithinWindow: verifiedIncidents.length, unresolvedInSubmittedEvidence,
      unresolvedAtWindowEnd: earlierSessionWindows === workflows.length ? unresolvedInSubmittedEvidence : null,
      recoveryTimingSamples: recoveryTiming.samples, medianRecoveryMs: recoveryTiming.medianMs, measurements },
    transition, workflows };
}

const reviewKind = 'workflow-portfolio-review-attestation';

function reviewAttestationPayload(packet, roster, key, signedAt) {
  assert.ok(roster, 'A signed portfolio review requires a reviewer roster');
  const review = verifyWorkflowPortfolio(packet, Date.parse(signedAt), { roster, requireEarlierSessions: true });
  for (const { verification } of packet.workflows) {
    const { coordinator, trust } = verificationScope(verification);
    assert.ok(![coordinator, ...trust.evidenceKeys, ...trust.approvalKeys].some(participant => key.equals(participant)),
      'The portfolio reviewer requires a separate signing key');
  }
  return { schemaVersion: 1, kind: reviewKind, signedAt, packetSha256: hash(packet), review };
}

export function signWorkflowPortfolioReview(packet, roster, privateKey, now = Date.now()) {
  const key = createPublicKey(privateKey);
  return seal(reviewAttestationPayload(packet, roster, key, new Date(now).toISOString()), privateKey);
}

export function verifySignedPortfolioReview(document, packet, roster, reviewerPublicKey, now = Date.now()) {
  assert.match(reviewerPublicKey, /^-----BEGIN PUBLIC KEY-----\r?\n/, 'Expected the trusted portfolio reviewer public key');
  const key = createPublicKey(reviewerPublicKey);
  assert.equal(key.asymmetricKeyType, 'ed25519', 'Expected an Ed25519 portfolio reviewer key');
  const { payload, signer } = openSignedEnvelope(document, reviewKind, [key]);
  requireShape(payload, ['schemaVersion', 'kind', 'signedAt', 'packetSha256', 'review']);
  assert.ok(isoTime(payload.signedAt) && Date.parse(payload.signedAt) <= now, 'Portfolio review signature is dated in the future');
  assert.equal(payload.packetSha256, hash(packet), 'Portfolio inputs differ from the signed review');
  assert.ok(roster, 'A signed portfolio review requires a reviewer roster');
  assert.equal(payload.review?.scope?.rosterSha256, hash(roster), 'Reviewer roster differs from the signed review');
  const expected = reviewAttestationPayload(packet, roster, key, payload.signedAt);
  assert.deepEqual(payload, expected, 'Signed portfolio report differs from the recomputed review');
  return { signer, signedAt: payload.signedAt, attestationSha256: hash(document), packetSha256: expected.packetSha256,
    review: expected.review };
}

async function captureWorkflowPortfolio(input, roster, readEvidence) {
  const includeHandoffs = Object.hasOwn(input, 'includeResponseHandoffs');
  requireShape(input, ['schemaVersion', 'workflows', ...(includeHandoffs ? ['includeResponseHandoffs'] : [])]);
  assert.equal(input.schemaVersion, 1, 'Unsupported portfolio capture version');
  if (includeHandoffs) assert.equal(input.includeResponseHandoffs, true, 'Set includeResponseHandoffs to true or omit it');
  assert.ok(Array.isArray(input.workflows) && input.workflows.length >= 2, 'Supply at least two portfolio capture sources');
  const { schemaVersion, evidenceClass, from, to } = roster;
  const header = { schemaVersion, evidenceClass, from, to };
  validatePortfolioWindow(header, Date.now());

  const sources = input.workflows.map(entry => {
    requireShape(entry, ['origin', 'tokenEnv', 'workflow', 'verification',
      ...['transition', 'transitionApproval'].filter(field => Object.hasOwn(entry, field))]);
    assert.match(entry.workflow, identifier);
    const site = new URL(entry.origin);
    assert.ok(site.href === site.origin + '/' && (site.protocol === 'https:' ||
      site.protocol === 'http:' && site.hostname === '127.0.0.1'), 'Use the HTTPS coordinator origin or loopback HTTP');
    assert.match(entry.tokenEnv, /^[A-Z][A-Z0-9_]{1,100}$/);
    const token = process.env[entry.tokenEnv];
    assert.ok(typeof token === 'string' && /^[\x21-\x7e]+$/.test(token), 'Missing scoped reviewer credential ' + entry.tokenEnv);
    const verification = readEvidence(entry.verification);
    const scope = verificationScope(verification);
    const transitionApproval = entry.transitionApproval === undefined ? undefined : readEvidence(entry.transitionApproval);
    let transitionRequest;
    if (transitionApproval !== undefined) {
      const { payload: plan } = openTransitionApproval(transitionApproval, scope);
      assert.ok(plan.workflow === entry.workflow && plan.evidenceClass === evidenceClass && plan.from === from && plan.to === to,
        'Transition approval must cover the portfolio workflow, evidence class, and cutoff');
      if (entry.transition === undefined) {
        transitionRequest = { workflow: plan.workflow, purpose: plan.criteria.purpose, lane: 'live', policy: plan.policy,
          from, to, selections: plan.selections, includeReceipts: true };
      }
    }
    return { site, token, workflow: entry.workflow, scope, verification, transitionRequest,
      ...(entry.transition !== undefined && { transition: readEvidence(entry.transition) }),
      ...(transitionApproval !== undefined && { transitionApproval }) };
  });
  const enrolled = sources.map(({ scope, workflow, verification, transitionApproval }) => ({
    targetSha256: scope.selected.targetSha256, workflow, verificationSha256: hash(verification),
    ...(transitionApproval !== undefined && { transitionApprovalSha256: hash(transitionApproval) }),
  }));
  assert.equal(new Set(enrolled.map(workflowKey)).size, enrolled.length, 'Supply each target and workflow only once');
  verifyRoster(roster, evidenceClass, { from, to }, enrolled);
  const windowQuery = new URLSearchParams({ from, to, includeCarryIn: 'true' });
  if (roster.requireIncidentCheckpoints) windowQuery.set('includeCheckpoints', 'true');
  const workflows = await Promise.all(sources.map(async ({ site, token, workflow, scope, transitionRequest, ...entry }) => {
    const target = scope.selected.targetId;
    async function request(path, input) {
      const response = await fetch(new URL(path, site), { redirect: 'error', signal: AbortSignal.timeout(15_000),
        headers: { authorization: 'Bearer ' + token, ...(input && { 'content-type': 'application/json' }) },
        ...(input && { method: 'POST', body: JSON.stringify(input) }) });
      assert.ok(response.ok, 'Could not capture portfolio evidence for ' + target + '/' + workflow + ' (HTTP ' + response.status + ')');
      return response.json();
    }
    const session = await request('/api/v1/session');
    assert.ok(session.role === 'reviewer' && session.targets?.some(item => item.id === target),
      'Use a reviewer credential scoped to ' + target);
    const path = '/api/v1/trust-workflows/' + target + '/' + workflow;
    const [health, incidentWindow, transition] = await Promise.all([
      request(path + '/health-export'), request(path + '/incident-window?' + windowQuery),
      transitionRequest && request('/api/v1/trust-settings/' + target + '/transitions', transitionRequest).then(report => {
        assert.ok(report.evidence, 'The coordinator did not return signed transition evidence for ' + target + '/' + workflow);
        return report.evidence;
      }),
    ]);
    const window = verifyTrustExport(incidentWindow, incidentWindowKind, scope);
    assert.ok(window.workflow === workflow && window.from === from && window.to === to && window.includesEarlierSessions,
      'The signed incident window must match the requested workflow and cover earlier sessions');
    if (roster.requireIncidentCheckpoints) assert.equal(window.includesCheckpoints, true,
      'The coordinator did not return the signed incident checkpoint digests required by the reviewer roster');
    const incidents = [];
    for (const incident of window.incidents) {
      const query = new URLSearchParams({ id: incident.id });
      incidents.push(await request(path + '/incident-export?' + query));
    }
    return { ...entry, health, incidentWindow, incidents, ...(transition && { transition }) };
  }));
  const packet = { ...header, workflows, ...(includeHandoffs && { includeResponseHandoffs: true }) };
  verifyWorkflowPortfolio(packet, Date.now(), { roster, requireEarlierSessions: true });
  return packet;
}

async function runPortfolioCommand() {
  const { values, positionals: [filename, ...extra] } = parseArgs({ allowPositionals: true, options: {
    capture: { type: 'boolean' }, roster: { type: 'string' }, 'require-incident-windows': { type: 'boolean' },
    'require-carry-in': { type: 'boolean' }, 'require-earlier-sessions': { type: 'boolean' },
    'sign-review': { type: 'string' }, 'verify-review': { type: 'string' }, 'reviewer-key': { type: 'string' },
  } });
  assert.ok(filename && !extra.length, 'Usage: node src/trust-portfolio.mjs portfolio-input.json [--roster reviewer-roster.json] ' +
    '[--require-incident-windows] [--require-carry-in] [--require-earlier-sessions] ' +
    '[--sign-review private.pem | --verify-review signed-review.json --reviewer-key public.pem] or use --capture sources.json --roster reviewer-roster.json');
  const { 'sign-review': signKey, 'verify-review': attestation, 'reviewer-key': reviewerKey } = values;
  assert.ok(!(signKey && attestation) && Boolean(attestation) === Boolean(reviewerKey),
    'Choose either signing or verification with a trusted reviewer public key');
  const manifest = resolve(filename);
  const directory = dirname(manifest);
  const readJson = file => JSON.parse(readFileSync(file, 'utf8'));
  const read = value => typeof value === 'string' ? readJson(resolve(directory, value)) : value;
  const packet = read(manifest);
  if (values.capture) {
    assert.ok(values.roster && Object.keys(values).every(flag => ['capture', 'roster'].includes(flag)),
      'Capture requires the independently supplied reviewer roster');
    const capture = await captureWorkflowPortfolio(packet, readJson(resolve(values.roster)), read);
    console.log(JSON.stringify(capture, null, 2));
    return;
  }
  assert.ok(Array.isArray(packet.workflows), 'Supply signed workflow baselines');
  const workflows = packet.workflows.map(entry => {
    requireShape(entry, ['verification', 'health', ...optionalWorkflowFields.filter(field => Object.hasOwn(entry, field))]);
    assert.ok(entry.incidents === undefined || Array.isArray(entry.incidents), 'Supply incident evidence as an array');
    return { verification: read(entry.verification), health: read(entry.health),
      ...(entry.incidents !== undefined && { incidents: entry.incidents.map(read) }),
      ...(entry.incidentWindow !== undefined && { incidentWindow: read(entry.incidentWindow) }),
      ...(entry.transition !== undefined && { transition: read(entry.transition) }),
      ...(entry.transitionApproval !== undefined && { transitionApproval: read(entry.transitionApproval) }) };
  });
  const options = { requireIncidentWindows: values['require-incident-windows'], requireCarryIn: values['require-carry-in'],
    requireEarlierSessions: values['require-earlier-sessions'],
    ...(values.roster !== undefined && { roster: readJson(resolve(values.roster)) }) };
  const resolvedPacket = { ...packet, workflows };
  const readKey = file => readFileSync(resolve(file), 'utf8');
  const result = signKey ? signWorkflowPortfolioReview(resolvedPacket, options.roster, readKey(signKey)) :
    attestation ? verifySignedPortfolioReview(readJson(resolve(attestation)), resolvedPacket, options.roster, readKey(reviewerKey)) :
      verifyWorkflowPortfolio(resolvedPacket, Date.now(), options);
  console.log(JSON.stringify(result, null, 2));
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  try {
    await runPortfolioCommand();
  } catch (error) {
    console.error(error.message.split('\n')[0]);
    process.exitCode = 2;
  }
}
