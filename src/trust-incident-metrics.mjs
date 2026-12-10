import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';
import { openSignedEnvelope } from './operator-evidence.mjs';
import { verificationScope } from './release-journal.mjs';
import { hash } from './release-state.mjs';
import { assignedTeamAcceptance } from './trust-incident-assignment.mjs';
import { incidentStateNotice } from './trust-incident-notices.mjs';
import { pathChecks } from './trust-vantages.mjs';
import { verifyTrustExport } from './trust-verify.mjs';
import { measureWorkflowCoverage } from './trust-workflow-coverage.mjs';

function elapsed(from, to) {
  const duration = Date.parse(to) - Date.parse(from);
  return Number.isFinite(duration) && duration >= 0 ? duration : null;
}

function noticeMetrics(delivery, eventAt, exportedAt) {
  const confirmedAt = delivery?.attempts > 0 && elapsed(eventAt, delivery.deliveredAt) !== null &&
    elapsed(delivery.deliveredAt, delivery.confirmedAt) !== null && elapsed(delivery.confirmedAt, exportedAt) !== null
    ? delivery.confirmedAt : null;
  return { attempts: delivery?.attempts ?? null, confirmedAt,
    ...(confirmedAt && delivery.backup && { backup: delivery.backup }),
    ...(delivery?.routeStates && { routes: delivery.routeStates }),
    status: confirmedAt ? 'confirmed' : delivery?.deliveredAt ? 'delivery-time-unverified' : delivery ? 'unconfirmed' : 'not-recorded' };
}

function earliestAcceptance(receipts) {
  return receipts.reduce((time, item) => !time || item.acceptedAt < time ? item.acceptedAt : time, null);
}

function noticeAtCutoff(payload, event, kind, confirmedAt, target, asOf) {
  if (!event || event.at > asOf) return null;
  const deliveries = (payload.deliveries ?? []).filter(delivery => delivery.kind === kind);
  assert.ok(deliveries.length <= 1, 'Incident has repeated delivery evidence for one checkpoint');
  const [delivery] = deliveries;
  const bound = delivery?.id === hash(incidentStateNotice(target, kind, event));
  const coveredThroughCutoff = payload.at >= asOf;
  const confirmed = bound && confirmedAt && confirmedAt <= asOf ? confirmedAt : null;
  const receipts = (bound ? delivery.acceptedDestinations ?? [] : []).filter(receipt => receipt.acceptedAt <= asOf);
  const recipients = (event.recipients ?? []).map(group => {
    const acceptedAt = assignedTeamAcceptance(receipts, group);
    return { group, acceptedAt, elapsedMs: elapsed(event.at, acceptedAt), status: acceptedAt ? 'confirmed' : 'unknown' };
  });
  let status = 'unknown';
  if (confirmed) status = 'confirmed';
  else if (bound && coveredThroughCutoff) {
    status = delivery.deliveredAt && !confirmedAt ? 'confirmation-time-unknown' : 'unconfirmed-at-cutoff';
  }
  return { eventAt: event.at, status, confirmedAt: confirmed, elapsedMs: elapsed(event.at, confirmed), recipients,
    sharedAcceptedAt: earliestAcceptance(receipts.filter(receipt => receipt.group === null && !receipt.backup)),
    backupAcceptedAt: earliestAcceptance(receipts.filter(receipt => receipt.backup)),
    routesAtCutoff: bound && payload.at === asOf ? delivery.routeStates ?? null : null };
}

function handoffAtCutoff({ actor, at, group, fromGroups, notification }, asOf, exportAt) {
  const receipts = notification.acceptedDestinations.filter(receipt => receipt.acceptedAt <= asOf);
  const confirmedAt = assignedTeamAcceptance(receipts, group.id);
  const elapsedMs = elapsed(at, confirmedAt);
  const status = confirmedAt ? 'confirmed' : exportAt >= asOf ? 'unconfirmed-at-cutoff' : 'unknown';
  return {
    notificationId: notification.id, actor, eventAt: at, group, fromGroups, status, confirmedAt, elapsedMs,
    recipients: [{ group: group.id, acceptedAt: confirmedAt, elapsedMs, status: confirmedAt ? 'confirmed' : 'unknown' }],
    sharedAcceptedAt: earliestAcceptance(receipts.filter(receipt => receipt.group === null && !receipt.backup)),
    backupAcceptedAt: earliestAcceptance(receipts.filter(receipt => receipt.backup)),
    routesAtCutoff: exportAt === asOf ? notification.routes : null,
  };
}

function deadlineSources(check, deadline, checkpoint) {
  const sources = [];
  const start = { basis: 'monitoring-start', at: checkpoint.since };
  if (check.expiresAt === deadline) {
    sources.push({ kind: 'probe', ...(check.evidence ? {
      basis: 'signed-probe', at: check.observedAt, receivedAt: check.probeReceivedAt,
      evidenceSha256: hash(check.evidence),
    } : start) });
  }
  for (const record of [check.outcome, ...(check.decisions ?? [])].filter(Boolean)) {
    const decision = record.purpose !== undefined;
    const kind = decision ? { kind: 'verifier-decision', purpose: record.purpose } : { kind: 'application-outcome' };
    if (record.expiresAt === deadline) {
      sources.push({ ...kind, basis: 'signed-current-operation', at: record.observedAt, receivedAt: record.receivedAt,
        evidenceSha256: hash(record.evidence), probeEvidenceSha256: hash(check.evidence) });
    }
    if (record.coverageExpiresAt !== deadline || record.coverageBasis === undefined) continue;
    const prior = record.coverageBasis;
    const type = decision ? 'decision' : 'outcome';
    sources.push({ ...kind, ...(prior ? {
      basis: 'signed-prior-operation', at: new Date(Date.parse(deadline) - checkpoint.maxAgeSeconds * 1000).toISOString(),
      receivedAt: prior[type + 'ReceivedAt'], evidenceSha256: hash(prior[type]), probeEvidenceSha256: hash(prior.probe),
    } : start) });
  }
  return sources;
}

export function legacyIncidentDeadlineMetrics(metrics) {
  if (!metrics.openingCoverageDeadlines) return metrics;
  const openingCoverageDeadlines = metrics.openingCoverageDeadlines.map(({ path, observer, deadline }) => {
    const pair = metrics.openingCoverage.pairs.find(candidate => candidate.path === path && candidate.observer === observer);
    const sources = pair.receipts.filter(receipt => receipt.coverageDeadline === deadline || receipt.expiresAt === deadline)
      .map(({ kind, purpose }) => ({ kind, ...(purpose && { purpose }) }));
    return { path, observer, deadline, sources };
  });
  return { ...metrics, openingCoverageDeadlines };
}

export function verifyIncidentMetrics(document, scope, now = Date.now(), { asOf, includeResponseHandoffs = true } = {}) {
  const verified = verifyTrustExport(document, 'trust-incident', scope, new Map(), now);
  const { payload } = openSignedEnvelope(document, 'trust-incident', [scope.coordinator]);
  const opening = payload.events[0];
  const ending = payload.events.at(-1);
  const openingSnapshot = payload.checks[0];
  const matchingFinding = affected => opening.findings?.find(finding => finding.path === affected.path &&
    (finding.vantage ?? null) === (affected.vantage ?? null));
  const cutoff = openingSnapshot ? (opening.affected ?? []).filter(affected => matchingFinding(affected) &&
    elapsed(affected.since, opening.at) !== null).sort((a, b) => a.since.localeCompare(b.since))[0] : null;
  const recoveredAt = verified.recoveryVerified ? ending.at : null;
  const opened = noticeMetrics(payload.deliveries?.find(item => item.kind === 'trust-incident-opened'), opening.at, payload.at);
  const recovered = noticeMetrics(payload.deliveries?.find(item => item.kind === 'trust-incident-recovered'), recoveredAt, payload.at);
  const responseAction = type => payload.actions.find(action => action.type === type && action.at <= (recoveredAt ?? payload.at));
  const acknowledgment = responseAction('acknowledged');
  const mitigation = responseAction('mitigation');
  const observedBasis = cutoff ? (matchingFinding(cutoff).status === 'unverified' ?
    'coverage-gap-deadline' : 'opening-failure-cutoff') : null;
  const openingCoverage = measureWorkflowCoverage(openingSnapshot, opening.at);
  let openingCoverageDeadlines;
  if (openingSnapshot?.incidentCoverageBasis && verified.openingCutoffVerified) {
    openingCoverageDeadlines = (opening.affected ?? []).filter(item => matchingFinding(item)?.status === 'unverified').map(item => {
      const observer = item.vantage ?? null;
      const path = openingSnapshot.paths.find(candidate => candidate.path.id === item.path);
      const check = pathChecks(path).find(candidate => (candidate.vantage ?? null) === observer);
      return { path: item.path, observer, deadline: item.since, sources: deadlineSources(check, item.since, openingSnapshot) };
    });
  }
  let measurements;
  if (asOf !== undefined) {
    const cutoffMs = Date.parse(asOf);
    assert.ok(Number.isFinite(cutoffMs) && new Date(cutoffMs).toISOString() === asOf && cutoffMs <= now,
      'Select a valid incident measurement cutoff');
    const target = scope.selected.targetId;
    const openingNotice = noticeAtCutoff(payload, opening, 'trust-incident-opened', opened.confirmedAt, target, asOf);
    const recoveryNotice = noticeAtCutoff(payload, recoveredAt ? ending : null, 'trust-incident-recovered', recovered.confirmedAt, target, asOf);
    measurements = { asOf, exportAt: payload.at, coveredThroughCutoff: payload.at >= asOf,
      detection: openingNotice && cutoff && verified.openingCutoffVerified ? {
        observedAt: cutoff.since, basis: observedBasis, elapsedMs: elapsed(cutoff.since, opening.at),
      } : null,
      opening: openingNotice, recovery: recoveryNotice };
    if (includeResponseHandoffs) {
      const handoffs = (verified.responseAssignments ?? []).filter(assignment => assignment.at <= asOf)
        .map(assignment => handoffAtCutoff(assignment, asOf, payload.at));
      measurements.handoffs = handoffs;
      measurements.assignedGroup = handoffs.at(-1)?.group ?? null;
    }
  }
  return {
    targetSha256: payload.targetSha256, environment: scope.selected.environment,
    workflow: payload.workflow, incident: payload.id, evidenceSha256: hash(document),
    openingNoticeAttempts: opened.attempts,
    openingNotice: opened.status,
    ...(verified.noticeSequence && { noticeSequence: verified.noticeSequence }),
    ...(verified.openingOwners && { openingNoticeOwners: verified.openingOwners }),
    ...(verified.responseAssignments && { responseAssignments: verified.responseAssignments }),
    ...(opened.backup && { openingNoticeBackup: opened.backup }),
    ...(opened.routes && { openingNoticeRoutes: opened.routes }),
    recoveryNoticeAttempts: recovered.attempts,
    recoveryNotice: recovered.status,
    recoveryNoticeConfirmedAt: recovered.confirmedAt,
    ...(recovered.backup && { recoveryNoticeBackup: recovered.backup }),
    ...(recovered.routes && { recoveryNoticeRoutes: recovered.routes }),
    acknowledgedAt: acknowledgment?.at ?? null,
    acknowledgedBy: acknowledgment?.actor ?? null,
    mitigationRecordedAt: mitigation?.at ?? null,
    mitigationRecordedBy: mitigation?.actor ?? null,
    openingCutoffVerified: verified.openingCutoffVerified,
    ...(verified.openingTransportConfirmations && { openingTransportConfirmations: verified.openingTransportConfirmations }),
    ...(recoveredAt && Object.hasOwn(verified, 'recoveryProbeTimingVerified') &&
      { recoveryProbeTimingVerified: verified.recoveryProbeTimingVerified }),
    observedAt: cutoff?.since ?? null, observedBasis,
    openedAt: opening.at, routingConfirmedAt: opened.confirmedAt, verifiedRecoveryAt: recoveredAt,
    detectionMs: elapsed(cutoff?.since, opening.at), routingMs: elapsed(opening.at, opened.confirmedAt),
    recoveryMs: elapsed(cutoff?.since, recoveredAt),
    openingCoverage,
    ...(openingCoverageDeadlines?.length && { openingCoverageDeadlines }),
    recoveryCoverage: recoveredAt ? measureWorkflowCoverage(payload.checks.at(-1), recoveredAt) : null,
    ...(measurements && { measurements }),
  };
}

export function assertPilotIncidentResponse({ openingNotice, recoveryNotice, acknowledgedAt, acknowledgedBy,
  mitigationRecordedAt, mitigationRecordedBy, openingCutoffVerified }, { pending = false } = {}) {
  assert.equal(openingCutoffVerified, true, 'Pilot response verification requires a verified incident failure cutoff');
  assert.equal(openingNotice, 'confirmed', 'Pilot response verification requires a confirmed opening notice');
  if (!pending) assert.equal(recoveryNotice, 'confirmed', 'Pilot response verification requires a confirmed recovery notice');
  assert.ok(acknowledgedAt && acknowledgedBy, 'Pilot response verification requires a recorded acknowledgment before recovery');
  assert.ok(mitigationRecordedAt && mitigationRecordedBy, 'Pilot response verification requires a recorded mitigation before recovery');
}

export function verifyRetainedIncidentResponse(pending, recovered) {
  assert.ok(pending.at <= recovered.at, 'Recovered incident export precedes the retained response');
  assert.deepEqual(recovered.events.slice(0, pending.events.length), pending.events,
    'Recovery changed the signed pending incident timeline');
  assert.deepEqual(recovered.checks.slice(0, pending.checks.length), pending.checks,
    'Recovery changed the signed pending incident checkpoints');
  const actions = new Set(recovered.actions.map(hash));
  assert.ok(pending.actions.every(action => actions.has(hash(action))), 'Recovery omitted a signed pending incident response action');
  const noticeIdentities = incident => (incident.deliveries ?? [])
    .filter(delivery => Object.hasOwn(delivery, 'noticeSequence'))
    .map(({ id, kind, noticeSequence }) => ({ id, kind, noticeSequence }));
  const pendingNotices = noticeIdentities(pending);
  if (pendingNotices.length) {
    assert.deepEqual(noticeIdentities(recovered).slice(0, pendingNotices.length), pendingNotices,
      'Recovery changed the signed pending incident notices');
  }
  const deliveries = new Map((recovered.deliveries ?? []).map(delivery => [delivery.id, delivery]));
  for (const delivery of pending.deliveries ?? []) {
    const retained = deliveries.get(delivery.id);
    const pendingAcceptances = new Set((delivery.acceptedDestinations ?? []).map(hash));
    const receipts = retained?.acceptedDestinations ?? [];
    const retainedAcceptances = new Set(receipts.map(hash));
    assert.ok([...pendingAcceptances].every(reference => retainedAcceptances.has(reference)),
      'Recovery omitted a signed pending destination acceptance');
    if (Object.hasOwn(delivery, 'noticeSequence')) {
      assert.ok(receipts.every(receipt => receipt.acceptedAt >= pending.at || pendingAcceptances.has(hash(receipt))),
        'Recovery added a destination acceptance dated before the signed pending response');
    }
    assert.ok(retained?.kind === delivery.kind && retained.attempts >= delivery.attempts,
      'Recovery omitted a signed pending notice or reduced its attempt count');
    for (const field of ['deliveredAt', 'confirmedAt', 'backup', 'supersededBy']) {
      if (delivery[field] != null) assert.deepEqual(retained[field], delivery[field],
        'Recovery changed the signed pending notice ' + field);
    }
    if (delivery.confirmedAt) assert.equal(retained.attempts, delivery.attempts,
      'Recovery changed the attempt count of a confirmed pending notice');
    else if (retained.confirmedAt) assert.ok(retained.confirmedAt >= pending.at,
      'Recovery recorded a new notice confirmation before the retained response');
    const routes = new Map((retained.routeStates ?? []).map(route => [route.deliveryId, route]));
    for (const route of delivery.routeStates ?? []) {
      const current = routes.get(route.deliveryId);
      assert.ok(current?.kind === route.kind && current.name === route.name && current.attempts >= route.attempts,
        'Recovery omitted a signed pending route or reduced its attempt count');
      if (delivery.confirmedAt) assert.equal(current.status, route.status, 'Recovery changed the signed pending route status');
      if (route.deliveredAt !== null) {
        assert.equal(current.deliveredAt, route.deliveredAt, 'Recovery changed the signed pending route delivery time');
        assert.equal(current.attempts, route.attempts, 'Recovery changed the attempt count of an accepted pending route');
      }
      if (route.attempts === current.attempts) {
        assert.equal(current.lastAttemptAt, route.lastAttemptAt, 'Recovery changed the signed pending route attempt time');
      } else if (route.lastAttemptAt !== null) {
        assert.ok(current.lastAttemptAt >= route.lastAttemptAt, 'Recovery moved the latest pending route attempt backward');
      }
    }
  }
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  try {
    const { values, positionals: [report, verification, ...extra] } = parseArgs({ allowPositionals: true,
      options: { 'as-of': { type: 'string' } } });
    assert.ok(report && verification && !extra.length, 'Usage: node src/trust-incident-metrics.mjs incident.json verification.json [--as-of UTC]');
    const read = file => JSON.parse(readFileSync(file, 'utf8'));
    console.log(JSON.stringify(verifyIncidentMetrics(read(report), verificationScope(read(verification)), Date.now(), { asOf: values['as-of'] })));
  } catch (error) {
    console.error(error.message.split('\n')[0]);
    process.exitCode = 2;
  }
}
