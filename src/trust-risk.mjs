import assert from 'node:assert/strict';
import { seal } from './operator-evidence.mjs';
import { hash, identifier, requireShape, sha256 } from './release-state.mjs';
import { pathChecks } from './trust-vantages.mjs';
import { sshKeyExchangeName, sshKeyExchangePurpose, sshOperation } from './trust-ssh.mjs';

const signatureSources = {
  'artifact-signature': { profile: 'artifact-signature', field: 'artifactSignatureAlgorithm' },
  'token-signature': { profile: 'federated-session', field: 'tokenSignatureAlgorithm' },
  'webhook-signature': { profile: 'signed-webhook', field: 'webhookSignatureAlgorithm' },
};
const purposes = new Set(['key-establishment', 'certificate-signature', 'server-public-key', sshKeyExchangePurpose,
  ...Object.keys(signatureSources)]);
const priorities = { routine: 1, planned: 2, urgent: 3 };
const confidence = { 'coverage-gap': 0, declared: 1, stale: 2, observed: 3 };
const cirgSource = 'https://cirg.org/statements/1/';
const noControls = /^[^\u0000-\u001f\u007f]+$/u;
const family = /^[A-Z0-9][A-Z0-9-]{0,59}$/;
const parameterName = /^[A-Z0-9][A-Z0-9-]{0,29}$/;
const mlDsaOids = new Map([['2.16.840.1.101.3.4.3.17', '44'], ['2.16.840.1.101.3.4.3.18', '65'], ['2.16.840.1.101.3.4.3.19', '87']]);
const hybridGroups = new Map([['X25519MLKEM768', '768'], ['SECP256R1MLKEM768', '768'], ['SECP384R1MLKEM1024', '1024']]);
const sshHybridGroups = new Map([
  ['MLKEM768X25519-SHA256', { algorithm: 'ML-KEM', parameter: '768' }],
  ['SNTRUP761X25519-SHA512', { algorithm: 'SNTRUP', parameter: '761' }],
  ['SNTRUP761X25519-SHA512@OPENSSH.COM', { algorithm: 'SNTRUP', parameter: '761' }],
]);

export function cirgAdvisory() {
  return {
    id: 'cirg-lattice-initial-assessment', title: 'CIRG initial assessment of lattice cryptography', source: cirgSource,
    publishedOn: '2026-11-30', disposition: 'monitor', urgency: 'planned',
    rationale: 'The assessment describes a theoretical result that falls far short of compromising current NIST standards.',
    selectors: [
      { purpose: 'key-establishment', algorithm: 'ML-KEM', parameters: ['512', '768', '1024'] },
      { purpose: 'certificate-signature', algorithm: 'ML-DSA', parameters: ['44', '65', '87'] },
      { purpose: 'server-public-key', algorithm: 'ML-DSA', parameters: ['44', '65', '87'] },
    ],
    action: 'Continue the post-quantum migration and check replacement readiness.',
    verification: [
      'Collect fresh signed checks with the negotiated key exchange and certificate algorithms at each required client location.',
      'Rehearse a scoped replacement and verify the business operation and supported rollback before proposing production changes.',
    ],
  };
}

function text(value, max) {
  assert.ok(typeof value === 'string' && value.trim().length > 0 && value.length <= max && noControls.test(value),
    'Review the advisory title, rationale, action, and verification checks');
  return value.trim();
}

export function validateAdvisory(input, now) {
  requireShape(input, ['id', 'title', 'source', 'publishedOn', 'disposition', 'urgency', 'rationale', 'selectors', 'action', 'verification']);
  assert.ok(typeof input.id === 'string' && identifier.test(input.id), 'Choose a valid advisory ID');
  let source;
  try {
    source = new URL(input.source);
  } catch {
    assert.fail('Choose a valid HTTPS advisory source');
  }
  assert.ok(source.protocol === 'https:' && !source.username && !source.password && source.href.length <= 400, 'Choose an HTTPS advisory source');
  assert.ok(typeof input.publishedOn === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(input.publishedOn) &&
    Number.isFinite(Date.parse(input.publishedOn)) &&
    new Date(input.publishedOn).toISOString().slice(0, 10) === input.publishedOn &&
    input.publishedOn <= new Date(now).toISOString().slice(0, 10), 'Choose the advisory publication date');
  assert.ok(['monitor', 'actionable'].includes(input.disposition) && Object.hasOwn(priorities, input.urgency) &&
    (input.disposition === 'actionable' || input.urgency !== 'urgent'), 'Choose review-only or actionable handling');
  assert.ok(Array.isArray(input.selectors) && input.selectors.length >= 1 && input.selectors.length <= 12, 'Choose one to twelve advisory selectors');
  const selectors = input.selectors.map(selector => {
    requireShape(selector, ['purpose', 'algorithm', 'parameters']);
    assert.ok(purposes.has(selector.purpose), 'Choose a supported cryptographic purpose');
    assert.ok(typeof selector.algorithm === 'string' && (selector.purpose === sshKeyExchangePurpose ?
      selector.algorithm === selector.algorithm.toUpperCase() && sshKeyExchangeName.test(selector.algorithm.toLowerCase()) :
      family.test(selector.algorithm)), 'Use a canonical uppercase algorithm name');
    assert.ok(Array.isArray(selector.parameters) && selector.parameters.length <= 20 &&
      selector.parameters.every(parameter => typeof parameter === 'string' && parameterName.test(parameter)), 'Choose up to twenty exact parameters');
    return { ...selector, parameters: [...new Set(selector.parameters)].sort() };
  });
  assert.ok(Array.isArray(input.verification) && input.verification.length > 0 && input.verification.length <= 8, 'Provide the checks that verify the next action');
  const advisory = { ...input, source: source.href, title: text(input.title, 160), rationale: text(input.rationale, 600),
    selectors, action: text(input.action, 400), verification: input.verification.map(check => text(check, 240)) };
  if (input.id === cirgAdvisory().id || (source.hostname === 'cirg.org' && source.pathname.replace(/\/+$/, '') === '/statements/1')) {
    assert.ok(advisory.disposition === 'monitor' && advisory.urgency === 'planned', 'The initial CIRG assessment is a monitoring advisory');
  }
  return advisory;
}

function algorithmFor(purpose, value) {
  if (!value) return null;
  const normalized = value.toUpperCase();
  if (purpose === sshKeyExchangePurpose) {
    if (!sshKeyExchangeName.test(value.toLowerCase())) return null;
    return { ...(sshHybridGroups.get(normalized) ?? { algorithm: normalized, parameter: null }), exact: normalized };
  }
  if (purpose === 'key-establishment' && hybridGroups.has(normalized)) return { algorithm: 'ML-KEM', parameter: hybridGroups.get(normalized) };
  if (purpose === 'certificate-signature' && mlDsaOids.has(normalized)) return { algorithm: 'ML-DSA', parameter: mlDsaOids.get(normalized) };
  if (/^GROUP-\d+$/.test(normalized) || /^UNKNOWN$/.test(normalized)) return null;
  const pq = /^(ML-KEM|MLKEM|ML-DSA|MLDSA)(?:-?(\d+))?$/.exec(normalized);
  if (pq) return { algorithm: pq[1].endsWith('KEM') ? 'ML-KEM' : 'ML-DSA', parameter: pq[2] ?? null };
  const sized = /^([A-Z0-9-]+):([A-Z0-9-]+)$/.exec(normalized);
  return sized ? { algorithm: sized[1], parameter: sized[2] } : { algorithm: normalized, parameter: null };
}

function values(observation) {
  const transport = observation?.transport;
  return {
    'key-establishment': transport?.keyExchange,
    'certificate-signature': transport?.signatureOid,
    'server-public-key': transport?.publicKeyAlgorithm &&
      [transport.publicKeyAlgorithm, transport.rsaBits ?? transport.curve].filter(Boolean).join(':'),
    [sshKeyExchangePurpose]: observation?.ssh?.keyExchange,
  };
}

function matchesAlgorithm(selection, algorithm) {
  return selection?.algorithm === algorithm || selection?.exact === algorithm;
}

function outcome(selection, selector) {
  if (!selection) return 'missing-algorithm';
  if (!matchesAlgorithm(selection, selector.algorithm)) return 'other';
  if (!selector.parameters.length) return 'match';
  if (!selection.parameter) return 'missing-parameters';
  return selector.parameters.includes(selection.parameter) ? 'match' : 'other';
}

function businessImpact(value) {
  const criticality = typeof value === 'string' ? value.trim() : '';
  const token = criticality.toLowerCase().split(/[\s-]/, 1)[0];
  const weight = new Map([['critical', 4], ['high', 3], ['medium', 2], ['moderate', 2], ['low', 1],
    ['1', 4], ['2', 3], ['3', 2], ['4', 1]]).get(token) ?? 0;
  return { criticality: criticality || 'Unassigned', weight };
}

function signatureObservation(check, source, at, since) {
  const record = check.decisions?.find(item => item.purpose === 'operation');
  const event = record?.decision;
  const sameOperation = Boolean(check.evidence && record?.evidence && event?.profile === source.profile &&
    event.operationSha256 === check.operationSha256);
  const verifierReceivedAt = sameOperation ? record.receivedAt ?? null : null;
  const verifierReceiptStatus = !sameOperation ? 'missing' : !verifierReceivedAt ? 'unknown' :
    since && verifierReceivedAt >= since && verifierReceivedAt <= at ? 'verified' : 'outside-window';
  const usable = sameOperation && event.result === 'accepted' && ['accepted', 'stale'].includes(record.status);
  return {
    value: usable ? event[source.field] ?? null : null,
    fresh: usable && record.status === 'accepted' && record.expiresAt > at,
    evidence: { verifierReceiptSha256: sameOperation ? hash(record.evidence) : null,
      verifierObservedAt: sameOperation ? event.observedAt : null, verifierReceivedAt, verifierReceiptStatus,
      verifierStatus: sameOperation ? record.status : 'missing' },
  };
}

function signatureGap(signature) {
  const reasons = {
    missing: 'No signed verifier decision for this operation',
    unknown: 'Verifier decision receipt time unknown',
    'outside-window': 'Verifier decision received outside the monitoring window',
  };
  return reasons[signature.evidence.verifierReceiptStatus];
}

export function advisoryChecks(paths, selectors, now, maxAgeSeconds, requiredLocations, receiptWindowStart, requiredDecisions) {
  const checkReceipts = receiptWindowStart !== undefined;
  const at = new Date(now).toISOString();
  const checks = [];
  const owners = new Map();
  for (const path of paths) {
    for (const observation of pathChecks(path)) {
      const algorithms = values(observation.evidence ? observation : null);
      const location = requiredLocations?.[path.path.id]?.find(item => item.id === observation.vantage);
      const fresh = Date.parse(observation.observedAt) + maxAgeSeconds * 1000 > now && observation.trust === 'accepted';
      const probeReceivedAt = observation.probeReceivedAt ?? null;
      const probeReceiptStatus = !observation.evidence ? 'missing' : !probeReceivedAt ? 'unknown' :
        probeReceivedAt >= receiptWindowStart && probeReceivedAt <= at ? 'verified' : 'outside-window';
      const receiptGap = checkReceipts && ['unknown', 'outside-window'].includes(probeReceiptStatus);
      for (const selector of selectors) {
        if (selector.purpose === sshKeyExchangePurpose && location?.endpoint?.operation !== sshOperation) continue;
        const source = Object.hasOwn(signatureSources, selector.purpose) ? signatureSources[selector.purpose] : null;
        if (source && requiredDecisions?.[path.path.id]?.profile !== source.profile) continue;
        const signature = source && signatureObservation(observation, source, at, receiptWindowStart);
        const verifierGap = signature && signatureGap(signature);
        const value = (signature ? signature.value : algorithms[selector.purpose]) ?? null;
        const selection = algorithmFor(selector.purpose, value);
        const matched = outcome(selection, selector);
        const current = fresh && (!signature || signature.fresh);
        if (current && matched === 'other' && !receiptGap && !verifierGap) continue;
        const state = receiptGap || verifierGap || matched !== 'match' ? 'coverage-gap' : current ? 'observed' : 'stale';
        if (state === 'observed' && path.owner?.id) owners.set(path.owner.id, path.owner);
        checks.push({ path: path.path.id, from: path.path.from.name, to: path.path.to.name, location: observation.vantage ?? null,
          purpose: selector.purpose, algorithm: selector.algorithm,
          parameter: matchesAlgorithm(selection, selector.algorithm) ? selection.parameter : null,
          state, detail: receiptGap ? (probeReceiptStatus === 'unknown' ? 'Probe receipt time unknown' : 'Probe received outside the monitoring window') :
            verifierGap || (matched === 'missing-parameters' ? 'Parameter unverified' :
              state === 'coverage-gap' ? 'Fresh purpose-specific observation unavailable' : value),
          observedAt: observation.observedAt ?? null, ...(checkReceipts && { probeReceivedAt, probeReceiptStatus }),
          ...(signature && signature.evidence),
          evidenceSha256: observation.evidence ? hash(observation.evidence) : null,
          owner: path.owner ?? null });
      }
    }
  }
  return { checks, recipients: [...owners.values()] };
}

export function riskNotificationId(scope, revision, workflow, version, policy, since, recipients) {
  return hash({ scope, revision, workflow, version, policy, monitoringSince: since, recipients: recipients.map(owner => owner.id).sort() });
}

export function riskDeliveryHold(trust, target, event, now) {
  let workflow;
  try {
    workflow = trust.workflow(target, event.workflow);
  } catch (error) {
    if (error.code !== 'ERR_ASSERTION') throw error;
    return { reason: 'workflow-changed', workflowHealth: null };
  }
  const hold = reason => ({ reason, workflowHealth: workflow.policy && workflow.monitoringSince ?
    trust.healthReport(target, workflow.id, now, { advisoryReceiptTiming: true }) : null });
  if (workflow.version !== event.workflowRevision || workflow.policy !== event.policy || workflow.monitoringSince !== event.monitoringSince) {
    return hold('workflow-changed');
  }
  const health = trust.evaluate(target, workflow, workflow.policy, now, workflow.monitoringSince);
  const { recipients } = advisoryChecks(health.paths, event.advisory.selectors, now, workflow.maxAgeSeconds, health.requiredLocations,
    workflow.monitoringSince, health.requiredDecisions);
  if (!recipients.length) return hold('fresh-match-required');
  const expected = riskNotificationId(trust.scope(target).selected.targetSha256, hash(event.advisory),
    workflow.id, workflow.version, workflow.policy, workflow.monitoringSince, recipients);
  return expected === event.id ? null : hold('routing-changed');
}

export class RiskRecommendations {
  constructor(trust, graph, audit = () => {}) {
    this.trust = trust;
    this.graph = graph;
    this.audit = audit;
    this.db = trust.db;
    this.db.exec('CREATE TABLE IF NOT EXISTS trust_risk_advisories (' +
      'scope TEXT NOT NULL,id TEXT NOT NULL,document TEXT NOT NULL,PRIMARY KEY(scope,id));' +
      'CREATE TABLE IF NOT EXISTS trust_risk_decisions (scope TEXT NOT NULL,id TEXT NOT NULL,document TEXT NOT NULL,PRIMARY KEY(scope,id));');
  }

  list(target) {
    const scope = this.trust.scope(target).selected.targetSha256;
    return this.db.prepare('SELECT document FROM trust_risk_advisories WHERE scope=? ORDER BY id')
      .all(scope).map(row => JSON.parse(row.document));
  }

  review(target, actor, input, now = Date.now()) {
    const advisory = validateAdvisory(input, now);
    const scope = this.trust.scope(target).selected.targetSha256;
    return this.trust.transaction(() => {
      const rows = this.list(target);
      const prior = rows.find(row => row.advisory.id === advisory.id);
      if (prior) {
        assert.equal(prior.revision, hash(advisory), 'Use a new advisory ID for revised source guidance');
        return prior;
      }
      assert.ok(rows.length < 50, 'This target has reached its reviewed advisory limit');
      const record = { advisory, reviewer: actor, reviewedAt: new Date(now).toISOString(), revision: hash(advisory) };
      this.db.prepare('INSERT INTO trust_risk_advisories VALUES (?,?,?)').run(scope, advisory.id, JSON.stringify(record));
      this.audit(target, actor, 'review-risk-advisory', record.revision);
      return record;
    });
  }

  #recommendation(target, workflow, record, now) {
    const { advisory } = record;
    const impact = businessImpact(workflow.entry.ci.criticality);
    const health = this.trust.evaluate(target, workflow, workflow.policy, now, workflow.monitoringSince);
    const { checks, recipients } = advisoryChecks(health.paths, advisory.selectors, now, workflow.maxAgeSeconds, health.requiredLocations,
      workflow.monitoringSince, health.requiredDecisions);
    const declarations = [];
    for (const edge of this.graph.settings(target, workflow.id).declared) {
      if (edge.relation !== 'uses-algorithm' || edge.to.kind !== 'algorithm') continue;
      const separator = edge.to.ref.indexOf(':');
      const purpose = edge.to.ref.slice(0, separator);
      const selection = algorithmFor(purpose, edge.to.ref.slice(separator + 1));
      if (advisory.selectors.some(selector => selector.purpose === purpose && outcome(selection, selector) === 'match')) {
        declarations.push({ from: edge.from.name, purpose, algorithm: selection.algorithm, parameter: selection.parameter });
      }
    }
    if (!checks.length && !declarations.length) return null;
    const certainty = checks.some(row => row.state === 'observed') ? 'observed' :
      checks.some(row => row.state === 'stale') ? 'stale' : declarations.length ? 'declared' : 'coverage-gap';
    const priority = { urgency: advisory.urgency, ...impact, confidence: certainty,
      score: priorities[advisory.urgency] * 100 + impact.weight * 10 + confidence[certainty] };
    const canNotify = advisory.disposition === 'actionable' && recipients.length > 0;
    const notificationId = canNotify ? riskNotificationId(this.trust.scope(target).selected.targetSha256, record.revision,
      workflow.id, workflow.version, workflow.policy, workflow.monitoringSince, recipients) : null;
    return { workflow: workflow.id, name: workflow.name, version: workflow.version, operation: workflow.successCriterion,
      owner: workflow.entry.ci.support ?? null, recipients, priority, checks, declarations,
      action: certainty === 'coverage-gap' ? 'Collect the missing signed observations before deciding applicability.' : advisory.action,
      verification: advisory.verification, emergencyActive: false, canNotify, notificationId };
  }

  notificationEvidence(target, id, now = Date.now()) {
    assert.match(id, sha256, 'Choose a risk notification ID');
    const scope = this.trust.scope(target);
    const delivery = this.db.prepare(`
      SELECT d.document,n.sent_at AS deliveredAt,n.confirmed_at AS confirmedAt, json_extract(n.document,'$.deliveryHold') AS hold
      FROM trust_risk_decisions d JOIN trust_notifications n ON n.id=d.id AND n.scope=d.scope
      WHERE d.scope=? AND d.id=?
    `).get(scope.selected.targetSha256, id);
    assert.ok(delivery, 'Choose a risk notification for this target');
    const { workflowHealth, dispatchProofs, ...decision } = JSON.parse(delivery.document);
    assert.ok(workflowHealth, 'This notification predates signed workflow capture');
    const record = this.list(target).find(row => row.revision === decision.revision);
    return seal({ schemaVersion: 1, kind: 'trust-risk-notification', targetSha256: scope.selected.targetSha256,
      at: new Date(now).toISOString(), record, decision, workflowHealth, delivery: {
        deliveredAt: delivery.deliveredAt, confirmedAt: delivery.confirmedAt,
        routes: this.trust.notificationStatus.forEvent(id, { includeDeliveryId: Boolean(dispatchProofs) }),
        ...(dispatchProofs && { dispatchProofs, acceptedDestinations: this.trust.notificationStatus.acceptedForEvent(id) }),
        ...(delivery.hold && { hold: JSON.parse(delivery.hold) }),
      } }, scope.privateKey);
  }

  report(target, id, offset = 0, now = Date.now()) {
    const record = this.list(target).find(row => row.advisory.id === id);
    assert.ok(record, 'Choose a reviewed advisory for this target');
    assert.ok(Number.isSafeInteger(offset) && offset >= 0, 'Choose a valid recommendation page');
    const ranked = this.trust.list(target).map(workflow => this.#recommendation(target, workflow, record, now)).filter(Boolean)
      .sort((a, b) => b.priority.score - a.priority.score || a.workflow.localeCompare(b.workflow));
    const scope = this.trust.scope(target).selected.targetSha256;
    const notification = this.db.prepare(`
      SELECT n.sent_at,json_type(n.document,'$.deliveryHold')='object' AS held,json_type(d.document,'$.workflowHealth')='object' AS hasEvidence
      FROM trust_risk_decisions d JOIN trust_notifications n ON n.id=d.id AND n.scope=d.scope
      WHERE d.scope=? AND d.id=?
    `);
    const priorNotifications = offset === 0 ? this.db.prepare(`
      SELECT d.id AS notificationId,json_extract(d.document,'$.recommendation.workflow') AS workflow,
        json_extract(d.document,'$.recommendation.name') AS name,json_extract(d.document,'$.at') AS at,
        CASE WHEN n.sent_at IS NOT NULL THEN 'Delivered'
          WHEN json_type(n.document,'$.deliveryHold')='object' THEN 'Held' ELSE 'Queued' END AS notification,
        json_extract(n.document,'$.deliveryHold.reason') AS holdReason,
        json_type(d.document,'$.workflowHealth')='object' AS notificationEvidence
      FROM trust_risk_decisions d JOIN trust_notifications n ON n.id=d.id AND n.scope=d.scope
      WHERE d.scope=? AND json_extract(d.document,'$.revision')=?
        AND d.id NOT IN (SELECT value FROM json_each(?))
      ORDER BY at DESC,d.id LIMIT 25
    `).all(scope, record.revision, JSON.stringify(ranked.map(row => row.notificationId).filter(Boolean)))
      .map(row => ({ ...row, notificationEvidence: Boolean(row.notificationEvidence) })) : [];
    return { ...record, offset, next: ranked.length > offset + 25 ? offset + 25 : null, total: ranked.length,
      ...(priorNotifications.length && { priorNotifications }),
      results: ranked.slice(offset, offset + 25).map(row => {
        const notice = row.notificationId && notification.get(scope, row.notificationId);
        return notice ? { ...row, notification: notice.sent_at ? 'Delivered' : notice.held ? 'Held' : 'Queued',
          notificationEvidence: Boolean(notice.hasEvidence) } : row;
      }) };
  }

  notify(target, actor, input, now = Date.now()) {
    const hasNotificationId = Object.hasOwn(input ?? {}, 'notificationId');
    requireShape(input, ['advisory', 'workflow', 'revision', ...(hasNotificationId ? ['notificationId'] : [])]);
    return this.trust.transaction(() => {
      const record = this.list(target).find(row => row.advisory.id === input.advisory);
      assert.ok(record?.advisory.disposition === 'actionable' && record.revision === input.revision, 'Choose a reviewed actionable advisory');
      const workflow = this.trust.workflow(target, input.workflow);
      const recommendation = this.#recommendation(target, workflow, record, now);
      assert.ok(recommendation?.canNotify, 'A fresh signed match and a responsible team are required');
      const id = recommendation.notificationId;
      if (hasNotificationId) assert.equal(input.notificationId, id, 'Recommendation changed; reload before notifying the team');
      const scope = this.trust.scope(target).selected.targetSha256;
      const recipients = recommendation.recipients.map(owner => owner.id).sort();
      const saved = this.db.prepare('SELECT document FROM trust_risk_decisions WHERE scope=? AND id=?').get(scope, id);
      if (saved) {
        const { workflowHealth, dispatchProofs, ...decision } = JSON.parse(saved.document);
        return decision;
      }
      const binding = { workflowRevision: workflow.version, policy: workflow.policy, monitoringSince: workflow.monitoringSince };
      const decision = { id, actor, at: new Date(now).toISOString(), advisory: record.advisory.id, revision: record.revision,
        ...binding, recommendation };
      const event = { id, kind: 'trust-risk-recommendation', target, workflow: workflow.id, name: workflow.name, recipients, advisory: record.advisory,
        ...binding,
        findings: recommendation.checks.filter(row => row.state === 'observed').map(row => ({ from: row.from, to: row.to,
          ...(row.location && { vantage: row.location }), status: row.algorithm + (row.parameter ? '-' + row.parameter : ''), detail: recommendation.action })) };
      const workflowHealth = this.trust.healthReport(target, workflow.id, now, { advisoryReceiptTiming: true });
      this.db.prepare('INSERT INTO trust_risk_decisions VALUES (?,?,?)').run(scope, id, JSON.stringify({ ...decision, workflowHealth }));
      this.db.prepare('INSERT INTO trust_notifications (id,scope,next_attempt,document) VALUES (?,?,?,?)')
        .run(id, scope, now, JSON.stringify(event));
      this.audit(target, actor, 'notify-risk-owner', id);
      return decision;
    });
  }
}
