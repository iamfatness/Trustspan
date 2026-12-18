import assert from 'node:assert/strict';
import { X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { digest, openSignedEnvelope, seal } from './operator-evidence.mjs';
import { verificationScope } from './release-journal.mjs';
import { hash, identifier, requireShape, sha256 } from './release-state.mjs';
import { delegatedVerifierRef, federatedVerifierRef, probeAlgorithms } from './trust-graph.mjs';
import { httpsProbeAuthority, httpsProbeUrl, matchesRetiredCaControl, pathChecks } from './trust-vantages.mjs';
import { verifyTrustExport } from './trust-verify.mjs';

const approvalKind = 'trust-alternative-rehearsal-approval';
const planFields = ['schemaVersion', 'evidenceClass', 'policy', 'from', 'to', 'checks'];
const iso = value => Number.isFinite(Date.parse(value)) && new Date(Date.parse(value)).toISOString() === value;

function openApproval(document, scope) {
  const { payload, signer } = openSignedEnvelope(document, approvalKind, scope.trust.approvalKeys);
  const receiptPolicy = Object.hasOwn(payload, 'requireReceiptTiming');
  requireShape(payload, [...planFields, 'kind', 'targetSha256', 'impactSha256', 'approvedAt',
    ...(receiptPolicy ? ['requireReceiptTiming'] : [])]);
  if (receiptPolicy) assert.equal(payload.requireReceiptTiming, true, 'Invalid rehearsal receipt policy');
  assert.equal(payload.schemaVersion, 1);
  assert.equal(payload.targetSha256, scope.selected.targetSha256, 'Alternative approval targets another environment');
  assert.ok(['fixture', 'owned-staging', 'live-customer'].includes(payload.evidenceClass), 'Choose the rehearsal environment');
  assert.match(payload.policy, sha256);
  assert.match(payload.impactSha256, sha256);
  assert.ok([payload.approvedAt, payload.from, payload.to].every(iso) && payload.approvedAt <= payload.from && payload.from < payload.to,
    'Approve the alternate trust rehearsal before its observation window');
  const checks = new Set();
  assert.ok(Array.isArray(payload.checks) && payload.checks.length >= 1 && payload.checks.length <= 100, 'Approve one to 100 path checks');
  for (const check of payload.checks) {
    requireShape(check, ['edge', 'path', 'observer', 'operationSha256',
      ...(Object.hasOwn(check, 'retiredCaControl') ? ['retiredCaControl'] : [])]);
    for (const field of ['edge', 'path', 'operationSha256']) assert.match(check[field], sha256);
    if (check.observer !== null) assert.match(check.observer, identifier);
    if (Object.hasOwn(check, 'retiredCaControl')) {
      requireShape(check.retiredCaControl, ['endpointSha256', 'leafSha256']);
      assert.match(check.retiredCaControl.endpointSha256, sha256);
      assert.match(check.retiredCaControl.leafSha256, sha256);
    }
    const binding = JSON.stringify([check.edge, check.path, check.observer]);
    assert.ok(!checks.has(binding), 'An alternative path and observer can only be approved once');
    checks.add(binding);
  }
  return { plan: payload, signer };
}

function readImpact(impact, scope, now) {
  const summary = verifyTrustExport(impact, 'trust-graph-impact', scope, new Map(), now);
  const { payload } = openSignedEnvelope(impact, 'trust-graph-impact', [scope.coordinator]);
  assert.equal(payload.input.direction, 'consumers', 'Start with a workflow-scoped consumer impact query');
  const observed = new Map(summary.observedAlternatives.map(row => [row.edge, row]));
  return { ...payload, summary, observed };
}

function requireBaseline(plan, impact, scope, now) {
  assert.equal(hash(impact), plan.impactSha256, 'Review must use the exact approved impact export');
  const baseline = readImpact(impact, scope, now);
  assert.ok(baseline.at <= plan.approvedAt, 'The impact export must precede rehearsal approval');
  for (const check of plan.checks) {
    const match = baseline.observed.get(check.edge);
    assert.ok(match?.consumerConfidence === 'confirmed', 'Approve a currently observed alternative for a confirmed consumer');
    if (!check.retiredCaControl) continue;
    const { subject } = baseline.result;
    assert.ok(baseline.input.action === 'revoke' && subject.kind === 'certificate' &&
      match.consumer.kind === 'service' && match.alternative.kind === 'certificate',
    'Approve a retired CA control for a certificate revocation with a service and a certificate alternative');
    const dependency = baseline.graph.edges.find(edge => edge.from === match.consumer.id && edge.to === subject.id && edge.relation === 'trusts');
    assert.ok(dependency?.sources.some(source => source.kind === 'probe' && source.status === 'observed' &&
      source.path === check.path && source.vantage === check.observer),
    'Approve the retired CA observed for the same path and observer in the baseline graph');
    assert.notEqual(check.retiredCaControl.leafSha256, subject.ref, 'Approve the served leaf for the retired CA control');
  }
  return baseline;
}

export function retiredCaControlBinding(config, leafPem) {
  requireShape(config, ['url']);
  const leaf = new X509Certificate(leafPem);
  assert.ok(!leaf.ca, 'Use the retired endpoint leaf certificate');
  return { endpointSha256: hash(httpsProbeAuthority(httpsProbeUrl(config.url))), leafSha256: digest(leaf.raw) };
}

export function approveAlternativeRehearsal(plan, impact, scope, key, now = Date.now()) {
  requireShape(plan, planFields);
  const document = seal({ ...plan, kind: approvalKind, targetSha256: scope.selected.targetSha256, requireReceiptTiming: true,
    impactSha256: hash(impact), approvedAt: new Date(now).toISOString() }, key);
  const { plan: approved } = openApproval(document, scope);
  requireBaseline(approved, impact, scope, now);
  return document;
}

function observedUse(path, check, match) {
  const { consumer, alternative } = match;
  const verification = check.decisions?.find(record => record.purpose === 'operation' && record.status === 'accepted');
  const decision = verification?.decision;
  const service = ['service', 'gateway'].includes(consumer.kind) && consumer.ref === path.to.id;
  const verifier = consumer.kind === 'verifier' && decision &&
    (decision.source === consumer.ref || decision.profile === 'delegated-action' && delegatedVerifierRef(decision.source, path.id) === consumer.ref ||
      decision.profile === 'federated-session' && federatedVerifierRef(decision.source, path.id) === consumer.ref);
  const issuer = consumer.kind === 'issuer' && decision?.issuerSha256 === consumer.ref;
  if (consumer.kind === 'service' && consumer.ref === path.from.id && alternative.kind === 'certificate' &&
      alternative.ref === check.transport?.trustAnchorSha256) {
    return { role: 'tls-trust-anchor', evidence: check.evidence };
  }
  if (service && alternative.kind === 'certificate' && alternative.ref === check.identitySha256) {
    return { role: 'server-certificate', evidence: check.evidence };
  }
  if (service && alternative.kind === 'algorithm' && probeAlgorithms(check.transport).some(item => item.ref === alternative.ref)) {
    return { role: 'tls-algorithm', evidence: check.evidence };
  }
  if (!decision || !(service || verifier || issuer)) return null;
  const references = {
    credential: ['verifier-credential', decision.credentialSha256],
    issuer: ['verifier-issuer', decision.issuerSha256],
    audience: ['verifier-audience', decision.audienceSha256],
    workload: ['delegated-actor', decision.actorSha256],
    'service-account': ['represented-principal', decision.principalSha256],
    algorithm: ['token-signature', decision.tokenSignatureAlgorithm && 'token-signature:' + decision.tokenSignatureAlgorithm],
  };
  const selected = references[alternative.kind];
  return selected && selected[1] === alternative.ref ? { role: selected[0], evidence: verification.evidence } : null;
}

function retiredUse(subject, check, role, approvedControl, capturedAt, assessedAt) {
  if (['server-certificate', 'tls-trust-anchor'].includes(role) && subject.kind === 'certificate') {
    const retirement = check.retirement;
    if (retirement?.identitySha256 !== subject.ref || retirement.outcome !== 'rejected' ||
        Boolean(retirement.anchorControl) !== (role === 'tls-trust-anchor')) return { status: 'unverified' };
    if (role === 'tls-trust-anchor') {
      if (!approvedControl) return { status: 'unverified', reason: 'retired-ca-control-unapproved' };
      if (!matchesRetiredCaControl(retirement.anchorControl, approvedControl)) {
        return { status: 'unverified', reason: 'retired-ca-control-mismatch' };
      }
    }
    return { status: 'rejected', evidence: check.evidence };
  }
  if (role === 'verifier-credential' && subject.kind === 'credential') {
    const control = check.decisions.find(record => record.purpose === 'retirement' && record.status === 'rejected' &&
      record.decision.credentialSha256 === subject.ref && record.observedAt <= capturedAt && record.expiresAt > assessedAt);
    return control ? { status: 'rejected', evidence: control.evidence } : { status: 'unverified' };
  }
  return { status: 'unverified' };
}

function rehearsalReceiptHold(check, capture) {
  if (!check.evidence) return 'probe-missing';
  if (!capture.probeReceiptCutoff || !check.probeReceivedAt) return 'probe-receipt-time-unknown';
  const inWindow = time => iso(time) && time >= capture.since && time <= capture.at;
  if (!inWindow(check.probeReceivedAt)) return 'probe-receipt-outside-window';
  if (check.outcome?.evidence && !inWindow(check.outcome.receivedAt)) return 'application-receipt-outside-window';
  if (check.decisions?.some(decision => decision.evidence && !inWindow(decision.receivedAt))) return 'verifier-receipt-outside-window';
  return null;
}

export function verifyAlternativeRehearsal({ approval, impact, currentImpact, rehearsal }, scope, now = Date.now()) {
  const { plan, signer } = openApproval(approval, scope);
  const baseline = requireBaseline(plan, impact, scope, now);
  const current = readImpact(currentImpact, scope, now);
  const result = verifyTrustExport(rehearsal, 'workflow-rehearsal', scope, new Map(), now);
  const { payload } = openSignedEnvelope(rehearsal, 'workflow-rehearsal', [scope.coordinator]);
  assert.ok(payload.schemaVersion === 1 && [payload.at, payload.since].every(iso) && payload.since === plan.from &&
    payload.at >= plan.from && payload.at <= current.at && current.at <= plan.to, 'Capture rehearsal and current impact in the approved order and window');
  assert.ok(payload.workflow === baseline.graph.workflow && payload.version === baseline.graph.version &&
    payload.policy === plan.policy && payload.maxAgeSeconds === baseline.graph.maxAgeSeconds &&
    current.graph.workflow === payload.workflow && current.graph.version === payload.version && current.graph.policy === baseline.graph.policy,
    'Evidence belongs to another workflow revision or policy');
  for (const field of ['subject', 'direction', 'action']) assert.equal(current.input[field], baseline.input[field],
    'Repeat the approved impact query at rehearsal completion');
  assert.deepEqual(current.coordinatorBuild, baseline.coordinatorBuild, 'Impact capture uses another coordinator build');
  assert.deepEqual(payload.coordinatorBuild, baseline.coordinatorBuild, 'Rehearsal uses another coordinator build');

  const receiptTimingRequired = plan.requireReceiptTiming === true || payload.probeReceiptCutoff === true;
  const receiptHolds = [];
  const receiptReasons = new Map();
  if (receiptTimingRequired) {
    for (const required of payload.paths) {
      for (const check of pathChecks(required)) {
        const reason = rehearsalReceiptHold(check, payload);
        if (!reason) continue;
        receiptReasons.set(check, reason);
        receiptHolds.push({ path: required.path.id, observer: check.vantage ?? null, owner: required.owner ?? null,
          probeReceivedAt: check.probeReceivedAt ?? null, reason });
      }
    }
  }
  const checks = plan.checks.map(binding => {
    const { edge, path, observer, operationSha256 } = binding;
    const original = baseline.observed.get(edge);
    const alternate = current.observed.get(edge);
    const required = payload.paths.find(item => item.path.id === path);
    const check = required && pathChecks(required).find(item => (item.vantage ?? null) === observer);
    const row = { ...binding, consumer: original.consumer, alternative: original.alternative, owner: alternate?.owner ?? original.owner,
      ...(receiptTimingRequired && { probeReceivedAt: check?.probeReceivedAt ?? null }) };
    const hold = reason => ({ ...row, status: 'held', reason });
    if (alternate?.consumerConfidence !== 'confirmed') return hold('alternative-unobserved');
    if (original.owner.id !== alternate.owner.id) return hold('owner-changed');
    if (!check?.evidence || check.observedAt > payload.at ||
        Date.parse(check.observedAt) + payload.maxAgeSeconds * 1000 <= Date.parse(current.at)) return hold('observer-unverified');
    if (check.operationSha256 !== operationSha256) return hold('different-operation');
    const outcome = check.outcome;
    if (!outcome?.evidence || outcome.provenance !== 'application' || outcome.observedAt > payload.at || outcome.expiresAt <= current.at) {
      return hold('application-unverified');
    }
    if (outcome.status !== 'passed') return hold('application-' + outcome.status);
    if (check.status !== 'healthy') return hold('rehearsal-path-unverified');
    const receiptReason = receiptReasons.get(check);
    if (receiptReason) return hold(receiptReason);
    const use = observedUse(required.path, check, alternate);
    if (!use || (binding.retiredCaControl && use.role !== 'tls-trust-anchor')) return hold('candidate-use-unverified');
    const decision = check.decisions?.find(record => record.evidence === use.evidence);
    if (decision && (decision.observedAt > payload.at || decision.expiresAt <= current.at)) return hold('candidate-use-unverified');
    const previous = retiredUse(baseline.result.subject, check, use.role, binding.retiredCaControl, payload.at, current.at);
    if (current.input.action === 'revoke' && previous.status !== 'rejected') return hold(previous.reason ?? 'retired-material-rejection-unverified');
    return { ...row, status: 'verified', role: use.role, previousTrust: previous.status,
      evidenceSha256: { probe: hash(check.evidence), application: hash(outcome.evidence), use: hash(use.evidence),
        ...(previous.evidence && { retirement: hash(previous.evidence) }) } };
  });
  const workflowHealthy = result.status === 'healthy' && payload.paths.every(required => pathChecks(required).every(check =>
    check.status === 'healthy' && check.observedAt <= payload.at && Date.parse(check.observedAt) +
      payload.maxAgeSeconds * 1000 > Date.parse(current.at) && (!check.outcome ||
      (check.outcome.observedAt <= payload.at && check.outcome.expiresAt > current.at)) &&
      (check.decisions ?? []).every(decision => decision.observedAt <= payload.at && decision.expiresAt > current.at)));
  return { status: workflowHealthy && !receiptHolds.length && checks.every(check => check.status === 'verified') ? 'verified' : 'held',
    ...(receiptTimingRequired && { receiptTimingRequired, receiptHolds }),
    workflow: payload.workflow, version: payload.version, subject: baseline.result.subject, action: current.input.action, policy: plan.policy,
    owner: current.graph.owner, workflowHealthy, at: current.at, checks,
    ...(payload.coordinatorBuild && { coordinatorBuild: payload.coordinatorBuild }),
    unresolved: { unknownConsumers: current.summary.matchesByConfidence.unknown, gaps: current.graph.gaps, truncated: current.summary.truncated },
    approval: { signer, approvedAt: plan.approvedAt, evidenceClass: plan.evidenceClass, sha256: hash(approval) },
    evidenceSha256: { approvedImpact: hash(impact), currentImpact: hash(currentImpact), rehearsal: hash(rehearsal) } };
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  try {
    const [mode, first, second, third, ...extra] = process.argv.slice(2);
    const read = file => JSON.parse(readFileSync(file, 'utf8'));
    if (mode === 'retired-ca-control') {
      assert.ok(first && second && !third && !extra.length,
        'Usage: node src/trust-graph-alternative-review.mjs retired-ca-control endpoint.json retired-leaf.pem');
      console.log(JSON.stringify(retiredCaControlBinding(read(first), readFileSync(second))));
    } else if (mode === 'approve') {
      const [key] = extra;
      assert.ok(first && second && third && key && extra.length === 1,
        'Usage: node src/trust-graph-alternative-review.mjs approve plan.json impact.json verification.json approver.pem');
      console.log(JSON.stringify(approveAlternativeRehearsal(read(first), read(second), verificationScope(read(third)), readFileSync(key))));
    } else {
      assert.ok(mode === 'verify' && first && second && !third && !extra.length,
        'Usage: node src/trust-graph-alternative-review.mjs verify review.json verification.json');
      const bundle = read(first);
      requireShape(bundle, ['approval', 'impact', 'currentImpact', 'rehearsal']);
      const result = verifyAlternativeRehearsal(bundle, verificationScope(read(second)));
      console.log(JSON.stringify(result));
      if (result.status === 'held') process.exitCode = 1;
    }
  } catch (error) {
    console.error(error.message.split('\n')[0]);
    process.exitCode = 2;
  }
}
