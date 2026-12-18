import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { evidenceKeyId, openSignedEnvelope, seal, target } from '../../src/operator-evidence.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { hash } from '../../src/release-state.mjs';
import { signDecision } from '../../src/trust-decisions.mjs';
import { TrustGraph, signGraphSnapshot } from '../../src/trust-graph.mjs';
import { approveAlternativeRehearsal, verifyAlternativeRehearsal } from '../../src/trust-graph-alternative-review.mjs';
import { TrustOperations } from '../../src/trust-operations.mjs';
import { signWorkflowOutcome } from '../../src/trust-outcomes.mjs';
import { TrustTopology } from '../../src/trust-topology.mjs';
import { checkStream } from '../../src/trust-vantages.mjs';

const key = () => generateKeyPairSync('ed25519', { publicKeyEncoding: { type: 'spki', format: 'pem' },
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' } });
const [coordinator, approver, observer, controlObserver, graphSource, application, verifier] = Array.from({ length: 7 }, key);
const observers = [['ingress', observer], ['recovery-control', controlObserver]];
const manifest = { schemaVersion: 1, targetId: 'alternative-fixture', environment: 'isolated-checkout', topology: 'operator-runner',
  profile: 'gateway-tls', policySha256: hash('checkout legacy policy') };
const { targetId } = manifest;
const verification = { manifest, mode: 'report', deploymentBinding: null, coordinatorKey: coordinator.publicKey,
  trust: { schemaVersion: 1, environment: manifest.environment, targetSha256: target(manifest).targetSha256,
    maxObservationAgeSeconds: 120, maxApprovalAgeSeconds: 120, approvalKeys: [approver.publicKey],
    evidenceKeys: [observer, controlObserver, graphSource, application, verifier].map(pair => pair.publicKey) } };
const scope = { ...verificationScope(verification), privateKey: coordinator.privateKey };
const db = new DatabaseSync(':memory:');
const trust = new TrustOperations(db, new Map([[targetId, scope]]));
const topology = new TrustTopology(trust, () => null);
trust.topology = topology;
const graph = new TrustGraph(trust, topology);
const start = Date.now() - 100_000;
const at = offset => new Date(start + offset).toISOString();
const workflow = 'checkout';
const owner = { id: 'checkout-support', name: 'Checkout support' };
const from = { id: 'entry:' + workflow, name: 'Checkout client' };
const to = { id: 'checkout-api', name: 'Checkout API', ci: { id: 'checkout-ci', owner, support: owner } };
const path = hash({ from: from.id, to: to.id });
const legacy = hash('partner order verifier legacy key');
const candidate = hash('partner order verifier replacement key');
const unrelated = hash('different key');

try {
  const snapshot = trust.discover(targetId, { workflows: [{ id: workflow, name: 'Checkout', entry: to,
    edges: [{ id: path, from, to, sources: ['configured-entry'] }] }], services: [from, to], unmatched: [] }, start);
  const outcome = { assertion: 'order-acknowledged', source: 'checkout-ledger', provenance: 'application' };
  const decision = { profile: 'signed-webhook', action: 'accept-order', source: 'partner-order-verifier',
    issuerSha256: hash('order signing issuer'), audienceSha256: null };
  const { version } = trust.confirm(targetId, workflow, 'operator', { snapshot: hash(snapshot), requiredPaths: [path],
    successCriterion: 'Accept and acknowledge the partner order', maxAgeSeconds: 60,
    vantages: { [path]: observers.map(([id, keyPair]) => ({ id, signer: evidenceKeyId(keyPair.publicKey) })) },
    outcomes: { [path]: { ...outcome, signer: evidenceKeyId(application.publicKey) } },
    decisions: { [path]: { ...decision, retiredCredentialSha256: legacy, signer: evidenceKeyId(verifier.publicKey) } },
  }, start);
  const policy = hash('checkout candidate policy');
  trust.monitor(targetId, workflow, 'operator', { version, policy: manifest.policySha256 }, start);
  const service = { kind: 'service', ref: to.id, name: to.name };
  const consumer = { kind: 'verifier', ref: decision.source, name: 'Partner order verifier' };
  const partner = { kind: 'partner', ref: 'external-partner', name: 'External partner' };
  const oldKey = { kind: 'credential', ref: legacy, name: 'Legacy key' };
  const newKey = { kind: 'credential', ref: candidate, name: 'Successor key' };
  const declared = { kind: 'credential', ref: unrelated, name: 'Declared backup' };
  const edge = (from, to, relation) => ({ from, to, relation });
  const configured = graph.configure(targetId, workflow, 'operator', { version, revision: null,
    sources: [{ id: 'checkout-runtime', kind: 'runtime', signer: evidenceKeyId(graphSource.publicKey), maxAgeSeconds: 60 }],
    declared: [edge(partner, consumer, 'calls'), edge(consumer, declared, 'alternative')] }, start);
  const observeGraph = (offset, coverage = 'complete') => graph.observe(targetId, workflow, signGraphSnapshot({
    targetSha256: scope.selected.targetSha256, workflow, version, enrollment: configured.sources[0].enrollment,
    source: 'checkout-runtime', observedAt: at(offset), coverage,
    edges: coverage === 'complete' ? [edge(service, consumer, 'verifies-with'), edge(consumer, oldKey, 'trusts'),
      edge(consumer, newKey, 'alternative')] : [],
  }, graphSource.privateKey), start + offset);
  observeGraph(1);
  function study(offset) {
    const view = graph.view(targetId, workflow, start + offset);
    const subject = view.nodes.find(node => node.ref === legacy).id;
    return graph.report(targetId, workflow, { revision: view.revision, subject, direction: 'consumers', action: 'revoke' }, start + offset);
  }
  const initial = study(2);
  assert.equal(initial.alternatives.length, 1);
  const [selected] = initial.alternatives;
  const operationSha256 = hash('approved synthetic order');
  const binding = { targetSha256: scope.selected.targetSha256, workflow, version, path, policy, lane: 'rehearsal' };
  const proposal = { schemaVersion: 1, evidenceClass: 'fixture', policy, from: at(4), to: at(62_000),
    checks: [{ edge: selected.edge, path, observer: 'ingress', operationSha256 }] };
  const approval = approveAlternativeRehearsal(proposal, initial.evidence, scope, approver.privateKey, start + 3);
  const alternateEdge = graph.view(targetId, workflow, start + 3).edges.find(item =>
    item.relation === 'alternative' && item.id !== selected.edge);
  assert.throws(() => approveAlternativeRehearsal({ ...proposal, checks: [{ ...proposal.checks[0], edge: alternateEdge.id }] },
    initial.evidence, scope, approver.privateKey, start + 3), /currently observed alternative/);
  const otherOrder = hash('different order');
  const alternateApproval = approveAlternativeRehearsal({ ...proposal,
    checks: [{ ...proposal.checks[0], operationSha256: otherOrder }] }, initial.evidence, scope, approver.privateKey, start + 3);

  const retriedOrder = hash('fresh approved synthetic order');
  const retryApproval = approveAlternativeRehearsal({ ...proposal,
    checks: [{ ...proposal.checks[0], operationSha256: retriedOrder }] }, initial.evidence, scope, approver.privateKey, start + 3);

  function record(operationSha256, offset, credential, result) {
    for (const [vantage, keyPair] of observers) {
      const operationBinding = { ...binding, vantage, operationSha256 };
      trust.observe(targetId, workflow, seal({ schemaVersion: 1, kind: 'workflow-check', ...operationBinding,
        observedAt: at(offset), trust: 'accepted', operation: 'passed', identitySha256: hash('checkout peer certificate'),
        detail: 'Authenticated HTTPS checkout' }, keyPair.privateKey), start + offset);
      for (const [purpose, credentialSha256, verdict, reason] of [['operation', credential, 'accepted', 'authorized'],
        ['retirement', legacy, 'denied', 'retired-credential']]) {
        trust.observeDecision(targetId, workflow, signDecision({ ...operationBinding, ...decision, credentialSha256,
          purpose, result: verdict, reason, observedAt: at(offset + 1), eventSha256: hash({ operationSha256, vantage, purpose }) }, verifier.privateKey),
        start + offset + 1);
      }
    }
    if (result) acknowledge(operationSha256, offset + 2, result);
  }
  function acknowledge(operationSha256, offset, result) {
    for (const [vantage] of observers) {
      trust.observeOutcome(targetId, workflow, signWorkflowOutcome({ ...binding, vantage, operationSha256, ...outcome,
        eventSha256: hash({ operationSha256, vantage, result }), observedAt: at(offset), result }, application.privateKey), start + offset);
    }
  }
  function packet(offset) {
    return { approval, impact: initial.evidence, currentImpact: study(offset).evidence,
      rehearsal: trust.rehearse(targetId, workflow, policy, at(4), start + offset) };
  }
  record(otherOrder, 7, unrelated, 'passed');
  const unrelatedOrder = packet(10);
  assert.equal(verifyAlternativeRehearsal(unrelatedOrder, scope).checks[0].reason, 'different-operation');
  const wrongKey = { ...unrelatedOrder, approval: alternateApproval };
  assert.equal(verifyAlternativeRehearsal(wrongKey, scope).checks[0].reason, 'candidate-use-unverified');
  record(operationSha256, 11, candidate, null);
  const pending = packet(13);
  assert.equal(verifyAlternativeRehearsal(pending, scope).checks[0].reason, 'application-unverified');
  acknowledge(operationSha256, 14, 'passed');
  const confirmed = packet(15);
  const valid = verifyAlternativeRehearsal(confirmed, scope);
  assert.equal(valid.status, 'verified');
  assert.equal(valid.checks[0].role, 'verifier-credential');
  assert.equal(valid.checks[0].previousTrust, 'rejected');
  assert.equal(valid.checks[0].alternative.ref, candidate);
  assert.equal(valid.checks[0].owner.id, owner.id);
  assert.ok(valid.unresolved.unknownConsumers > 0);
  assert.ok(valid.unresolved.gaps.some(item => item.reason === 'External dependencies are unverified'));
  assert.throws(() => verifyAlternativeRehearsal({ ...confirmed, impact: study(16).evidence }, scope), /exact approved impact export/);
  const { payload: projection } = openSignedEnvelope(confirmed.rehearsal, 'workflow-rehearsal', [scope.coordinator]);
  projection.paths[0].locations[0].outcome.evidence =
    openSignedEnvelope(unrelatedOrder.rehearsal, 'workflow-rehearsal', [scope.coordinator]).payload.paths[0].locations[0].outcome.evidence;
  assert.throws(() => verifyAlternativeRehearsal({ ...confirmed, rehearsal: seal(projection, scope.privateKey) }, scope),
    /Application outcome refers to another operation/);
  const setReceipt = (vantage, receipt) => {
    assert.equal(db.prepare('UPDATE trust_checks SET received_at=? WHERE scope=? AND workflow=? AND version=? AND path=? AND policy=? AND observed_at=?')
      .run(receipt, scope.selected.targetSha256, workflow, version, path, checkStream(policy, 'rehearsal', vantage), at(11)).changes, 1);
  };
  setReceipt('recovery-control', null);
  const controlReceiptUnknown = packet(17);
  const controlHold = verifyAlternativeRehearsal(controlReceiptUnknown, scope);
  assert.equal(controlHold.status, 'held');
  assert.equal(controlHold.workflowHealthy, true);
  assert.equal(controlHold.checks[0].status, 'verified');
  assert.deepEqual(controlHold.receiptHolds, [{
    path, observer: 'recovery-control', owner, probeReceivedAt: null, reason: 'probe-receipt-time-unknown',
  }]);
  setReceipt('recovery-control', at(11));
  setReceipt('ingress', at(3));
  const earlyProbe = verifyAlternativeRehearsal(packet(18), scope);
  assert.equal(earlyProbe.status, 'held');
  assert.equal(earlyProbe.checks[0].reason, 'probe-receipt-outside-window');
  setReceipt('ingress', null);
  const approvedReceiptUnknown = packet(19);
  const approvedHold = verifyAlternativeRehearsal(approvedReceiptUnknown, scope);
  assert.equal(approvedHold.status, 'held');
  assert.equal(approvedHold.workflowHealthy, true);
  assert.equal(approvedHold.checks[0].reason, 'probe-receipt-time-unknown');

  const earlyReceipt = (assign, reason) => {
    const { payload } = openSignedEnvelope(confirmed.rehearsal, 'workflow-rehearsal', [scope.coordinator]);
    assign(payload.paths[0].locations[0]);
    const result = verifyAlternativeRehearsal({ ...confirmed, rehearsal: seal(payload, coordinator.privateKey) }, scope);
    assert.equal(result.status, 'held');
    assert.equal(result.checks[0].reason, reason);
  };
  earlyReceipt(check => { check.outcome.receivedAt = at(3); }, 'application-receipt-outside-window');
  earlyReceipt(check => { check.decisions[0].receivedAt = at(3); }, 'verifier-receipt-outside-window');

  record(retriedOrder, 20, candidate, 'passed');
  const recovered = { ...packet(23), approval: retryApproval };
  const afterHold = verifyAlternativeRehearsal(recovered, scope);
  assert.equal(afterHold.status, 'verified');
  assert.deepEqual(afterHold.receiptHolds, []);
  assert.equal(afterHold.checks[0].operationSha256, retriedOrder);
  assert.equal(afterHold.checks[0].probeReceivedAt, at(20));
  assert.equal(verifyAlternativeRehearsal(approvedReceiptUnknown, scope).status, 'held');
  const expired = packet(60_002);
  assert.equal(verifyAlternativeRehearsal(expired, scope).checks[0].reason, 'alternative-unobserved');
  if (process.env.TRUSTSPAN_ALTERNATIVE_EVIDENCE) {
    assert.match(process.env.GITHUB_SHA, /^[a-f0-9]{40}$/);
    writeFileSync(process.env.TRUSTSPAN_ALTERNATIVE_EVIDENCE, JSON.stringify({ verification,
      evidence: seal({ schemaVersion: 1, kind: 'graph-alternative-fixture', sourceRevision: process.env.GITHUB_SHA,
        unrelatedOrder, wrongKey, pending, confirmed, expired, controlReceiptUnknown, approvedReceiptUnknown, recovered }, scope.privateKey) }) + '\n');
  }
  console.log('Verified alternate use, same-order recovery, retired credential rejection, and holds on stale graph or missing receipts.');
} finally {
  db.close();
}
