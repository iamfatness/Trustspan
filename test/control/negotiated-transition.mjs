import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash, generateKeyPairSync } from 'node:crypto';
import { once } from 'node:events';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { DatabaseSync } from 'node:sqlite';
import { setTimeout as delay } from 'node:timers/promises';
import tls from 'node:tls';
import { evidenceKeyId, openSignedEnvelope, seal, target as selectTarget } from '../../src/operator-evidence.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { hash } from '../../src/release-state.mjs';
import { TrustOperations } from '../../src/trust-operations.mjs';
import { signWorkflowOutcome } from '../../src/trust-outcomes.mjs';
import { runTrustProbe } from '../../src/trust-probe.mjs';
import { sshEndpoint } from '../../src/trust-ssh.mjs';
import { transitionReport } from '../../src/trust-transitions.mjs';
import { approveTransitionCriteria, verifyApprovedTransitionCoverage, verifyTransitionCoverage } from '../../src/trust-transition-coverage.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';

const locations = ['storefront', 'settlement'];
const groups = { legacy: 'X25519', successor: 'MLKEM768', hybrid: 'X25519MLKEM768' };
const selections = Object.fromEntries(Object.entries(groups).map(([category, group]) => [category, [group.toLowerCase()]]));
const recipes = [
  ...Object.entries(groups).map(([category, group]) => ({ group, category, count: 2, trust: 'accepted' })),
  { group: groups.legacy, category: 'rejected', count: 1, trust: 'rejected' },
  { group: groups.legacy, category: 'unknown', count: 1, trust: 'unknown' },
];
const purpose = 'tls-key-establishment';
const criteria = { schemaVersion: 1, purpose, acceptedSelections: [...selections.successor, ...selections.hybrid],
  minimumAdoptionPercent: 49, minimumAttemptsPerCohort: 8 };
const workflowId = 'checkout';
const targetId = 'transition-fixture';
const body = 'Checkout acknowledged';
const bodySha256 = createHash('sha256').update(body).digest('hex');
const key = () => generateKeyPairSync('ed25519', { privateKeyEncoding: { format: 'pem', type: 'pkcs8' } });
const pub = pair => pair.publicKey.export({ format: 'pem', type: 'spki' });

const businessCriteria = { ...criteria, schemaVersion: 2, minimumAdoptionPercent: 100, minimumAttemptsPerCohort: 1,
  acceptedSelections: selections.hybrid, requireApplicationOutcome: true };

async function captureBusinessTransition({ trust, scope, approver, application, observers, endpoint, certificate, directory, service }) {
  const workflow = 'checkout-migration';
  const from = { id: 'entry:' + workflow, name: 'Migration checkout' };
  const path = hash({ from: from.id, to: service.id });
  const discovered = trust.discover(targetId, { workflows: [{ id: workflow, name: 'Checkout migration', entry: service,
    edges: [{ id: path, from, to: service, sources: ['configured-entry'] }] }] });
  const rule = { assertion: 'order-recorded', source: 'checkout-ledger', provenance: 'application' };
  const { version } = trust.confirm(targetId, workflow, 'fixture-operator', { snapshot: hash(discovered), requiredPaths: [path],
    successCriterion: 'Record the checkout order', maxAgeSeconds: 120,
    vantages: { [path]: locations.map(id => ({ id, signer: evidenceKeyId(observers.get(id).publicKey) })) },
    outcomes: { [path]: { ...rule, signer: evidenceKeyId(application.publicKey) } } });
  const policy = hash('Hybrid checkout with signed business evidence');
  const started = Date.now();
  const monitoringSince = new Date(started).toISOString();
  trust.monitor(targetId, workflow, 'fixture-operator', { version, policy }, started);
  const cutoff = started + 6000;
  const to = new Date(cutoff).toISOString();
  const approval = approveTransitionCriteria({ schemaVersion: 1, evidenceClass: 'fixture', workflow, version, policy,
    monitoringSince, from: monitoringSince, to, selections, criteria: businessCriteria }, scope, approver.privateKey, started);
  const binding = { targetSha256: scope.selected.targetSha256, workflow, version, path, policy, lane: 'live' };
  const observe = async (vantage, order) => {
    await delay(2);
    tls.DEFAULT_ECDH_CURVE = groups.hybrid;
    const request = { ...binding, vantage, operationSha256: hash({ order, vantage, version }) };
    trust.observe(targetId, workflow, await runTrustProbe({ ...request, signingKeyFile: join(directory, vantage + '.key'),
      url: endpoint, expectedStatus: 200, expectedBodySha256: bodySha256, caFile: certificate, disallowedIdentities: [] }));
    return request;
  };
  const outcome = (request, result) => trust.observeOutcome(targetId, workflow, signWorkflowOutcome({ ...request, ...rule,
    eventSha256: hash({ order: request.operationSha256, result }), observedAt: new Date().toISOString(), result }, application.privateKey));
  outcome(await observe('storefront', 'control-order'), 'passed');
  outcome(await observe('settlement', 'failed-order'), 'failed');
  const input = { workflow, purpose, policy, lane: 'live', from: monitoringSince, selections, includeReceipts: true };
  const failedReport = transitionReport(trust, targetId, { ...input, to: null }).evidence;
  const failedHealth = trust.healthReport(targetId, workflow);
  const pending = await observe('settlement', 'pending-order');
  assert.ok(Date.now() < cutoff, 'Collect the two settlement probes before the approved cutoff');
  await delay(cutoff - Date.now() + 20);
  const report = transitionReport(trust, targetId, { ...input, to }).evidence;
  const pendingHealth = trust.healthReport(targetId, workflow);
  await delay(2);
  outcome(pending, 'passed');
  const recoveredHealth = trust.healthReport(targetId, workflow);
  outcome(await observe('settlement', 'later-order'), 'passed');
  const laterHealth = trust.healthReport(targetId, workflow);
  return { approval, report, pendingHealth, recoveredHealth, laterHealth, failedReport, failedHealth };
}

function verifyBusinessTransition(packet, scope) {
  const { approval, report, pendingHealth, recoveredHealth, laterHealth, failedReport, failedHealth } = packet;
  const review = (health, options) => verifyApprovedTransitionCoverage(report, health, approval, scope, Date.now(), options).readiness;
  const pending = review(pendingHealth);
  const recovered = review(recoveredHealth);
  const historical = review(recoveredHealth, { assessAtWindowEnd: true });
  const newerOperation = review(laterHealth);
  const failed = verifyTransitionCoverage(failedReport, failedHealth, scope, Date.now(), businessCriteria).readiness;
  assert.deepEqual(pending.criteria, businessCriteria);
  for (const checkpoint of [pending, recovered, historical, newerOperation]) {
    assert.deepEqual(checkpoint.aggregate, { attempts: 3, successfulAcceptedAttempts: 3, adoptionPercent: 100, meetsTarget: true });
    const control = checkpoint.cohorts.find(cohort => cohort.observer === 'storefront');
    assert.equal(control.applicationOutcome, 'passed');
    assert.deepEqual(control.reasons, []);
  }
  for (const checkpoint of [pending, historical, newerOperation]) {
    assert.equal(checkpoint.status, 'hold');
    assert.deepEqual(checkpoint.cohorts.find(cohort => cohort.observer === 'settlement').reasons, ['application-outcome-unverified']);
  }
  assert.equal(recovered.status, 'meets-criteria');
  assert.equal(recovered.cohorts.find(cohort => cohort.observer === 'settlement').applicationOutcome, 'passed');
  assert.equal(failed.aggregate.adoptionPercent, 100);
  assert.equal(failed.status, 'hold');
  assert.deepEqual(failed.cohorts.find(cohort => cohort.observer === 'settlement').reasons, ['application-outcome-failed']);
  return { heldWithoutAcknowledgment: true, heldOnSignedFailure: true, verifiedSameOperation: true, historicalHoldPreserved: true };
}

async function generate(file, sourceRevision) {
  const directory = mkdtempSync(join(tmpdir(), 'trustspan-negotiated-transition-'));
  const database = new DatabaseSync(':memory:');
  const servers = [];
  const defaultGroups = tls.DEFAULT_ECDH_CURVE;
  try {
    const certificate = join(directory, 'checkout.pem');
    const serverKey = join(directory, 'checkout.key');
    execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-noenc', '-days', '1',
      '-subj', '/CN=loopback-checkout', '-addext', 'subjectAltName=IP:127.0.0.1', '-out', certificate, '-keyout', serverKey],
    { stdio: 'ignore' });
    const endpoints = new Map();
    for (const group of Object.values(groups)) {
      const server = createServer({ cert: readFileSync(certificate), key: readFileSync(serverKey), ecdhCurve: group,
        minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3' }, (_, response) => response.end(body));
      servers.push(server);
      server.listen(0, '127.0.0.1');
      await once(server, 'listening');
      endpoints.set(group, 'https://127.0.0.1:' + server.address().port + '/checkout');
    }
    const coordinator = key();
    const approver = key();
    const application = key();
    const observers = new Map(locations.map(location => [location, key()]));
    const manifest = { schemaVersion: 1, targetId, environment: 'loopback-tls-transition', topology: 'operator-runner',
      profile: 'gateway-tls', policySha256: hash('TLS key-establishment transition fixture') };
    const targetSha256 = selectTarget(manifest).targetSha256;
    const verification = { manifest, mode: 'report', coordinatorKey: pub(coordinator), deploymentBinding: null,
      trust: { schemaVersion: 1, environment: manifest.environment, targetSha256, maxObservationAgeSeconds: 120,
        maxApprovalAgeSeconds: 120, evidenceKeys: [...observers.values(), application].map(pub), approvalKeys: [pub(approver)] } };
    const scope = verificationScope(verification);
    const trust = new TrustOperations(database, new Map([[targetId, { ...verificationScope(verification), privateKey: coordinator.privateKey }]]));
    const entry = { id: 'entry:checkout', name: 'Checkout ingress' };
    const owner = { id: 'checkout-support', name: 'Checkout support' };
    const service = { id: 'checkout', name: 'Checkout acknowledgment', ci: { id: 'checkout', support: owner, owner } };
    const path = hash({ from: entry.id, to: service.id });
    const gateway = { id: 'automation-gateway', name: 'Maintenance gateway', ci: { id: 'automation-gateway', support: owner, owner } };
    const sshPath = hash({ from: service.id, to: gateway.id });
    const start = Date.now();
    const discovery = trust.discover(targetId, { workflows: [{ id: workflowId, name: 'Checkout', entry: service,
      edges: [{ id: path, from: entry, to: service, sources: ['configured-entry'] },
        { id: sshPath, from: service, to: gateway, sources: ['manual'] }] }] }, start);
    const workflow = trust.confirm(targetId, workflowId, 'fixture-operator', {
      snapshot: hash(discovery), requiredPaths: [path, sshPath], successCriterion: body, maxAgeSeconds: 120,
      vantages: {
        [path]: locations.map(id => ({ id, signer: evidenceKeyId(observers.get(id).publicKey) })),
        [sshPath]: [{ id: 'storefront', signer: evidenceKeyId(observers.get('storefront').publicKey),
          endpoint: sshEndpoint('ssh://127.0.0.1:22', hash('maintenance host pin'), hash('maintenance user CA')) }],
      },
    }, start);
    const policy = hash('TLS transition rehearsal');
    trust.monitor(targetId, workflowId, 'fixture-operator', { version: workflow.version, policy }, start);
    const from = new Date(start).toISOString();
    const cutoff = start + 30_000;
    const plan = { schemaVersion: 1, evidenceClass: 'fixture', workflow: workflowId, version: workflow.version,
      policy, monitoringSince: from, from, to: new Date(cutoff).toISOString(), selections, criteria };
    const approval = approveTransitionCriteria(plan, scope, approver.privateKey, start);
    assert.throws(() => approveTransitionCriteria(plan, scope, approver.privateKey, start + 1), /before the observation window starts/);
    assert.throws(() => approveTransitionCriteria(plan, scope, coordinator.privateKey, start), /Untrusted signer/);
    const probes = [];
    // Record settlement first so a later checkpoint can age it out independently.
    for (const [location, observer] of [...observers].reverse()) {
      const signingKeyFile = join(directory, location + '.key');
      writeFileSync(signingKeyFile, observer.privateKey, { mode: 0o600 });
      for (const recipe of recipes) {
        for (let sample = 0; sample < recipe.count; sample++) {
          await delay(2);
          // Restrict the loopback client for each sample so the negotiated group is predictable.
          tls.DEFAULT_ECDH_CURVE = recipe.category === 'unknown' ? 'P-256' : recipe.group;
          const probe = await runTrustProbe({
            targetSha256, workflow: workflowId, version: workflow.version, path, policy, lane: 'live', vantage: location,
            signingKeyFile, url: endpoints.get(recipe.group), expectedStatus: 200, expectedBodySha256: bodySha256,
            ...(recipe.category === 'rejected' ? {} : { caFile: certificate }), disallowedIdentities: [],
          });
          trust.observe(targetId, workflowId, probe);
          probes.push(probe);
        }
      }
    }
    const input = { workflow: workflowId, purpose, lane: 'live', policy,
      from, to: null, selections, includeReceipts: true };
    const { evidence: report, cohorts, maxAgeSeconds } = transitionReport(trust, targetId, input);
    assert.equal(verifyTrustExport(report, 'trust-transition', scope).probeReceiptsVerified, probes.length);
    const workflowHealth = trust.healthReport(targetId, workflowId);
    // Advance the fixture's assessment clock to the approved window close after recording the TLS receipts.
    const approvedReport = transitionReport(trust, targetId, { ...input, to: plan.to }, cutoff).evidence;
    const approvedHealth = trust.healthReport(targetId, workflowId, cutoff);
    const approved = verifyApprovedTransitionCoverage(approvedReport, approvedHealth, approval, scope, cutoff);
    assert.equal(approved.readiness.status, 'meets-criteria');
    assert.equal(approved.approval.signer, evidenceKeyId(approver.publicKey));
    const anotherWindow = approveTransitionCriteria({ ...plan, to: new Date(cutoff + 1).toISOString() }, scope, approver.privateKey, start);
    assert.throws(() => verifyApprovedTransitionCoverage(approvedReport, approvedHealth, anotherWindow, scope, cutoff),
      /different approved observation window/);
    const changedCriteria = openSignedEnvelope(approval, 'trust-transition-approval', scope.trust.approvalKeys).payload;
    changedCriteria.criteria.minimumAdoptionPercent = 1;
    const relabeled = { ...approval, payload: Buffer.from(JSON.stringify(changedCriteria)).toString('base64url') };
    assert.throws(() => verifyApprovedTransitionCoverage(approvedReport, approvedHealth, relabeled, scope, cutoff), /Invalid signature/);
    const checked = verifyTransitionCoverage(report, workflowHealth, scope);
    assert.equal(checked.observerCoverage.length, locations.length);
    assert.deepEqual(checked.excludedSshPaths, [sshPath]);
    const unauthorizedScope = openSignedEnvelope(report, 'trust-transition', [scope.coordinator]).payload;
    unauthorizedScope.excludedSshPaths = [hash('unrelated SSH path')];
    assert.throws(() => verifyTransitionCoverage(seal(unauthorizedScope, coordinator.privateKey), workflowHealth, scope),
      /SSH exclusions differ from the signed workflow/);
    const wrongLatest = openSignedEnvelope(report, 'trust-transition', [scope.coordinator]).payload;
    wrongLatest.cohorts[0].latest = new Date(Date.parse(wrongLatest.cohorts[0].latest) + 1).toISOString();
    wrongLatest.to = [wrongLatest.to, wrongLatest.cohorts[0].latest].sort().at(-1);
    wrongLatest.at = wrongLatest.to;
    assert.throws(() => verifyTrustExport(seal(wrongLatest, coordinator.privateKey), 'trust-transition', scope),
      /latest observation differs from the sample manifest/);
    const settlement = cohorts.find(cohort => cohort.vantage === 'settlement');
    const delayedWorkflowHealth = trust.healthReport(targetId, workflowId, Date.parse(settlement.latest) + maxAgeSeconds * 1000);
    const readReadiness = (changes, rules) => verifyTransitionCoverage(
      transitionReport(trust, targetId, { ...input, ...changes }).evidence,
      trust.healthReport(targetId, workflowId), scope, undefined, rules).readiness;
    const missing = readReadiness({ from: settlement.latest }, criteria);
    assert.equal(missing.status, 'hold');
    assert.deepEqual(missing.cohorts.find(cohort => cohort.observer === 'settlement').reasons,
      ['no-observations', 'insufficient-attempts']);
    const clipped = readReadiness({ from: new Date(start - 1000).toISOString() }, criteria);
    assert.equal(clipped.status, 'hold');
    assert.deepEqual(clipped.reasons, ['window-predates-monitoring']);
    const narrow = readReadiness({}, { ...criteria, acceptedSelections: selections.successor });
    assert.equal(narrow.status, 'hold');
    assert.equal(narrow.aggregate.adoptionPercent, 25);
    const capped = openSignedEnvelope(report, 'trust-transition', [scope.coordinator]).payload;
    const cappedCohort = capped.cohorts.find(cohort => cohort.vantage === 'storefront');
    cappedCohort.available++;
    cappedCohort.coverage = 'truncated';
    const truncated = verifyTransitionCoverage(seal(capped, coordinator.privateKey), workflowHealth, scope, undefined, criteria).readiness;
    assert.equal(truncated.status, 'hold');
    assert.deepEqual(truncated.cohorts.find(cohort => cohort.observer === 'storefront').reasons, ['truncated']);
    const signaturePurpose = 'tls-certificate-signature';
    const signatureSelections = { legacy: [], successor: ['1.2.840.10045.4.3.2'], hybrid: [] };
    assert.throws(() => readReadiness({ purpose: signaturePurpose, selections: signatureSelections }, criteria), /another cryptographic purpose/);
    const signature = readReadiness({ purpose: signaturePurpose, selections: signatureSelections },
      { ...criteria, purpose: signaturePurpose, acceptedSelections: signatureSelections.successor });
    assert.equal(signature.aggregate.successfulAcceptedAttempts, 12);

    const files = [report, workflowHealth, verification, criteria].map((value, index) => {
      const file = join(directory, index + '.json');
      writeFileSync(file, JSON.stringify(value));
      return file;
    });
    const cli = fileURLToPath(new URL('../../src/trust-transition-coverage.mjs', import.meta.url));
    const future = Date.now() + 60_000;
    const planFile = join(directory, 'plan.json');
    const approverFile = join(directory, 'approver.pem');
    writeFileSync(planFile, JSON.stringify({ ...plan, from: new Date(future).toISOString(), to: new Date(future + 30_000).toISOString() }));
    writeFileSync(approverFile, approver.privateKey, { mode: 0o600 });
    const approvedPlan = spawnSync(process.execPath, [cli, 'approve', planFile, files[2], approverFile], { encoding: 'utf8' });
    assert.equal(approvedPlan.status, 0, approvedPlan.stderr);
    const { payload: signedPlan } = openSignedEnvelope(JSON.parse(approvedPlan.stdout), 'trust-transition-approval', scope.trust.approvalKeys);
    assert.deepEqual(signedPlan.criteria, criteria);
    assert.ok(signedPlan.approvedAt < signedPlan.from);
    const passing = spawnSync(process.execPath, [cli, ...files], { encoding: 'utf8' });
    assert.equal(passing.status, 0, passing.stderr);
    assert.equal(JSON.parse(passing.stdout).readiness.status, 'meets-criteria');
    writeFileSync(files[3], JSON.stringify({ ...criteria, minimumAdoptionPercent: 51 }));
    const held = spawnSync(process.execPath, [cli, ...files], { encoding: 'utf8' });
    assert.equal(held.status, 1, held.stderr);
    assert.ok(JSON.parse(held.stdout).readiness.cohorts.every(cohort => cohort.reasons.includes('below-adoption-target')));
    writeFileSync(files[3], JSON.stringify({ ...criteria, minimumAttemptsPerCohort: 0 }));
    const invalid = spawnSync(process.execPath, [cli, ...files], { encoding: 'utf8' });
    assert.equal(invalid.status, 2, invalid.stderr);
    assert.match(invalid.stderr, /positive minimum attempt count/);
    const reduced = openSignedEnvelope(report, 'trust-transition', [scope.coordinator]).payload;
    const removed = reduced.cohorts.pop();
    for (const item of removed.samples) delete reduced.probeReceipts[item.observationSha256];
    reduced.totals = reduced.cohorts[0].counts;
    const reducedReport = seal(reduced, coordinator.privateKey);
    assert.equal(verifyTrustExport(reducedReport, 'trust-transition', scope).cohorts, 1);
    assert.throws(() => verifyTransitionCoverage(reducedReport, workflowHealth, scope), /include every enrolled path and observer/);
    const changed = openSignedEnvelope(report, 'trust-transition', [scope.coordinator]).payload;
    const sample = changed.cohorts[0].samples.find(item => item.selection === selections.legacy[0]);
    sample.selection = selections.successor[0];
    changed.cohorts[0].counts.legacy--;
    changed.cohorts[0].counts.successor++;
    changed.totals.legacy--;
    changed.totals.successor++;
    assert.throws(() => verifyTrustExport(seal(changed, coordinator.privateKey), 'trust-transition', scope),
      /selection differs from the signed probe receipt/);
    delete changed.probeReceipts[sample.observationSha256];
    assert.throws(() => verifyTrustExport(seal(changed, coordinator.privateKey), 'trust-transition', scope),
      /Missing or mismatched transition probe receipt/);
    const unenrolled = verifyTransitionCoverage(report, workflowHealth, scope, Date.now(), businessCriteria).readiness;
    assert.equal(unenrolled.status, 'hold');
    assert.ok(unenrolled.cohorts.every(cohort => cohort.reasons.includes('application-outcome-not-enrolled')));
    const businessTransition = await captureBusinessTransition({ trust, scope, approver, application, observers,
      endpoint: endpoints.get(groups.hybrid), certificate, directory, service });
    const observerIds = Object.fromEntries([...observers].map(([location, pair]) => [location, evidenceKeyId(pair.publicKey)]));
    const evidence = seal({ schemaVersion: 1, kind: 'negotiated-tls-transition', evidenceClass: 'fixture',
      sourceRevision, path, sshPath, observerIds, report, probes, workflowHealth, delayedWorkflowHealth, approval, approvedReport,
      approvedHealth, businessTransition }, coordinator.privateKey);
    writeFileSync(file, JSON.stringify({ verification, evidence }, null, 2) + '\n');
  } finally {
    tls.DEFAULT_ECDH_CURVE = defaultGroups;
    for (const server of servers) await new Promise(resolve => server.close(resolve));
    database.close();
    rmSync(directory, { recursive: true, force: true });
  }
}

function verify(file, sourceRevision, { requireReadiness, requireApprovedCriteria, requireBusinessOutcome }) {
  const { verification, evidence } = JSON.parse(readFileSync(file, 'utf8'));
  const scope = verificationScope(verification);
  const { payload } = openSignedEnvelope(evidence, 'negotiated-tls-transition', [scope.coordinator]);
  assert.equal(payload.schemaVersion, 1);
  assert.equal(payload.evidenceClass, 'fixture');
  assert.equal(payload.sourceRevision, sourceRevision);
  if (requireReadiness) assert.ok(payload.delayedWorkflowHealth, 'Missing signed stale cohort checkpoint');
  if (requireApprovedCriteria) assert.ok(payload.approval && payload.approvedReport && payload.approvedHealth, 'Missing signed transition criteria');
  if (requireBusinessOutcome) assert.ok(payload.businessTransition, 'Missing signed transition business outcome checkpoints');
  const businessOutcome = payload.businessTransition && verifyBusinessTransition(payload.businessTransition, scope);
  const summary = verifyTrustExport(payload.report, 'trust-transition', scope);
  const { payload: report } = openSignedEnvelope(payload.report, 'trust-transition', [scope.coordinator]);
  assert.equal(report.purpose, purpose);
  assert.equal(report.workflow.id, workflowId);
  assert.deepEqual(report.selections, selections);
  assert.deepEqual(report.cohorts.map(cohort => cohort.vantage).sort(), [...locations].sort());
  assert.equal(new Set(Object.values(payload.observerIds)).size, locations.length);
  const documents = new Map(payload.probes.map(probe => [hash(probe), probe]));
  assert.equal(documents.size, payload.probes.length);
  if (report.probeReceipts) assert.equal(summary.probeReceiptsVerified, documents.size);
  if (payload.workflowHealth) {
    const coverage = verifyTransitionCoverage(payload.report, payload.workflowHealth, scope);
    assert.equal(coverage.probeReceiptsVerified, documents.size);
    assert.deepEqual(coverage.observerCoverage.map(cohort => cohort.observer).sort(), [...locations].sort());
    if (payload.sshPath) assert.deepEqual(coverage.excludedSshPaths, [payload.sshPath]);
  }
  if (payload.delayedWorkflowHealth) {
    const healthy = verifyTransitionCoverage(payload.report, payload.workflowHealth, scope, undefined, criteria).readiness;
    assert.equal(healthy.status, 'meets-criteria');
    const { payload: health } = openSignedEnvelope(payload.delayedWorkflowHealth, 'workflow-health', [scope.coordinator]);
    const delayed = verifyTransitionCoverage(payload.report, payload.delayedWorkflowHealth, scope, Date.parse(health.at), criteria);
    assert.ok(delayed.observerCoverage.every(cohort => cohort.freshness === 'current'), 'Both cohorts were current at window close');
    const { readiness } = delayed;
    assert.equal(readiness.status, 'hold');
    assert.equal(readiness.workflowHealthStatus, health.state);
    assert.deepEqual(readiness.aggregate, { attempts: 16, successfulAcceptedAttempts: 8, adoptionPercent: 50, meetsTarget: true });
    assert.deepEqual(readiness.cohorts.find(cohort => cohort.observer === 'settlement').reasons, ['stale']);
    assert.deepEqual(readiness.cohorts.find(cohort => cohort.observer === 'storefront').reasons, []);
  }
  if (payload.approval) {
    const { payload: checkpoint } = openSignedEnvelope(payload.approvedHealth, 'workflow-health', [scope.coordinator]);
    const approved = verifyApprovedTransitionCoverage(payload.approvedReport, payload.approvedHealth, payload.approval, scope, Date.parse(checkpoint.at));
    assert.equal(approved.approval.evidenceClass, payload.evidenceClass);
    assert.deepEqual(approved.readiness.criteria, criteria);
    assert.equal(approved.readiness.status, 'meets-criteria');
    const { payload: later } = openSignedEnvelope(payload.delayedWorkflowHealth, 'workflow-health', [scope.coordinator]);
    const delayed = verifyApprovedTransitionCoverage(payload.approvedReport, payload.delayedWorkflowHealth, payload.approval, scope, Date.parse(later.at));
    assert.deepEqual(delayed.approval, approved.approval);
    assert.equal(delayed.readiness.status, 'hold');
    assert.ok(delayed.readiness.aggregate.meetsTarget && delayed.readiness.cohorts.some(cohort => cohort.reasons.includes('stale')));
  }
  for (const cohort of report.cohorts) {
    assert.equal(cohort.path, payload.path);
    assert.equal(cohort.freshness, 'current');
    assert.equal(cohort.coverage, 'complete');
    assert.deepEqual(cohort.counts, {
      attempts: 8, legacy: 2, successor: 2, hybrid: 2, other: 0, unknown: 2, succeeded: 6, failed: 1, inconclusive: 1,
    });
    for (const sample of cohort.samples) {
      const document = documents.get(sample.observationSha256);
      assert.ok(document, 'Missing signed handshake receipt');
      documents.delete(sample.observationSha256);
      const { payload: check, signer } = openSignedEnvelope(document, 'workflow-check', scope.trust.evidenceKeys);
      assert.equal(signer, payload.observerIds[cohort.vantage]);
      assert.equal(check.targetSha256, scope.selected.targetSha256);
      assert.equal(check.workflow, report.workflow.id);
      assert.equal(check.version, report.workflow.version);
      assert.equal(check.policy, report.policy);
      assert.equal(check.lane, report.lane);
      assert.equal(check.path, cohort.path);
      assert.equal(check.vantage, cohort.vantage);
      assert.equal(check.observedAt, sample.at);
      assert.equal(check.transport?.keyExchange?.toLowerCase() ?? null, sample.selection);
      assert.equal(check.trust, { succeeded: 'accepted', failed: 'rejected', inconclusive: 'unknown' }[sample.result]);
      if (sample.result === 'succeeded') {
        assert.equal(check.transport.protocol, 'TLSv1.3');
        assert.equal(check.operation, 'passed');
      }
    }
  }
  assert.equal(documents.size, 0, 'Unused signed handshake receipt');
  console.log(JSON.stringify({ evidenceClass: payload.evidenceClass, sourceRevision, version: report.workflow.version,
    observers: locations, freshnessSeconds: report.maxAgeSeconds, totals: summary.totals,
    ...(payload.approval && { approvedCriteriaVerified: true }),
    ...(businessOutcome && { businessOutcome }),
    ...(payload.delayedWorkflowHealth && { verifiedAggregateWithStaleCohort: true }),
    ...(payload.sshPath && { excludedSshPaths: summary.excludedSshPaths }),
    ...(report.probeReceipts && { probeReceiptsVerified: summary.probeReceiptsVerified }) }));
}

const [mode, file, sourceRevision, ...flags] = process.argv.slice(2);
assert.ok(['--generate', '--verify'].includes(mode) && file &&
  flags.every(flag => ['--require-cohort-readiness', '--require-approved-criteria', '--require-business-outcome'].includes(flag)),
  'Usage: node test/control/negotiated-transition.mjs --generate|--verify evidence.json source-commit [--require-cohort-readiness] [--require-approved-criteria] [--require-business-outcome]');
assert.match(sourceRevision, /^[a-f0-9]{40}$/);
if (mode === '--generate') await generate(file, sourceRevision);
verify(file, sourceRevision, { requireReadiness: mode === '--generate' || flags.includes('--require-cohort-readiness'),
  requireApprovedCriteria: mode === '--generate' || flags.includes('--require-approved-criteria'),
  requireBusinessOutcome: mode === '--generate' || flags.includes('--require-business-outcome') });
