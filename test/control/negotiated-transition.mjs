import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash, generateKeyPairSync } from 'node:crypto';
import { once } from 'node:events';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { setTimeout as delay } from 'node:timers/promises';
import tls from 'node:tls';
import { evidenceKeyId, openSignedEnvelope, seal, target as selectTarget } from '../../src/operator-evidence.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { hash } from '../../src/release-state.mjs';
import { TrustOperations } from '../../src/trust-operations.mjs';
import { runTrustProbe } from '../../src/trust-probe.mjs';
import { transitionReport } from '../../src/trust-transitions.mjs';
import { verifyTransitionCoverage } from '../../src/trust-transition-coverage.mjs';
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
const workflowId = 'checkout';
const targetId = 'transition-fixture';
const body = 'Checkout acknowledged';
const bodySha256 = createHash('sha256').update(body).digest('hex');
const key = () => generateKeyPairSync('ed25519', { privateKeyEncoding: { format: 'pem', type: 'pkcs8' } });
const pub = pair => pair.publicKey.export({ format: 'pem', type: 'spki' });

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
    const observers = new Map(locations.map(location => [location, key()]));
    const manifest = { schemaVersion: 1, targetId, environment: 'loopback-tls-transition', topology: 'operator-runner',
      profile: 'gateway-tls', policySha256: hash('TLS key-establishment transition fixture') };
    const targetSha256 = selectTarget(manifest).targetSha256;
    const verification = { manifest, mode: 'report', coordinatorKey: pub(coordinator), deploymentBinding: null,
      trust: { schemaVersion: 1, environment: manifest.environment, targetSha256, maxObservationAgeSeconds: 120,
        maxApprovalAgeSeconds: 120, evidenceKeys: [...observers.values()].map(pub), approvalKeys: [pub(key())] } };
    const trust = new TrustOperations(database, new Map([[targetId, { ...verificationScope(verification), privateKey: coordinator.privateKey }]]));
    const entry = { id: 'entry:checkout', name: 'Checkout ingress' };
    const owner = { id: 'checkout-support', name: 'Checkout support' };
    const service = { id: 'checkout', name: 'Checkout acknowledgment', ci: { id: 'checkout', support: owner, owner } };
    const path = hash({ from: entry.id, to: service.id });
    const start = Date.now();
    const discovery = trust.discover(targetId, { workflows: [{ id: workflowId, name: 'Checkout', entry: service,
      edges: [{ id: path, from: entry, to: service, sources: ['configured-entry'] }] }] }, start);
    const workflow = trust.confirm(targetId, workflowId, 'fixture-operator', {
      snapshot: hash(discovery), requiredPaths: [path], successCriterion: body, maxAgeSeconds: 120,
      vantages: { [path]: locations.map(id => ({ id, signer: evidenceKeyId(observers.get(id).publicKey) })) },
    }, start);
    const policy = hash('TLS transition rehearsal');
    trust.monitor(targetId, workflowId, 'fixture-operator', { version: workflow.version, policy }, start);
    const probes = [];
    for (const [location, observer] of observers) {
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
    const report = transitionReport(trust, targetId, { workflow: workflowId, purpose, lane: 'live', policy,
      from: new Date(start).toISOString(), to: null, selections, includeReceipts: true }).evidence;
    const scope = verificationScope(verification);
    assert.equal(verifyTrustExport(report, 'trust-transition', scope).probeReceiptsVerified, probes.length);
    const workflowHealth = trust.healthReport(targetId, workflowId);
    assert.equal(verifyTransitionCoverage(report, workflowHealth, scope).observerCoverage.length, locations.length);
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
    const observerIds = Object.fromEntries([...observers].map(([location, pair]) => [location, evidenceKeyId(pair.publicKey)]));
    const evidence = seal({ schemaVersion: 1, kind: 'negotiated-tls-transition', evidenceClass: 'fixture',
      sourceRevision, path, observerIds, report, probes, workflowHealth }, coordinator.privateKey);
    writeFileSync(file, JSON.stringify({ verification, evidence }, null, 2) + '\n');
  } finally {
    tls.DEFAULT_ECDH_CURVE = defaultGroups;
    for (const server of servers) await new Promise(resolve => server.close(resolve));
    database.close();
    rmSync(directory, { recursive: true, force: true });
  }
}

function verify(file, sourceRevision) {
  const { verification, evidence } = JSON.parse(readFileSync(file, 'utf8'));
  const scope = verificationScope(verification);
  const { payload } = openSignedEnvelope(evidence, 'negotiated-tls-transition', [scope.coordinator]);
  assert.equal(payload.schemaVersion, 1);
  assert.equal(payload.evidenceClass, 'fixture');
  assert.equal(payload.sourceRevision, sourceRevision);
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
    ...(report.probeReceipts && { probeReceiptsVerified: summary.probeReceiptsVerified }) }));
}

const [mode, file, sourceRevision, ...extra] = process.argv.slice(2);
assert.ok(['--generate', '--verify'].includes(mode) && file && !extra.length,
  'Usage: node test/control/negotiated-transition.mjs --generate|--verify evidence.json source-commit');
assert.match(sourceRevision, /^[a-f0-9]{40}$/);
if (mode === '--generate') await generate(file, sourceRevision);
verify(file, sourceRevision);
