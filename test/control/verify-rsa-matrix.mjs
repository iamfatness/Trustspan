import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { digest, openSignedEnvelope, readJson, rsaRetirementProfile } from '../../src/operator-evidence.mjs';
import { replay, verificationScope, verifyReleaseExport } from '../../src/release-journal.mjs';
import { hash } from '../../src/release-state.mjs';
import scenario from '../../fixtures/shared-ca-retirement.v1.json' with { type: 'json' };

const [folder, sourceCommit, flag, ...extra] = process.argv.slice(2);
assert.ok(folder && !extra.length && (flag === undefined || flag === '--allow-legacy'),
  'Usage: node test/control/verify-rsa-matrix.mjs rsa-directory source-commit [--allow-legacy]');
assert.match(sourceCommit, /^[a-f0-9]{40}$/);
const ids = scenario.observerLocations;
const policySha256 = digest(readFileSync(new URL('../../' + scenario.policyFile, import.meta.url)));
const manifestSha256 = hash(scenario);
const clusters = new Set();
const trust = new Set();
const challenges = new Set();
const revisions = new Set();
const anchors = new Set();
const legacy = flag === '--allow-legacy';

function evidencePath(name, values) {
  return join(folder, scenario.evidenceFiles[name].replace(/\{(\w+)\}/g, (_, key) => values[key]));
}

for (const target of ids) {
  let independent;
  let overlapScope;
  for (const ordinal of scenario.rehearsals) {
    const location = { target, ordinal };
    const matrix = readJson(evidencePath('matrix', location));
    assert.equal(matrix.ordinal, ordinal);
    assert.equal(matrix.sourceCommit, sourceCommit);
    assert.deepEqual(Object.keys(matrix.continuity), [target]);
    const { namespace, cluster, priorReleases } = matrix.continuity[target];
    assert.match(namespace, /^[a-f0-9]{64}$/);
    assert.match(cluster, /^[a-f0-9]{64}$/);
    assert.equal(priorReleases, (ordinal - 1) * (legacy ? 2 : 3));
    const scope = verificationScope(readJson(evidencePath('scope', location)));
    assert.equal(scope.selected.targetId, target);
    assert.equal(scope.selected.profile, rsaRetirementProfile);
    assert.equal(scope.selected.policySha256, policySha256);
    assert.equal(scope.trust.maxObservationAgeSeconds, scenario.maxObservationAgeSeconds);
    overlapScope ??= scope;
    const identity = { namespace, cluster, target: scope.selected.targetSha256, coordinator: scope.verification.coordinatorKey };
    independent ??= identity;
    assert.deepEqual(identity, independent, 'The staging system or its enrolled identity changed between runs');
    const readRelease = name => {
      const document = readJson(evidencePath(name, location));
      const record = verifyReleaseExport(document, scope);
      const { proposal } = replay(document.events, scope).state;
      assert.equal(proposal.sourceCommit, sourceCommit);
      return { record, proposal };
    };
    const { record: blocked } = readRelease('blocked');
    assert.equal(blocked.status, 'blocked');
    assert.equal(blocked.finding, 'upstream-rsa-retirement');
    const { record: recovered, proposal: corrected } = readRelease('recovered');
    if (!legacy) {
      const { record: stale, proposal } = readRelease('staleClient');
      assert.equal(stale.status, 'blocked');
      assert.equal(stale.finding, 'upstream-tls');
      assert.deepEqual(stale.timeline.map(({ action }) => action), ['propose']);
      const { payload: observation } = openSignedEnvelope(proposal.candidate, 'observation', scope.trust.evidenceKeys);
      assert.equal(observation.checks.find(check => check.id === 'upstream-tls').reason, 'untrusted-chain');
      assert.equal(observation.checks.find(check => check.id === 'client-tls').verdict, 'pass');
      assert.equal(proposal.baselineGit, corrected.baselineGit);
      assert.notEqual(proposal.candidateGit, corrected.candidateGit);
      assert.ok(stale.timeline[0].at < recovered.timeline[0].at);
    }
    assert.equal(recovered.status, 'rolled-back');
    assert.deepEqual(recovered.timeline.map(({ action }) => action),
      ['propose', 'approve', 'promote', 'receipt', 'observe', 'observe', 'rollback', 'receipt', 'observe']);
  }
  verifyOverlap(target, overlapScope);
  clusters.add(independent.cluster);
  trust.add(independent.coordinator);
}
assert.equal(clusters.size, ids.length, 'The targets share a Kubernetes control plane');
assert.equal(trust.size, ids.length, 'The targets share a signing identity');

function verifyOverlap(target, scope) {
  const roots = new Map();
  let firstObservedAt;
  let lastObservedAt;
  for (const [phase, authentication, cohort] of scenario.phases) {
    const document = readJson(evidencePath('overlap', { target, phase }));
    let evidence = document;
    if (!legacy || Object.hasOwn(document, 'signature')) {
      const { payload } = openSignedEnvelope(document, 'acceptance-trust-overlap', scope.trust.evidenceKeys);
      assert.equal(payload.schemaVersion, 1);
      assert.equal(payload.evidenceClass, scenario.evidenceClass);
      assert.equal(payload.manifestSha256, manifestSha256);
      assert.equal(payload.location, target);
      assert.equal(payload.phase, phase);
      assert.equal(payload.sourceRevision, sourceCommit);
      const observedAt = Date.parse(payload.observedAt);
      assert.ok(Number.isFinite(observedAt) && (lastObservedAt === undefined || lastObservedAt < observedAt));
      firstObservedAt ??= observedAt;
      lastObservedAt = observedAt;
      assert.ok(lastObservedAt - firstObservedAt <= scenario.maxObservationAgeSeconds * 1000);
      evidence = payload.observation;
    }
    assert.equal(evidence.schemaVersion, 1);
    assert.equal(evidence.targetSha256, scope.selected.targetSha256);
    assert.match(evidence.challenge, /^[a-f0-9]{32}$/);
    assert.match(evidence.revision, /^[a-f0-9]{64}$/);
    assert.ok(!challenges.has(evidence.challenge), target + ' reused an observation challenge');
    assert.ok(!revisions.has(evidence.revision), target + ' reused a route or trust bundle revision');
    challenges.add(evidence.challenge);
    revisions.add(evidence.revision);
    const checks = new Map(evidence.checks.map(check => [check.id, check]));
    assert.equal(evidence.checks.length, scenario.requiredChecks.length);
    assert.deepEqual([...checks.keys()].sort(), [...scenario.requiredChecks].sort());
    assert.equal(checks.get('client-tls')?.verdict, 'pass');
    if (authentication === null) {
      assert.equal(checks.get('upstream-tls')?.verdict, 'fail');
      assert.equal(checks.get('upstream-tls')?.reason, 'untrusted-chain');
      assert.equal(checks.get('workload')?.verdict, 'fail');
    } else {
      assert.equal(checks.get('upstream-tls')?.verdict, 'pass');
      assert.equal(checks.get('workload')?.verdict, 'pass');
      const observed = evidence.authentication.upstream;
      assert.equal(observed.status, authentication);
      assert.equal(observed.complete, true);
      const anchor = observed.chain.find(entry => entry.role === 'anchor')?.sha256;
      assert.match(anchor, /^(?:[A-F0-9]{2}:){31}[A-F0-9]{2}$/);
      if (roots.has(cohort)) assert.equal(anchor, roots.get(cohort));
      else roots.set(cohort, anchor);
    }
  }
  assert.notEqual(roots.get('old'), roots.get('new'), 'Trust retirement requires a distinct replacement anchor');
  for (const anchor of roots.values()) {
    assert.ok(!anchors.has(anchor), target + ' reused the other staging cluster’s trust anchor');
    anchors.add(anchor);
  }
}

console.log(legacy
  ? 'Verified signed rehearsals and checked trust-overlap observations in legacy mode for owned staging.'
  : 'Verified signed rehearsals and signed trust-overlap observations per independent owned staging cluster.');
