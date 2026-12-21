import assert from 'node:assert/strict';
import { createPublicKey, verify, X509Certificate } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { openSignedEnvelope } from '../src/operator-evidence.mjs';
import { verificationScope } from '../src/release-journal.mjs';
import { issuerApproval } from '../src/trust-issuer-actions.mjs';
import { verifyTrustExport } from '../src/trust-verify.mjs';
import { verifyTransitionCoverage } from '../src/trust-transition-coverage.mjs';
import { verifyGraphSourceRecovery } from '../src/trust-graph-source-review.mjs';
import { verifyFederatedCache } from '../src/trust-federated-cache.mjs';
import { verifyReloadReview } from '../src/trust-reload-review.mjs';
import { verifyPartnerOutage } from './control/verify-partner-outage.mjs';
import { verifyArtifactRecovery, verifyEmergencyRotation } from './control/verify-recovery-scenarios.mjs';
import { verifyDelegatedAction } from './control/verify-delegated-action.mjs';
import { verifyMonitoringArchive } from './control/verify-monitoring-archive.mjs';
import { scenarios, scenarioStatus } from '../site/demo/workspace-data.mjs';
import { verifyDeployment } from '../src/trust-certificate-deployment.mjs';
import { verifyPilotReviewReceipt } from '../src/trust-pilot-review-receipt.mjs';
import { verifyPartnerFixture } from '../site/demo/partner-review.mjs';
import { cyclonedxImportRehearsal } from '../site/cyclonedx-import-rehearsal.mjs';
import { algorithmMigrationReplay, impactLookupReplay } from '../site/demo/impact-lookup-replay.mjs';

const { default: site } = await import(pathToFileURL(process.argv[2]).href);
const get = path => site.fetch(new Request('https://trustspan.app' + path));
// Every HTML page allows its own scripts, Cloudflare Web Analytics, and Cloudflare's injected inline script via a fresh nonce.
const scriptPolicy = /script-src 'self' 'nonce-[A-Za-z0-9+/]{22}==' https:\/\/static\.cloudflareinsights\.com; connect-src 'self'/;
const withoutNonce = policy => policy.replace(/'nonce-[^']+'/, "'nonce'");
const withoutAnalytics = policy => policy.replace(' https://static.cloudflareinsights.com', '');
const checker = get('/site-check/');
assert.equal(checker.status, 200);
assert.match(await checker.text(), /<form action="\/site-check\/#results-title" method="get"/);
assert.match(checker.headers.get('content-security-policy'), /form-action 'self'/);
assert.equal(get('/site-check').headers.get('location'), 'https://trustspan.app/site-check/');
const realFetch = globalThis.fetch;
try {
  let unavailable = false;
  let probeHost = 'example.com';
  let empty = false;
  const calls = [];
  globalThis.fetch = async (target, options) => {
    const url = new URL(target);
    assert.equal(options.redirect, 'manual');
    calls.push(url.hostname);
    if (url.hostname === 'dns.google') {
      assert.equal(url.searchParams.get('name'), 'example.com');
      if (url.searchParams.get('type') === 'AAAA') return Response.json({ Status: 0 });
      return Response.json({ Status: 0, Answer: [{ type: 1, data: '192.0.2.5' }] });
    }
    if (url.hostname === 'probe.example.com') {
      assert.equal(url.pathname, '/v1/post-quantum');
      assert.equal(url.searchParams.get('host'), 'example.com');
      assert.equal(options.headers.Authorization, 'Bearer fixture-probe-token');
      return Response.json({ schema: 'trustspan-public-pq-1', host: probeHost, port: 443,
        observedAt: '2026-12-04T12:00:00Z', hybrid: { state: 'observed', group: 'X25519MLKEM768' },
        classical: { state: 'unknown' } });
    }
    assert.equal(url.hostname, 'crt.sh');
    assert.equal(url.searchParams.get('q'), 'example.com');
    if (unavailable) return new Response('upstream unavailable', { status: 503 });
    if (empty) return Response.json([]);
    const current = { name_value: 'example.com', issuer_name: 'CN=<Example Issuer>', serial_number: '1',
      id: 123, not_after: new Date(Date.now() + 86400000).toISOString() };
    return Response.json([current, { ...current, id: 124 }, { ...current, id: 125, name_value: 'other.example.com' }]);
  };
  for (const rejected of ['127.0.0.1', 'example.com:8443', 'https://user@example.com', 'device.internal', '<script>bad</script>']) {
    const response = await get('/site-check/?host=' + encodeURIComponent(rejected));
    assert.equal(response.status, 400);
    const page = await response.text();
    assert.match(page, /Enter a public website address/);
    // The field keeps what was typed (escaped), is marked invalid, and names the problem.
    assert.match(page, /aria-invalid="true" aria-describedby="site-host-error"/);
    assert.match(page, /<p class="field-error" id="site-host-error">[^<]+<\/p>/);
    assert.doesNotMatch(page, /<script>bad/);
  }
  assert.match(await (await get('/site-check/?host=' + encodeURIComponent('example.com:8443'))).text(), /value="example\.com:8443"[^>]*>[\s\S]*Remove the port number \(:8443\)/);
  assert.doesNotMatch(await get('/site-check/').text(), /__SITE_CHECK_/);
  assert.equal(calls.length, 0);
  const result = await get('/site-check/?host=' + encodeURIComponent('https://Example.com/path'));
  assert.equal(result.status, 200);
  assert.equal(result.headers.get('cache-control'), 'private, no-store');
  assert.equal(result.headers.get('referrer-policy'), 'no-referrer');
  const body = await result.text();
  assert.match(body, /Results for example\.com/);
  assert.match(body, /<h3>Post-quantum TLS<\/h3>.*<strong>example\.com<\/strong> under Website support/);
  assert.match(body, /href="https:\/\/radar\.cloudflare\.com\/post-quantum" target="_blank" rel="noopener noreferrer">Open the post-quantum TLS test/);
  assert.match(body, /192\.0\.2\.5/);
  assert.match(body, /No address records found/);
  assert.equal(body.match(/&lt;Example Issuer&gt;/g)?.length, 1);
  assert.deepEqual(calls.sort(), ['crt.sh', 'dns.google', 'dns.google']);
  unavailable = true;
  assert.match(await (await get('/site-check/?host=example.com')).text(), /transparency lookup is unavailable/);
  unavailable = false;
  empty = true;
  assert.match(await (await get('/site-check/?host=example.com')).text(), /No unexpired exact-host matches/);
  const head = site.fetch(new Request('https://trustspan.app/site-check/?host=example.com', { method: 'HEAD' }));
  assert.equal(await head.text(), '');
  assert.equal(calls.length, 9);
  const env = { TRUSTSPAN_PQ_PROBE_ORIGIN: 'https://probe.example.com', TRUSTSPAN_PQ_PROBE_TOKEN: 'fixture-probe-token' };
  const measured = () => site.fetch(new Request('https://trustspan.app/site-check/?host=example.com'), env);
  const native = await (await measured()).text();
  assert.match(native, /X25519MLKEM768 negotiated/);
  assert.match(native, /<dt>Classical TLS 1\.3<\/dt><dd>Inconclusive/);
  assert.match(native, /Measured by Trustspan on the public TLS endpoint/);
  assert.doesNotMatch(native, /fixture-probe-token/);
  probeHost = 'wrong.example.com';
  const mismatched = await (await measured()).text();
  assert.doesNotMatch(mismatched, /X25519MLKEM768 negotiated/);
  assert.match(mismatched, /The native Trustspan check is unavailable/);
} finally {
  globalThis.fetch = realFetch;
}
const evidence = get('/evidence/');
assert.equal(evidence.status, 200);
const html = await evidence.text();
const evidenceDirectory = new URL('../site/evidence/', import.meta.url);
for (const filename of readdirSync(evidenceDirectory).filter(name => name.endsWith('.json'))) {
  const route = '/evidence/' + filename;
  const response = get(route);
  assert.equal(response.status, 200, route);
  assert.equal(response.headers.get('content-type'), 'application/json; charset=utf-8', route);
  assert.deepEqual(Buffer.from(await response.arrayBuffer()), readFileSync(new URL(filename, evidenceDirectory)), route);
}
assert.match(html, /href="\/evidence\/partner-order-review\.json" download/);
const partnerReview = await get('/evidence/partner-order-review.json').json();
const fixtureSource = '24172e11ae3bbccc0f4d225ea8cc4bcefae01e84';
const replay = verifyPilotReviewReceipt(partnerReview.receipt, partnerReview.bundle, verificationScope(partnerReview.verification),
  partnerReview.reviewerPublicKey, { requireNoticeSequence: true, requireDiscoveryCheckpoints: true, requireReviewedPaths: true,
    sourceCommit: fixtureSource });
assert.deepEqual(await verifyPartnerFixture(partnerReview), replay.review);
assert.equal(replay.evidenceClass, 'fixture');
assert.equal(replay.review.pendingOrder.acknowledgment, 'missing');
assert.equal(replay.review.pendingTraceCoverage.status, 'unknown');
const { baseline: pilotBaseline, pending: pilotPending, recovery: pilotRecovery } = replay.review.dependencyQueries;
assert.equal(pilotBaseline.discovery.coverage.status, 'current');
assert.deepEqual(pilotPending.discovery.coverage, { status: 'partial', reason: 'sampled' });
for (const discovery of [pilotPending.discovery, pilotRecovery.discovery, replay.review.certificateImpact.discovery]) {
  assert.equal(discovery.configurationSha256, pilotBaseline.discovery.configurationSha256);
}
assert.equal(replay.review.approvedRouting.handoffRecovery.status, 'confirmed');
assert.equal(replay.review.routingPreflight.status, 'matched');
assert.deepEqual(replay.review.routingPreflight.checks.map(item => item.role), ['primary', 'backup', 'handoff']);
assert.ok(replay.review.routingPreflight.at <= replay.review.openingFailure.observedAt);
assert.equal(replay.review.evidenceSha256.baselineRouting, replay.review.routingPreflight.receiptSha256);
assert.deepEqual(replay.review.certificateImpact.tlsCertificateRoles, ['tls-server-certificate']);
const [internalCertificateGap] = replay.review.certificateImpact.tlsCertificateCoverageGaps;
assert.equal(internalCertificateGap.vantage, 'internal-order-observer');
assert.equal(internalCertificateGap.owner.name, 'order operations');
assert.equal(internalCertificateGap.certificateRole, 'tls-server-certificate');
assert.deepEqual(replay.review.noticeSequence, { opening: 1, pendingThrough: 2, recovery: 3 });
assert.equal(replay.review.controlCoverage.applicationOutcomeVerified, true);
assert.equal(replay.review.internalObserverGap.status, 'stale');
assert.equal(replay.review.cbomCoverage.unknownPairs, 1);
assert.equal(replay.review.dependencyQueries.recovery.paths.internal.confidence, 'potential');
for (const field of ['review', 'bundle', 'verification']) {
  await assert.rejects(verifyPartnerFixture({ ...partnerReview, [field]: { ...partnerReview[field], changed: true } }),
    /Fixture files differ from the signed review/);
}
const signature = partnerReview.receipt.signature.replace(/^./, first => first === 'A' ? 'B' : 'A');
await assert.rejects(verifyPartnerFixture({ ...partnerReview, receipt: { ...partnerReview.receipt, signature } }),
  /Invalid fixture review signature/);
const reviewDashboard = await get('/demo/dashboard/').text();
assert.match(reviewDashboard, /id="partner-review-load"/);
assert.match(reviewDashboard, /href="\/evidence\/partner-order-review\.json" download/);
assert.equal(get('/demo/partner-review.mjs').status, 200);

assert.match(html, /href="\/evidence\/partner-order-outage\.json"/);
const partnerOutageResponse = get('/evidence/partner-order-outage.json');
assert.equal(partnerOutageResponse.status, 200);
const partnerOutage = verifyPartnerOutage(await partnerOutageResponse.json(), 'dba393dcc96720f9bb7a7818f5b8736163320260', true);
const digiLifecyclePath = '/evidence/digicert-lifecycle.json';
assert.ok(html.includes('href="' + digiLifecyclePath + '"'));
const digiLifecycle = await get(digiLifecyclePath).json();
const digiLifecycleScope = verificationScope(digiLifecycle.verification);
const digiSigned = stage => openSignedEnvelope(digiLifecycle[stage], 'issuer-action-report', [digiLifecycleScope.coordinator]).payload;
for (const stage of ['reissued', 'revoked']) {
  assert.equal(digiSigned(stage).status, 'provider-applied');
  assert.equal(digiSigned(stage).client, 'verified');
}
assert.equal(digiSigned('revoked').proposal.replacementFingerprint, digiSigned('reissued').providerResult.fingerprint);
assert.ok(digiSigned('revoked').preparation.length);
assert.equal(partnerOutage.evidenceClass, 'fixture');
for (const field of ['recoveryVerified', 'observerGapVerified', 'pendingTraceCoverageVerified', 'signedEnrollmentVerified',
  'connectorPreflightsVerified']) assert.equal(partnerOutage[field], true, field);
const transitionPath = '/evidence/negotiated-transition.json';
assert.ok(html.includes('href="' + transitionPath + '"'));
const transitionFixture = await get(transitionPath).json();
const transitionScope = verificationScope(transitionFixture.verification);
const { payload: negotiated } = openSignedEnvelope(transitionFixture.evidence, 'negotiated-tls-transition', [transitionScope.coordinator]);
assert.equal(negotiated.evidenceClass, 'fixture');
assert.equal(negotiated.sourceRevision, 'dba393dcc96720f9bb7a7818f5b8736163320260');
const transitionTotals = verifyTrustExport(negotiated.report, 'trust-transition', transitionScope).totals;
assert.deepEqual(transitionTotals, { attempts: 16, failed: 2, hybrid: 4, inconclusive: 2, legacy: 4, other: 0, succeeded: 12, successor: 4, unknown: 4 });
const transitionCoverage = verifyTransitionCoverage(negotiated.report, negotiated.workflowHealth, transitionScope);
assert.equal(transitionCoverage.probeReceiptsVerified, 16);
assert.deepEqual(transitionCoverage.observerCoverage.map(row => row.observer).sort(), ['settlement', 'storefront']);
assert.match(html, /href="\/evidence\/tls-transition-order-readiness\.json" download/);
const readinessResponse = get('/demo/transition-readiness.json');
assert.equal(readinessResponse.status, 200);
const readinessDemo = await readinessResponse.json();
assert.equal(readinessDemo.evidenceClass, 'fixture');
assert.equal(readinessDemo.workflow, 'checkout-migration');
assert.deepEqual(Object.keys(readinessDemo.checkpoints), ['failed', 'pending', 'recovered', 'cutoff', 'differentOrder']);
const expectedReadiness = {
  failed: ['hold', 'failed'], pending: ['hold', 'unverified'], recovered: ['meets-criteria', 'passed'],
  cutoff: ['hold', 'unverified'], differentOrder: ['hold', 'unverified'],
};
for (const [name, [status, applicationOutcome]] of Object.entries(expectedReadiness)) {
  const checkpoint = readinessDemo.checkpoints[name];
  assert.equal(checkpoint.aggregate.adoptionPercent, 100, name);
  assert.equal(checkpoint.criteria.minimumAdoptionPercent, 100, name);
  assert.equal(checkpoint.status, status, name);
  assert.equal(checkpoint.cohorts.find(cohort => cohort.observer === 'settlement').applicationOutcome, applicationOutcome, name);
  assert.equal(checkpoint.cohorts.find(cohort => cohort.observer === 'storefront').applicationOutcome, 'passed', name);
}
assert.equal(readinessDemo.checkpoints.cutoff.assessedAt, readinessDemo.window.to);
assert.ok(readinessDemo.checkpoints.recovered.assessedAt > readinessDemo.window.to);
const archivePath = '/evidence/monitoring-archive-restore.json';
assert.ok(html.includes('href="' + archivePath + '"'));
const archive = verifyMonitoringArchive(await get(archivePath).json(), '8c6e0557901bda40604a17898696a6b0f71b9681');
assert.deepEqual(archive.targets, ['external', 'internal']);
assert.equal(archive.recoveryVerified, true);
const graphPath = '/evidence/graph-source-refresh.json';
const reloadPath = '/evidence/process-reload-drill.json';
for (const route of [graphPath, reloadPath]) assert.ok(html.includes('href="' + route + '"'));
const graphEvidence = await get(graphPath).json();
const graphScope = verificationScope(graphEvidence.verification);
const { payload: graph } = openSignedEnvelope(graphEvidence.evidence, 'graph-source-refresh', [graphScope.coordinator]);
assert.equal(graph.evidenceClass, 'fixture');
assert.equal(graph.sourceRevision, 'dba393dcc96720f9bb7a7818f5b8736163320260');
const sourceRecovery = verifyGraphSourceRecovery('mesh-east', {
  baseline: graph.beforeExpiry, expired: graph.stale, restored: graph.restored,
}, graphScope);
assert.ok(sourceRecovery.relationships.some(item => item.relation === 'publishes-to'));
assert.equal(verifyTrustExport(graph.forward, 'trust-graph-impact', graphScope).queryMeasurement.includedWorkflows, 1);
const reloadEvidence = await get(reloadPath).json();
const reloadScope = verificationScope(reloadEvidence.verification);
const { payload: reload } = openSignedEnvelope(reloadEvidence.evidence, 'process-reload-drill', [reloadScope.coordinator]);
assert.equal(reload.evidenceClass, 'fixture');
assert.equal(reload.sourceRevision, graph.sourceRevision);
const reloadReview = verifyReloadReview({
  schemaVersion: 1, workflow: reload.workflow, version: reload.version, policy: reload.policy,
  consumer: reload.consumer, previousDigest: reload.oldDigest, replacementDigest: reload.newDigest,
}, { before: reload.states.awaitingLoad, after: reload.states.ready, beforeImpact: reload.impact.before, afterImpact: reload.impact.after }, reloadScope);
assert.deepEqual(reloadReview.remainingImpact.map(item => item.supportGroup), ['partner-support']);
assert.equal(verifyTrustExport(reload.states.lostCollector, 'trust-consumer-report', reloadScope).ready, 0);
assert.match(html, /href="\/evidence\/staging-manual-pin\.json" download/);
const manualDemo = await get('/demo/manual-reload.json').json();
assert.equal(manualDemo.evidenceClass, 'owned-staging');
assert.equal(manualDemo.workflow, 'manual-pin-checkout');
const { waiting: manualWaiting, earlyProbe: manualEarly, differentLeaf: manualPrevious, recovered: manualRecovery } = manualDemo.checkpoints;
assert.equal(manualWaiting.stageStatus, 'loaded-different-digest');
assert.equal(manualWaiting.outcome, 'unverified');
assert.equal(manualWaiting.timing.reloadMs, null);
assert.equal(manualWaiting.timing.firstUseMs, null);
assert.match(manualEarly.reason, /predates the replacement load/);
assert.match(manualPrevious.reason, /different certificate from the exercised pin/);
for (const checkpoint of [manualEarly, manualPrevious]) {
  assert.equal(checkpoint.stageStatus, 'ready');
  assert.equal(checkpoint.outcome, 'unverified');
  assert.equal(checkpoint.timing.firstUseMs, manualRecovery.timing.firstUseMs);
}
assert.equal(manualRecovery.outcome, 'passed');
assert.equal(manualRecovery.supportGroup, 'checkout-support');
assert.ok(Number.isInteger(manualRecovery.timing.firstUseMs));
const cyclonedxPath = '/evidence/staging-cyclonedx-import.json';
assert.ok(html.includes('href="' + cyclonedxPath + '" download'));
assert.ok(html.includes('href="/demo/dashboard/#coverage?review=cyclonedx"'));
const cyclonedxEvidence = await get(cyclonedxPath).json();
const cyclonedxDemo = await get('/demo/cyclonedx-import.json').json();
assert.deepEqual(cyclonedxDemo, cyclonedxImportRehearsal(cyclonedxEvidence));
assert.equal(cyclonedxDemo.evidenceClass, 'owned-staging');
const { earlyProbe: firstKey, differentLeaf: previousKey, unknownPublicKey: missingKey, recovered: reusedKey } = cyclonedxDemo.checkpoints;
assert.equal(firstKey.publicKeySha256, reusedKey.publicKeySha256);
assert.notEqual(firstKey.certificateSha256, reusedKey.certificateSha256);
assert.notEqual(previousKey.publicKeySha256, reusedKey.publicKeySha256);
assert.equal(missingKey.tlsServerKeyCoverage, 'unknown');
assert.equal(missingKey.certificateSha256, firstKey.certificateSha256);
assert.equal(Object.hasOwn(missingKey, 'publicKeySha256'), false);
const wrongSelection = structuredClone(cyclonedxEvidence);
wrongSelection.cbomImport.componentRefs = ['previous-leaf'];
assert.throws(() => cyclonedxImportRehearsal(wrongSelection));
const wrongSource = structuredClone(cyclonedxEvidence);
wrongSource.cbomImport.bom.version++;
assert.throws(() => cyclonedxImportRehearsal(wrongSource), /imported selection differs from signed workflow health/);
const upgradePath = '/evidence/coordinator-upgrade.json';
assert.ok(html.includes('href="' + upgradePath + '"'));
const upgradeEvidence = await get(upgradePath).json();
const upgradeScope = verificationScope(upgradeEvidence.verification);
const { payload: upgrade } = openSignedEnvelope(upgradeEvidence.evidence, 'coordinator-upgrade', [upgradeScope.coordinator]);
assert.equal(upgrade.evidenceClass, 'owned-staging');
assert.equal(upgrade.sourceRevision, graph.sourceRevision);
assert.deepEqual(upgrade.before, upgrade.after);
assert.equal(verifyTrustExport(upgrade.workflow.recovered, 'trust-incident', upgradeScope).recoveryVerified, true);
const { payload: upgradePending } = openSignedEnvelope(upgrade.workflow.pending, 'workflow-health', [upgradeScope.coordinator]);
assert.equal(upgradePending.incident.open, true);
const cachePath = '/evidence/federated-verifier-refresh.json';
assert.ok(html.includes('href="' + cachePath + '"'));
const cacheEvidence = await get(cachePath).json();
const cacheScope = verificationScope(cacheEvidence.verification);
const { payload: cache } = openSignedEnvelope(cacheEvidence.evidence, 'federated-verifier-refresh', [cacheScope.coordinator]);
assert.equal(cache.evidenceClass, 'fixture');
assert.equal(cache.sourceRevision, graph.sourceRevision);
assert.deepEqual(verifyFederatedCache(cache.staleCacheEvidence, cache.stale, cacheScope).credentials, [cache.retiredCredentialSha256]);
assert.ok(verifyFederatedCache(cache.refreshedCacheEvidence, cache.awaitingOutcome, cacheScope).credentials.includes(cache.successorCredentialSha256));
assert.equal(verifyTrustExport(cache.recovered, 'trust-incident', cacheScope).recoveryVerified, true);
assert.match(html, /href="\/evidence\/delegated-agent-action\.json"/);
const delegatedAction = get('/evidence/delegated-agent-action.json');
assert.equal(delegatedAction.status, 200);
assert.deepEqual(verifyDelegatedAction(await delegatedAction.json()),
  { workflow: 'checkout', controlStayedHealthy: true, retiredGrantRejected: true, recoveryVerified: true });
const federatedAccessPath = '/evidence/federated-access-checkout.json';
assert.ok(html.includes('href="' + federatedAccessPath + '"'));
const federatedAccessResponse = get(federatedAccessPath);
assert.equal(federatedAccessResponse.status, 200);
const federatedAccess = await federatedAccessResponse.json();
const federatedAccessScope = verificationScope(federatedAccess.verification);
const verifiedFederatedAccess = verifyTrustExport(federatedAccess.report, 'trust-incident', federatedAccessScope,
  new Map(), Date.parse(federatedAccess.verifiedAt));
assert.equal(verifiedFederatedAccess.recoveryVerified, true);
const { payload: federatedIncident } = openSignedEnvelope(federatedAccess.report, 'trust-incident', [federatedAccessScope.coordinator]);
assert.ok(federatedIncident.checks.at(-1).paths.some(path => path.decisions?.some(item =>
  item.decision?.profile === 'federated-session' && item.purpose === 'retirement' && item.status === 'rejected')));
for (const [name, verify] of [['emergency-rotation', verifyEmergencyRotation], ['artifact-recovery', verifyArtifactRecovery]]) {
  const reportPath = '/evidence/' + name + '.json';
  assert.ok(html.includes('href="' + reportPath + '"'));
  const response = get(reportPath);
  assert.equal(response.status, 200);
  const emergency = name === 'emergency-rotation';
  const expectedSource = emergency ? '0fef23caa499c944bcc30e0fa12a09f405798e1a' : 'dba393dcc96720f9bb7a7818f5b8736163320260';
  const result = verify(await response.json(), expectedSource, { requireSignedCbom: true, requireEmergencyDispatch: emergency });
  assert.equal(result.scenario, name);
  if (emergency) {
    assert.equal(result.signedInventoriesVerified, 4);
    assert.equal(result.expiredExceptionWithdrawalVerified, true);
    assert.equal(result.emergencyWaveDispatchesVerified, 2);
  }
}
assert.match(html, /href="\/evidence\/v0\.2-baseline\.json"/);
assert.match(html, /href="\/evidence\/v0\.2-regression\.json"/);
const baseline = await get('/evidence/v0.2-baseline.json').json();
const regression = await get('/evidence/v0.2-regression.json').json();
assert.equal(baseline.verdict, 'pass');
assert.equal(regression.verdict, 'fail');
assert.equal(regression.comparison.baselineRunId, baseline.runId);
const delta = regression.comparison.differences.find(rule => rule.id === 'rotation.retired-credential-denied');
assert.equal(delta.previous.observed.status, 403);
assert.equal(delta.current.observed.status, 201);
assert.equal(delta.current.observed.commits, 1);
console.log('Public baseline and regression are linked and refer to the same comparison.');

const home = await get('/').text();
assert.match(home, /href="\/demo\/dashboard\/">Try the demo<\/a>/);
assert.match(home, /class="button primary" href="\/demo\/dashboard\/">Try the demo<\/a>\s*<a class="button secondary" href="\/evidence\/#release-candidate">Verify the release<\/a>/);
assert.match(home, /class="status-note"><strong>Stable release<\/strong>/);
assert.match(home, /href="\/demo\/dashboard\/#coverage"/);
assert.match(home, /href="\/demo\/dashboard\/#delegated-agent"/);
const dashboard = get('/demo/dashboard/');
assert.equal(dashboard.status, 200);
assert.equal(get('/demo/dashboard').headers.get('location'), 'https://trustspan.app/demo/dashboard/');
assert.match(dashboard.headers.get('Content-Security-Policy'), scriptPolicy);
const dashboardHtml = await dashboard.text();
assert.match(dashboardHtml, /id="workspace-title" tabindex="-1">Trust dashboard/);
assert.match(dashboardHtml, /href="\/demo\/" id="checkout-feature-action">Work the checkout incident/);
const featuredWalkthroughs = /<section class="workspace-feature"[^>]*>([\s\S]*?)<\/section>/.exec(dashboardHtml)?.[1];
const walkthroughCatalog = /<details class="workspace-walkthroughs">([\s\S]*?)<\/details>/.exec(dashboardHtml)?.[1];
assert.equal(featuredWalkthroughs?.match(/<a /g)?.length, 3);
assert.ok(featuredWalkthroughs.includes('href="#impact-lookup"'));
assert.equal(walkthroughCatalog?.match(/<a /g)?.length, 14);
assert.ok(featuredWalkthroughs.includes('href="#certificate-lifecycle"'));
const lifecycleScenario = scenarios.find(scenario => scenario.id === 'certificate-lifecycle');
assert.deepEqual(lifecycleScenario.milestones.map(([name]) => name), ['Discovery', 'Issuance', 'Replacement', 'Rollback']);
assert.equal(scenarioStatus(lifecycleScenario, { 'certificate-lifecycle': 6 }).tone, 'blocked');
assert.match(scenarioStatus(lifecycleScenario, { 'certificate-lifecycle': 8 }).status, /renewal still due/);
for (const [, href] of lifecycleScenario.supportingEvidence) assert.equal(get(href).status, 200);

assert.match(get('/demo/workspace.mjs').headers.get('Content-Type'), /^text\/javascript/);
assert.match(get('/demo/workspace-data.mjs').headers.get('Content-Type'), /^text\/javascript/);
assert.match(dashboardHtml, /href="#integrations">Explore integration records<\/a>/);
assert.match(dashboardHtml, /href="#partner">Recover a pending partner order<\/a>/);
assert.match(dashboardHtml, /href="#transition">TLS transition<\/a>/);
assert.match(dashboardHtml, /href="#coverage">Trust coverage<\/a>/);
assert.match(dashboardHtml, /href="#impact-lookup">Rotation impact<\/a>/);
assert.match(dashboardHtml, /id="workspace-impact-lookup"/);
assert.doesNotMatch(dashboardHtml, /installed coordinator verified/);
for (const id of ['coverage-cbom', 'coverage-migration', 'coverage-portfolio']) {
  const walkthrough = new RegExp('<section class="incident-detail coverage-walkthrough" id="' + id + '"[\\s\\S]*?<details class="coverage-evidence"[^>]*>\\s*<summary>Inspect evidence</summary>').exec(dashboardHtml);
  assert.ok(walkthrough, id + ' keeps its evidence behind an Inspect evidence disclosure');
}
for (const id of ['partner-review-load', 'portfolio-fixture-checkpoint', 'graph-fixture-checkpoint', 'reload-fixture-checkpoint',
  'manual-reload-checkpoint', 'cyclonedx-fixture-checkpoint', 'cbom-fixture-checkpoint', 'cache-fixture-checkpoint']) {
  assert.ok(dashboardHtml.includes('id="' + id + '"'), id + ' stays reachable in Trust coverage');
}
assert.equal(get('/demo/rotation-walkthroughs.mjs').status, 200);
const impactEvidenceResponse = get('/demo/impact-lookup-evidence.json');
assert.equal(impactEvidenceResponse.status, 200);
assert.ok(dashboardHtml.includes('href="/demo/impact-lookup-evidence.json" download'));
const impactEvidence = await impactEvidenceResponse.json();
assert.equal(impactEvidence.evidenceClass, 'fixture');
const impactDemo = await get('/demo/impact-lookup.json').json();
assert.deepEqual(impactDemo, impactLookupReplay(impactEvidence));
const impactById = new Map(impactDemo.lookups.map(lookup => [lookup.id, lookup]));
assert.deepEqual([...impactById.keys()], ['certificate', 'tls-server-key', 'ca-bundle', 'ssh-user-ca', 'federated-signing-key',
  'webhook-signing-key', 'artifact-signing-key', 'unseen-certificate']);
for (const lookup of impactDemo.lookups) {
  const scope = verificationScope(impactEvidence.lookups[lookup.id].verification);
  const verified = verifyTrustExport(impactEvidence.lookups[lookup.id].report, 'trust-target-graph-impact', scope);
  assert.equal(lookup.matched, verified.matched, lookup.id);
  assert.equal(lookup.workflows.length, verified.workflowDependencies.length, lookup.id);
  assert.ok(lookup.query.elapsedMicros > 0, lookup.id);
}
const certificateImpact = impactById.get('certificate');
assert.deepEqual(certificateImpact.workflows.map(row => [row.name, row.role, row.confidence]),
  [['Checkout', 'TLS trust anchor', 'Confirmed'], ['Returns', 'TLS certificate', 'Potential']]);
assert.deepEqual(certificateImpact.unknown.map(gap => [gap.name, gap.observer, gap.owner]), [['Returns', 'west-client', 'Returns processor support']]);
assert.match(certificateImpact.next, /^Hold the change/);
assert.equal(impactById.get('unseen-certificate').matched, 0);
assert.equal(impactById.get('unseen-certificate').unknown.length, 4);
assert.deepEqual(impactById.get('webhook-signing-key').bindings[0].facts.find(([label]) => label === 'Last attempt'), ['Last attempt', 'denied · retired-credential']);
assert.equal(impactById.get('ssh-user-ca').coverageReported, false);
const tamperedImpact = structuredClone(impactEvidence);
tamperedImpact.lookups.certificate.report.signature = tamperedImpact.lookups['tls-server-key'].report.signature;
assert.throws(() => impactLookupReplay(tamperedImpact));
const migrationEvidence = await get('/demo/algorithm-migration-evidence.json').json();
const migrationDemo = await get('/demo/algorithm-migration.json').json();
assert.deepEqual(migrationDemo, algorithmMigrationReplay(migrationEvidence));
const migrationLookups = new Map(migrationDemo.rows.flatMap(row => row.lookups).map(lookup => [lookup.id, lookup]));
assert.equal(migrationLookups.size, 11);
assert.ok(dashboardHtml.includes('Run 11 recorded lookups'));
assert.deepEqual([migrationLookups.get('ssh-hybrid-earlier').matched, migrationLookups.get('ssh-hybrid-latest').matched], [1, 2]);
assert.equal(migrationLookups.get('ssh-hybrid-earlier').unknown.length, 1);
assert.equal(migrationLookups.get('artifact-ml-dsa-65').matched, 0);
assert.ok(migrationLookups.get('ssh-hybrid-earlier').at < migrationLookups.get('ssh-hybrid-latest').at);
console.log('Rotation impact lookups and algorithm migration replay signed fixture reports.');
assert.match(dashboardHtml, /href="\/evidence\/negotiated-transition\.json"/);
assert.match(dashboardHtml, /id="transition-readiness-checkpoint"/);
assert.match(dashboardHtml, /id="manual-reload-checkpoint"/);
assert.match(dashboardHtml, /id="cyclonedx-fixture-checkpoint"/);
assert.match(dashboardHtml, /href="\/evidence\/staging-cyclonedx-import\.json" download/);
assert.match(dashboardHtml, /href="\/evidence\/staging-manual-pin\.json" download/);
assert.match(dashboardHtml, /href="\/evidence\/tls-transition-order-readiness\.json" download/);
const partnerScenario = scenarios.find(scenario => scenario.id === 'partner');
const nginxScenario = scenarios.find(scenario => scenario.id === 'nginx-certificate');
const apacheScenario = scenarios.find(scenario => scenario.id === 'apache-certificate');
const bigipScenario = scenarios.find(scenario => scenario.id === 'bigip-certificate');
assert.match(dashboardHtml, /href="#nginx-certificate">Work the NGINX certificate rollout/);
assert.match(dashboardHtml, /href="#apache-certificate">Work the Apache certificate rollout/);
assert.match(dashboardHtml, /href="#bigip-certificate">Work the BIG-IP certificate rollout/);
assert.equal(scenarioStatus(bigipScenario, { 'bigip-certificate': 2 }).tone, 'blocked');
for (const scenario of [nginxScenario, apacheScenario, bigipScenario]) {
  assert.equal(scenarioStatus(scenario, { [scenario.id]: 4 }).tone, 'blocked');
  assert.equal(scenarioStatus(scenario, { [scenario.id]: 6 }).status, 'Rollback verified');
  const evidence = await get(scenario.evidenceLink).json();
  assert.equal(evidence.evidenceClass, scenario === bigipScenario ? 'provider-response-fixture' : 'local-integration-fixture');
  assert.equal(evidence.enrollment.adapter + '-certificate', scenario.id);
  for (const [name, status] of [['verified', 'verified'], ['held', 'held'], ['restored', 'rollback-verified']]) {
    assert.equal(verifyDeployment(evidence.enrollment, evidence[name]).status, status);
  }
}
for (const [adapter, title] of [['azure-app-gateway', 'Application Gateway'], ['azure-apim', 'API Management'], ['cloudflare-edge', 'Cloudflare edge']]) {
  const scenario = scenarios.find(row => row.id === adapter);
  assert.ok(dashboardHtml.includes('href="#' + adapter + '">Work the ' + title + ' rollout</a>'));
  assert.equal(scenarioStatus(scenario, { [adapter]: 2 }).tone, 'blocked');
  assert.equal(scenarioStatus(scenario, { [adapter]: 6 }).status, 'Rollback verified');
  const evidence = await get(scenario.evidenceLink).json();
  assert.equal(evidence.evidenceClass, 'provider-response-fixture');
  assert.equal(evidence.enrollment.adapter, adapter);
  for (const [name, status] of [['verified', 'verified'], ['held', 'held'], ['restored', 'rollback-verified']]) {
    assert.equal(verifyDeployment(evidence.enrollment, evidence[name]).status, status);
  }
}
assert.equal(partnerScenario.evidenceLink, '/evidence/partner-order-outage.json');
assert.equal(scenarioStatus(partnerScenario, { partner: 3 }).status, 'Open · acknowledgment pending');
assert.equal(scenarioStatus(partnerScenario, { partner: 4 }).tone, 'verified');
assert.equal(partnerScenario.coverageGap, 'Internal observer coverage');
const restoreScenario = scenarios.find(scenario => scenario.id === 'monitoring-restore');
const renewalScenario = scenarios.find(scenario => scenario.id === 'scheduled-renewal');
assert.match(dashboardHtml, /href="#scheduled-renewal">Review a scheduled renewal/);
assert.equal(scenarioStatus(renewalScenario, { 'scheduled-renewal': 3 }).status, 'Issued · client verification pending');
const renewalFixture = await get(renewalScenario.evidenceLink).json();
const renewalScope = verificationScope(renewalFixture.verification);
const renewalSchedule = openSignedEnvelope(renewalFixture.schedule, 'certificate-renewal-fixture', [renewalScope.coordinator]).payload;
const renewalIssuer = openSignedEnvelope(renewalFixture.evidence, 'issuer-action-report', [renewalScope.coordinator]).payload;
assert.equal(renewalSchedule.queued.id, renewalSchedule.completed.id);
assert.equal(renewalSchedule.queued.status, 'awaiting-csr');
assert.equal(renewalSchedule.completed.actionId, renewalIssuer.proposal.id);
assert.equal(renewalSchedule.completed.replacementFingerprint, renewalIssuer.providerResult.fingerprint);
assert.equal(verifyTrustExport(renewalFixture.evidence, 'issuer-action-report', renewalScope).client, 'verified');
assert.match(html, /href="\/evidence\/staging-vault-renewal\.json" download/);
assert.match(dashboardHtml, /id="vault-renewal-checkpoint"/);
const stagedRenewal = await get('/demo/vault-renewal.json').json();
assert.equal(stagedRenewal.evidenceClass, 'owned-staging');
assert.ok(stagedRenewal.replacementValiditySeconds < stagedRenewal.predecessorValiditySeconds);
const { lagging, pending: orderPending, restarted, lifetime, ready: renewalReady } = stagedRenewal.checkpoints;
const west = review => review.checks.find(row => row.observer === 'west-client');
assert.equal(west(lagging).blocker, 'replacement-not-observed');
assert.equal(west(lagging).replacementObserved, false);
for (const review of [orderPending, restarted]) {
  assert.equal(review.status, 'issued-awaiting-client');
  assert.equal(west(review).replacementObserved, true);
  assert.equal(west(review).blocker, 'application-outcome-missing');
  assert.equal(review.checks.find(row => row.observer === 'east-client').blocker, null);
}
assert.equal(lifetime.lifetimeLimit, 12);
assert.equal(lifetime.status, 'replacement-lifetime-exceeded');
assert.equal(renewalReady.lifetimeLimit, 24);
assert.equal(renewalReady.status, 'client-verified');
assert.ok(renewalReady.checks.every(check => check.applicationOutcome === 'passed' && check.blocker === null));
assert.equal(stagedRenewal.ownerReminderVerified, true);
assert.equal(stagedRenewal.deadlineMet, true);
assert.ok(renewalReady.at < stagedRenewal.advancedAt);
const vaultNative = stagedRenewal.native;
for (const [prefix, server] of [['native', /^NGINX \d+\.\d+\.\d+$/], ['apache', /^Apache HTTP Server \d+\.\d+\.\d+$/]]) {
  const [held, rollback, installed] = ['held', 'rollback', 'verified'].map(name => vaultNative[prefix + '-' + name]);
  assert.match(held.server, server);
  assert.equal(held.status, 'held');
  assert.equal(held.served, true);
  assert.ok(held.checks.every(check => check.outcome === 'failed'));
  for (const [review, status] of [[rollback, 'rollback-verified'], [installed, 'verified']]) {
    assert.match(review.server, server);
    assert.equal(review.status, status);
    assert.equal(review.served, true);
    assert.ok(review.checks.every(check => check.outcome === 'passed'));
  }
  assert.ok(held.at < rollback.at && rollback.at < installed.at);
}

assert.match(html, /href="\/evidence\/planned-rollout-review\.json" download/);
assert.match(dashboardHtml, /id="planned-rollout-checkpoint"/);
const rolloutDemo = await get('/demo/planned-rollout.json').json();
assert.equal(rolloutDemo.evidenceClass, 'fixture');
const { queued: rolloutQueued, wrongOrder: rolloutWrongOrder, completed: rolloutComplete } = rolloutDemo.checkpoints;
for (const [review, gate, lane] of [[rolloutQueued, 'dispatch', 'rehearsal'], [rolloutWrongOrder, 'completion', 'live']]) {
  assert.equal(review.status, 'held');
  assert.equal(review.retired, false);
  assert.equal(review.hold.gate, gate);
  assert.equal(review.hold.lane, lane);
  assert.equal(review.hold.destination, 'rotation-west');
  assert.match(review.hold.reason, /different operation/);
  assert.equal(review.hold.unresolvedConsumers[0].consumer, 'west-runtime');
  assert.equal(review.hold.unresolvedConsumers[0].applicationOutcome, 'unverified');
}
assert.equal(rolloutComplete.retired, true);
assert.equal(rolloutComplete.waveTargetsVerified, 2);
assert.deepEqual(rolloutComplete.dispatchHoldHistory[0], rolloutQueued.dispatchHoldHistory[0]);
assert.equal(rolloutComplete.completionHoldHistory.length, 2);
assert.deepEqual(rolloutComplete.completionHoldHistory[0], rolloutWrongOrder.completionHoldHistory[0]);
assert.equal(rolloutComplete.completionHoldHistory[0].proofSha256, rolloutWrongOrder.hold.proofSha256);
assert.equal(rolloutComplete.completionHoldHistory[1].unresolvedConsumers[0].receiptHold.code, 'probe-receipt-outside-window');
assert.match(html, /href="\/evidence\/workflow-portfolio-review\.json" download/);
assert.match(dashboardHtml, /id="portfolio-fixture-checkpoint"/);
const portfolioDemo = await get('/demo/workflow-portfolio.json').json();
assert.equal(portfolioDemo.evidenceClass, 'fixture');
const { open: portfolioOpen, recovered: portfolioRecovered } = portfolioDemo.checkpoints;
assert.equal(portfolioOpen.unresolved, 2);
assert.equal(portfolioRecovered.unresolved, 1);
assert.equal(portfolioRecovered.recovered, 1);
assert.equal(portfolioRecovered.carriedIn, 1);
assert.ok(portfolioOpen.window.to < portfolioRecovered.window.to);
assert.deepEqual(portfolioRecovered.workflows.map(workflow => [workflow.recovered, workflow.ownerFallbacks]), [[false, 1], [true, 0]]);
const vaultScenario = scenarios.find(scenario => scenario.id === 'vault-initial');
assert.match(dashboardHtml, /href="#vault-initial">Request a certificate from Vault/);
assert.equal(scenarioStatus(vaultScenario, { 'vault-initial': 3 }).status, 'Signed · serial read-back pending');
assert.equal(scenarioStatus(vaultScenario, { 'vault-initial': 4 }).status, 'Certificate issued');
const vaultEvidence = await get(vaultScenario.evidenceLink).json();
assert.equal(vaultEvidence.evidenceClass, 'local-integration-fixture');
const vaultReport = verifyTrustExport(vaultEvidence.evidence, 'issuer-action-report', verificationScope(vaultEvidence.verification));
assert.equal(vaultReport.action, 'issue');
assert.equal(vaultReport.issuer, 'provider-applied');
assert.equal(vaultReport.client, 'unverified');
const initialDigi = scenarios.find(scenario => scenario.id === 'digicert-new-order');
assert.match(dashboardHtml, /href="#digicert-new-order">Request a new CertCentral certificate/);
assert.equal(scenarioStatus(initialDigi, { [initialDigi.id]: 2 }).tone, 'blocked');
assert.equal(scenarioStatus(initialDigi, { [initialDigi.id]: 4 }).status, 'Certificate issued');
const firstOrder = await get(initialDigi.evidenceLink).json();
assert.equal(firstOrder.evidenceClass, 'provider-response-fixture');
const firstOrderReport = verifyTrustExport(firstOrder.evidence, 'issuer-action-report', verificationScope(firstOrder.verification));
assert.equal(firstOrderReport.action, 'issue');
assert.equal(firstOrderReport.issuer, 'provider-applied');
assert.equal(restoreScenario.evidenceLink, archivePath);
assert.equal(restoreScenario.evidenceClass, 'Signed fixture');
assert.equal(scenarioStatus(restoreScenario, { 'monitoring-restore': 3 }).status, 'Held · one target still pending');
assert.equal(scenarioStatus(restoreScenario, { 'monitoring-restore': 4 }).status, 'Monitoring ready · checkout incident open');
assert.equal(scenarioStatus(restoreScenario, { 'monitoring-restore': 5 }).tone, 'verified');
const upgradeScenario = scenarios.find(scenario => scenario.id === 'coordinator-upgrade');
assert.equal(upgradeScenario.evidenceLink, upgradePath);
assert.equal(scenarioStatus(upgradeScenario, { 'coordinator-upgrade': 3 }).status, 'Open · order proof pending');
assert.equal(scenarioStatus(upgradeScenario, { 'coordinator-upgrade': 4 }).tone, 'verified');
for (const [id, evidenceLink] of [['federation', federatedAccessPath], ['delegated-agent', '/evidence/delegated-agent-action.json']]) {
  const scenario = scenarios.find(candidate => candidate.id === id);
  assert.ok(dashboardHtml.includes('href="#' + id + '"'));
  assert.ok(html.includes('href="/demo/dashboard/#' + id + '"'));
  assert.equal(scenario.evidenceLink, evidenceLink);
  assert.equal(scenarioStatus(scenario, { [id]: 2 }).status, 'Open · retirement check pending');
  assert.equal(scenarioStatus(scenario, { [id]: 3 }).tone, 'verified');
  assert.equal(get(scenario.evidenceLink).status, 200);
}
for (const [id, pausedAt, completedAt] of [['emergency-rotation', 2, 4], ['artifact-recovery', 4, 5]]) {
  const scenario = scenarios.find(candidate => candidate.id === id);
  assert.equal(scenario.evidenceLink, '/evidence/' + id + '.json');
  assert.equal(scenario.evidenceClass, 'Signed fixture');
  assert.equal(scenario.environment, 'Fixture');
  assert.match(scenarioStatus(scenario, { [id]: pausedAt }).status, /^Held/);
  assert.equal(scenarioStatus(scenario, { [id]: completedAt }).status, 'Change verified');
}
const integrationData = get('/demo/integration-data.mjs');
assert.match(integrationData.headers.get('Content-Type'), /^text\/javascript/);
const integrationModule = await integrationData.text();
assert.equal(integrationModule, readFileSync(new URL('../site/demo/integration-data.mjs', import.meta.url), 'utf8'));
const { demoConnectors, integrationRecords, integrationFields } = await import('data:text/javascript;base64,' + Buffer.from(integrationModule).toString('base64'));
assert.equal(new Set(integrationRecords.map(record => record.id)).size, integrationRecords.length);
assert.deepEqual(Object.keys(demoConnectors).sort(), [...new Set(integrationRecords.map(record => record.source))].sort());
assert.match(dashboardHtml, /id="connector-directory" aria-label="Demo connectors"/);
assert.ok(integrationRecords.some(record => record.fields['Configuration item'] === 'CI-CKO-017'));
assert.match(dashboardHtml, /href="#digicert">Work the DigiCert certificate change/);
assert.ok(integrationRecords.some(record => record.source === 'Cloudflare' && record.workflow === 'digicert'));
assert.match(integrationRecords.find(record => record.id === 'cloudflare-supplier-edge').fields['Custom certificate inventory'], /Active upload/);
assert.equal(scenarioStatus(scenarios.find(scenario => scenario.id === 'digicert'), { digicert: 4 }).status,
  'Deployed · client checks pending');
assert.match(await get('/platform/').text(), /href="\/demo\/dashboard\/#digicert">Walk through the DigiCert change/);
const digiActions = integrationRecords.find(record => record.id === 'digicert-supplier-actions');
assert.equal(integrationFields(digiActions, { digicert: 3 })['Replacement on client path'], 'Awaiting East and West sign-in');
assert.equal(integrationFields(digiActions, { digicert: 7 })['Client verification'], 'Awaiting final client checks');
assert.equal(integrationFields(digiActions, { digicert: 8 })['Client verification'], 'Old leaf rejected and sign-in passed in both regions');
const notificationRecords = integrationRecords.filter(record => record.recoveryDeliveryId);
assert.deepEqual(notificationRecords.map(record => record.source), ['Slack', 'Microsoft Teams']);
for (const record of notificationRecords) {
  assert.equal(integrationFields(record, { checkout: 4 })['Recovery delivery'], 'Waiting for verified recovery');
  assert.equal(integrationFields(record, { checkout: 5 })['Recovery delivery ID'], record.recoveryDeliveryId);
  assert.equal(integrationFields(record, { checkout: 5 })['Opening delivery ID'], record.fields['Opening delivery ID']);
}
assert.equal(get('/demo').headers.get('location'), 'https://trustspan.app/demo/');
const demo = get('/demo/');
assert.equal(demo.status, 200);
assert.match(demo.headers.get('Content-Security-Policy'), scriptPolicy);
const checkoutHtml = await demo.text();
assert.match(checkoutHtml, /<script type="module" src="\/demo\/checkout\.mjs"><\/script>/);
for (const detail of ['Customer payment path', 'Dynatrace · Which service is affected?', 'ServiceNow CMDB · Who responds?',
  'Slack or Teams · What reaches the team?', 'Incident timeline', 'The integration records below are illustrative.']) {
  assert.ok(checkoutHtml.includes(detail), detail);
}
for (const [, id] of checkoutHtml.matchAll(/#integrations\?record=([a-z-]+)/g)) {
  assert.ok(integrationRecords.some(record => record.id === id), id);
}
assert.match(get('/demo/checkout.css').headers.get('Content-Type'), /^text\/css/);
const script = get('/demo/checkout.mjs');
assert.match(script.headers.get('Content-Type'), /^text\/javascript/);
const demoReport = await get('/demo/checkout-evidence.json').json();
assert.equal(demoReport.data, 'synthetic');
assert.ok((await script.text()).includes(demoReport.publicKeySpkiBase64));
const publicKey = createPublicKey({ key: Buffer.from(demoReport.publicKeySpkiBase64, 'base64'), format: 'der', type: 'spki' });
const results = demoReport.observations.map(({ payload, signature }) => {
  const observation = Buffer.from(payload, 'base64');
  assert.ok(verify(null, observation, publicKey, Buffer.from(signature, 'base64')));
  return JSON.parse(observation.toString('utf8'));
});
assert.deepEqual(results.map(row => [row.location, row.operation, row.retiredCredential]), [
  ['east', 'blocked', undefined],
  ['west', undefined, undefined],
  ['east', 'payment-authorized', 'rejected'],
  ['west', undefined, undefined],
  ['west', 'payment-authorized', 'rejected'],
]);
assert.deepEqual(results.filter(row => row.kind === 'dns').map(row => row.observedAddress), ['198.51.100.18', '203.0.113.42']);
console.log('The public checkout demo and its pinned signed evidence are served with same-origin policy.');
const advisoryPage = get('/demo/cirg/');
assert.equal(advisoryPage.status, 200);
assert.equal(get('/demo/cirg').headers.get('location'), 'https://trustspan.app/demo/cirg/');
assert.match(advisoryPage.headers.get('Content-Security-Policy'), scriptPolicy);
assert.match(await advisoryPage.text(), /id="run-advisory" type="button" disabled>Review affected workflows/);
assert.match(get('/demo/cirg.mjs').headers.get('Content-Type'), /^text\/javascript/);
assert.deepEqual(Buffer.from(await get('/demo/console.css').arrayBuffer()), readFileSync(new URL('../console/style.css', import.meta.url)));
assert.equal(get('/console-brand/dm-sans-latin.woff2').status, 200);
const cirgSample = await get('/demo/cirg-report.json').json();
assert.equal(cirgSample.data, 'synthetic');
assert.equal(cirgSample.advisory.source, 'https://cirg.org/statements/1/');
assert.equal(cirgSample.advisory.disposition, 'monitor');
assert.deepEqual(cirgSample.results.map(row => [row.workflow, row.priority.confidence]),
  [['checkout', 'observed'], ['declared-signing', 'declared']]);
assert.deepEqual(cirgSample.results[0].checks.filter(row => row.state === 'observed').map(row => [row.algorithm, row.parameter]),
  [['ML-KEM', '768'], ['ML-DSA', '65']]);
assert.ok(cirgSample.results[0].checks.some(row => row.state === 'coverage-gap'));
assert.ok(cirgSample.results.every(row => !row.emergencyActive && !row.canNotify));


assert.match(home, /Know when trust breaks\. <em>Prove it.s restored\./);
assert.match(home, /<title>Trustspan \| Trust Observability<\/title>/);
assert.match(home, /Dynatrace.*ServiceNow/);
assert.match(home, /Know who to call/);
assert.match(home, /Decide what to fix/);
assert.match(home, /href="\/platform\/">Platform/);
assert.match(home, /href="\/evidence\/">How we prove it/);
assert.match(html, /How Trustspan verifies recovery/);
assert.match(html, /What clients trust/);
assert.match(html, /What customers can do/);
const platformResponse = get('/platform/');
assert.equal(platformResponse.status, 200);
const platform = await platformResponse.text();
assert.match(platform, /Manage trust across your critical workflows/);
assert.match(platform, /Discover dependencies and owners/);
assert.match(platform, /Monitor trust and route incidents/);
assert.match(platform, /Decide what to fix/);
assert.match(platform, /Control changes and retirements/);
assert.match(platform, /Triage incidents across targets/);
assert.match(platform, /Prove recovery/);
assert.match(platform, /href="\/evidence\/#trust-operations"/);
assert.match(platform, /href="\/evidence\/#operator-controls"/);
assert.match(home, /href="\/platform\/#start">Choose a test/);
assert.match(platform, /id="start"[^>]*>\s*<h2 id="start-title">Test Trustspan 2\.0/);
assert.match(home, /<h2 id="rotate-title">What breaks if you rotate this key\?<\/h2>/);
assert.match(home, /href="\/demo\/dashboard\/#impact-lookup"/);
assert.match(platform, /<section id="crypto-agility"/);
assert.match(platform, /tested against simulated provider APIs and fixtures/);
assert.doesNotMatch(home, /v0\.6\.1|find 1\.1\.0/);
assert.match(platform, /href="\/demo\/">Work the checkout incident/);
assert.match(platform, /href="\/demo\/dashboard\/#certificate-lifecycle">Try the certificate rollout/);
assert.match(platform, /href="[^"]*v2\.0\.0\/docs\/coordinator-install\.md"/);
assert.match(platform, /id="test-feedback"[^>]*>\s*<a href="[^"]*issues\/new\?template=trustspan-evaluation\.yml"/);
for (const demoPage of [checkoutHtml, dashboardHtml]) assert.match(demoPage, /href="\/platform\/#test-feedback"/);
assert.match(home, /closes the incident only when signed checks/);
assert.match(home, /See what broke, who to call, and how to fix it/);
assert.match(platform, /keep manual corrections across refreshes/);
assert.match(home, /Slack, Microsoft Teams, or a webhook/);
assert.match(home, /href="\/evidence\/#operator-controls"/);
assert.match(html, /id="operator-controls"/);
assert.match(html, /Target admins grant integration management and topology editing separately/);
assert.match(html, /Track Azure Key Vault certificate versions and failed certificate requests/);
assert.match(html, /failed certificate requests, including first issuance before a public leaf exists/);
assert.match(html, /Live Azure tenant qualification remains open/);
assert.match(html, /AD CS certificates.*roll back an approved IIS SNI or WinRM HTTPS listener certificate/);
assert.match(html, /verify both signatures on the workflow address records during overlap and check the successor after the cache wait/);
assert.match(home, /href="\/evidence\/#trust-operations"/);
assert.match(html, /id="trust-operations"/);
assert.match(html, /href="https:\/\/github\.com\/iamfatness\/Trustspan\/tree\/main">View current Trustspan source/);
assert.match(html, /Live Dynatrace and ServiceNow tenants and customer notification destinations still need validation/);
assert.match(html, /href="\/evidence\/trust-operations-checkout\.json"/);
const report = get('/evidence/trust-operations-checkout.json');
assert.equal(report.status, 200);
const checkout = await report.json();
assert.equal(checkout.outcomes.incidentDelivered, true);
assert.equal(checkout.outcomes.recoveryDelivered, true);
assert.equal(verifyTrustExport(checkout.rehearsal, 'workflow-rehearsal', verificationScope(checkout.verification)).status, 'healthy');
assert.match(html, /href="\/evidence\/windows-fleet-checkout\.json"/);
const fleetResponse = get('/evidence/windows-fleet-checkout.json');
assert.equal(fleetResponse.status, 200);
const fleet = await fleetResponse.json();
const fleetScope = verificationScope(fleet.verification);
assert.equal(verifyTrustExport(fleet.oldLeafStillServed, 'windows-fleet-report', fleetScope).matchingLocalListeners, 1);
assert.equal(verifyTrustExport(fleet.afterLocalCutover, 'windows-fleet-report', fleetScope).matchingLocalListeners, 0);
assert.match(html, /href="\/evidence\/windows-winrm-checkout\.json"/);
const winrmResponse = get('/evidence/windows-winrm-checkout.json');
assert.equal(winrmResponse.status, 200);
const winrm = await winrmResponse.json();
const winrmScope = verificationScope(winrm.verification);
assert.equal(verifyTrustExport(winrm.oldLeafStillServed, 'windows-fleet-report', winrmScope).matchingLocalListeners, 1);
assert.equal(verifyTrustExport(winrm.afterLocalCutover, 'windows-fleet-report', winrmScope).matchingLocalListeners, 0);
assert.match(html, /href="\/evidence\/windows-winrm-deployment\.json"/);
const winrmChangeResponse = get('/evidence/windows-winrm-deployment.json');
assert.equal(winrmChangeResponse.status, 200);
const winrmChange = await winrmChangeResponse.json();
const winrmCoordinator = verificationScope(winrmChange.verification).coordinator;
const winrmChangeReport = name => openSignedEnvelope(winrmChange[name], 'iis-deployment-report', [winrmCoordinator]).payload;
assert.equal(winrmChangeReport('wrongEndpoint').client, 'unverified');
assert.equal(winrmChangeReport('deployment').proposal.binding.listener, 'winrm');
assert.equal(winrmChangeReport('deployment').client, 'verified');
assert.equal(winrmChangeReport('rollback').proposal.rollbackOf, winrmChangeReport('deployment').proposal.id);
assert.equal(winrmChangeReport('rollback').client, 'verified');
assert.match(html, /href="\/evidence\/windows-ldaps-checkout\.json"/);
const ldapsResponse = get('/evidence/windows-ldaps-checkout.json');
assert.equal(ldapsResponse.status, 200);
const ldaps = await ldapsResponse.json();
const ldapsScope = verificationScope(ldaps.verification);
assert.equal(verifyTrustExport(ldaps.oldLeafStillServed, 'windows-fleet-report', ldapsScope).matchingLocalListeners, 1);
assert.equal(verifyTrustExport(ldaps.afterLocalCutover, 'windows-fleet-report', ldapsScope).matchingLocalListeners, 0);
verifyTrustExport(ldaps.replacement, 'windows-fleet-report', ldapsScope);
const adDsListeners = document => openSignedEnvelope(document, 'windows-fleet-report', [ldapsScope.coordinator]).payload.findings
  .flatMap(row => row.listeners).filter(row => row.listener === 'ldaps').map(row => [row.port, row.local, row.state]);
assert.deepEqual(adDsListeners(ldaps.oldLeafStillServed), [[636, 'match', 'observed'], [3269, 'unverified', 'unverified']]);
assert.deepEqual(adDsListeners(ldaps.replacement), [[636, 'match', 'observed'], [3269, 'match', 'observed']]);
assert.match(html, /href="\/evidence\/windows-ldaps-workflow\.json"/);
const ldapsWorkflowResponse = get('/evidence/windows-ldaps-workflow.json');
assert.equal(ldapsWorkflowResponse.status, 200);
const ldapsWorkflow = await ldapsWorkflowResponse.json();
const directoryScope = verificationScope(ldapsWorkflow.verification);
for (const [name, state] of [['missing', 'unverified'], ['trustBroken', 'broken'], ['operationFailed', 'broken'], ['recovered', 'healthy']]) {
  assert.equal(verifyTrustExport(ldapsWorkflow[name], 'workflow-health', directoryScope).status, state);
}
const directoryHealth = name => openSignedEnvelope(ldapsWorkflow[name], 'workflow-health', [directoryScope.coordinator]).payload;
assert.equal(directoryHealth('trustBroken').incident.open, true);
assert.deepEqual(directoryHealth('operationFailed').incident, directoryHealth('trustBroken').incident);
assert.deepEqual(directoryHealth('recovered').incident, { id: directoryHealth('trustBroken').incident.id, open: false });
assert.match(html, /href="\/evidence\/windows-adds-deployment\.json"/);
const adDsDeploymentResponse = get('/evidence/windows-adds-deployment.json');
assert.equal(adDsDeploymentResponse.status, 200);
const adDsDeployment = await adDsDeploymentResponse.json();
const adDsScope = verificationScope(adDsDeployment.verification);
const adDsChange = name => openSignedEnvelope(adDsDeployment[name], 'iis-deployment-report', [adDsScope.coordinator]).payload;
assert.equal(adDsChange('partialStore').status, 'uncertain');
for (const [name, local, client] of [['staleCatalog', 'unverified', 'unverified'], ['deployment', 'verified', 'verified'],
  ['incompleteRollback', 'verified', 'unverified'], ['rollback', 'verified', 'verified']]) {
  const signed = adDsChange(name);
  assert.equal(signed.proposal.binding.listener, 'ldaps');
  assert.equal(signed.result.local, local);
  assert.equal(signed.client, client);
  const receipt = openSignedEnvelope(signed.receipt, 'iis-deployment-receipt', adDsScope.trust.evidenceKeys);
  assert.equal(receipt.signer, signed.proposal.host.signer);
  assert.equal(receipt.payload.actionId, signed.proposal.id);
}
assert.equal(adDsChange('rollback').proposal.rollbackOf, adDsChange('deployment').proposal.id);
assert.match(html, /href="\/evidence\/ssh-workflow\.json"/);
const sshResponse = get('/evidence/ssh-workflow.json');
assert.equal(sshResponse.status, 200);
const ssh = await sshResponse.json();
const sshScope = verificationScope(ssh.verification);
for (const [name, status] of [['declared', 'unverified'], ['hostRejected', 'broken'], ['userRejected', 'broken'], ['recovered', 'healthy']]) {
  assert.equal(verifyTrustExport(ssh[name].report, 'workflow-health', sshScope).status, status);
}
assert.equal(ssh.declared.cbom.dependencies.length, 0);
assert.equal(ssh.hostRejected.cbom.dependencies.length, 0);
assert.equal(ssh.userRejected.cbom.dependencies[0].dependsOn.some(ref => ref.includes('ssh-user-certificate')), false);
assert.ok(ssh.recovered.cbom.dependencies[0].dependsOn.some(ref => ref.includes('ssh-user-certificate')));
assert.match(html, /href="\/evidence\/ssh-host-ca\.json"/);
const hostCaResponse = get('/evidence/ssh-host-ca.json');
assert.equal(hostCaResponse.status, 200);
const hostCa = await hostCaResponse.json();
const hostCaScope = verificationScope(hostCa.verification);
for (const [name, status] of [['declared', 'unverified'], ['baseline', 'healthy'], ['caRejected', 'broken'], ['principalRejected', 'broken'],
  ['expiryRejected', 'broken'], ['rawRejected', 'broken'], ['recovered', 'healthy']]) {
  assert.equal(verifyTrustExport(hostCa[name].report, 'workflow-health', hostCaScope).status, status);
}
const hostCertificate = record => record.cbom.components.find(item => item['bom-ref'].includes('urn:trustspan:ssh-host-certificate:'));
assert.equal(hostCertificate(hostCa.caRejected), undefined);
assert.notEqual(hostCertificate(hostCa.baseline)['bom-ref'], hostCertificate(hostCa.recovered)['bom-ref']);
assert.equal(hostCertificate(hostCa.baseline).cryptoProperties.certificateProperties.subjectPublicKeyRef,
  hostCertificate(hostCa.recovered).cryptoProperties.certificateProperties.subjectPublicKeyRef);
assert.match(html, /Compare Cloudflare, Route 53, and Azure DNS records with signed resolver checks/);
assert.match(html, /href="\/evidence\/route53-checkout\.json"/);
assert.match(html, /href="\/evidence\/azure-dns-checkout\.json"/);
assert.match(html, /href="\/evidence\/dnssec-retirement\.json"/);
const retirementResponse = get('/evidence/dnssec-retirement.json');
assert.equal(retirementResponse.status, 200);
const retirement = await retirementResponse.json();
const retirementResult = verifyTrustExport(retirement.report, 'dns-change-report', verificationScope(retirement.verification), new Map(),
  Date.parse(retirement.verifiedAt));
assert.equal(retirementResult.client, 'verified');
assert.equal(retirementResult.provider, 'provider-observed');
assert.match(html, /href="\/evidence\/acm-renewal\.json"/);
const acmResponse = get('/evidence/acm-renewal.json');
assert.equal(acmResponse.status, 200);
const acm = await acmResponse.json();
const acmScope = verificationScope(acm.verification);
const { payload: acmResult } = openSignedEnvelope(acm.report, 'issuer-action-report', [acmScope.coordinator]);
assert.equal(acmResult.proposal.targetSha256, acmScope.selected.targetSha256);
assert.equal(acmResult.status, 'provider-applied');
assert.equal(acmResult.client, 'verified');
assert.equal(new X509Certificate(acmResult.providerResult.certificate).fingerprint256.replaceAll(':', '').toLowerCase(),
  acmResult.providerResult.fingerprint);
assert.match(html, /href="\/evidence\/aws-private-ca-revocation\.json"/);
const pcaResponse = get('/evidence/aws-private-ca-revocation.json');
const publicAcmPath = '/evidence/public-acm-revocation.json';
assert.ok(html.includes('href="' + publicAcmPath + '"'));
const publicAcmResponse = get(publicAcmPath);
assert.equal(publicAcmResponse.status, 200);
const publicAcm = await publicAcmResponse.json();
const publicAcmScope = verificationScope(publicAcm.verification);
const { payload: pendingPublicAcm } = openSignedEnvelope(publicAcm.pendingClient, 'issuer-action-report', [publicAcmScope.coordinator]);
const { payload: publicAcmResult } = openSignedEnvelope(publicAcm.report, 'issuer-action-report', [publicAcmScope.coordinator]);
const { payload: publicAcmApproval } = openSignedEnvelope(publicAcmResult.approval.document, 'issuer-action-approval', publicAcmScope.trust.approvalKeys);
assert.deepEqual(publicAcmApproval, issuerApproval(publicAcmResult.proposal, publicAcmApproval.at));
assert.equal(pendingPublicAcm.proposal.id, publicAcmResult.proposal.id);
assert.equal(pendingPublicAcm.client, 'unverified');
assert.equal(publicAcmResult.client, 'verified');
assert.equal(publicAcmResult.proposal.providerKind, 'aws-acm-public');
assert.notEqual(publicAcmResult.proposal.certificateArn, publicAcmResult.proposal.replacementArn);
assert.equal(publicAcmResult.providerResult.acmRevocationCode, 'KEY_COMPROMISE');
const acmeUrl = '/evidence/acme-retirement.json';
assert.ok(html.includes('href="' + acmeUrl + '"'));
const acmeResponse = get(acmeUrl);
assert.equal(acmeResponse.status, 200);
const acme = await acmeResponse.json();
const acmeScope = verificationScope(acme.verification);
const acmeRecord = document => openSignedEnvelope(document, 'issuer-action-report', [acmeScope.coordinator]).payload;
const acmeBefore = acmeRecord(acme.pendingClient);
const acmeAfter = acmeRecord(acme.report);
const { payload: acmeApproval } = openSignedEnvelope(acmeAfter.approval.document, 'issuer-action-approval', acmeScope.trust.approvalKeys);
assert.deepEqual(acmeApproval, issuerApproval(acmeAfter.proposal, acmeApproval.at));
assert.equal(acmeAfter.proposal.providerKind, 'acme');
assert.notEqual(acmeAfter.proposal.certificateId, acmeAfter.proposal.replacementUrl);
assert.equal(acmeAfter.proposal.id, acmeBefore.proposal.id);
assert.equal(acmeBefore.client, 'unverified');
assert.equal(acmeAfter.client, 'verified');
const meshPath = '/evidence/envoy-mtls-impact.json';
assert.ok(html.includes('href="' + meshPath + '"'));
const meshResponse = get(meshPath);
assert.equal(meshResponse.status, 200);
const mesh = await meshResponse.json();
const meshScope = verificationScope(mesh.verification);
for (const [document, role] of [[mesh.leafImpact, 'client'], [mesh.issuerImpact, 'verified-issuer']]) {
  const impact = verifyTrustExport(document, 'trust-impact', meshScope);
  assert.equal(impact.observed, 0);
  assert.equal(impact.runtimeObserved, 1);
  const { payload } = openSignedEnvelope(document, 'trust-impact', [meshScope.coordinator]);
  assert.equal(payload.workflows[0].workflow, 'checkout');
  const match = payload.workflows[0].matches[0];
  assert.equal(match.owner.id, 'payments-support');
  assert.equal(match.vantage, 'storefront');
  const proof = match.runtimeAssociations[0];
  assert.equal(proof.role, role);
  const batch = openSignedEnvelope(proof.receipt, 'workflow-telemetry', meshScope.trust.evidenceKeys).payload;
  assert.ok(batch.events.some(item => item.reason === 'handshake-rejected' && !item.tlsPeer));
}
const processPath = '/evidence/process-consumer.json';
assert.ok(html.includes('href="' + processPath + '"'));
const processResponse = get(processPath);
assert.equal(processResponse.status, 200);
const processEvidence = await processResponse.json();
const processScope = verificationScope(processEvidence.verification);
for (const [step, status] of [['awaitingLoad', 'loaded-different-digest'], ['awaitingUse', 'exercised-different-digest'], ['ready', 'ready']]) {
  const document = processEvidence[step];
  const checked = verifyTrustExport(document, 'trust-consumer-report', processScope);
  assert.equal(checked.ready, step === 'ready' ? 1 : 0);
  const { payload } = openSignedEnvelope(document, 'trust-consumer-report', [processScope.coordinator]);
  assert.equal(payload.consumers[0].status, status);
}
const partnerImpactPath = '/evidence/partner-consumer-impact.json';
assert.ok(html.includes('href="' + partnerImpactPath + '"'));
const partnerImpactResponse = get(partnerImpactPath);
assert.equal(partnerImpactResponse.status, 200);
const partnerImpact = await partnerImpactResponse.json();
const partnerImpactScope = verificationScope(partnerImpact.verification);
const partnerImpactAt = document => openSignedEnvelope(document, 'trust-impact', [partnerImpactScope.coordinator]).payload;
const beforePartner = verifyTrustExport(partnerImpact.before, 'trust-impact', partnerImpactScope);
assert.equal(beforePartner.consumerObserved, 1);
const afterPartner = verifyTrustExport(partnerImpact.after, 'trust-impact', partnerImpactScope);
assert.equal(afterPartner.consumerObserved, undefined);
assert.equal(beforePartner.subject.id, afterPartner.subject.id);
const remaining = partnerImpactAt(partnerImpact.after).workflows[0].matches;
assert.equal(remaining.length, 1);
assert.equal(remaining[0].confidence, 'potential');
assert.equal(remaining[0].owner.id, 'partner-support');
assert.equal(remaining[0].consumerAssociations[0].use, 'source-unenrolled');
const caBundlePath = '/evidence/ca-bundle-impact.json';
assert.ok(html.includes('href="' + caBundlePath + '"'));
const caBundleResponse = get(caBundlePath);
assert.equal(caBundleResponse.status, 200);
const caBundle = await caBundleResponse.json();
const caScope = verificationScope(caBundle.verification);
const caAt = document => openSignedEnvelope(document, 'trust-impact', [caScope.coordinator]).payload;
for (const [field, observed] of [['before', 1], ['after', undefined], ['replacement', 1]]) {
  const check = verifyTrustExport(caBundle[field], 'trust-impact', caScope);
  assert.equal(check.subject.kind, 'certificate');
  assert.equal(check.consumerObserved, observed);
  assert.ok(caAt(caBundle[field]).workflows[0].matches.every(match =>
    match.basis.includes('ca-bundle-membership') && match.consumerAssociations.some(link => link.bundles?.length > 0)));
}
assert.equal(caAt(caBundle.after).workflows[0].matches[0].owner.id, 'partner-support');
assert.equal(caAt(caBundle.after).workflows[0].matches[0].confidence, 'potential');
assert.notEqual(caAt(caBundle.replacement).subject.id, caAt(caBundle.after).subject.id);
const ctPath = '/evidence/certificate-transparency.json';
const googleCaPath = '/evidence/google-ca-checkout.json';
assert.ok(html.includes('href="' + googleCaPath + '"'));
const googleCaResponse = get(googleCaPath);
assert.equal(googleCaResponse.status, 200);
const googleCaReport = await googleCaResponse.json();
const googleScope = verificationScope(googleCaReport.verification);
for (const [step, coverage] of [['baseline', 'current'], ['compromised', 'partial'], ['unavailable', 'stale']]) {
  assert.equal(verifyTrustExport(googleCaReport[step], 'google-ca-report', googleScope).coverage, coverage);
}
const googleExposure = openSignedEnvelope(googleCaReport.compromised, 'google-ca-report', [googleScope.coordinator]).payload;
const googleLinked = googleExposure.certificates.filter(certificate => certificate.paths.length);
assert.equal(googleLinked.length, 1);
assert.equal(googleLinked[0].reason, 'key-compromise');
assert.equal(googleLinked[0].paths[0].owner, 'payments-support');
const googleRetirementPath = '/evidence/google-ca-retirement.json';
assert.ok(html.includes('href="' + googleRetirementPath + '"'));
const googleRetirementResponse = get(googleRetirementPath);
assert.equal(googleRetirementResponse.status, 200);
const googleRetirement = await googleRetirementResponse.json();
const googleRetirementScope = verificationScope(googleRetirement.verification);
const googleAction = document => openSignedEnvelope(document, 'issuer-action-report', [googleRetirementScope.coordinator]).payload;
const googleBeforeClient = googleAction(googleRetirement.pendingClient);
const googleAfterClient = googleAction(googleRetirement.report);
const { payload: googleApproval } = openSignedEnvelope(googleAfterClient.approval.document, 'issuer-action-approval',
  googleRetirementScope.trust.approvalKeys);
assert.deepEqual(googleApproval, issuerApproval(googleAfterClient.proposal, googleApproval.at));
assert.equal(googleAfterClient.proposal.providerKind, 'google-ca');
assert.equal(googleAfterClient.providerResult.certificateId, googleAfterClient.proposal.certificateId);
assert.equal(googleAfterClient.providerResult.googleRevocationCode, googleAfterClient.proposal.revocationReason);
assert.equal(googleBeforeClient.client, 'unverified');
assert.equal(googleAfterClient.client, 'verified');
assert.equal(googleAfterClient.proposal.impact.length, 2);
const googleIssuancePath = '/evidence/google-ca-issuance.json';
assert.ok(html.includes('href="' + googleIssuancePath + '"'));
const googleIssuanceResponse = get(googleIssuancePath);
assert.equal(googleIssuanceResponse.status, 200);
const googleIssuance = await googleIssuanceResponse.json();
const googleIssuanceScope = verificationScope(googleIssuance.verification);
const googleIssuanceAt = document => openSignedEnvelope(document, 'issuer-action-report', [googleIssuanceScope.coordinator]).payload;
const googleIssued = googleIssuanceAt(googleIssuance.report);
const { payload: googleIssuanceApproval } = openSignedEnvelope(googleIssued.approval.document, 'issuer-action-approval',
  googleIssuanceScope.trust.approvalKeys);
assert.deepEqual(googleIssuanceApproval, issuerApproval(googleIssued.proposal, googleIssuanceApproval.at));
assert.equal(googleIssued.proposal.providerKind, 'google-ca-issue');
assert.equal(googleIssued.providerResult.replacementId, googleIssued.proposal.replacementId);
assert.equal(googleIssued.providerResult.template, googleIssued.proposal.template);
assert.equal(googleIssuanceAt(googleIssuance.pendingClient).client, 'unverified');
assert.equal(googleIssued.client, 'verified');
assert.equal(googleIssued.proposal.impact.length, 2);
assert.ok(html.includes('href="' + ctPath + '"'));
const ctResponse = get(ctPath);
assert.equal(ctResponse.status, 200);
const ct = await ctResponse.json();
const ctScope = verificationScope(ct.verification);
const verifyCt = evidence => verifyTrustExport(evidence, 'certificate-transparency-report', ctScope);
assert.equal(verifyCt(ct.first).unexpected, 1);
assert.equal(verifyCt(ct.inUse).coverage, 'current');
assert.equal(verifyCt(ct.outage).coverage, 'stale');
assert.equal(verifyCt(ct.reviewed).unexpected, 0);
const { payload: ctObserved } = openSignedEnvelope(ct.inUse, 'certificate-transparency-report', [ctScope.coordinator]);
assert.ok(ctObserved.issuances.some(row => row.finding.observed && row.finding.status === 'unexpected-issuance'));
assert.equal(pcaResponse.status, 200);
const pca = await pcaResponse.json();
const pcaScope = verificationScope(pca.verification);
const { payload: pcaResult } = openSignedEnvelope(pca.report, 'issuer-action-report', [pcaScope.coordinator]);
assert.equal(pcaResult.proposal.targetSha256, pcaScope.selected.targetSha256);
assert.equal(pcaResult.proposal.providerKind, 'aws-pca');
assert.equal(pcaResult.status, 'provider-applied');
assert.equal(pcaResult.client, 'verified');
assert.equal(new X509Certificate(pcaResult.providerResult.originalCertificate).serialNumber, pcaResult.proposal.serial);
assert.match(html, /href="\/evidence\/azure-key-vault-retirement\.json"/);
const keyVaultRetirementResponse = get('/evidence/azure-key-vault-retirement.json');
assert.equal(keyVaultRetirementResponse.status, 200);
const keyVaultRetirement = await keyVaultRetirementResponse.json();
const keyVaultRetirementScope = verificationScope(keyVaultRetirement.verification);
assert.equal(verifyTrustExport(keyVaultRetirement.providerObserved, 'issuer-action-report', keyVaultRetirementScope).client, 'unverified');
assert.equal(verifyTrustExport(keyVaultRetirement.clientVerified, 'issuer-action-report', keyVaultRetirementScope).client, 'verified');
assert.match(html, /href="\/evidence\/azure-key-vault-renewal\.json"/);
const keyVaultRenewalResponse = get('/evidence/azure-key-vault-renewal.json');
assert.equal(keyVaultRenewalResponse.status, 200);
const keyVaultRenewal = await keyVaultRenewalResponse.json();
const keyVaultRenewalScope = verificationScope(keyVaultRenewal.verification);
const keyVaultIssued = verifyTrustExport(keyVaultRenewal.providerObserved, 'issuer-action-report', keyVaultRenewalScope);
assert.equal(keyVaultIssued.action, 'renew');
assert.equal(keyVaultIssued.issuer, 'provider-applied');
assert.equal(keyVaultIssued.client, 'unverified');
assert.equal(verifyTrustExport(keyVaultRenewal.clientVerified, 'issuer-action-report', keyVaultRenewalScope).client, 'verified');
assert.match(html, /href="\/evidence\/azure-key-vault-external-ca\.json"/);
const keyVaultExternalResponse = get('/evidence/azure-key-vault-external-ca.json');
assert.equal(keyVaultExternalResponse.status, 200);
const keyVaultExternal = await keyVaultExternalResponse.json();
const keyVaultExternalScope = verificationScope(keyVaultExternal.verification);
assert.equal(verifyTrustExport(keyVaultExternal.providerObserved, 'issuer-action-report', keyVaultExternalScope).client, 'unverified');
assert.equal(verifyTrustExport(keyVaultExternal.clientVerified, 'issuer-action-report', keyVaultExternalScope).client, 'verified');
const { payload: externalReport } = openSignedEnvelope(keyVaultExternal.clientVerified, 'issuer-action-report', [keyVaultExternalScope.coordinator]);
assert.ok(externalReport.mergeApproval && externalReport.mergeProposal.fingerprint === externalReport.providerResult.fingerprint);
const route53Response = get('/evidence/route53-checkout.json');
assert.equal(route53Response.status, 200);
const route53 = await route53Response.json();
const route53Scope = verificationScope(route53.verification);
assert.equal(verifyTrustExport(route53.beforeClientProof, 'dns-change-report', route53Scope).client, 'unverified');
assert.equal(verifyTrustExport(route53.afterClientProof, 'dns-change-report', route53Scope).client, 'verified');
const azureDnsResponse = get('/evidence/azure-dns-checkout.json');
assert.equal(azureDnsResponse.status, 200);
const azureDns = await azureDnsResponse.json();
const azureDnsScope = verificationScope(azureDns.verification);
const { payload: azureDnsCheck } = openSignedEnvelope(azureDns.afterPrivateCheck, 'workflow-check', azureDnsScope.trust.evidenceKeys);
assert.deepEqual(azureDnsCheck.dns.addresses, ['10.40.0.8']);
assert.equal(azureDns.beforePrivateRecovery.paths[0].relations.address, 'different');
assert.equal(azureDns.afterPrivateRecovery.paths[0].relations.address, 'match');
assert.equal(verifyTrustExport(azureDns.beforeClientProof, 'dns-change-report', azureDnsScope).client, 'unverified');
assert.equal(verifyTrustExport(azureDns.afterClientProof, 'dns-change-report', azureDnsScope).client, 'verified');
assert.match(html, /href="\/evidence\/azure-dnssec-retirement\.json"/);
const azureDnssecResponse = get('/evidence/azure-dnssec-retirement.json');
assert.equal(azureDnssecResponse.status, 200);
const azureDnssec = await azureDnssecResponse.json();
const azureDnssecScope = verificationScope(azureDnssec.verification);
const verifyAzureDnssec = document => verifyTrustExport(document, 'dns-change-report', azureDnssecScope, new Map(), Date.parse(azureDnssec.verifiedAt));
assert.equal(verifyAzureDnssec(azureDnssec.publication).client, 'verified');
assert.equal(verifyAzureDnssec(azureDnssec.beforeClientProof).client, 'unverified');
assert.equal(verifyAzureDnssec(azureDnssec.retirement).client, 'verified');
assert.match(html, /href="\/evidence\/dnssec-algorithm-change\.json"/);
const algorithmChangeResponse = get('/evidence/dnssec-algorithm-change.json');
assert.equal(algorithmChangeResponse.status, 200);
const algorithmChange = await algorithmChangeResponse.json();
const algorithmScope = verificationScope(algorithmChange.verification);
const verifyAlgorithm = document => verifyTrustExport(document, 'dns-change-report', algorithmScope, new Map(), Date.parse(algorithmChange.verifiedAt));
const { payload: algorithmPublication } = openSignedEnvelope(algorithmChange.publication, 'dns-change-report', [algorithmScope.coordinator]);
assert.ok(algorithmPublication.proposal.algorithmChange);
assert.deepEqual(algorithmPublication.proposal.after.map(row => row.content.algorithm).sort(), [13, 14]);
assert.equal(verifyAlgorithm(algorithmChange.publication).client, 'verified');
assert.equal(verifyAlgorithm(algorithmChange.beforeClientProof).client, 'unverified');
assert.equal(verifyAlgorithm(algorithmChange.retirement).client, 'verified');
assert.match(html, /href="\/evidence\/windows-dns-checkout\.json"/);
const windowsDnsResponse = get('/evidence/windows-dns-checkout.json');
assert.equal(windowsDnsResponse.status, 200);
const windowsDns = await windowsDnsResponse.json();
const windowsDnsScope = verificationScope(windowsDns.verification);
assert.equal(verifyTrustExport(windowsDns.report, 'windows-dns-report', windowsDnsScope).zones, 2);
const { payload: windowsDnsCheck } = openSignedEnvelope(windowsDns.recovery, 'workflow-check', windowsDnsScope.trust.evidenceKeys);
assert.deepEqual(windowsDnsCheck.dns.addresses, ['10.30.0.8']);
assert.deepEqual(windowsDns.notification.recipients, ['payments']);
assert.equal(windowsDns.beforeRecovery.paths[0].relations.address, 'different');
assert.equal(windowsDns.afterRecovery.paths[0].relations.address, 'match');
assert.match(html, /href="\/evidence\/windows-dns-change\.json"/);
const windowsDnsChangeResponse = get('/evidence/windows-dns-change.json');
assert.equal(windowsDnsChangeResponse.status, 200);
const windowsDnsChange = await windowsDnsChangeResponse.json();
const windowsDnsChangeScope = verificationScope(windowsDnsChange.verification);
const windowsDnsReadback = verifyTrustExport(windowsDnsChange.readback, 'dns-change-report', windowsDnsChangeScope);
assert.equal(windowsDnsReadback.provider, 'provider-observed');
assert.equal(windowsDnsReadback.client, 'unverified');
assert.equal(verifyTrustExport(windowsDnsChange.clientVerified, 'dns-change-report', windowsDnsChangeScope).client, 'verified');
assert.match(home, /href="\/evidence\/#cutover"/);
assert.match(html, /id="cutover"/);
const sharedCa = html.match(/<div id="shared-ca-retirement">([\s\S]*?)<\/div>/)?.[1];
assert.match(sharedCa, /two independent Kubernetes staging clusters/);
assert.match(sharedCa, /rejects the old chain/);
assert.match(sharedCa, /\/actions\/workflows\/rsa-cutover\.yml/);
assert.match(html, /tabindex="0".*Trust-chain cutover baseline/);
assert.match(html, /Independent staging reproduction is open/);
assert.match(html, /\/blob\/v0\.3\.0\/docs\/release-v0\.3\.md/);
for (const name of ['baseline.json', 'stale.json', 'recovery.json', 'hidden.json', 'demo.mp4', 'v0.3.0.zip']) {
  assert.ok(html.includes('/evidence/archive/v0.3.0/trustspan-cutover-' + name), 'Missing preview asset ' + name);
}
console.log('The cutover evidence is accessible and preserves v0.2 evidence routes.');

assert.ok(home.includes('issues/new?template=trustspan-staging.yml'), 'Missing staging intake from the homepage');
assert.match(html, /<track kind="captions" srclang="en"[^>]+src="\/evidence\/cutover-demo\.en\.vtt"/);
assert.match(html, /id="cutover-transcript"/);
const captions = get('/evidence/cutover-demo.en.vtt');
assert.equal(captions.status, 200);
assert.match(captions.headers.get('Content-Type'), /^text\/vtt/);
const cues = await captions.text();
assert.match(cues, /^WEBVTT/);
assert.equal([...cues.matchAll(/-->/g)].length, 4);

assert.match(home, /href="\/evidence\/#staging-release"/);
assert.match(html, /id="staging-release"/);
assert.match(html, /\/blob\/v0\.4\.0\/docs\/release-v0\.4\.md/);
for (const name of ['envoy-trust-chain-cutover.json', 'upload-rotation.json', 'payment-signing-cutover.json', 'trustspan-v0.4.0-evidence.zip']) {
  assert.ok(html.includes('/evidence/archive/v0.4.0/' + name), 'Missing staging release asset ' + name);
}
console.log('The v0.4 evidence, quickstart, and legacy reports are linked.');

assert.match(home, /href="\/evidence\/#operator-staging"/);
assert.match(html, /id="operator-staging"/);
assert.match(html, /\/blob\/v0\.5\.0\/docs\/release-v0\.5\.md/);
assert.match(html, /\/evidence\/archive\/v0\.5\.0\/trustspan-v0\.5\.0-evidence\.zip/);
for (const [path, type] of [['/evidence/archive/v0.3.0/trustspan-cutover-demo.mp4', 'video/mp4'],
  ['/evidence/archive/v0.5.0/trustspan-v0.5.0-evidence.zip', 'application/zip'],
  ['/evidence/archive/v1.1.0/trustspan-release-evidence.zip', 'application/zip']]) {
  const archived = get(path);
  assert.equal(archived.status, 200, 'Missing archived evidence ' + path);
  assert.equal(archived.headers.get('Content-Type'), type);
}
assert.match(html, /verified rollback/);
console.log('The v0.5 install guide and signed evidence are linked.');

assert.match(html, /href="#release-control"/);
assert.match(html, /id="release-control"/);
assert.match(html, /\/blob\/v0\.6\.0\/docs\/release-v0\.6\.md/);
assert.match(html, /\/blob\/v0\.6\.0\/docs\/partner-kit-v0\.6\.md/);
assert.match(html, /\/archive\/v0\.6\.0\/trustspan-v0\.6\.0-evidence\.zip/);
assert.match(html, /Argo CD staging targets/);
assert.ok(html.includes('/evidence/archive/v0.6.0/SHA256SUMS'));
console.log('The v0.6 release, install guide, partner kit and offline evidence are linked.');

assert.match(home, /href="\/evidence\/#release-candidate"/);
assert.match(html, /href="#release-candidate"/);
const release = html.match(/<section id="release-candidate"[^>]*>([\s\S]*?)<\/section>/)?.[1];
assert.ok(release, 'Missing release downloads');
assert.match(release, /\/evidence\/archive\/v1\.1\.0\/trustspan-release-evidence\.zip/);
assert.match(release, /\/blob\/v1\.1\.0\/docs\/candidate-package\.md/);
const stableDownload = /href="https:\/\/github\.com\/iamfatness\/Trustspan\/releases\/tag\/v2\.0\.0">Download Trustspan 2\.0\.0<\/a>/;
for (const page of [home, platform, release]) assert.match(page, stableDownload);
for (const page of [home, platform]) assert.ok(page.includes('href="/demo/dashboard/#certificate-lifecycle"'));
assert.ok(platform.includes('href="/demo/dashboard/#scheduled-renewal"'));
assert.match(release, /v2\.0\.0\/docs\/candidate-package\.md#enterprise-operator-validation/);
assert.ok(release.includes('/releases/download/v2.0.0/trustspan-release-evidence.zip'));
assert.match(release, /standby serves signed incident history during a guarded restore/);
assert.match(release, /five-minute synthetic load run accepted 18,252 signed checks/);
assert.match(release, /refreshes selected inventory at export time and verifies target access/);
assert.match(release, /guarded restore rehearsal, including real HTTPS retries/);
assert.match(release, /confirmed incident groups follow current signed evidence/);
assert.match(release, /an authorized handoff link reopens the same incident after recovery/);
assert.match(release, /exact incident links in Slack, Teams, and webhook fixture payloads/);
assert.match(release, /a required settlement check can hold the checkout incident open after the affected path passes/);
assert.match(release, /a standby marks an interrupted alert unconfirmed after an abrupt primary stop/);
assert.match(release, /includes the operator trial facilitator and mixed-estate restore rehearsal in the verified CLI archive/);
assert.match(release, /the request and independent signed rollback approval through separate sessions in the incident console/);
assert.match(release, /the inbox detects changes to applied incident results and keeps the open incident/);
assert.match(html, /Windows loopback run from the public RC 18 archive accepted 14,118 signed checks/);
assert.match(html, /615 ms p95 across 1,763 samples/);
assert.match(html, /RC 20 extends the mixed-estate rehearsal through signed reconciliation of 13 simulated Argo CD deployment targets/);
assert.match(html, /RC 21 adds signed resume for monitoring-only snapshots/);
assert.match(html, /RC 22 packages an automatic one-minute cutoff for the operator trial/);
const enterpriseCopy = await get('/platform/').text();
assert.match(enterpriseCopy, /id="enterprise-controls"/);
for (const feature of ['OIDC and role-based access', 'Windows DNS zones', 'Match cryptographic advisories', 'signed reconciliation']) {
  assert.ok(enterpriseCopy.includes(feature), feature);
}
assert.match(html, /RC 23 prevents slow notification delivery/);
assert.match(html, /operator trial is an optional usability benchmark/);
assert.match(html, /served 20,832 authorized assets and 24 open incidents while awaiting reconciliation/);
assert.ok(html.includes('/blob/v2.0.0/docs/trust-operations.md#search-enterprise-inventory">Run the estate restore rehearsal'));
assert.match(platform, /follow every required check in the recovery checklist/);
console.log('The 2.0.0 release, archived 1.1 histories, signed evidence, and verification guide are linked.');

assert.match(home, /href="\/rsa-readiness\/"/);
const readiness = get('/rsa-readiness/');
assert.equal(readiness.status, 200);
assert.match(readiness.headers.get('Content-Type'), /^text\/html/);
const readinessHTML = await readiness.text();
assert.match(readinessHTML, /<h1 id="headline">RSA Readiness Kit<\/h1>/);
assert.match(readinessHTML, /\/releases\/download\/v2\.0\.0\/trustspan-rsa-readiness-v2\.0\.0\.zip/);
assert.match(readinessHTML, /\/blob\/v2\.0\.0\/docs\/rsa-readiness\.md/);
assert.ok(readinessHTML.includes('/releases/download/v2.0.0/trustspan-rsa-readiness-v2.0.0.zip.sha256'));
for (const page of [home, platform, release, readinessHTML]) {
  assert.doesNotMatch(page, /(?:releases\/(?:tag|download)|blob)\/v2\.0\.0-rc\./);
}
console.log('The RSA Readiness Kit, download, and quickstart are linked.');

assert.match(home, /rel="canonical" href="https:\/\/trustspan\.app\/"/);
assert.match(html, /rel="canonical" href="https:\/\/trustspan\.app\/evidence\/"/);
assert.match(readinessHTML, /rel="canonical" href="https:\/\/trustspan\.app\/rsa-readiness\/"/);
for (const [method, path] of [['GET', '/'], ['HEAD', '/evidence/?case=rollback'], ['GET', '/rsa-readiness/?from=release']]) {
  const response = site.fetch(new Request('https://trustspan.iamfatness.us' + path, { method }));
  assert.equal(response.status, 308);
  assert.equal(response.headers.get('Location'), 'https://trustspan.app' + path);
}
const nested = site.fetch(new Request('https://trustspan.iamfatness.us//elsewhere.example/path'));
assert.equal(nested.headers.get('Location'), 'https://trustspan.app//elsewhere.example/path');
assert.equal(site.fetch(new Request('https://trustspan.iamfatness.us/', { method: 'POST' })).status, 405);
for (const host of ['trustspan.app', 'trustspan.iamfatness.us']) {
  for (const method of ['GET', 'HEAD']) {
    const response = site.fetch(new Request('http://' + host + '/evidence/?source=release', { method }));
    assert.equal(response.status, 308);
    assert.equal(response.headers.get('Location'), 'https://trustspan.app/evidence/?source=release');
    assert.equal(await response.text(), '');
  }
}
console.log('Canonical URLs and HTTP and legacy redirects preserve the approved hostname and path.');

for (const pathname of ['/', '/evidence/', '/rsa-readiness/']) {
  const response = get(pathname);
  const policy = response.headers.get('Content-Security-Policy');
  assert.match(policy, scriptPolicy);
  assert.match(policy, /^default-src 'none'; script-src [^;]+; connect-src 'self'; style-src 'self'; font-src 'self'/);
  assert.doesNotMatch(policy, /unsafe-/);
  assert.notEqual(get(pathname).headers.get('Content-Security-Policy'), policy, 'Each response carries a fresh nonce');
  assert.match(policy, /frame-ancestors 'none'/);
  assert.equal(response.headers.get('X-Frame-Options'), 'DENY');
  assert.equal(response.headers.get('Strict-Transport-Security'), 'max-age=31536000');
  assert.equal(response.headers.get('X-Content-Type-Options'), 'nosniff');
  assert.match(response.headers.get('Permissions-Policy'), /geolocation=\(\)/);
  if (pathname === '/evidence/') {
    assert.match(policy, /media-src 'self' https:\/\/github\.com https:\/\/release-assets\.githubusercontent\.com/);
  } else {
    assert.doesNotMatch(withoutAnalytics(policy), /https:\/\//);
  }
  assert.doesNotMatch(await response.text(), /<script\b/i);
  const head = site.fetch(new Request('https://trustspan.app' + pathname, { method: 'HEAD' }));
  assert.equal(withoutNonce(head.headers.get('Content-Security-Policy')), withoutNonce(policy));
  assert.equal(await head.text(), '');
}

const css = await get('/style.css?v=release-polish').text();
assert.doesNotMatch(css, /@import|url\(['"]?https?:/i);
for (const font of ['space-grotesk-latin.woff2', 'dm-sans-latin.woff2']) {
  assert.ok(css.includes('/fonts/' + font));
  const response = get('/fonts/' + font);
  assert.equal(response.headers.get('Content-Type'), 'font/woff2');
  assert.equal(Buffer.from(await response.arrayBuffer()).subarray(0, 4).toString(), 'wOF2');
}
assert.equal(get('/fonts/licenses.txt').status, 200);
console.log('Document policies cover GET and HEAD, release media remains allowed, and fonts are served locally.');

{
  // Operator console replay at /demo/console/: the unmodified console with a recorded coordinator.
  assert.equal(get('/demo/console').headers.get('location'), 'https://trustspan.app/demo/console/');
  const page = get('/demo/console/');
  assert.equal(page.status, 200);
  const policy = page.headers.get('Content-Security-Policy');
  assert.match(policy, scriptPolicy);
  assert.match(policy, /connect-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'/);
  assert.match(policy, /frame-ancestors 'none'/);
  assert.doesNotMatch(withoutAnalytics(policy), /unsafe-|https:\/\//);
  const html = await page.text();
  const product = readFileSync(new URL('../console/index.html', import.meta.url), 'utf8');
  assert.ok(html.includes('Replay of a simulated environment. Data is recorded from a local test coordinator.'));
  assert.match(html, /<button id="replay-reset" class="plain" type="button">Reset<\/button>/);
  const scripts = [...html.matchAll(/<script\b[^>]*>/gi)].map(match => match[0]);
  assert.deepEqual(scripts, ['<script type="module" src="/demo/console/replay.mjs">']);
  assert.doesNotMatch(html, /<script(?![^>]*\bsrc=)[^>]*>/i);
  assert.ok(html.includes(product.slice(product.indexOf('<body>'), product.indexOf('</main>'))), 'The replay must serve the product console markup');
  for (const [route, source] of [['/demo/console/console.js', 'app.js'], ['/demo/console/trust-settings.js', 'trust-settings.js'],
    ['/demo/console/cbom-import.js', 'cbom-import.js']]) {
    const response = get(route);
    assert.match(response.headers.get('Content-Type'), /^text\/javascript/);
    assert.equal(await response.text(), readFileSync(new URL('../console/' + source, import.meta.url), 'utf8'));
  }
  for (const asset of [...html.matchAll(/(?:href|src)="(\/[^"]+)"/g)].map(match => match[1])) {
    assert.equal(get(asset).status, 200, asset + ' must be served');
  }
  const shim = await get('/demo/console/replay.mjs').text();
  assert.match(shim, /window\.fetch = function replayFetch/);
  assert.match(shim, /startsWith\('\/api\/v1\/'\)/);
  assert.match(shim, /not available in the replay/);
  assert.match(shim, /import\('\/demo\/console\/console\.js'\)/);
  assert.equal(get('/demo/console/replay.css').status, 200);
  const recording = await get('/demo/console/recording.json').json();
  assert.deepEqual(recording, JSON.parse(readFileSync(new URL('../site/demo/console-replay/recording.json', import.meta.url), 'utf8')));
  assert.equal(recording.kind, 'trustspan-console-replay');
  assert.equal(recording.simulated, true);
  assert.equal(recording.notice, 'Replay of a simulated environment. Data is recorded from a local test coordinator.');
  assert.deepEqual(recording.steps.map(item => item.id), [0, 1, 2, 3]);
  assert.equal(recording.restore.toStep, 3);
  for (const exchange of recording.exchanges) {
    assert.ok(['GET', 'POST'].includes(exchange.method) && exchange.path.startsWith('/'), exchange.path);
    assert.ok(Number.isInteger(exchange.durationMs) && exchange.durationMs >= 0);
    assert.ok(recording.steps.some(item => item.id === exchange.step));
  }
  const text = JSON.stringify(recording);
  assert.doesNotMatch(text, /Bearer |[A-Za-z]:\\|\/Users\/|\/home\/|AppData|127\.0\.0\.1:\d+/);
  const open = recording.exchanges.filter(item => item.path.startsWith('/trust-incidents?') && item.path.includes('state=open') && item.step === 0);
  assert.equal(open[0].response.incidents.length, 3);
  const recovered = recording.exchanges.filter(item => item.path.startsWith('/trust-incidents?search=&') && item.path.includes('state=recovered'));
  assert.equal(recovered.at(-1).response.incidents.length, 3);
  assert.deepEqual(recording.exchanges.filter(item => item.method === 'POST').map(item => [item.request.type, item.advancesTo]),
    [['acknowledged', 1], ['mitigation', 2]]);
  const exports = recording.exchanges.filter(item => item.path.includes('/incident-export?'));
  assert.ok(exports.some(item => item.step === 3));
  for (const { response } of exports) {
    assert.deepEqual(Object.keys(response).sort(), ['payload', 'protected', 'signature']);
    assert.equal(JSON.parse(Buffer.from(response.protected, 'base64url')).alg, 'EdDSA');
    assert.equal(Buffer.from(response.signature, 'base64url').length, 64);
  }
  const demoIndex = await get('/demo/').text();
  assert.match(demoIndex, /<a [^>]*href="\/demo\/console\/"[^>]*>Operator console \(replay\)<\/a>/);
  console.log('The operator console replay serves the product console, a fetch replay module, and ' + recording.exchanges.length +
    ' recorded coordinator exchanges.');
}
