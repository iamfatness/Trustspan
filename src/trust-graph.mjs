import assert from 'node:assert/strict';
import { validateCoordinatorBuild } from './coordinator-build.mjs';
import { evidenceKeyId, openSignedEnvelope, seal } from './operator-evidence.mjs';
import { verifyReleaseExport } from './release-journal.mjs';
import { hash, identifier, requireShape, sha256 } from './release-state.mjs';
import { validateTlsAnchorObservation } from './trust-bundles.mjs';
import { hasHttpsEndpointPin, pathChecks, validateVantages, verifyHttpsEndpointPin, verifyLdapsAnchorEnrollment } from './trust-vantages.mjs';
import { ldapsOperation } from './trust-ldaps.mjs';
import { evaluateDecision, matchDecisionRule, unknownArtifactSignerSha256, validateDecision, validateDecisionRequirements } from './trust-decisions.mjs';
import { currentConsumerStage, hasComparableConsumerRuntime, matchConsumer, unknownConsumerImpact,
  validateConsumerEvidence, validateConsumerRules, verifyConsumerReport } from './trust-consumers.mjs';
import { bundleStores, validateBundleMembers } from './trust-bundles.mjs';
import { sshKeyExchangeName, sshKeyExchangePurpose, sshOperation, validateSshObservation } from './trust-ssh.mjs';
import { validateTelemetryRules, verifyPeerAssociation } from './trust-telemetry.mjs';
import { verifyWorkflowCoverage } from './trust-workflow-coverage.mjs';
import { federatedCacheReportKind, verifyFederatedCacheReport } from './trust-federated-cache.mjs';
import { currentDiscoveryCoverage, discoveryHealthKind, verifyDiscoveryHealth } from './trust-discovery-health.mjs';
import { reviewedWorkflowPaths } from './trust-topology.mjs';
import { validateCurrentOwnership } from './trust-discovery.mjs';
import { validateCbomDeclarations } from './trust-cbom-import.mjs';
import graphSourceSchema from './trust-graph-source.v1.schema.json' with { type: 'json' };

const { endpoint: endpointSchema, edge: edgeSchema } = graphSourceSchema.$defs;
export const nodeKinds = endpointSchema.properties.kind.enum;
export const relations = edgeSchema.properties.relation.enum;
const refPattern = new RegExp(endpointSchema.properties.ref.pattern, 'u');
const digestKinds = endpointSchema.if.properties.kind.enum;
const graphSourceVersion = graphSourceSchema.properties.schemaVersion.const;
const graphSourceKind = graphSourceSchema.properties.kind.const;
const sourceCoverage = graphSourceSchema.properties.coverage.enum;
const sourceTimePattern = new RegExp(graphSourceSchema.properties.observedAt.pattern, 'u');
const impactActions = ['rotate', 'revoke', 'change-policy'];
const resultStates = ['confirmed', 'potential', 'unknown'];
const policyRelation = 'evaluates-under';
const nodeId = node => hash({ kind: node.kind, ref: node.ref });
const edgeId = edge => hash({ from: nodeId(edge.from), to: nodeId(edge.to), relation: edge.relation });
const date = time => new Date(time).toISOString();
const validTime = value => Number.isFinite(Date.parse(value)) && value === date(Date.parse(value));
const labelPattern = new RegExp(endpointSchema.properties.name.pattern, 'u');
const read = row => row ? JSON.parse(row.document) : null;
const limits = { declarations: 100, sourceEdges: graphSourceSchema.properties.edges.maxItems, sources: 8, collected: 1800, depth: 12, matches: 250 };
const traceGapReasons = {
  sampled: 'Dynatrace trace results were sampled',
  partial: 'Dynatrace trace results were incomplete',
  empty: 'Dynatrace returned no traces for the discovery scope',
  'access-denied': 'Dynatrace denied access to traces for the discovery scope',
  unavailable: 'Dynatrace traces were unavailable for the discovery scope',
};
const traceGap = (root, coverage) => ({ node: root, source: 'dynatrace-traces', reason: traceGapReasons[coverage.reason] });
const connectorSources = new Set(['trace', 'cmdb', 'topology', 'synthetic']);
const pathReviewSource = 'workflow-path-review';

function cbomGraphLinks(imports) {
  return imports?.declarations.flatMap(({ path, toRef, bomSha256, assets }) => assets.map(({ kind, digest }) => ({
    edge: { from: added('service', toRef), to: added(kind === 'certificate' ? 'certificate' : 'credential', digest,
      kind === 'certificate' ? 'Declared X.509 certificate' : 'Declared public key'), relation: 'trusts' },
    source: { name: 'CycloneDX import', kind: 'cbom-import', status: 'declared', at: imports.confirmedAt,
      path, bomSha256, reference: null },
  }))) ?? [];
}

export function graphPathReviewGaps(graph) {
  if (!graph.workflowPathReview) return [];
  const reviewed = new Set(graph.workflowPathReview.reviewed);
  const hidden = new Set(graph.workflowPathReview.hiddenRequired);
  const nodes = new Map(graph.nodes.map(item => [item.id, item]));
  const gaps = [];
  for (const edge of graph.edges) {
    if (edge.relation !== 'calls') continue;
    const from = nodes.get(edge.from);
    const to = nodes.get(edge.to);
    if (from?.kind !== 'service' || to?.kind !== 'service') continue;
    const path = hash({ from: from.ref, to: to.ref });
    const isHidden = hidden.delete(path);
    if (!isHidden && reviewed.has(path)) continue;
    gaps.push({ node: to.id, edge: edge.id, path, source: pathReviewSource, status: 'unknown',
      reason: isHidden ? 'A required path is hidden by a topology correction' : 'Discovered path needs workflow review',
      from: from.ref, to: to.ref, supportGroup: to.owner ?? graph.owner ?? null,
      ownerSource: to.owner ? 'path' : graph.owner ? 'workflow-fallback' : null });
  }
  for (const path of hidden) gaps.push({ node: null, path, source: pathReviewSource, status: 'unknown',
    reason: 'A required path is hidden by a topology correction' });
  return gaps;
}

function verifyWorkflowPathReview(graph) {
  if (Object.hasOwn(graph, 'workflowPathReview')) {
    const review = graph.workflowPathReview;
    requireShape(review, ['required', 'reviewed', 'hiddenRequired']);
    for (const paths of Object.values(review)) {
      assert.ok(Array.isArray(paths) && paths.every(path => typeof path === 'string' && sha256.test(path)), 'Invalid workflow path review identifiers');
      assert.deepEqual(paths, [...new Set(paths)].sort(), 'Workflow path review identifiers must be sorted and unique');
    }
    const required = new Set(review.required);
    const reviewed = new Set(review.reviewed);
    assert.ok(required.size > 0 && required.size <= 100 && review.required.every(path => reviewed.has(path)) &&
      review.hiddenRequired.every(path => required.has(path)), 'Invalid required or hidden paths in the workflow review');
  }
  assert.deepEqual(graph.gaps.filter(gap => gap.source === pathReviewSource), graphPathReviewGaps(graph),
    'Workflow path review gaps differ from the signed graph and enrollment');
}
function reviewedGraphPathStatus(origins, sightings, sources, complete = true) {
  if (sightings.some(source => ['current', 'observed', 'declared'].includes(source.status))) return 'present';
  if (!complete || sightings.length || sources.some(source => source.status !== 'current') ||
    origins.some(origin => !sources.some(source => source.id === origin.id && source.signer === origin.signer))) return 'unknown';
  return 'absent';
}

function reviewedGraphPathStates(details, graph) {
  const nodes = new Map(graph.nodes.map(node => [node.id, node]));
  const observed = new Map();
  for (const edge of graph.edges) {
    const from = nodes.get(edge.from);
    const to = nodes.get(edge.to);
    if (edge.relation === 'calls' && from?.kind === 'service' && to?.kind === 'service') {
      observed.set(hash({ from: from.ref, to: to.ref }), edge.sources);
    }
  }
  return Object.entries(details).sort(([a], [b]) => a.localeCompare(b)).map(([path, data]) => ({
    path, ...data, status: reviewedGraphPathStatus(data.origins, observed.get(path) ?? [], graph.sources, !graph.truncated),
  }));
}

function verifyReviewedGraphPathStates(graph) {
  const states = graph.reviewedGraphPathStates;
  if (states === undefined) return;
  assert.ok(Array.isArray(states) && states.length, 'Expected reviewed graph path states');
  const details = new Map();
  const reviewed = new Set(graph.workflowPathReview?.reviewed ?? []);
  for (const { path, from, to, origins, status } of states) {
    assert.ok(reviewed.has(path) && !details.has(path), 'Graph path state is outside the signed review');
    for (const node of [from, to]) {
      requireShape(node, ['id', 'name']);
      assert.match(node.id, refPattern);
      assert.match(node.name, labelPattern);
    }
    assert.equal(path, hash({ from: from.id, to: to.id }), 'Graph path state changed its directed relationship');
    assert.ok(['present', 'absent', 'unknown'].includes(status));
    assert.ok(Array.isArray(origins) && new Set(origins.map(origin => hash(origin))).size === origins.length);
    for (const origin of origins) {
      requireShape(origin, ['id', 'signer']);
      assert.match(origin.id, identifier);
      assert.match(origin.signer, sha256);
    }
    details.set(path, { from, to, origins });
  }
  assert.deepEqual(states, reviewedGraphPathStates(Object.fromEntries(details), graph), 'Reviewed graph path states differ from signed graph coverage');
}

const discoveryIsUnverified = health => Boolean(health && (health.refreshSeconds !== null || health.snapshotAt) &&
  !currentDiscoveryCoverage(health));
const discoveryGap = root => ({ node: root, source: 'discovery', reason: 'The retained connector topology is unverified' });
const ownershipGapReasons = {
  'ambiguous-ci': 'Multiple ServiceNow CIs match this service. Routing uses the workflow support group.',
  'missing-owner-or-support': 'ServiceNow ownership is incomplete. Routing uses the workflow support group.',
  'unmatched-ci': 'No ServiceNow CI matches this service. Routing uses the workflow support group.',
};
const ownershipGap = node => ({ node: node.id, source: 'ServiceNow ownership', reason: ownershipGapReasons[node.ownershipIssue] });
const targetLimits = { scanned: 25, included: 10, edges: 2500 };
const artifactSignatureAlgorithm = 'artifact-signature:Ed25519';

function consumerMaterialNode(rule, digest) {
  const kind = rule.store === 'certificate-pin' ? 'certificate' : rule.store === 'public-key-pin' ? 'credential' : 'bundle';
  return added(kind, digest, kind === 'bundle' ? 'Trust bundle' : 'Consumer pin');
}

function consumerStoreNode(workflow, rule) {
  return added('trust-store', workflow + ':' + rule.id, rule.id + ' · ' + rule.store);
}

function loadedBundleMembers(rule, event) {
  return event.bundleMembers ?? (event.digest === rule.declaredBundle?.digest ? rule.declaredBundle.members : []);
}

function queryGraphSize(graphs, scannedWorkflows) {
  const observations = graphs.flatMap(graph => graph.sources.flatMap(source => {
    const age = Date.parse(graph.at) - Date.parse(source.observedAt);
    return Number.isFinite(age) && age >= 0 ? [age] : [];
  }));
  return {
    scannedWorkflows, includedWorkflows: graphs.length,
    includedNodes: graphs.reduce((count, graph) => count + graph.nodes.length, 0),
    includedEdges: graphs.reduce((count, graph) => count + graph.edges.length, 0),
    sourceObservations: observations.length,
    oldestSourceObservationMs: observations.length ? Math.max(...observations) : null,
  };
}

function verifyQueryMeasurement(measurement, graphs, scanned) {
  if (measurement === undefined) return;
  const { elapsedMicros, ...size } = measurement;
  assert.ok(Number.isSafeInteger(elapsedMicros) && elapsedMicros >= 0, 'Invalid graph query duration');
  assert.deepEqual(size, queryGraphSize(graphs, scanned), 'Query measurement differs from the signed graph scope');
}

function validateEdges(edges, limit) {
  assert.ok(Array.isArray(edges) && edges.length <= limit, 'Too many trust relationships in this snapshot');
  const ids = new Set();
  const names = new Map();
  for (const edge of edges) {
    requireShape(edge, edgeSchema.required);
    for (const endpoint of [edge.from, edge.to]) {
      requireShape(endpoint, endpointSchema.required);
      assert.ok(nodeKinds.includes(endpoint.kind), 'Unknown trust graph node type');
      assert.match(endpoint.ref, digestKinds.includes(endpoint.kind) ? sha256 : refPattern, 'Use a stable reference for the endpoint');
      assert.match(endpoint.name, labelPattern, 'Enter an endpoint name of up to 100 characters');
      const id = nodeId(endpoint);
      assert.ok(!names.has(id) || names.get(id) === endpoint.name, 'Use the same name for each occurrence of an endpoint');
      names.set(id, endpoint.name);
    }
    assert.ok(relations.includes(edge.relation), 'Unknown directed trust relationship');
    assert.notEqual(nodeId(edge.from), nodeId(edge.to), 'A dependency must link two distinct nodes');
    assert.ok(!ids.has(edgeId(edge)), 'Snapshot repeats a trust relationship');
    ids.add(edgeId(edge));
  }
  return [...edges].sort((a, b) => edgeId(a).localeCompare(edgeId(b)));
}

function validateSources(sources, keys) {
  assert.ok(Array.isArray(sources) && sources.length <= limits.sources, 'Enroll up to eight graph sources per workflow');
  const known = new Set(keys.map(evidenceKeyId));
  const ids = new Set();
  for (const source of sources) {
    requireShape(source, ['id', 'kind', 'signer', 'maxAgeSeconds']);
    assert.match(source.id, identifier, 'Use a lowercase graph source ID');
    assert.ok(!ids.has(source.id), 'Graph source IDs must be distinct');
    assert.ok(['runtime', 'configuration'].includes(source.kind) && known.has(source.signer), 'Select a graph source kind and enrolled signing key');
    assert.ok(Number.isSafeInteger(source.maxAgeSeconds) && source.maxAgeSeconds >= 60 && source.maxAgeSeconds <= 86400, 'Set source freshness to 60–86400 seconds');
    ids.add(source.id);
  }
  return [...sources].sort((a, b) => a.id.localeCompare(b.id));
}

export function validateGraphSnapshot(event) {
  requireShape(event, graphSourceSchema.required);
  assert.equal(event.schemaVersion, graphSourceVersion, 'Unsupported graph source schema version');
  assert.equal(event.kind, graphSourceKind, 'Expected a trust graph source snapshot');
  for (const field of ['targetSha256', 'version', 'enrollment']) assert.match(event[field], sha256);
  for (const field of ['workflow', 'source']) assert.match(event[field], identifier);
  assert.ok(validTime(event.observedAt) && sourceTimePattern.test(event.observedAt) && sourceCoverage.includes(event.coverage),
    'Invalid graph coverage or timestamp');
  validateEdges(event.edges, limits.sourceEdges);
  assert.ok(event.coverage !== 'unavailable' || event.edges.length === 0, 'An unavailable source cannot attest to dependencies');
  return event;
}

export const graphSourceReceiptKind = 'trust-graph-source-receipt';
export function graphSourceObservationInRange(observedAt, now) {
  const observed = Date.parse(observedAt);
  return observed <= now + 5000 && observed >= now - 86400000;
}

export function verifyGraphSourceReceipt(payload, scope) {
  requireShape(payload, ['schemaVersion', 'kind', 'targetSha256', 'workflow', 'version', 'source', 'enrollment', 'signer',
    'coverage', 'disposition', 'observedAt', 'snapshotSha256', 'currentObservedAt', 'currentSnapshotSha256', 'at']);
  assert.equal(payload.schemaVersion, 1);
  assert.equal(payload.kind, graphSourceReceiptKind);
  assert.equal(payload.targetSha256, scope.selected.targetSha256);
  assert.match(payload.workflow, identifier);
  assert.match(payload.source, identifier);
  for (const field of ['version', 'enrollment', 'snapshotSha256', 'currentSnapshotSha256']) assert.match(payload[field], sha256);
  assert.ok(scope.trust.evidenceKeys.map(evidenceKeyId).includes(payload.signer), 'Graph receipt identifies an unknown signer');
  assert.ok(sourceCoverage.includes(payload.coverage));
  assert.ok(['applied', 'duplicate', 'older'].includes(payload.disposition));
  assert.ok([payload.at, payload.observedAt, payload.currentObservedAt].every(validTime));
  assert.ok(graphSourceObservationInRange(payload.observedAt, Date.parse(payload.at)), 'Snapshot observation was outside the receipt window');
  if (payload.disposition === 'older') {
    assert.ok(payload.observedAt < payload.currentObservedAt && payload.snapshotSha256 !== payload.currentSnapshotSha256,
      'An older snapshot must differ from the current snapshot');
  } else {
    assert.equal(payload.observedAt, payload.currentObservedAt);
    assert.equal(payload.snapshotSha256, payload.currentSnapshotSha256);
  }
  return payload;
}

export function signGraphSnapshot(event, key) {
  return seal(validateGraphSnapshot({ schemaVersion: graphSourceVersion, kind: graphSourceKind, ...event }), key);
}

function added(kind, ref, name) {
  return { kind, ref, name };
}

export function delegatedVerifierRef(source, path) {
  return source + ':delegated:' + path;
}

function delegatedVerifier(path, source) {
  return added('verifier', delegatedVerifierRef(source, path), source + ' · delegated identity');
}

export function federatedVerifierRef(source, path) {
  return source + ':federation:' + path;
}

function federatedVerifier(path, source) {
  return added('verifier', federatedVerifierRef(source, path), source);
}

function delegatedIdentityEdges(verifier, { actorSha256, principalSha256 }) {
  if (!actorSha256) return [];
  return [
    { from: verifier, to: added('workload', actorSha256, 'Delegated agent'), relation: 'authenticates-with' },
    { from: verifier, to: added('service-account', principalSha256, 'Represented principal'), relation: 'trusts' },
  ];
}

function delegatedIdentityGaps(enrollments, edges) {
  const verifiers = edges.filter(edge => edge.relation === 'verifies-with');
  const included = new Set(verifiers.map(edge => edge.to));
  const observed = new Set(verifiers.flatMap(edge => edge.sources.filter(source => source.kind === 'verifier' && source.status === 'observed' &&
    edge.to === nodeId(delegatedVerifier(source.path, source.name))).map(source => source.path)));
  return Object.keys(enrollments).sort().flatMap(path => {
    const { rule } = enrollments[path];
    const node = nodeId(delegatedVerifier(path, rule.source));
    return rule.actorSha256 && included.has(node) && !observed.has(path) ?
      [{ node, source: 'delegated-identities', path, reason: 'No current accepted delegated identity observation' }] : [];
  });
}

export function probeAlgorithms(transport) {
  if (!transport) return [];
  const { keyExchange, signatureOid, publicKeyAlgorithm, rsaBits, curve, cipher } = transport;
  const key = [publicKeyAlgorithm, rsaBits ?? curve].filter(Boolean).join(':');
  return [['key-establishment', keyExchange], ['certificate-signature', signatureOid], ['server-public-key', key], ['cipher-suite', cipher]]
    .filter(([, name]) => name).map(([purpose, name]) => added('algorithm', purpose + ':' + name, name + ' · ' + purpose));
}

function probeReceiptTimingGaps(edges, receiptTimes) {
  return edges.filter(edge => edge.relation === 'calls').flatMap(edge => edge.sources
    .filter(source => source.kind === 'probe' && receiptTimes?.[source.reference] === null)
    .map(source => ({ node: edge.to, source: 'workflow-probe receipt timing', path: source.path, vantage: source.vantage,
      evidenceSha256: source.reference, reason: 'Probe receipt time is Unknown' })));
}

function tlsCoverageGaps(edges, httpsLocations, ldapsLocations, readProbe) {
  const algorithms = [];
  const anchors = [];
  for (const edge of edges) {
    if (edge.relation !== 'calls') continue;
    for (const source of edge.sources) {
      if (source.kind !== 'probe' || source.status !== 'observed') continue;
      const { transport } = readProbe(source.reference);
      if (!transport?.trustAnchorSha256 && (transport || httpsLocations[source.path] || ldapsLocations[source.path])) {
        anchors.push({ node: edge.to, source: 'TLS trust anchor', path: source.path, vantage: source.vantage,
          evidenceSha256: source.reference, reason: 'The accepted TLS observation did not identify the CA' });
      }
      if (!transport && !httpsLocations[source.path]) continue;
      const { keyExchange, signatureOid, publicKeyAlgorithm, rsaBits } = transport ?? {};
      const missing = [
        !keyExchange && 'TLS key establishment',
        !signatureOid && 'certificate signature algorithm',
        !publicKeyAlgorithm && 'server public key algorithm',
        ['rsa', 'rsa-pss'].includes(publicKeyAlgorithm) && !rsaBits && 'RSA modulus size',
      ].filter(Boolean);
      if (missing.length) algorithms.push({ node: edge.to, source: 'TLS algorithms', path: source.path, vantage: source.vantage,
        evidenceSha256: source.reference, reason: 'Unknown ' + missing.join(', ') });
    }
  }
  return { algorithms, anchors };
}

const tlsPurposeFields = { 'key-establishment': 'keyExchange', 'certificate-signature': 'signatureOid', 'cipher-suite': 'cipher' };
const serverCertificatePurpose = 'tls-server-certificate';
const serverKeyPurpose = 'tls-server-key';
const tokenSignaturePurpose = 'token-signature';
const artifactSignaturePurpose = 'artifact-signature';
const webhookSignaturePurpose = 'webhook-signature';
const issuerPurpose = 'federated-issuer';
const audiencePurpose = 'federated-audience';
const federatedCredentialPurpose = 'federated-credential';
const artifactSignerPurpose = 'installed-artifact-signer';
const webhookSignerPurpose = 'webhook-signer';
const coverageProtocols = { [sshKeyExchangePurpose]: 'ssh', [tokenSignaturePurpose]: tokenSignaturePurpose,
  [artifactSignaturePurpose]: artifactSignaturePurpose,
  [webhookSignaturePurpose]: webhookSignaturePurpose,
  [issuerPurpose]: issuerPurpose, [audiencePurpose]: audiencePurpose, [serverKeyPurpose]: serverKeyPurpose,
  [federatedCredentialPurpose]: federatedCredentialPurpose, [artifactSignerPurpose]: artifactSignerPurpose,
  [webhookSignerPurpose]: webhookSignerPurpose,
  'delegated-actor': 'delegated-identity', 'delegated-principal': 'delegated-identity' };
const delegatedRoles = {
  'delegated-actor': { field: 'actorSha256', relation: 'authenticates-with' },
  'delegated-principal': { field: 'principalSha256', relation: 'trusts' },
};
const federationScopes = {
  [issuerPurpose]: { field: 'issuerSha256', material: 'federated issuer', observation: 'issuer' },
  [audiencePurpose]: { field: 'audienceSha256', material: 'federated audience', observation: 'audience' },
};

function verifierObservations(graph, scope, enrollments, profile, verifierFor) {
  if (!enrollments) return [];
  const nodes = new Map(graph.nodes.map(node => [node.id, node]));
  const nodesByRef = new Map(graph.nodes.filter(node => node.kind === 'service').map(node => [node.ref, node]));
  const receipts = new Map();
  for (const edge of graph.edges) {
    if (edge.relation !== 'verifies-with') continue;
    for (const source of edge.sources) {
      if (source.kind === 'verifier' && source.rule.profile === profile && edge.to === nodeId(verifierFor(source.path, source.name))) {
        const key = hash({ path: source.path, vantage: source.vantage });
        assert.ok(!receipts.has(key), 'Verifier coverage repeats an observation');
        receipts.set(key, source);
      }
    }
  }
  return Object.entries(enrollments).flatMap(([path, enrollment]) => {
    const service = nodesByRef.get(enrollment.toRef);
    const caller = nodesByRef.get(enrollment.fromRef);
    const { rule } = enrollment;
    const { source: name } = rule;
    const verifier = nodeId(verifierFor(path, name));
    const observers = enrollment.locations?.map(location => location.id) ?? [null];
    return observers.map(vantage => {
      const source = receipts.get(hash({ path, vantage }));
      const receipt = source ? openSignedEnvelope(graph.documents[source.reference], 'workflow-verifier', scope.trust.evidenceKeys).payload : null;
      return { rule, source, receipt, path, vantage, node: nodes.has(verifier) ? verifier : service?.id ?? null,
        servicePath: { from: caller?.name ?? enrollment.fromRef, to: service?.name ?? enrollment.toRef },
        owner: service?.owner ?? graph.owner, verifier: name, at: source?.at ?? null, evidenceSha256: source?.reference ?? null };
    });
  });
}

function federatedObservations(graph, scope, enrollments) {
  const verifierFor = graph.federatedEnrollments ? federatedVerifier : (_, source) => added('verifier', source);
  return verifierObservations(graph, scope, enrollments, 'federated-session', verifierFor);
}

function federatedCoverageGaps(graph, subject, scope) {
  const dimension = federationScopes[subject.purpose];
  const enrollments = graph.federatedEnrollments ?? (!dimension ? graph.tokenSignatureEnrollments : null);
  if (subject.purpose === audiencePurpose && graph.federatedAudienceEvidence !== true) return [];
  const { field, material, observation } = dimension ??
    { field: 'tokenSignatureAlgorithm', material: 'token signing algorithm', observation: 'token signature' };
  return federatedObservations(graph, scope, enrollments).flatMap(({ rule, source, receipt, ...row }) => {
    if (dimension && rule[field] && rule[field] !== subject.ref && receipt?.[field] !== subject.ref) return [];
    if (source?.status === 'observed' && receipt?.[field]) return [];
    return [{ ...row, reason: source?.status === 'observed' ? 'The signed verifier decision did not identify the ' + material :
      'No current accepted ' + observation + ' observation' }];
  });
}

function graphFederatedCache(graph, scope, coordinatorBuild) {
  const lookup = graph.federatedCredentialLookup;
  requireShape(lookup, ['fingerprint', 'reportSha256']);
  assert.match(lookup.fingerprint, sha256);
  const enrollments = graph.federatedEnrollments ?? {};
  if (!graph.policy || !Object.keys(enrollments).length) {
    assert.equal(lookup.reportSha256, null, 'Cache evidence requires an active federated workflow');
    return null;
  }
  const evidence = graph.documents?.[lookup.reportSha256];
  assert.ok(evidence && hash(evidence) === lookup.reportSha256, 'The signed verifier cache report is missing or mismatched');
  const { payload } = openSignedEnvelope(evidence, federatedCacheReportKind, [scope.coordinator]);
  const report = verifyFederatedCacheReport(payload, scope, Date.parse(graph.at));
  assert.deepEqual([report.targetSha256, report.workflow, report.version, report.policy, report.at, report.monitoringSince],
    [graph.targetSha256, graph.workflow, graph.version, graph.policy, graph.at, graph.monitoringSince],
    'Verifier cache report differs from the graph checkpoint');
  if (coordinatorBuild) assert.deepEqual(report.coordinatorBuild, coordinatorBuild, 'Verifier cache report belongs to another build');
  const { payload: health } = openSignedEnvelope(payload.health, 'workflow-health', [scope.coordinator]);
  const rules = Object.fromEntries(Object.entries(health.requiredDecisions).filter(([, rule]) => rule.profile === 'federated-session'));
  assert.deepEqual(rules, Object.fromEntries(Object.entries(enrollments).map(([path, enrollment]) => [path, enrollment.rule])),
    'Verifier cache report differs from the graph enrollment');
  const ids = rows => rows.map(({ path, observer }) => hash({ path, observer })).sort();
  assert.deepEqual(ids(report.sources), ids(Object.entries(enrollments).flatMap(([path, enrollment]) =>
    (enrollment.locations?.map(location => location.id) ?? [null]).map(observer => ({ path, observer })))),
    'Verifier cache report differs from the enrolled graph observers');
  const decisions = new Map(health.paths.filter(item => Object.hasOwn(enrollments, item.path.id))
    .flatMap(item => pathChecks(item).map(check => [hash({ path: item.path.id, vantage: check.vantage ?? null }),
      check.decisions?.find(record => record.purpose === 'operation')?.evidence ?? null])));
  for (const { path, vantage, source } of federatedObservations(graph, scope, enrollments)) {
    const evidence = decisions.get(hash({ path, vantage }));
    if (source || !graph.truncated) assert.equal(source?.reference ?? null, evidence ? hash(evidence) : null,
      'Graph verifier decision differs from the signed cache report checkpoint');
  }
  return report;
}

function federatedCacheSource(row, reference) {
  return { name: row.source, kind: 'federated-cache', status: 'observed', at: row.observedAt, path: row.path,
    vantage: row.observer, receivedAt: row.receivedAt, reference };
}

function federatedCredentialCoverage(graph, subject, scope, suppliedCache) {
  const report = suppliedCache === undefined ? graphFederatedCache(graph, scope) : suppliedCache;
  const watchers = new Map((report?.sources ?? []).map(row => [hash({ path: row.path, vantage: row.observer }), row]));
  const retirement = new Map(credentialRetirementChecks(graph, { direction: 'consumers' }, subject)
    .map(row => [hash({ path: row.path, vantage: row.vantage }), row]));
  const bindings = federatedObservations(graph, scope, graph.federatedEnrollments).map(({ rule, source, receipt, ...row }) => {
    const key = hash({ path: row.path, vantage: row.vantage });
    const observed = watchers.get(key);
    const cache = observed?.credentials == null ? 'unknown' : observed.credentials.includes(subject.ref) ? 'present' : 'absent';
    const currentDecision = source?.status === 'observed' && receipt?.result === 'accepted';
    const accepted = !currentDecision ? 'unknown' : receipt.credentialSha256 === subject.ref ? 'matched' : 'different-key';
    return { ...row, cache, cacheEvidenceSha256: observed?.evidenceSha256 ?? null, cacheObservedAt: observed?.observedAt ?? null,
      cacheReceivedAt: observed?.receivedAt ?? null, accepted, decisionOperationSha256: currentDecision ? receipt.operationSha256 : null,
      retirement: retirement.get(key)?.status ?? null, businessOutcome: observed?.businessOutcome ?? null,
      declaredRetired: rule.retiredCredentialSha256 === subject.ref };
  });
  const gaps = bindings.flatMap(row => {
    if (row.cache !== 'unknown' && row.accepted !== 'unknown') return [];
    const reason = row.cache === 'unknown' ? 'No current signed verifier cache observation' : 'No current accepted verifier decision';
    return [{ ...row, reason }];
  });
  return { bindings, gaps };
}

function signerVerifierPaths(health, profile) {
  return health.paths.filter(item => health.requiredDecisions?.[item.path.id]?.profile === profile).map(item => {
    const { id, from, to } = item.path;
    const rule = health.requiredDecisions[id];
    return { path: id, fromRef: from.id, toRef: to.id, verifier: rule.source, retired: rule.retiredCredentialSha256,
      observers: pathChecks(item).map(check => check.vantage ?? null) };
  });
}

function signerVerifierObservations(graph, paths, health, profile) {
  const nodes = new Map(graph.nodes.map(node => [node.id, node]));
  const observations = new Map((health?.paths ?? []).map(item => [item.path.id, item]));
  const expected = new Map([...observations.values()].flatMap(item =>
    pathChecks(item).map(check => [hash({ path: item.path.id, vantage: check.vantage ?? null }), check])));
  for (const edge of graph.edges) {
    for (const source of edge.sources) {
      const operation = source.kind === 'verifier' && source.rule?.profile === profile;
      const control = source.kind === 'retired-credential-check' && graph.retirementEnrollments?.[source.path]?.rule.profile === profile;
      if (!operation && !control) continue;
      const check = expected.get(hash({ path: source.path, vantage: source.vantage }));
      const record = check?.decisions?.find(item => item.purpose === (operation ? 'operation' : source.purpose));
      assert.ok(check?.evidence && record?.evidence, 'Signer relationship has no signed decision at the graph cutoff');
      assert.deepEqual([source.probe, source.reference, graph.workflowEvidenceReceiptTimes[source.reference]],
        [hash(check.evidence), hash(record.evidence), record.receivedAt], 'Signer relationship differs from the signed workflow health');
    }
  }
  return paths.flatMap(enrollment => {
    requireShape(enrollment, ['path', 'fromRef', 'toRef', 'verifier', 'retired', 'observers']);
    const { path, fromRef, toRef, verifier, retired, observers } = enrollment;
    assert.match(verifier, identifier);
    assert.ok(retired === null || sha256.test(retired));
    assert.ok(path === hash({ from: fromRef, to: toRef }) && graph.workflowPathReview.required.includes(path),
      'Signer scope is outside the required workflow paths');
    assert.ok(Array.isArray(observers) && observers.length > 0 && new Set(observers).size === observers.length &&
      observers.every(id => id === null || identifier.test(id)));
    const node = nodes.get(nodeId(added('service', toRef)));
    const pathHealth = observations.get(path);
    return observers.map(vantage => {
      const check = expected.get(hash({ path, vantage }));
      const operation = check?.decisions?.find(item => item.purpose === 'operation');
      const fresh = check?.evidence && typeof check.probeReceivedAt === 'string' && check.expiresAt > graph.at;
      const received = fresh && typeof operation?.receivedAt === 'string' && operation.expiresAt > graph.at;
      const current = received && operation.status === 'accepted';
      return { node: node?.id ?? null, path, vantage, verifier, owner: pathHealth?.owner ?? node?.owner ?? graph.owner,
        ownerSource: pathHealth?.ownerSource ?? (node?.owner ? 'path' : 'workflow-fallback'),
        retired, check, operation, fresh, received, current };
    });
  });
}

function verifyAcceptedVerifierLink(graph, subject, { node, path, vantage, verifier, check, operation }, profile) {
  if (graph.truncated) return;
  const reference = hash(operation.evidence);
  const probe = hash(check.evidence);
  const verifierId = nodeId(added('verifier', verifier));
  const sourceMatches = source => source.kind === 'verifier' && source.rule.profile === profile &&
    source.path === path && source.vantage === vantage && source.reference === reference && source.probe === probe;
  assert.ok(graph.edges.some(edge => edge.from === verifierId && (subject.kind === 'algorithm' ?
    edge.to === subject.id && (profile === 'signed-webhook' ? webhookAlgorithmSources(edge, graph) : artifactAlgorithmSources(edge, graph))
      .some(sourceMatches) :
    acceptedVerifierSignerSources(edge, graph, subject, profile).some(sourceMatches))),
    'Graph omitted a signed accepted signer decision');
  assert.ok(graph.edges.some(edge => edge.from === node && edge.to === verifierId && edge.relation === 'verifies-with' &&
    edge.sources.some(sourceMatches)), 'Signed signer decision is detached from its workflow path');
  assert.equal(graph.workflowEvidenceReceiptTimes[reference], operation.receivedAt, 'Signer decision receipt differs at the cutoff');
  assert.equal(graph.workflowEvidenceReceiptTimes[probe], check.probeReceivedAt, 'Signer probe receipt differs at the cutoff');
}

function signerUse({ current, operation, check }, signer) {
  const event = operation?.decision;
  return { accepted: current ? signer ? 'matched' : 'different-key' : 'unknown',
    attempt: signer ? { status: operation.status, reason: event.reason, operationSha256: event.operationSha256,
      evidenceSha256: hash(operation.evidence), receivedAt: operation.receivedAt } : null,
    applicationOutcome: signer && check.outcome ? { status: check.outcome.status,
      evidenceSha256: check.outcome.evidence ? hash(check.outcome.evidence) : null,
      receivedAt: check.outcome.receivedAt ?? null } : null };
}

function artifactRuntimeSignerCoverage(graph, subject, health) {
  const controls = new Map(credentialRetirementChecks(graph, { direction: 'consumers' }, subject)
    .map(item => [hash({ path: item.path, vantage: item.vantage }), item]));
  const bindings = signerVerifierObservations(graph, graph.artifactSignerLookup.runtimePaths, health, 'artifact-signature')
    .map(observation => {
      const { retired, check, operation, fresh, received, current, ...row } = observation;
      const event = operation?.decision;
      const known = event?.credentialSha256 !== unknownArtifactSignerSha256;
      const signer = received && known && event?.credentialSha256 === subject.ref;
      if (current && signer) verifyAcceptedVerifierLink(graph, subject, observation, 'artifact-signature');
      const control = controls.get(hash({ path: row.path, vantage: row.vantage }));
      const enrolled = graph.artifactSignerLookup.runtimeRetirement && retired === subject.ref;
      const retirement = enrolled ? retiredSignerEvidence(graph, observation, control) : null;
      if (enrolled && !graph.truncated) {
        assert.ok(control, 'Graph omitted an enrolled artifact signer retirement control');
        const decision = check?.decisions?.find(item => item.purpose === 'retirement');
        if (fresh && decision?.status === 'policy-violation' && decision.receivedAt) {
          assert.equal(retirement.retirement, 'still-accepted', 'Graph omitted signed acceptance of the retired publisher');
          assert.equal(retirement.retirementEvidenceSha256, hash(decision.evidence));
        }
      }
      return { ...row, ...signerUse({ ...observation, current: current && known }, signer),
        artifactSha256: signer ? event.artifactSha256 : null, ...retirement };
    });
  const gaps = bindings.flatMap(row => [
    ...(row.accepted === 'unknown' ? [{ ...row, source: 'Artifact runtime verifier',
      reason: 'No current accepted runtime artifact signing decision' }] : []),
    ...(row.retirement === 'unknown' ? [{ ...row, source: 'Artifact retirement verifier',
      reason: 'No current verified artifact signer retirement check' }] : []),
  ]);
  return { bindings, gaps: [...artifactSigningGaps(graph, graph.artifactSignerLookup), ...gaps] };
}

function retiredSignerEvidence(graph, { check, fresh }, control) {
  const retirementRecord = check?.decisions?.find(item => item.purpose === 'retirement');
  if (fresh && retirementRecord?.status === 'rejected' && typeof retirementRecord.receivedAt === 'string' &&
      control?.status !== 'still-accepted' && !graph.truncated) {
    assert.equal(control?.status, 'rejected', 'Graph omitted the signed retirement rejection');
    assert.equal(control.evidenceSha256, hash(retirementRecord.evidence), 'Retirement decision differs from workflow health');
    assert.equal(graph.workflowEvidenceReceiptTimes[control.evidenceSha256], retirementRecord.receivedAt,
      'Retirement receipt differs at the cutoff');
  }
  const reference = control?.evidenceSha256 ?? null;
  return { retirement: reference && typeof graph.workflowEvidenceReceiptTimes?.[reference] === 'string' ? control.status : 'unknown',
    retirementEvidenceSha256: reference };
}

function webhookObservations(graph, lookup, scope, build) {
  assert.ok(Array.isArray(lookup.paths) && new Set(lookup.paths.map(row => row.path)).size === lookup.paths.length);
  let health;
  if (graph.policy) {
    const document = graph.documents?.[lookup.healthSha256];
    assert.ok(document && hash(document) === lookup.healthSha256, 'Signed webhook workflow health is missing or mismatched');
    verifyWorkflowCoverage(document, scope, Date.parse(graph.at));
    health = openSignedEnvelope(document, 'workflow-health', [scope.coordinator]).payload;
    assert.deepEqual([health.workflow, health.version, health.policy, health.since, health.at],
      [graph.workflow, graph.version, graph.policy, graph.monitoringSince, graph.at],
      'Webhook signer health differs from the graph checkpoint');
    if (build) assert.deepEqual(health.coordinatorBuild, build, 'Webhook signer health differs from the coordinator build');
    assert.deepEqual(lookup.paths, signerVerifierPaths(health, 'signed-webhook'), 'Webhook signer scope differs from the signed workflow paths');
  } else {
    assert.equal(lookup.healthSha256, null, 'Webhook signer health requires active monitoring');
  }
  return signerVerifierObservations(graph, lookup.paths, health, 'signed-webhook');
}

function webhookSignerCoverage(graph, subject, scope, build) {
  const lookup = graph.webhookSignerLookup;
  requireShape(lookup, ['fingerprint', 'healthSha256', 'paths']);
  assert.match(lookup.fingerprint, sha256);
  const controls = new Map(credentialRetirementChecks(graph, { direction: 'consumers' }, subject)
    .map(item => [hash({ path: item.path, vantage: item.vantage }), item]));
  const bindings = webhookObservations(graph, lookup, scope, build).map(observation => {
    const { retired, check, operation, fresh, received, current, ...row } = observation;
    const event = operation?.decision;
    const signer = received && event?.credentialSha256 === subject.ref && (current || Boolean(event.issuerSha256 && event.audienceSha256));
    if (current && signer) verifyAcceptedVerifierLink(graph, subject, observation, 'signed-webhook');
    const { path, vantage } = row;
    const control = controls.get(hash({ path, vantage }));
    const declaredRetired = retired === subject.ref;
    if (declaredRetired && !graph.truncated) {
      assert.ok(graph.edges.some(edge => webhookSignerSources(edge, graph, subject).some(source =>
        source.kind === 'credential-retirement-enrollment' && source.path === path)), 'Graph omitted the enrolled webhook retirement control');
    }
    const retirement = declaredRetired ? retiredSignerEvidence(graph, observation, control) :
      { retirement: null, retirementEvidenceSha256: null };
    return { ...row, ...signerUse(observation, signer), ...retirement };
  });
  const gaps = bindings.flatMap(row => {
    if (row.accepted === 'unknown') return [{ ...row, reason: 'No current accepted webhook signing decision' }];
    if (row.retirement === 'unknown') return [{ ...row, reason: 'No current conclusive webhook retirement check' }];
    return [];
  });
  return { bindings, gaps };
}

function federationBindings(graph, input, subject, scope) {
  if (input.direction !== 'consumers' || graph.federatedAudienceEvidence !== true) return [];
  const field = subject.kind === 'issuer' ? 'issuerSha256' : subject.kind === 'audience' ? 'audienceSha256' : null;
  if (!field) return [];
  return federatedObservations(graph, scope, graph.federatedEnrollments).flatMap(({ rule, source, receipt, ...row }) => {
    if (rule[field] !== subject.ref && receipt?.[field] !== subject.ref) return [];
    const verified = source?.status === 'observed' && receipt[field] === subject.ref && receipt.issuerSha256 && receipt.audienceSha256;
    return [{ ...row, status: verified ? 'verified' : 'unknown', enrolledIssuerSha256: rule.issuerSha256,
      enrolledAudienceSha256: rule.audienceSha256, issuerSha256: verified ? receipt.issuerSha256 : null,
      audienceSha256: verified ? receipt.audienceSha256 : null, operationSha256: verified ? receipt.operationSha256 : null,
      probeSha256: source?.probe ?? null }];
  });
}

function delegatedObservations(graph, subject, scope) {
  const { field } = delegatedRoles[subject.purpose];
  const observations = verifierObservations(graph, scope, graph.delegatedEnrollments, 'delegated-action', delegatedVerifier);
  return observations.filter(({ rule, receipt }) =>
    !rule[field] || rule[field] === subject.ref || receipt?.[field] === subject.ref);
}

function delegatedCoverageGaps(graph, subject, scope) {
  return delegatedObservations(graph, subject, scope).flatMap(({ rule, source, receipt, ...row }) =>
    source?.status === 'observed' && receipt?.[delegatedRoles[subject.purpose].field] ? [] :
      [{ ...row, reason: 'No current accepted delegated identity observation' }]);
}

function delegatedBindings(graph, subject, scope) {
  if (!subject || !Object.hasOwn(delegatedRoles, subject.purpose)) return [];
  const { field } = delegatedRoles[subject.purpose];
  return delegatedObservations(graph, subject, scope).flatMap(({ rule, source, receipt, ...row }) => {
    if (rule[field] !== subject.ref && receipt?.[field] !== subject.ref) return [];
    const verified = source?.status === 'observed' && receipt?.[field] === subject.ref;
    return [{ ...row, status: verified ? 'verified' : 'unknown',
      enrolledActorSha256: rule.actorSha256 ?? null, enrolledPrincipalSha256: rule.principalSha256 ?? null,
      actorSha256: verified ? receipt.actorSha256 : null, principalSha256: verified ? receipt.principalSha256 : null,
      operationSha256: verified ? receipt.operationSha256 : null, probeSha256: source?.probe ?? null }];
  });
}

function graphConsumerSubject(node, graph) {
  if (node.kind === 'certificate') return { kind: 'certificate', id: node.ref };
  if (node.kind === 'bundle' || (node.kind === 'credential' && graph.edges.some(edge => edge.to === node.id &&
    edge.sources.some(source => ['consumer', 'consumer-digest-declaration', 'consumer-exercised'].includes(source.kind))))) {
    return { kind: 'consumer-digest', id: node.ref };
  }
  return null;
}

function credentialControlStatus(decision, purpose, current) {
  if (current && decision === 'policy-violation') return 'still-accepted';
  if (current && purpose === 'retirement' && decision === 'rejected') return 'rejected';
  return 'unknown';
}

function credentialRetirementChecks(graph, input, subject) {
  if (input.direction !== 'consumers' || subject.kind !== 'credential' || !graph.retirementEnrollments ||
      subject.purpose === artifactSignerPurpose && !graph.artifactSignerLookup?.runtimeRetirement) return [];
  const profile = subject.purpose === artifactSignerPurpose ? 'artifact-signature' : subject.purpose === webhookSignerPurpose ? 'signed-webhook' :
    subject.purpose === federatedCredentialPurpose ? 'federated-session' : null;
  const services = new Map(graph.nodes.filter(node => node.kind === 'service').map(node => [node.ref, node]));
  const evidence = new Map();
  for (const edge of graph.edges.filter(edge => edge.to === subject.id && edge.relation === 'trusts')) {
    for (const source of edge.sources.filter(source => source.kind === 'retired-credential-check')) {
      const key = hash({ path: source.path, vantage: source.vantage });
      const previous = evidence.get(key);
      if (!previous || source.outcome === 'still-accepted' ||
        previous.outcome === 'unknown' && source.outcome === 'rejected') evidence.set(key, source);
    }
  }
  return Object.entries(graph.retirementEnrollments).flatMap(([path, { rule, toRef, locations }]) => {
    if (rule.retiredCredentialSha256 !== subject.ref || profile && rule.profile !== profile) return [];
    const service = services.get(toRef);
    return (locations?.map(location => location.id) ?? [null]).map(vantage => {
      const proof = evidence.get(hash({ path, vantage }));
      return { path, vantage, service: service?.name ?? toRef, owner: service?.owner ?? graph.owner, verifier: rule.source,
        status: proof?.outcome ?? 'unknown', at: proof?.at ?? null, evidenceSha256: proof?.reference ?? null,
        probeSha256: proof?.probe ?? null };
    });
  });
}

function graphConsumerReport(graph, scope, coordinatorBuild) {
  const reference = graph.consumerCoverageSha256;
  if (reference === undefined) {
    assert.equal(graph.consumerCoverageEvidence, undefined, 'Consumer coverage requires a graph commitment');
    return null;
  }
  const { payload } = openSignedEnvelope(graph.consumerCoverageEvidence, 'trust-consumer-report', [scope.coordinator]);
  const report = verifyConsumerReport(payload, scope);
  if (coordinatorBuild && report.coordinatorBuild) {
    assert.deepEqual(report.coordinatorBuild, coordinatorBuild, 'Graph and consumer coverage identify different coordinator builds');
  }
  for (const field of ['targetSha256', 'workflow', 'version', 'policy', 'at', 'maxAgeSeconds']) {
    assert.equal(payload[field], graph[field], 'Consumer coverage differs from the signed graph ' + field);
  }
  assert.equal(payload.since, graph.monitoringSince, 'Consumer coverage belongs to another monitoring session');
  assert.equal(hash(payload.consumers), reference, 'Consumer coverage differs from the graph revision');
  return payload;
}

function graphConsumerGaps(graph, subject, report) {
  if (!subject || !report) return [];
  const nodes = new Map(graph.nodes.map(node => [node.id, node]));
  return report.consumers.flatMap(row => {
    const consumer = unknownConsumerImpact(row, report, subject);
    if (!consumer) return [];
    const store = nodeId(added('trust-store', graph.workflow + ':' + consumer.id, consumer.id));
    const edge = graph.edges.find(item => item.to === store && item.relation === 'loads-from' &&
      item.sources.some(source => source.name === 'consumer-enrollment'));
    const owner = nodes.get(edge?.from)?.owner ?? graph.owner;
    return [{ node: nodes.has(store) ? store : null, path: consumer.path, vantage: consumer.observer, consumer,
      owner, reason: 'Consumer trust material is Unknown' }];
  });
}

function consumerMaterialGaps(graph, report) {
  const consumers = new Map((report?.consumers ?? []).map(row => [row.rule.id, row]));
  const nodes = new Map(graph.nodes.map(node => [node.id, node]));
  return (graph.consumerStoreEnrollments ?? []).flatMap(({ rule, toRef }) => {
    if (rule.store === 'certificate-pin') return [];
    const row = consumers.get(rule.id);
    const distinct = row?.stages.loaded.event?.digest && row?.stages.exercised.event?.digest &&
      row.stages.loaded.event.digest !== row.stages.exercised.event.digest;
    if (row && !distinct && hasComparableConsumerRuntime(row, report, 'consumer-digest') &&
        ['loaded', 'exercised'].every(stage => typeof row.stages[stage].receivedAt === 'string')) return [];
    const store = nodeId(consumerStoreNode(graph.workflow, rule));
    const destination = nodeId(added('service', toRef));
    const owner = nodes.get(destination)?.owner;
    return [{ node: nodes.has(store) ? store : null, path: rule.path, vantage: rule.vantage,
      consumer: { id: rule.id, path: rule.path, observer: rule.vantage, load: row?.stages.loaded.status ?? 'missing',
        use: row?.stages.exercised.status ?? 'missing' },
      owner: owner ?? graph.owner, ownerSource: owner ? 'path' : 'workflow-fallback',
      reason: distinct ? 'Loaded and exercised digests differ' : 'Consumer trust material is Unknown' }];
  });
}

function tlsCertificateRoles(records) {
  let isAnchor = false;
  let isServerCertificate = false;
  for (const { graph, result: { subject } } of records) {
    if (subject.kind !== 'certificate') continue;
    const bundles = new Set(graph.nodes.filter(item => item.kind === 'bundle').map(item => item.id));
    for (const edge of graph.edges) {
      if (edge.to !== subject.id) continue;
      isAnchor ||= edge.sources.some(source => {
        if (edge.relation === 'trusts') return source.kind === 'probe';
        if (edge.relation === 'issued-by') return source.kind === 'mtls';
        return edge.relation === 'contains' && bundles.has(edge.from) && ['consumer', 'consumer-declaration'].includes(source.kind);
      });
      isServerCertificate ||= edge.relation === 'authenticates-with' && edge.sources.some(source => source.kind === 'probe');
    }
  }
  return [...(isAnchor ? ['trust-anchor'] : []), ...(isServerCertificate ? [serverCertificatePurpose] : [])];
}

function withTlsCertificateRoles(subject, roles) {
  return roles.length ? { ...subject, certificateCoverage: true, certificateRoles: roles } : subject;
}

function withTlsServerKey(subject, records) {
  const peerKey = records.some(({ graph, result: { subject } }) => subject.kind === 'credential' &&
    graph.edges.some(edge => edge.to === subject.id && edge.relation === 'authenticates-with' &&
      edge.sources.some(source => source.kind === 'probe')));
  return peerKey ? { ...subject, purpose: serverKeyPurpose } : subject;
}

function targetCoverageSubject(node, graph, includeConsumers, includeTlsCertificateCoverage = false) {
  if (node.kind === 'issuer' && sha256.test(node.ref)) return { purpose: issuerPurpose, ref: node.ref };
  if (node.kind === 'audience' && sha256.test(node.ref)) return { purpose: audiencePurpose, ref: node.ref };
  const consumer = includeConsumers && graphConsumerSubject(node, graph);
  if (node.kind === 'certificate') {
    const [purpose] = tlsCertificateRoles([{ graph, result: { subject: node } }])
      .filter(role => includeTlsCertificateCoverage || role === 'trust-anchor');
    return purpose || consumer ? { ...(purpose && { purpose }), ...(consumer && { consumer }),
      ...(purpose && includeTlsCertificateCoverage && { certificateCoverage: true }) } : null;
  }
  return node.kind === 'algorithm' ? algorithmCoverage(node.ref) : consumer ? { consumer } : null;
}

function algorithmCoverage(ref) {
  const [purpose, family, parameter] = ref.split(':');
  if (purpose === tokenSignaturePurpose && ['ES256', 'RS256'].includes(family?.toUpperCase()) && parameter === undefined) return { purpose };
  if (purpose === sshKeyExchangePurpose && typeof family === 'string' && sshKeyExchangeName.test(family) && parameter === undefined) {
    return { purpose };
  }
  return purpose === 'server-public-key' || Object.hasOwn(tlsPurposeFields, purpose) ?
    { purpose, family, ...(parameter !== undefined && { parameter }) } : null;
}

function tlsSelectionKnown(transport, subject) {
  if (subject.purpose === 'trust-anchor') return Boolean(transport?.trustAnchorSha256);
  if (subject.purpose === serverKeyPurpose) return Boolean(transport?.publicKeySha256);
  if (subject.purpose !== 'server-public-key') return Boolean(transport?.[tlsPurposeFields[subject.purpose]]);
  const family = transport?.publicKeyAlgorithm;
  const selectedFamily = subject.kind === 'algorithm' ? family?.toLowerCase() : family;
  return Boolean(family && (!subject.parameter || subject.family !== selectedFamily || transport.rsaBits || transport.curve));
}

function mtlsCertificateGaps(graph, subject) {
  const query = graph.mtlsCertificateQuery;
  if (subject.kind !== 'certificate' || query?.fingerprint !== subject.ref) return [];
  const covered = new Set(graph.edges.filter(edge => edge.to === subject.id).flatMap(edge => edge.sources
    .filter(source => source.kind === 'mtls' && source.status === 'observed').map(source => source.name)));
  const nodes = new Map(graph.nodes.map(node => [node.id, node]));
  return query.sources.filter(({ rule }) => !covered.has(rule.source)).map(({ rule, toRef }) => {
    const node = nodeId(added('service', toRef));
    const owner = nodes.get(node)?.owner;
    return { node, path: rule.path, vantage: rule.vantage, source: rule.source, at: null, evidenceSha256: null,
      reason: 'No current signed match in mTLS listener telemetry', owner: owner ?? graph.owner,
      ownerSource: owner ? 'path' : 'workflow-fallback', certificateRole: 'mtls-peer' };
  });
}

function policyLookupEvidence(graph, scope) {
  const { fingerprint, evidenceSha256 } = graph.policyLookup;
  requireShape(graph.policyLookup, ['fingerprint', 'evidenceSha256']);
  assert.match(fingerprint, sha256);
  if (graph.policy !== fingerprint) {
    assert.equal(evidenceSha256, null, 'A policy nonmatch cannot supply matching workflow health');
    return { gaps: graph.policy === null ? [{
      node: graph.root, path: null, vantage: null, reason: 'No active monitoring policy is recorded', owner: graph.owner,
      ownerSource: 'workflow-fallback',
    }] : [] };
  }
  const document = graph.documents?.[evidenceSha256];
  assert.ok(document && hash(document) === evidenceSha256, 'Signed policy workflow health is missing or mismatched');
  const coverage = verifyWorkflowCoverage(document, scope, Date.parse(graph.at));
  const { payload } = openSignedEnvelope(document, 'workflow-health', [scope.coordinator]);
  assert.deepEqual([coverage.workflow, coverage.workflowRevision, coverage.policy, payload.since, coverage.at, coverage.freshnessSeconds],
    [graph.workflow, graph.version, fingerprint, graph.monitoringSince, graph.at, graph.maxAgeSeconds],
    'Workflow health differs from the signed policy monitoring session');
  assert.equal(payload.probeReceiptCutoff, true, 'Policy lookup requires recorded probe receipt coverage');
  assert.deepEqual(payload.paths.map(item => item.path.id).sort(), graph.workflowPathReview.required,
    'Policy health differs from the required workflow paths');
  const paths = new Map(payload.paths.map(item => [item.path.id, item.path]));
  const gaps = [];
  let evaluatedPairs = 0;
  for (const pair of coverage.pairs) {
    const probe = pair.receipts[0];
    const evaluated = probe.freshness === 'current' && probe.receiptTiming === 'known';
    if (evaluated) {
      evaluatedPairs++;
      if (!pair.missingEvidence && !pair.staleEvidence && !pair.inconclusive) continue;
    }
    const path = paths.get(pair.path);
    const reason = evaluated ? 'Workflow outcome lacks complete current evidence under this policy' :
      probe.receiptTiming === 'unknown' ? 'Policy probe receipt time is Unknown' :
      probe.freshness === 'stale' ? 'The signed policy evaluation has expired' : 'No current signed policy evaluation';
    gaps.push({ node: nodeId(added('service', path.to.id)), path: pair.path, vantage: pair.observer, at: probe.observedAt,
      reason, owner: pair.supportGroup ?? graph.owner, ownerSource: pair.ownerSource ?? 'workflow-fallback' });
  }
  return { gaps, evaluation: { workflow: graph.workflow, name: graph.name, policy: fingerprint, activeSince: graph.monitoringSince,
    version: graph.version, status: coverage.status, requiredPairs: coverage.requiredPairs,
    evaluatedPairs, coveredPairs: coverage.coveredPairs, evidenceSha256, pairs: coverage.pairs } };
}

function targetCoverageGaps(graph, subject, scope, build) {
  if (!subject) return [];
  if (subject.kind === 'policy') return policyLookupEvidence(graph, scope).gaps;
  if (subject.kind === 'consumer-digest') return consumerMaterialGaps(graph, graphConsumerReport(graph, scope));
  if (subject.purpose === federatedCredentialPurpose) return federatedCredentialCoverage(graph, subject, scope).gaps;
  if (subject.purpose === artifactSignerPurpose) return artifactSigningGaps(graph, graph.artifactSignerLookup);
  if (subject.purpose === artifactSignaturePurpose) return artifactAlgorithmGaps(graph, subject, scope);
  if (subject.purpose === webhookSignaturePurpose) return webhookAlgorithmGaps(graph, subject, scope, build);
  if (Object.hasOwn(delegatedRoles, subject.purpose)) return delegatedCoverageGaps(graph, subject, scope);
  if (federationScopes[subject.purpose] || subject.purpose === tokenSignaturePurpose) return federatedCoverageGaps(graph, subject, scope);
  const consumerGaps = subject.consumer ? graphConsumerGaps(graph, subject.consumer, graphConsumerReport(graph, scope)) : [];
  const purposes = subject.certificateRoles ?? (subject.purpose ? [subject.purpose] : []);
  return purposes.flatMap(purpose => observerCoverageGaps(graph, { ...subject, purpose }, scope))
    .concat(consumerGaps, mtlsCertificateGaps(graph, subject));
}

function webhookAlgorithmGaps(graph, subject, scope, build) {
  const lookup = graph.webhookAlgorithmLookup;
  if (!lookup) return [];
  requireShape(lookup, ['algorithmRef', 'healthSha256', 'paths']);
  assert.equal(lookup.algorithmRef, subject.ref);
  return webhookObservations(graph, lookup, scope, build).flatMap(observation => {
    const { node, path, vantage, owner, ownerSource, verifier, current, operation } = observation;
    const algorithm = operation?.decision?.webhookSignatureAlgorithm;
    if (current && algorithm) {
      if (subject.ref === webhookSignaturePurpose + ':' + algorithm.toLowerCase()) {
        const id = nodeId(added('algorithm', webhookSignaturePurpose + ':' + algorithm));
        verifyAcceptedVerifierLink(graph, { ...subject, id }, observation, 'signed-webhook');
      }
      return [];
    }
    return [{ node, path, vantage, owner, ownerSource, source: verifier,
      at: operation?.decision?.observedAt ?? null, evidenceSha256: operation?.evidence ? hash(operation.evidence) : null,
      reason: current ? 'The signed webhook decision did not identify the algorithm' :
        'No current signed and received webhook signature decision' }];
  });
}

function artifactAlgorithmGaps(graph, subject, scope) {
  const lookup = graph.artifactAlgorithmLookup;
  if (!lookup) return [];
  const health = lookup.healthSha256 ? openSignedEnvelope(graph.documents[lookup.healthSha256], 'workflow-health', [scope.coordinator]).payload : null;
  const observations = signerVerifierObservations(graph, lookup.runtimePaths, health, 'artifact-signature');
  const gaps = observations.flatMap(observation => {
    const { node, path, vantage, owner, ownerSource, current, operation } = observation;
    const algorithm = operation?.decision?.artifactSignatureAlgorithm;
    if (current && algorithm) {
      if (subject.ref === artifactSignaturePurpose + ':' + algorithm.toLowerCase()) {
        verifyAcceptedVerifierLink(graph, { ...subject, id: nodeId(added('algorithm', artifactSignaturePurpose + ':' + algorithm)) },
          observation, 'artifact-signature');
      }
      return [];
    }
    return [{ node, path, vantage, owner, ownerSource, source: 'Artifact runtime verifier',
      reason: 'No current signed runtime artifact signature algorithm' }];
  });
  return [...artifactSigningGaps(graph, lookup), ...gaps];
}

function artifactSigningGaps(graph, lookup) {
  const nodes = new Map(graph.nodes.map(node => [node.id, node]));
  const installedByPath = new Map(graph.edges.filter(edge => edge.relation === 'runs')
    .flatMap(edge => edge.sources.filter(source => source.kind === 'artifact-deployment').map(source => [source.path, source])));
  return lookup.paths.flatMap(({ path, toRef }) => {
    const deployment = installedByPath.get(path);
    if (deployment?.status === 'observed') return [];
    const node = nodes.get(nodeId(added('service', toRef)));
    return [{ node: node?.id ?? null, path, vantage: null, owner: node?.owner ?? graph.owner,
      ownerSource: node?.owner ? 'path' : 'workflow-fallback', source: deployment?.name ?? 'Artifact deployment',
      at: deployment?.at ?? null, evidenceSha256: deployment?.reference ?? null,
      reason: deployment ? 'Signed installed-artifact evidence has expired' : 'No current signed installed-artifact evidence' }];
  });
}

function observerCoverageGaps(graph, subject, scope) {
  const ssh = subject.purpose === sshKeyExchangePurpose;
  const serverKey = subject.purpose === serverKeyPurpose;
  const exactAlgorithm = subject.kind === 'algorithm';
  const requireAttribution = subject.certificateCoverage || serverKey || exactAlgorithm;
  const missing = ssh ? 'No current verified SSH host observation' : 'No current accepted TLS observation';
  const unknownMaterial = { 'trust-anchor': 'the TLS trust anchor', [serverCertificatePurpose]: 'the TLS server certificate',
    [serverKeyPurpose]: 'the TLS server public key',
    [sshKeyExchangePurpose]: 'the SSH key exchange' };
  const unknownSelection = 'The signed probe did not identify ' + (unknownMaterial[subject.purpose] ?? 'the selected TLS algorithm');
  const nodes = new Map(graph.nodes.map(node => [node.id, node]));
  const paths = new Map();
  const byObserver = path => {
    if (!paths.has(path)) paths.set(path, new Map());
    return paths.get(path);
  };
  const tlsLocations = exactAlgorithm || ['trust-anchor', serverCertificatePurpose].includes(subject.purpose) ?
    { ...graph.requiredHttpsLocations, ...graph.requiredLdapsLocations } :
    graph.requiredHttpsLocations;
  const locationsByPath = (ssh ? graph.requiredSshLocations : tlsLocations) ?? {};
  for (const [path, locations] of Object.entries(locationsByPath)) {
    for (const { id } of locations) byObserver(path).set(id, { node: null, path, vantage: id, at: null, evidenceSha256: null });
  }
  for (const edge of graph.edges) {
    if (edge.relation !== 'calls') continue;
    const from = nodes.get(edge.from);
    const to = nodes.get(edge.to);
    if (from.kind !== 'service' || to.kind !== 'service') continue;
    const path = hash({ from: from.ref, to: to.ref });
    for (const gap of paths.get(path)?.values() ?? []) gap.node = to.id;
    for (const source of edge.sources) {
      if (source.kind !== 'probe') continue;
      const existing = paths.get(path)?.get(source.vantage);
      if (((ssh || serverKey) && !existing) || (existing?.at && existing.at >= source.at)) continue;
      const { payload } = openSignedEnvelope(graph.documents[source.reference], 'workflow-check', scope.trust.evidenceKeys);
      if (!ssh && !payload.transport && !existing) continue;
      const receivedAt = graph.workflowEvidenceReceiptTimes?.[source.reference];
      const receiptTimeUnknown = receivedAt === null || requireAttribution && receivedAt === undefined;
      const current = ssh ? !receiptTimeUnknown && payload.ssh?.hostTrust === 'verified' &&
        Date.parse(source.at) + graph.maxAgeSeconds * 1000 > Date.parse(graph.at) : source.status === 'observed';
      const selection = subject.purpose === serverCertificatePurpose ? payload.identitySha256 :
        ssh ? payload.ssh?.keyExchange : tlsSelectionKnown(payload.transport, subject);
      const reason = receiptTimeUnknown ? 'Probe receipt time is Unknown' : !current ? missing : selection ? null : unknownSelection;
      byObserver(path).set(source.vantage, { node: to.id, path, vantage: source.vantage, at: source.at,
        evidenceSha256: source.reference, reason });
    }
  }
  return [...paths.values()].flatMap(locations => [...locations.values()]
    .filter(gap => gap.reason !== null)
    .map(gap => {
      const owner = nodes.get(gap.node)?.owner;
      return { ...gap, reason: gap.reason ?? missing,
        ...(requireAttribution && { owner: owner ?? graph.owner, ownerSource: owner ? 'path' : 'workflow-fallback' }),
        ...(subject.certificateRoles && { certificateRole: subject.purpose }) };
    }));
}

const fingerprintSubjects = {
  tlsServerKeySha256: { kind: 'credential', name: 'HTTPS server public key', purpose: serverKeyPurpose },
  certificateSha256: { kind: 'certificate', name: 'X.509 certificate' },
  policySha256: { kind: 'policy', name: 'Workflow monitoring policy' },
  consumerDigestSha256: { kind: 'consumer-digest', name: 'Consumer trust material', purpose: 'consumer-material' },
  issuerSha256: { kind: 'issuer', name: 'Federated issuer', purpose: issuerPurpose },
  audienceSha256: { kind: 'audience', name: 'Token audience', purpose: audiencePurpose },
  federatedCredentialSha256: { kind: 'credential', name: 'Federated signing key', purpose: federatedCredentialPurpose },
  artifactSignerSha256: { kind: 'credential', name: 'Installed artifact signing key', purpose: artifactSignerPurpose },
  webhookSignerSha256: { kind: 'credential', name: 'Webhook signing key', purpose: webhookSignerPurpose },
  actorSha256: { kind: 'workload', name: 'Delegated agent', purpose: 'delegated-actor' },
  principalSha256: { kind: 'service-account', name: 'Represented principal', purpose: 'delegated-principal' },
};

function directAlgorithmSubject(value) {
  assert.ok(typeof value === 'string' && refPattern.test(value), 'Enter a supported algorithm reference');
  const ref = value.toLowerCase();
  const [purpose, family, parameter, extra] = ref.split(':');
  const name = /^[a-z0-9+_.-]{1,100}$/;
  let valid;
  switch (purpose) {
    case 'certificate-signature':
      valid = /^\d+(?:\.\d+){1,30}$/.test(family ?? '') && family.length <= 100 && parameter === undefined;
      break;
    case 'server-public-key':
      valid = name.test(family ?? '') && extra === undefined && (parameter === undefined ||
        (['rsa', 'rsa-pss'].includes(family) ? /^[1-9]\d{0,4}$/.test(parameter) && Number(parameter) <= 65536 : name.test(parameter)));
      break;
    case 'key-establishment':
    case 'cipher-suite':
    case artifactSignaturePurpose:
    case webhookSignaturePurpose:
      valid = name.test(family ?? '') && parameter === undefined;
      break;
    default:
      valid = Boolean(algorithmCoverage(ref));
  }
  assert.ok(valid, 'Enter a supported algorithm reference');
  const subject = added('algorithm', ref, ref);
  return { ...subject, id: nodeId(subject),
    ...([artifactSignaturePurpose, webhookSignaturePurpose].includes(purpose) ? { purpose } : algorithmCoverage(ref)) };
}

function matchingAlgorithmNodes(graph, subject) {
  const familyOnly = subject.purpose === 'server-public-key' && subject.parameter === undefined;
  return graph.nodes.filter(node => {
    const ref = node.ref.toLowerCase();
    return node.kind === 'algorithm' && (ref === subject.ref || (familyOnly && ref.startsWith(subject.ref + ':')));
  });
}

function exactTargetSubject(input) {
  const field = [...Object.keys(fingerprintSubjects), 'algorithmRef'].find(name => Object.hasOwn(input, name));
  if (!field) return null;
  requireShape(input, ['scope', 'direction', 'action', field]);
  assert.equal(input.scope, 'target');
  assert.equal(input.direction, 'consumers');
  assert.ok(impactActions.includes(input.action), 'Choose an impact action');
  if (field === 'algorithmRef') return directAlgorithmSubject(input.algorithmRef);
  const subject = { ...fingerprintSubjects[field], ref: input[field] };
  if (subject.kind === 'policy') assert.equal(input.action, 'change-policy', 'A policy lookup models a policy change');
  assert.ok(typeof subject.ref === 'string' && sha256.test(subject.ref), 'Enter a SHA-256 ' + subject.name + ' fingerprint');
  const identified = { ...subject, id: nodeId(subject) };
  return subject.kind === 'certificate' ? withTlsCertificateRoles({ ...identified, consumer: graphConsumerSubject(subject) },
    ['trust-anchor', serverCertificatePurpose]) : identified;
}

function delegatedIdentityEdge(edge, subject) {
  return edge.to === subject.id && edge.relation === delegatedRoles[subject.purpose].relation &&
    edge.sources.some(source => (source.kind === 'delegated-enrollment' ||
      (source.kind === 'verifier' && source.rule?.profile === 'delegated-action')) &&
      edge.from === nodeId(delegatedVerifier(source.path, source.name)));
}

function consumerMaterialEdge(edge, nodes, digest) {
  const from = nodes.get(edge.from);
  const to = nodes.get(edge.to);
  return from?.kind === 'trust-store' && ['bundle', 'credential'].includes(to?.kind) && to.ref === digest &&
    edge.sources.some(source => ['consumer', 'consumer-declaration', 'consumer-digest-declaration', 'consumer-exercised'].includes(source.kind));
}

function matchingConsumerMaterials(graph, digest) {
  const nodes = new Map(graph.nodes.map(node => [node.id, node]));
  return graph.edges.filter(edge => consumerMaterialEdge(edge, nodes, digest)).map(edge => edge.to);
}

function federatedCredentialSources(edge, graph, subject) {
  if (edge.to !== subject.id) return [];
  return edge.sources.filter(source => {
    if (source.kind === 'federated-cache') return true;
    if (source.kind === 'verifier') return source.rule?.profile === 'federated-session' && source.status === 'observed';
    if (source.kind === 'credential-retirement-enrollment' || source.kind === 'retired-credential-check') {
      return graph.retirementEnrollments?.[source.path]?.rule.profile === 'federated-session';
    }
    return false;
  });
}

function acceptedVerifierSignerSources(edge, graph, subject, profile) {
  if (edge.to !== subject.id || edge.relation !== 'trusts') return [];
  return edge.sources.filter(source => source.kind === 'verifier' && source.rule?.profile === profile &&
    source.status === 'observed' && typeof graph.workflowEvidenceReceiptTimes?.[source.reference] === 'string');
}

function retirementVerifierSources(edge, graph, subject, profile) {
  if (edge.to !== subject.id || edge.relation !== 'trusts') return [];
  return edge.sources.filter(source => (source.kind === 'credential-retirement-enrollment' || source.kind === 'retired-credential-check') &&
    graph.retirementEnrollments?.[source.path]?.rule.profile === profile &&
    (source.status !== 'observed' || typeof graph.workflowEvidenceReceiptTimes?.[source.reference] === 'string'));
}

function webhookSignerSources(edge, graph, subject) {
  return [...acceptedVerifierSignerSources(edge, graph, subject, 'signed-webhook'),
    ...retirementVerifierSources(edge, graph, subject, 'signed-webhook')];
}

function artifactSignerSources(edge, graph, subject) {
  if (edge.to === subject.id && edge.relation === 'authenticates-with') {
    return edge.sources.filter(source => source.kind === 'artifact-deployment');
  }
  return graph.artifactSignerLookup?.runtimePaths && subject.ref !== unknownArtifactSignerSha256 ?
    [...acceptedVerifierSignerSources(edge, graph, subject, 'artifact-signature'),
      ...(graph.artifactSignerLookup.runtimeRetirement ? retirementVerifierSources(edge, graph, subject, 'artifact-signature') : [])] : [];
}

function artifactAlgorithmSources(edge, graph) {
  if (edge.relation !== 'uses-algorithm') return [];
  return edge.sources.filter(source => source.status === 'observed' && (source.kind === 'artifact-deployment' ||
    source.kind === 'verifier' && source.rule?.profile === 'artifact-signature' &&
    typeof graph.workflowEvidenceReceiptTimes?.[source.reference] === 'string'));
}

function webhookAlgorithmSources(edge, graph) {
  if (edge.relation !== 'uses-algorithm') return [];
  return edge.sources.filter(source => source.kind === 'verifier' && source.rule?.profile === 'signed-webhook' &&
    source.status === 'observed' && typeof graph.workflowEvidenceReceiptTimes?.[source.reference] === 'string' &&
    typeof graph.workflowEvidenceReceiptTimes?.[source.probe] === 'string');
}

function exactTargetMatch(graph, subject) {
  if ([artifactSignaturePurpose, webhookSignaturePurpose].includes(subject.purpose)) {
    const matches = new Set(matchingAlgorithmNodes(graph, subject).map(node => node.id));
    const sources = subject.purpose === webhookSignaturePurpose ? webhookAlgorithmSources : artifactAlgorithmSources;
    return graph.edges.some(edge => matches.has(edge.to) && sources(edge, graph).length);
  }
  if (subject.purpose === artifactSignerPurpose) return graph.edges.some(edge => artifactSignerSources(edge, graph, subject).length);
  if (subject.purpose === webhookSignerPurpose) return graph.edges.some(edge => webhookSignerSources(edge, graph, subject).length);
  if (subject.purpose === federatedCredentialPurpose) return graph.edges.some(edge => federatedCredentialSources(edge, graph, subject).length);
  if (subject.kind === 'consumer-digest') return matchingConsumerMaterials(graph, subject.ref).length > 0;
  if (subject.kind === 'policy') return graph.policy === subject.ref;
  if (Object.hasOwn(delegatedRoles, subject.purpose)) return graph.edges.some(edge => delegatedIdentityEdge(edge, subject));
  if (subject.kind === 'algorithm') return matchingAlgorithmNodes(graph, subject).length > 0;
  if (subject.kind === 'certificate') return graph.nodes.some(node => node.id === subject.id);
  if (subject.kind === 'issuer' || subject.kind === 'audience') {
    const relation = subject.kind === 'issuer' ? 'federates-with' : 'accepts-audience';
    return graph.edges.some(edge => edge.to === subject.id && edge.relation === relation &&
      edge.sources.some(source => source.kind === 'federated-enrollment' ||
        (source.kind === 'verifier' && source.rule?.profile === 'federated-session')));
  }
  return graph.edges.some(edge => edge.to === subject.id && edge.sources.some(source => {
    if (edge.relation === 'authenticates-with' && source.kind === 'probe') return true;
    return Boolean(graph.requiredHttpsLocations?.[source.path]?.length) &&
      ((edge.relation === 'trusts' && source.kind === 'cbom-import') ||
        (edge.relation === 'contains' && source.kind === 'consumer' && source.rule?.store === 'public-key-pin'));
  }));
}

function targetWorkflowInput(input, graph, exactSubject) {
  if (!exactSubject) return { ...input, revision: graph.revision };
  return { scope: input.scope, direction: input.direction, action: input.action, revision: graph.revision,
    ...(exactSubject.kind === 'algorithm' ? { algorithmRef: exactSubject.ref } :
      exactSubject.kind === 'consumer-digest' ? { consumerDigestSha256: exactSubject.ref } :
      exactSubject.purpose === federatedCredentialPurpose ? { federatedCredentialSha256: exactSubject.ref } :
      exactSubject.purpose === artifactSignerPurpose ? { artifactSignerSha256: exactSubject.ref } :
      exactSubject.purpose === webhookSignerPurpose ? { webhookSignerSha256: exactSubject.ref } : { subject: exactSubject.id }),
    ...(Object.hasOwn(delegatedRoles, exactSubject.purpose) && { identityRole: exactSubject.purpose }) };
}

function coverageRecord(graph, action) {
  const input = { revision: graph.revision, subject: graph.root, direction: 'dependencies', action };
  return { graph, input, result: traverseGraph(graph, input) };
}

function sshDependencies(endpoint, ssh, current, at) {
  const hostKey = ssh?.hostCertificate ?? ssh?.hostKey;
  const userCertificate = ssh?.userCertificate;
  const hostVerified = current && ssh?.hostTrust === 'verified';
  const userAccepted = current && ssh?.userTrust === 'accepted' &&
    (!userCertificate.expiresAt || Date.parse(userCertificate.expiresAt) > at);
  const credentials = [
    ['SSH host key', endpoint.hostKeySha256 ?? hostKey?.publicKeyFingerprint, hostVerified],
    ['SSH host CA', endpoint.hostCaSha256, hostVerified],
    ['SSH user CA', endpoint.userCaSha256, userAccepted],
    ['SSH user certificate', userCertificate?.fingerprint, userAccepted],
  ].filter(([, ref]) => ref).map(([name, ref, accepted]) => ({
    name, subject: added('credential', ref, name), relation: 'authenticates-with', status: accepted ? 'observed' : 'unknown',
  }));
  const algorithms = [
    ['ssh-host-public-key', hostKey?.algorithm, hostVerified, 'SSH host public key algorithm'],
    ['ssh-user-public-key', userCertificate?.algorithm, userAccepted, 'SSH user public key algorithm'],
    [sshKeyExchangePurpose, ssh?.keyExchange, hostVerified, 'SSH key establishment'],
  ].filter(([, algorithm]) => algorithm).map(([purpose, algorithm, accepted, name]) => ({
    name,
    subject: added('algorithm', purpose + ':' + algorithm, algorithm + ' · ' + purpose),
    relation: 'uses-algorithm', status: accepted ? 'observed' : 'unknown',
  }));
  return [...credentials, ...algorithms];
}

export class TrustGraph {
  constructor(trust, topology, store, discoveryHealth) {
    this.trust = trust;
    this.topology = topology;
    this.store = store;
    this.discoveryHealth = discoveryHealth;
    this.db = trust.db;
    this.db.exec('CREATE TABLE IF NOT EXISTS trust_graph_settings (scope TEXT NOT NULL,workflow TEXT NOT NULL,document TEXT NOT NULL,' +
      ' PRIMARY KEY(scope,workflow));' +
      'CREATE TABLE IF NOT EXISTS trust_graph_source (scope TEXT NOT NULL,workflow TEXT NOT NULL,version TEXT NOT NULL,enrollment TEXT NOT NULL,' +
      ' source TEXT NOT NULL,latest TEXT NOT NULL,complete TEXT,observed_at TEXT NOT NULL,PRIMARY KEY(scope,workflow,version,enrollment,source));');
  }

  settings(target, id) {
    const scope = this.trust.scope(target).selected.targetSha256;
    return read(this.db.prepare('SELECT document FROM trust_graph_settings WHERE scope=? AND workflow=?').get(scope, id)) ??
      { revision: null, sources: [], declared: [], at: null };
  }

  configure(target, id, actor, input, now = Date.now()) {
    requireShape(input, ['version', 'revision', 'sources', 'declared']);
    return this.trust.transaction(() => {
      const workflow = this.trust.workflow(target, id);
      assert.equal(workflow.version, input.version, 'Workflow changed; reload the graph settings');
      const scope = this.trust.scope(target);
      const previous = this.settings(target, id);
      assert.equal(previous.revision, input.revision, 'Graph settings changed; reload before saving');
      const rules = validateSources(input.sources, scope.trust.evidenceKeys);
      const reserved = [...Object.values(workflow.vantages ?? {}).flat().map(item => item.signer), ...Object.values(workflow.outcomes ?? {}).map(item => item.signer),
        ...Object.values(workflow.decisions ?? {}).map(item => item.signer), ...(workflow.telemetry ?? []).map(item => item.signer),
        ...(workflow.consumers ?? []).flatMap(item => [item.issuer, item.distribution, item.runtime])];
      assert.ok(rules.every(rule => !reserved.includes(rule.signer)), 'Graph sources require a distinct signing key');
      const declared = validateEdges(input.declared, limits.declarations);
      const at = date(now);
      // Preserve a source's evidence when an unrelated declaration or source is edited.
      const sources = rules.map(rule => {
        const prior = previous.sources.find(item => item.id === rule.id);
        const enrollment = prior && hash(rule) === hash({ id: prior.id, kind: prior.kind, signer: prior.signer, maxAgeSeconds: prior.maxAgeSeconds })
          ? prior.enrollment : hash({ workflow: id, target: scope.selected.targetSha256, rule, at, previous: previous.revision });
        return { ...rule, enrollment };
      });
      const config = { sources, declared, at, actor, revision: hash({ sources, declared, at, previous: previous.revision }) };
      this.db.prepare('INSERT INTO trust_graph_settings VALUES (?,?,?) ON CONFLICT(scope,workflow) DO UPDATE SET document=excluded.document')
        .run(scope.selected.targetSha256, id, JSON.stringify(config));
      return config;
    });
  }

  observe(target, id, document, now = Date.now()) {
    const scope = this.trust.scope(target);
    const { payload, signer } = openSignedEnvelope(document, 'trust-graph-source', scope.trust.evidenceKeys);
    validateGraphSnapshot(payload);
    assert.equal(payload.targetSha256, scope.selected.targetSha256, 'Graph evidence belongs to another target');
    assert.equal(payload.workflow, id, 'Graph evidence belongs to another workflow');
    assert.ok(graphSourceObservationInRange(payload.observedAt, now), 'Graph evidence is outside the receipt window');
    return this.trust.transaction(() => {
      assert.equal(payload.version, this.trust.workflow(target, id).version, 'Workflow changed since this snapshot was issued');
      const rule = this.settings(target, id).sources.find(item => item.id === payload.source);
      assert.ok(rule && rule.enrollment === payload.enrollment && rule.signer === signer, 'Graph snapshot is outside the enrolled source or signer');
      const fields = [payload.targetSha256, id, payload.version, rule.enrollment, rule.id];
      const previous = this.db.prepare('SELECT latest,observed_at,complete FROM trust_graph_source WHERE scope=? AND workflow=?' +
        ' AND version=? AND enrollment=? AND source=?').get(...fields);
      const snapshotSha256 = hash(document);
      let disposition = 'applied';
      let currentObservedAt = payload.observedAt;
      let currentSnapshotSha256 = snapshotSha256;
      if (previous && previous.observed_at >= payload.observedAt) {
        currentObservedAt = previous.observed_at;
        currentSnapshotSha256 = hash(JSON.parse(previous.latest));
        disposition = currentObservedAt === payload.observedAt ? 'duplicate' : 'older';
        if (disposition === 'duplicate') assert.equal(currentSnapshotSha256, snapshotSha256, 'Conflicting graph source snapshot timestamp');
      } else {
        const encoded = JSON.stringify(document);
        this.db.prepare('INSERT INTO trust_graph_source VALUES (?,?,?,?,?,?,?,?) ON CONFLICT DO UPDATE SET latest=excluded.latest,' +
          ' complete=excluded.complete, observed_at=excluded.observed_at')
          .run(...fields, encoded, payload.coverage === 'complete' ? encoded : previous?.complete ?? null, payload.observedAt);
      }
      const { targetSha256, workflow, version, enrollment, source, coverage, observedAt } = payload;
      const receipt = seal({ schemaVersion: 1, kind: graphSourceReceiptKind, targetSha256, workflow, version, source, enrollment, signer,
        coverage, disposition, observedAt, snapshotSha256, currentObservedAt, currentSnapshotSha256, at: date(now) }, scope.privateKey);
      return { applied: disposition === 'applied', coverage, disposition, receipt };
    });
  }

  #sourceSnapshot(scope, workflow, rule, now) {
    const row = this.db.prepare('SELECT latest,complete FROM trust_graph_source WHERE scope=? AND workflow=? AND version=? AND enrollment=? AND source=?')
      .get(scope.selected.targetSha256, workflow.id, workflow.version, rule.enrollment, rule.id);
    const open = document => document ? openSignedEnvelope(JSON.parse(document), 'trust-graph-source', scope.trust.evidenceKeys).payload : null;
    const latest = open(row?.latest);
    const complete = open(row?.complete);
    const deadline = complete ? Date.parse(complete.observedAt) + rule.maxAgeSeconds * 1000 : null;
    const status = sourceStatus(latest, deadline, now);
    const edges = latest?.coverage === 'partial' ? [...(complete?.edges ?? []), ...latest.edges] : complete?.edges ?? [];
    return { row, latest, complete, status, edges };
  }

  pathReview(target, workflow, draft, now) {
    const config = this.settings(target, workflow.id);
    const topologyPaths = new Set([...(draft?.edges ?? []), ...workflow.paths].map(path => path.id));
    const reviewed = new Set(reviewedWorkflowPaths(workflow));
    const scope = this.trust.scope(target);
    const paths = new Map();
    function collect(edges, source, status) {
      for (const { relation, from, to } of edges) {
        if (relation !== 'calls' || from.kind !== 'service' || to.kind !== 'service') continue;
        const id = hash({ from: from.ref, to: to.ref });
        if (topologyPaths.has(id)) continue;
        if (!paths.has(id)) paths.set(id, { id, from: { id: from.ref, name: from.name }, to: { id: to.ref, name: to.name },
          sources: [], reviewed: reviewed.has(id) });
        const { sources } = paths.get(id);
        if (!sources.some(item => item.id === source)) sources.push({ id: source, status });
      }
    }
    collect(config.declared, null, 'declared');
    const sources = config.sources.map(rule => {
      const snapshot = this.#sourceSnapshot(scope, workflow, rule, now);
      collect(snapshot.edges, rule.id, snapshot.status);
      return { id: rule.id, signer: rule.signer, status: snapshot.status };
    });
    for (const id of workflow.reviewedGraphPaths ?? []) {
      if (topologyPaths.has(id) || paths.has(id)) continue;
      const prior = workflow.reviewedGraphPathDetails?.[id];
      paths.set(id, { id, from: prior?.from ?? null, to: prior?.to ?? null, sources: [], reviewed: true });
    }
    const candidates = [...paths.values()].sort((a, b) => a.id.localeCompare(b.id)).map(path => {
      const prior = workflow.reviewedGraphPathDetails?.[path.id];
      const origins = sources.filter(source => path.sources.some(item => item.id === source.id))
        .map(({ id, signer }) => ({ id, signer }));
      const details = path.sources.length ? { from: path.from, to: path.to, origins } : prior ?? null;
      const status = details ? reviewedGraphPathStatus(details.origins, path.sources, sources) : 'unknown';
      const reviewable = status === 'present';
      const provenanceChanged = path.reviewed && reviewable && hash(details) !== hash(prior ?? null);
      return { ...path, details, status, reviewable, removable: path.reviewed && status === 'absent',
        ...(provenanceChanged && { provenanceChanged }) };
    });
    return candidates.length ? { revision: hash({ workflow: workflow.version, paths: candidates }), paths: candidates } : null;
  }

  #targetState(target, now) {
    return { topology: this.topology.map(target), workflows: this.trust.view(target, now).workflows,
      discoveryHealth: this.discoveryHealth?.(target, now),
      artifactInventory: this.store?.artifactInventory(target, now, { includeEvidence: true }) ?? { releases: [], truncated: false } };
  }

  view(target, id, now = Date.now(), includeEvidence = false, state = this.#targetState(target, now),
    { certificateFingerprint, policyFingerprint, federatedCredentialFingerprint, artifactSignerFingerprint, webhookSignerFingerprint,
      artifactAlgorithmRef, webhookAlgorithmRef, consumerMaterialSearch = false } = {}) {
    const scope = this.trust.scope(target);
    const { topology, discoveryHealth } = state;
    const workflow = state.workflows.find(item => item.id === id);
    assert.ok(workflow, 'Unknown confirmed workflow');
    const draft = topology.workflows.find(item => item.id === id);
    const config = this.settings(target, id);
    const context = { workflow: id, version: workflow.version, policy: workflow.policy ?? null, targetSha256: scope.selected.targetSha256, at: date(now) };
    const nodes = new Map();
    const edges = new Map();
    const proof = new Map();
    const clientObservations = new Map();
    const workflowEvidenceReceiptTimes = new Map();
    const delegatedEnrollments = {};
    const federatedEnrollments = {};
    const retirementEnrollments = {};
    const gaps = [];
    const unresolvedOwners = new Map(workflow.health.paths.filter(item => item.ownerSource === 'workflow-fallback' &&
      Object.hasOwn(ownershipGapReasons, item.ownershipIssue)).map(item => [item.path.to.id, item.ownershipIssue]));
    const currentOwnership = new Map(workflow.health.paths.map(item => [item.path.to.id, item.currentOwnership ?? null]));
    function node(value, owner = null) {
      const id = nodeId(value);
      if (nodes.has(id) && !owner) return id;
      const ownershipIssue = value.kind === 'service' && unresolvedOwners.get(value.ref);
      nodes.set(id, { ...value, id, owner: ownershipIssue ? null : owner, ...(ownershipIssue && { ownershipIssue }),
        ...(value.kind === 'service' && currentOwnership.has(value.ref) && { currentOwnership: currentOwnership.get(value.ref) }) });
      return id;
    }
    function attach(edge, source, owners = [], document = null) {
      const id = edgeId(edge);
      const from = node(edge.from, owners[0]);
      const to = node(edge.to, owners[1]);
      if (!edges.has(id)) edges.set(id, { id, from, to, relation: edge.relation, sources: [] });
      const reference = document ? hash(document) : null;
      if (includeEvidence && reference) proof.set(reference, document);
      const evidence = { ...source, reference };
      const record = edges.get(id);
      if (!record.sources.some(item => hash(item) === hash(evidence))) record.sources.push(evidence);
      return reference;
    }
    const root = draft?.edges.find(edge => edge.from.id === 'entry:' + id)?.from ?? workflow.paths.find(edge => edge.from.id === 'entry:' + id)?.from;
    const service = item => added('service', item.id, item.name);
    const rootId = node(service(root), draft?.entry.ci?.support ?? workflow.entry.ci.support);
    const policyLookup = policyFingerprint !== undefined && { fingerprint: policyFingerprint, evidenceSha256: null };
    let policyEdge;
    if (policyLookup && context.policy === policyFingerprint) {
      const relationship = { from: service(root), to: added('policy', policyFingerprint, 'Workflow monitoring policy'), relation: policyRelation };
      policyLookup.evidenceSha256 = attach(relationship, { name: 'monitoring-policy', kind: 'monitoring-policy', status: 'declared',
        at: workflow.monitoringSince }, [], this.trust.healthReport(target, id, now));
      policyEdge = edges.get(edgeId(relationship));
    }
    const traceCoverage = topology.traceCoverage;
    if (traceCoverage) gaps.push(traceGap(rootId, traceCoverage));
    const staleDiscovery = discoveryIsUnverified(discoveryHealth);
    if (staleDiscovery) gaps.push(discoveryGap(rootId));
    const paths = new Map((draft?.edges ?? []).map(item => [item.id, item]));
    const declarations = new Map((topology.corrections ?? []).filter(({ kind, value }) =>
      kind === 'path' && value.workflow === id && !value.hidden && value.declaration)
      .map(({ value }) => [hash({ from: value.from, to: value.to }), value.declaration]));
    for (const { path } of workflow.health.paths) if (!paths.has(path.id)) paths.set(path.id, path);
    const cbomImports = workflow.cbomDeclarations && { confirmedAt: workflow.confirmedAt,
      declarations: workflow.cbomDeclarations.map(entry => {
        const path = paths.get(entry.path);
        return { ...entry, fromRef: path.from.id, toRef: path.to.id };
      }),
    };
    for (const item of paths.values()) {
      for (const name of item.sources) {
        const declaration = name === 'manual' ? declarations.get(item.id) : null;
        const trace = name === 'trace' || name === 'trace-history';
        const at = trace ? item.lastSeen ?? null : declaration?.at ?? null;
        const kind = trace ? 'trace' : name;
        const freshTrace = name === 'trace' && !traceCoverage && !staleDiscovery && Date.parse(at) + workflow.maxAgeSeconds * 1000 > now;
        const status = freshTrace ? 'observed' : trace || staleDiscovery && connectorSources.has(kind) ? 'unknown' : 'declared';
        attach({ from: service(item.from), to: service(item.to), relation: 'calls' },
          { name, kind, status, at, ...(name === 'synthetic' && { monitor: workflow.synthetic }),
            ...(name === 'cmdb' && item.cmdbRelationshipSha256 && { relationshipSha256: [...item.cmdbRelationshipSha256].sort() }) },
          [item.from.ci?.support ?? null, item.to.ci?.support ?? null], declaration?.evidence);
      }
    }
    for (const item of workflow.health.paths) {
      const { path, owner } = item;
      const destination = service(paths.get(path.id).to);
      const rule = workflow.decisions?.[path.id];
      const delegated = rule?.profile === 'delegated-action';
      const federated = rule?.profile === 'federated-session';
      const verifier = federated ? federatedVerifier(path.id, rule.source) : rule && added('verifier', rule.source, rule.source);
      const identityVerifier = delegated ? delegatedVerifier(path.id, rule.source) : null;
      const predecessor = rule?.retiredCredentialSha256 && added('credential', rule.retiredCredentialSha256, 'Verifier credential');
      if (predecessor) {
        retirementEnrollments[path.id] = { fromRef: path.from.id, toRef: path.to.id, confirmedAt: workflow.confirmedAt, rule,
          locations: workflow.vantages?.[path.id] ?? null };
        attach({ from: destination, to: predecessor, relation: 'trusts' },
          { name: rule.source, kind: 'credential-retirement-enrollment', status: 'unknown', at: workflow.confirmedAt, path: path.id }, [owner]);
      }
      if (federated) {
        federatedEnrollments[path.id] = { fromRef: path.from.id, toRef: path.to.id, confirmedAt: workflow.confirmedAt, rule,
          locations: workflow.vantages?.[path.id] ?? null };
        if (rule.issuerSha256) attach({ from: verifier, to: added('issuer', rule.issuerSha256, 'Verifier issuer'), relation: 'federates-with' },
          { name: rule.source, kind: 'federated-enrollment', path: path.id, at: workflow.confirmedAt, status: 'unknown' }, [owner]);
        if (rule.audienceSha256) attach({ from: verifier, to: added('audience', rule.audienceSha256, 'Token audience'), relation: 'accepts-audience' },
          { name: rule.source, kind: 'federated-enrollment', path: path.id, at: workflow.confirmedAt, status: 'unknown' }, [owner]);
      }
      if (delegated) {
        delegatedEnrollments[path.id] = { fromRef: path.from.id, toRef: path.to.id, confirmedAt: workflow.confirmedAt, rule,
          locations: workflow.vantages?.[path.id] ?? null };
        const enrollment = { name: rule.source, kind: 'delegated-enrollment', path: path.id, at: workflow.confirmedAt };
        attach({ from: destination, to: identityVerifier, relation: 'verifies-with' }, { ...enrollment, status: 'declared' }, [owner, owner]);
        for (const edge of delegatedIdentityEdges(identityVerifier, rule)) attach(edge, { ...enrollment, status: 'unknown' });
      }
      for (const check of pathChecks(item)) {
        const fresh = Date.parse(check.expiresAt) > now;
        const current = fresh && typeof check.probeReceivedAt === 'string';
        const status = current && check.trust === 'accepted' ? 'observed' : 'unknown';
        const origin = { name: 'workflow-probe', kind: 'probe', status, at: check.observedAt, vantage: check.vantage ?? null, path: path.id,
          fromRef: path.from.id, toRef: path.to.id };
        if (check.evidence) {
          const reference = attach({ from: service(paths.get(path.id).from), to: destination, relation: 'calls' }, origin,
            [paths.get(path.id).from.ci?.support ?? null, owner], check.evidence);
          clientObservations.set(reference, check);
          workflowEvidenceReceiptTimes.set(reference, check.probeReceivedAt ?? null);
        }
        if (!fresh || check.trust !== 'accepted') gaps.push({ node: node(destination, owner), source: 'workflow-probe',
          vantage: check.vantage ?? null, reason: 'No current accepted client observation' });
        if (check.identitySha256 && !check.ssh) attach({ from: destination, to: added('certificate', check.identitySha256, 'TLS certificate'), relation: 'authenticates-with' },
          origin, [owner], check.evidence);
        if (check.transport?.publicKeySha256) {
          attach({ from: destination, to: added('credential', check.transport.publicKeySha256, 'TLS server public key'),
            relation: 'authenticates-with' }, origin, [owner], check.evidence);
        }
        if (check.transport?.trustAnchorSha256) {
          const caller = paths.get(path.id).from;
          attach({ from: service(caller), to: added('certificate', check.transport.trustAnchorSha256, 'TLS trust anchor'), relation: 'trusts' },
            origin, [caller.ci?.support ?? null], check.evidence);
        }
        for (const algorithm of probeAlgorithms(check.transport)) {
          attach({ from: destination, to: algorithm, relation: 'uses-algorithm' }, origin, [owner], check.evidence);
        }
        const location = workflow.vantages?.[path.id]?.find(location => location.id === check.vantage);
        if (location?.endpoint?.operation === sshOperation) {
          const ssh = check.ssh ? check : null;
          for (const { name, subject, relation, status } of sshDependencies(location.endpoint, ssh?.ssh, current, now)) {
            attach({ from: destination, to: subject, relation },
              { ...origin, name, kind: 'ssh', status, at: ssh?.observedAt ?? workflow.confirmedAt, location }, [owner], ssh?.evidence);
            if (name === 'SSH user CA' && status === 'unknown') gaps.push({ node: node(destination, owner), source: 'ssh',
              vantage: location.id, reason: 'Current SSH user certificate acceptance is unverified' });
          }
        }
        if (!rule) continue;
        attach({ from: destination, to: verifier, relation: 'verifies-with' },
          { name: 'configured-verifier', kind: 'rule', status: 'declared', at: workflow.confirmedAt }, [owner]);
        const operationDecision = check.decisions?.find(record => record.purpose === 'operation');
        if (federated && (!current || operationDecision?.status !== 'accepted' ||
          !operationDecision.decision?.tokenSignatureAlgorithm)) {
          gaps.push({ node: node(verifier), source: rule.source, vantage: check.vantage ?? null,
            reason: 'Token signing algorithm is unverified' });
        }
        for (const record of check.decisions ?? []) {
          const event = record.decision;
          if (record.evidence) workflowEvidenceReceiptTimes.set(hash(record.evidence), record.receivedAt);
          if (predecessor && event?.credentialSha256 === predecessor.ref &&
            (record.purpose === 'retirement' || event.result === 'accepted')) {
            const outcome = credentialControlStatus(record.status, record.purpose, current);
            attach({ from: destination, to: predecessor, relation: 'trusts' }, {
              name: rule.source, kind: 'retired-credential-check', status: outcome === 'still-accepted' ? 'observed' : 'unknown',
              at: event.observedAt, path: path.id, vantage: check.vantage ?? null, purpose: record.purpose, outcome,
              probe: hash(check.evidence),
            }, [owner], record.evidence);
          }
          if (!event || record.purpose !== 'operation') continue;
          const provenance = { name: event.source, kind: 'verifier', status: current && record.status === 'accepted' ? 'observed' : 'unknown',
            at: event.observedAt, vantage: check.vantage ?? null, path: path.id, toRef: path.to.id, rule, probe: hash(check.evidence) };
          attach({ from: destination, to: verifier, relation: 'verifies-with' }, provenance, [owner], record.evidence);
          attach({ from: verifier, to: added('credential', event.credentialSha256, 'Verifier credential'), relation: 'trusts' },
            provenance, [], record.evidence);
          if (event.issuerSha256) attach({ from: verifier, to: added('issuer', event.issuerSha256, 'Verifier issuer'), relation: 'federates-with' },
            provenance, [], record.evidence);
          if (federated && event.audienceSha256) {
            attach({ from: verifier, to: added('audience', event.audienceSha256, 'Token audience'), relation: 'accepts-audience' },
              provenance, [], record.evidence);
          }
          if (event.tokenSignatureAlgorithm) {
            const name = event.tokenSignatureAlgorithm;
            attach({ from: verifier, to: added('algorithm', 'token-signature:' + name, name + ' · token signature'), relation: 'uses-algorithm' },
              provenance, [], record.evidence);
          }
          if (event.artifactSignatureAlgorithm) {
            const name = event.artifactSignatureAlgorithm;
            attach({ from: verifier, to: added('algorithm', artifactSignaturePurpose + ':' + name, name + ' · artifact signature'),
              relation: 'uses-algorithm' }, provenance, [], record.evidence);
          }
          if (webhookAlgorithmRef !== undefined && event.webhookSignatureAlgorithm) {
            const name = event.webhookSignatureAlgorithm;
            attach({ from: verifier, to: added('algorithm', webhookSignaturePurpose + ':' + name, name + ' · webhook signature'),
              relation: 'uses-algorithm' }, provenance, [], record.evidence);
          }
          if (identityVerifier) {
            attach({ from: destination, to: identityVerifier, relation: 'verifies-with' }, provenance, [owner, owner], record.evidence);
            for (const edge of delegatedIdentityEdges(identityVerifier, event)) attach(edge, provenance, [], record.evidence);
          }
        }
      }
    }
    const consumerState = workflow.consumers ? this.trust.consumers.assess(workflow, scope, workflow.policy, 'live', now,
      workflow.monitoringSince ?? '', {}, true) : [];
    const hasConsumerCoverage = consumerState.length && workflow.policy && workflow.monitoringSince;
    const consumerStoreEnrollments = [];
    for (const consumer of consumerState) {
      const { rule, stages } = consumer;
      const item = paths.get(rule.path);
      const trustStore = consumerStoreNode(id, rule);
      consumerStoreEnrollments.push({ rule, fromRef: item.from.id, toRef: item.to.id, locations: workflow.vantages?.[rule.path] ?? null });
      const enrollment = { from: service(item.to), to: trustStore, relation: 'loads-from' };
      attach(enrollment,
        { name: 'consumer-enrollment', kind: 'rule', status: 'declared', at: workflow.confirmedAt }, [item.to.ci?.support]);
      const { declaredBundle } = rule;
      if (declaredBundle) {
        const bundle = added('bundle', declaredBundle.digest, 'Trust bundle');
        const declaration = { name: rule.id, kind: 'consumer-declaration', at: workflow.confirmedAt, vantage: rule.vantage, path: rule.path, rule };
        attach({ from: trustStore, to: bundle, relation: 'contains' }, { ...declaration, status: 'unknown' });
        for (const member of declaredBundle.members) {
          attach({ from: bundle, to: added('certificate', member, 'CA certificate'), relation: 'contains' }, { ...declaration, status: 'declared' });
        }
      } else if (rule.declaredDigest) {
        attach({ from: trustStore, to: consumerMaterialNode(rule, rule.declaredDigest), relation: 'contains' },
          { name: rule.id, kind: 'consumer-digest-declaration', status: 'declared', at: workflow.confirmedAt, path: rule.path, vantage: rule.vantage });
      }
      const loaded = stages.loaded;
      if (loaded.event?.digest) {
        const material = consumerMaterialNode(rule, loaded.event.digest);
        const status = ['observed', 'different-digest'].includes(loaded.status) ? 'observed' : 'unknown';
        const origin = { name: rule.id, kind: 'consumer', status, at: loaded.event.observedAt, vantage: rule.vantage, path: rule.path, rule };
        attach({ from: trustStore, to: material, relation: 'contains' }, origin, [], loaded.evidence);
        if (material.kind === 'bundle') {
          const members = loadedBundleMembers(rule, loaded.event);
          if (status === 'observed' && members.length) {
            attach(enrollment, { ...origin, fromRef: item.from.id }, [], loaded.evidence);
          } else if (!members.length) {
            gaps.push({ node: node(trustStore), source: rule.id, reason: 'Loaded bundle CA membership is unverified' });
          }
          for (const member of members) {
            attach({ from: material, to: added('certificate', member, 'CA certificate'), relation: 'contains' }, origin, [], loaded.evidence);
          }
        }
      }
      const exercised = stages.exercised;
      if (exercised.event?.digest) {
        const status = currentConsumerStage(consumer, 'exercised', { at: context.at, since: workflow.monitoringSince,
          maxAgeSeconds: workflow.maxAgeSeconds }) && typeof exercised.receivedAt === 'string' ? 'observed' : 'unknown';
        attach({ from: trustStore, to: consumerMaterialNode(rule, exercised.event.digest), relation: 'authenticates-with' },
          { name: rule.id, kind: 'consumer-exercised', status, at: exercised.event.observedAt, path: rule.path, vantage: rule.vantage },
          [], exercised.evidence);
      }
      if (!loaded.event?.digest || loaded.status === 'stale') {
        gaps.push({ node: node(trustStore), source: rule.id, reason: 'Effective loaded digest is unverified' });
      }
    }
    const tlsSources = (workflow.runtimeStatus ?? []).filter(({ rule }) => rule.profile === 'tls');
    const peers = tlsSources.length ? this.trust.telemetry.verifiedPeers(workflow, context.targetSha256, now, true, certificateFingerprint) : [];
    const mtlsCertificateQuery = certificateFingerprint !== undefined && { fingerprint: certificateFingerprint,
      sources: (workflow.telemetry ?? []).filter(rule => rule.profile === 'tls').map(rule => {
        const path = paths.get(rule.path);
        return { rule, fromRef: path.from.id, toRef: path.to.id, locations: workflow.vantages?.[rule.path] ?? null };
      }) };
    const peerSources = new Map(peers.map(source => [source.source, source]));
    for (const { rule, status } of tlsSources) {
      const path = paths.get(rule.path);
      const destination = service(path.to);
      const coverage = peerSources.get(rule.source);
      if (coverage?.truncated || ['awaiting-source', 'insufficient', 'partial', 'stale', 'unavailable'].includes(status)) {
        gaps.push({ node: node(destination), source: rule.source, vantage: rule.vantage,
          reason: coverage?.truncated ? 'mTLS peer results reached the source limit' : 'Runtime TLS telemetry coverage is ' + status });
      }
      for (const { receipt, events, receivedAt } of coverage?.batches ?? []) {
        const { payload } = openSignedEnvelope(receipt, 'workflow-telemetry', scope.trust.evidenceKeys);
        const selected = new Set(events);
        for (const event of payload.events) {
          if (!selected.has(event.id)) continue;
          const { certificateSha256, verifiedIssuerSha256 } = event.tlsPeer;
          const client = added('certificate', certificateSha256, 'mTLS client certificate');
          const issuer = added('certificate', verifiedIssuerSha256, 'mTLS verified issuer');
          const origin = { kind: 'mtls', name: rule.source, status: 'observed', at: event.at, path: rule.path, vantage: rule.vantage,
            fromRef: path.from.id, toRef: path.to.id, event: event.id, rule, ...(receivedAt !== undefined && { receivedAt }) };
          attach({ from: destination, to: client, relation: 'authenticates-with' }, origin, [path.to.ci?.support], receipt);
          if (certificateSha256 !== verifiedIssuerSha256) attach({ from: client, to: issuer, relation: 'issued-by' }, origin, [], receipt);
        }
      }
    }
    const { releases: artifactReleases, truncated: artifactInventoryTruncated } = state.artifactInventory;
    const artifactLookup = (artifactSignerFingerprint !== undefined || artifactAlgorithmRef !== undefined) && {
      ...(artifactSignerFingerprint !== undefined ? { fingerprint: artifactSignerFingerprint } : { algorithmRef: artifactAlgorithmRef }),
      healthSha256: null, paths: [], receipts: [], runtimePaths: signerVerifierPaths(workflow.health, 'artifact-signature'),
    };
    if (artifactLookup) {
      if (artifactSignerFingerprint !== undefined && workflow.policy &&
          artifactLookup.runtimePaths.some(row => row.retired === artifactSignerFingerprint)) {
        artifactLookup.runtimeRetirement = true;
      }
      const trackedPaths = new Set(artifactReleases.filter(item => item.workflow.id === id).map(item => item.workflow.path));
      for (const path of workflow.paths) {
        if (trackedPaths.has(path.id) || workflow.decisions?.[path.id]?.profile === 'artifact-signature') {
          artifactLookup.paths.push({ path: path.id, fromRef: path.from.id, toRef: path.to.id });
        }
      }
      if (workflow.policy) {
        const health = this.trust.healthReport(target, id, now);
        artifactLookup.healthSha256 = hash(health);
        proof.set(artifactLookup.healthSha256, health);
      }
    }
    for (const item of artifactReleases) {
      if (item.workflow.id !== id || item.workflow.version !== workflow.version || !item.deployment) continue;
      const path = workflow.paths.find(required => required.id === item.workflow.path);
      if (!path) continue;
      const destination = service(path.to);
      const { deployment, receipt } = item;
      if (deployment.status !== 'historical' && (!receipt || deployment.status !== 'observed')) {
        gaps.push({ node: nodeId(destination), source: item.id, reason: 'Current installed artifact signing evidence is unavailable or stale' });
      }
      if (!deployment.sha256) continue;
      const artifact = added('artifact', deployment.sha256, 'Installed artifact');
      if (!receipt) {
        attach({ from: destination, to: artifact, relation: 'runs' },
          { name: item.id, kind: 'artifact-release', status: 'unknown', at: deployment.observedAt }, [path.to.ci?.support]);
        continue;
      }
      const origin = { name: item.id, kind: 'artifact-deployment', status: deployment.status === 'observed' ? 'observed' : 'unknown',
        at: deployment.observedAt, path: path.id, fromRef: path.from.id, toRef: path.to.id };
      const reference = attach({ from: destination, to: artifact, relation: 'runs' }, origin, [path.to.ci?.support], receipt);
      if (artifactLookup) artifactLookup.receipts.push(reference);
      attach({ from: artifact, to: added('credential', deployment.signer, 'Artifact signing key'), relation: 'authenticates-with' },
        origin, [], receipt);
      attach({ from: artifact, to: added('algorithm', artifactSignatureAlgorithm, 'Ed25519 · artifact signature'), relation: 'uses-algorithm' },
        origin, [], receipt);
    }
    for (const { edge, source } of cbomGraphLinks(cbomImports)) {
      attach({ ...edge, from: service(paths.get(source.path).to) }, source);
    }
    for (const edge of config.declared) attach(edge, { name: 'operator', kind: 'manual', status: 'declared', at: config.at });
    const sources = config.sources.map(rule => {
      const { row, latest, complete, status, edges: batch } = this.#sourceSnapshot(scope, workflow, rule, now);
      for (const edge of batch) {
        const current = status === 'current';
        const document = latest?.coverage === 'partial' && latest.edges.includes(edge) ? row.latest : row.complete;
        const at = document === row.latest ? latest.observedAt : complete.observedAt;
        attach(edge, { name: rule.id, kind: rule.kind, status: !current ? 'unknown' : rule.kind === 'runtime' ? 'observed' : 'declared', at },
          [], JSON.parse(document));
      }
      if (status !== 'current') gaps.push({ node: null, source: rule.id, reason: 'Graph source ' + status });
      const result = { ...rule, status, observedAt: latest?.observedAt ?? null, completeAt: complete?.observedAt ?? null };
      if (includeEvidence && row?.latest) {
        const document = JSON.parse(row.latest);
        result.receipt = hash(document);
        proof.set(result.receipt, document);
        if (row.complete) {
          const completeDoc = JSON.parse(row.complete);
          result.completeReceipt = hash(completeDoc);
          proof.set(result.completeReceipt, completeDoc);
        }
      }
      return result;
    });
    const federatedCredentialLookup = federatedCredentialFingerprint !== undefined && {
      fingerprint: federatedCredentialFingerprint, reportSha256: null,
    };
    if (federatedCredentialLookup && workflow.policy && Object.keys(federatedEnrollments).length) {
      const { evidence, sources: cacheSources } = this.trust.federatedCacheReport(target, id, now);
      federatedCredentialLookup.reportSha256 = hash(evidence);
      proof.set(federatedCredentialLookup.reportSha256, evidence);
      const credential = added('credential', federatedCredentialFingerprint, 'Federated signing key');
      for (const source of cacheSources) {
        if (!source.credentials?.includes(federatedCredentialFingerprint)) continue;
        const verifier = federatedVerifier(source.path, source.source);
        attach({ from: verifier, to: credential, relation: 'contains' },
          federatedCacheSource(source, federatedCredentialLookup.reportSha256), [], evidence);
      }
    }
    const observedConsumers = new Set([...edges.values()].filter(edge => edge.sources.some(source => source.status === 'observed')).map(edge => edge.from));
    for (const node of nodes.values()) if (node.kind === 'partner' && !observedConsumers.has(node.id)) {
      gaps.push({ node: node.id, source: null, reason: 'External dependencies are unverified' });
    }
    const byId = (a, b) => a.id.localeCompare(b.id);
    const selected = [...edges.values()].sort(byId).slice(0, limits.collected);
    if (policyEdge && !selected.includes(policyEdge)) {
      selected[selected.length - 1] = policyEdge;
      selected.sort(byId);
    }
    const nodeIds = new Set([rootId, ...selected.flatMap(edge => [edge.from, edge.to])]);
    const graphNodes = [...nodes.values()].filter(node => nodeIds.has(node.id)).sort((a, b) => a.id.localeCompare(b.id));
    const httpsLocations = Object.fromEntries(Object.entries(workflow.vantages ?? {})
      .filter(([, locations]) => hasHttpsEndpointPin(locations[0]?.endpoint)));
    const ldapsLocations = Object.fromEntries(Object.entries(workflow.vantages ?? {})
      .filter(([, locations]) => locations[0]?.endpoint?.operation === ldapsOperation));
    const sshEnrollments = Object.fromEntries(Object.entries(workflow.vantages ?? {})
      .filter(([, locations]) => locations[0]?.endpoint?.operation === sshOperation));
    const { algorithms, anchors } = tlsCoverageGaps(selected, httpsLocations, ldapsLocations, reference => clientObservations.get(reference));
    const required = new Set(workflow.paths.map(path => path.id));
    const hiddenRequired = (topology.corrections ?? []).filter(({ kind, value }) => kind === 'path' && value.workflow === id && value.hidden)
      .map(({ value }) => hash({ from: value.from, to: value.to })).filter(path => required.has(path)).sort();
    const workflowPathReview = { required: [...required].sort(), reviewed: reviewedWorkflowPaths(workflow), hiddenRequired };
    const webhookLookup = (webhookSignerFingerprint !== undefined || webhookAlgorithmRef !== undefined) && {
      ...(webhookSignerFingerprint !== undefined ? { fingerprint: webhookSignerFingerprint } : { algorithmRef: webhookAlgorithmRef }),
      paths: signerVerifierPaths(workflow.health, 'signed-webhook'), healthSha256: null,
    };
    if (webhookLookup && workflow.policy) {
      const document = this.trust.healthReport(target, id, now);
      webhookLookup.healthSha256 = hash(document);
      proof.set(webhookLookup.healthSha256, document);
    }
    const retained = new Set([federatedCredentialLookup?.reportSha256, artifactLookup?.healthSha256, webhookLookup?.healthSha256,
      ...(artifactLookup?.receipts ?? []), ...sources.flatMap(source => [source.receipt, source.completeReceipt]),
      ...selected.flatMap(edge => edge.sources.flatMap(source => [source.reference, source.probe]))]);
    const receiptTimes = Object.fromEntries([...workflowEvidenceReceiptTimes].filter(([reference]) => retained.has(reference)));
    const published = { targetSha256: context.targetSha256, workflow: id, version: workflow.version, policy: context.policy, root: rootId,
      workflowEvidenceReceiptTimes: receiptTimes,
      ...(mtlsCertificateQuery && { mtlsCertificateQuery }),
      ...(policyLookup && { policyLookup }),
      ...(federatedCredentialLookup && { federatedCredentialLookup }),
      ...(artifactLookup && (artifactSignerFingerprint !== undefined ? { artifactSignerLookup: artifactLookup } : { artifactAlgorithmLookup: artifactLookup })),
      ...(webhookLookup && (webhookSignerFingerprint !== undefined ? { webhookSignerLookup: webhookLookup } : { webhookAlgorithmLookup: webhookLookup })),
      maxAgeSeconds: workflow.maxAgeSeconds, monitoringSince: workflow.monitoringSince ?? null,
      ...(Object.keys(httpsLocations).length && { requiredHttpsLocations: httpsLocations, tlsServerKeyEvidence: true }),
      ...(Object.keys(ldapsLocations).length && { requiredLdapsLocations: ldapsLocations }),
      ...(Object.keys(sshEnrollments).length && { requiredSshLocations: sshEnrollments }),
      ...(Object.keys(delegatedEnrollments).length && { delegatedEnrollments }),
      ...(Object.keys(federatedEnrollments).length && { federatedEnrollments, federatedAudienceEvidence: true }),
      ...(Object.keys(retirementEnrollments).length && { retirementEnrollments }),
      ...(cbomImports && { cbomImports }),
      ...(topology.connectorOriginSha256 && { connectorOriginSha256: topology.connectorOriginSha256 }),
      ...(traceCoverage && { traceCoverage }),
      ...((staleDiscovery || currentDiscoveryCoverage(discoveryHealth)) && { discoveryHealth }),
      owner: draft?.entry.ci?.support ?? workflow.entry.ci.support,
      nodes: graphNodes, edges: selected, sources: sources.map(({ receipt, completeReceipt, ...state }) => state),
      gaps: [...gaps.filter(gap => !gap.node || nodeIds.has(gap.node)), ...algorithms, ...anchors,
        ...delegatedIdentityGaps(delegatedEnrollments, selected), ...graphNodes.filter(node => node.ownershipIssue).map(ownershipGap),
        ...probeReceiptTimingGaps(selected, receiptTimes)],
      tlsAlgorithmGaps: algorithms, tlsTrustAnchorGaps: anchors, workflowPathReview,
      ...(hasConsumerCoverage && { consumerCoverageSha256: hash(consumerState) }),
      ...((consumerStoreEnrollments.length || consumerMaterialSearch) && { consumerStoreEnrollments, consumerConfirmedAt: workflow.confirmedAt }),
      truncated: selected.length !== edges.size || peers.some(source => source.truncated) ||
        Boolean(artifactLookup && artifactInventoryTruncated) };
    if (workflow.reviewedGraphPathDetails) {
      published.reviewedGraphPathStates = reviewedGraphPathStates(workflow.reviewedGraphPathDetails, published);
    }
    published.gaps.push(...graphPathReviewGaps(published));
    const revision = hash(published);
    return { ...published, revision, at: context.at, name: workflow.name, configuration: config,
      ...(includeEvidence && hasConsumerCoverage && {
        consumerCoverageEvidence: this.trust.consumerReport(target, id, now, { includeFirstUse: false }).evidence,
      }),
      ...(includeEvidence && { evidenceSources: sources, documents: Object.fromEntries([...proof].filter(([id]) => retained.has(id))) }) };
  }

  report(target, id, input, now = Date.now()) {
    const started = performance.now();
    const exactSubject = exactTargetSubject(input);
    if (exactSubject) {
      assert.ok(!id, 'Search without choosing a workflow');
      return this.#targetReport(target, input, now, started, exactSubject);
    }
    assert.ok(id, 'Workflow is required');
    requireShape(input, ['revision', 'subject', 'direction', 'action', ...(Object.hasOwn(input, 'scope') ? ['scope'] : [])]);
    const scope = this.trust.scope(target);
    const state = this.#targetState(target, now);
    const graph = this.view(target, id, now, true, state);
    assert.equal(input.revision, graph.revision, 'The graph changed; reload the current revision');
    const result = traverseGraph(graph, input);
    const coordinatorBuild = this.trust.coordinatorBuild;
    if (input.scope === 'target') return this.#targetReport(target, input, now, started, null, state, { graph, input, result });
    assert.ok(input.scope === undefined || input.scope === 'workflow', 'Choose a graph search scope');
    const queryMeasurement = { elapsedMicros: Math.round((performance.now() - started) * 1000), ...queryGraphSize([graph], 1) };
    const records = [{ graph, result }];
    const subject = input.direction === 'consumers' && withTlsServerKey(
      withTlsCertificateRoles(targetCoverageSubject(result.subject, graph, true, true), tlsCertificateRoles(records)), records);
    const evidence = seal({ schemaVersion: 1, kind: 'trust-graph-impact', graph, input, result, at: graph.at, queryMeasurement,
      ...(coordinatorBuild && { coordinatorBuild }),
      ...(subject?.certificateCoverage && { includeTlsCertificateCoverage: true, tlsCertificateRoles: subject.certificateRoles }) }, scope.privateKey);
    const federationScope = federationScopes[subject?.purpose];
    const coverage = federationScope || subject?.certificateCoverage || subject?.purpose === serverKeyPurpose ?
      targetCoverageGaps(graph, subject, scope) : subject?.consumer ?
      graphConsumerGaps(graph, subject.consumer, graphConsumerReport(graph, scope)) : [];
    const checks = credentialRetirementChecks(graph, input, result.subject);
    const bindings = federationBindings(graph, input, result.subject, scope);
    return { ...result, revision: graph.revision, queryMeasurement, evidence,
      ...((federationScope || subject?.purpose === serverKeyPurpose) && { coverageProtocol: subject.purpose }),
      ...(checks.length && { retirementControls: [{ workflow: graph.workflow, name: graph.name, checks }] }),
      ...(bindings.length && { federation: [{ workflow: graph.workflow, name: graph.name, bindings }] }),
      ...(subject?.certificateRoles && { tlsCertificateRoles: subject.certificateRoles }),
      ...(coverage.length && { coverageWorkflows: [{ workflow: graph.workflow, name: graph.name,
        revision: graph.revision, owner: graph.owner, nodes: graph.nodes, gaps: coverage }] }) };
  }

  #targetReport(target, input, now, started, exactSubject, state = this.#targetState(target, now), anchor) {
    const scope = this.trust.scope(target);
    const coordinatorBuild = this.trust.coordinatorBuild;
    assert.equal(input.direction, 'consumers', 'Target-wide graph queries trace consumers');
    const includeConsumers = state.workflows.some(workflow => workflow.policy && workflow.consumers?.length);
    const records = anchor ? [anchor] : [];
    const coverageCandidates = [];
    let scanned = records.length;
    let edgeCount = anchor?.graph.edges.length ?? 0;
    let truncated = state.workflows.length > targetLimits.scanned;
    for (const workflow of state.workflows.filter(item => item.id !== anchor?.graph.workflow).slice(0, targetLimits.scanned - scanned)) {
      scanned++;
      const candidate = this.view(target, workflow.id, now, true, state, {
        ...(exactSubject?.kind === 'certificate' && { certificateFingerprint: exactSubject.ref }),
        ...(exactSubject?.kind === 'policy' && { policyFingerprint: exactSubject.ref }),
        ...(exactSubject?.purpose === federatedCredentialPurpose && { federatedCredentialFingerprint: exactSubject.ref }),
        ...(exactSubject?.purpose === artifactSignerPurpose && { artifactSignerFingerprint: exactSubject.ref }),
        ...(exactSubject?.purpose === artifactSignaturePurpose && { artifactAlgorithmRef: exactSubject.ref }),
        ...(exactSubject?.purpose === webhookSignerPurpose && { webhookSignerFingerprint: exactSubject.ref }),
        ...(exactSubject?.purpose === webhookSignaturePurpose && { webhookAlgorithmRef: exactSubject.ref }),
        consumerMaterialSearch: exactSubject?.kind === 'consumer-digest',
      });
      truncated ||= candidate.truncated;
      const matched = exactSubject ? exactTargetMatch(candidate, exactSubject) : candidate.nodes.some(node => node.id === input.subject);
      if (!matched) {
        coverageCandidates.push(candidate);
        continue;
      }
      if (records.length >= targetLimits.included || edgeCount + candidate.edges.length > targetLimits.edges) {
        truncated = true;
        continue;
      }
      const local = targetWorkflowInput(input, candidate, exactSubject);
      records.push({ graph: candidate, input: local, result: traverseGraph(candidate, local) });
      edgeCount += candidate.edges.length;
    }
    const subject = exactSubject ?? withTlsServerKey(
      withTlsCertificateRoles(targetCoverageSubject(anchor.result.subject, anchor.graph, includeConsumers, true), tlsCertificateRoles(records)), records);
    const coverageProtocol = graphCoverageProtocol(subject);
    const coverageRecords = [];
    const coverageWorkflows = [];
    const addCoverage = (graph, gaps) => {
      if (gaps.length) coverageWorkflows.push({ workflow: graph.workflow, name: graph.name,
        revision: graph.revision, owner: graph.owner, nodes: graph.nodes, gaps });
    };
    const policyEvaluations = [];
    const credentialBindings = [];
    const credentialField = signerBindingField(subject);
    function credentialScope(graph) {
      if (subject?.purpose === artifactSignerPurpose) {
        const reference = graph.artifactSignerLookup.healthSha256;
        const health = reference ? openSignedEnvelope(graph.documents[reference], 'workflow-health', [scope.coordinator]).payload : null;
        return artifactRuntimeSignerCoverage(graph, subject, health);
      }
      if (subject?.purpose === webhookSignerPurpose) return webhookSignerCoverage(graph, subject, scope, coordinatorBuild);
      return subject?.purpose === federatedCredentialPurpose ? federatedCredentialCoverage(graph, subject, scope) : null;
    }
    function includeCredentialScope(graph, coverage) {
      if (coverage?.bindings.length) credentialBindings.push({ workflow: graph.workflow, name: graph.name, bindings: coverage.bindings });
    }
    for (const { graph } of records) {
      const policy = subject?.kind === 'policy' ? policyLookupEvidence(graph, scope) : null;
      if (policy) policyEvaluations.push(policy.evaluation);
      const credential = credentialScope(graph);
      includeCredentialScope(graph, credential);
      addCoverage(graph, policy?.gaps ?? credential?.gaps ?? targetCoverageGaps(graph, subject, scope, coordinatorBuild));
    }
    const candidates = coverageCandidates.map(graph => {
      const credential = credentialScope(graph);
      return { graph, credential, gaps: credential?.gaps ?? targetCoverageGaps(graph, subject, scope, coordinatorBuild) };
    });
    if (exactSubject) candidates.sort((a, b) => Number(b.gaps.length > 0) - Number(a.gaps.length > 0));
    for (const { graph: candidate, gaps, credential } of candidates) {
      if (!exactSubject && !gaps.length) continue;
      if (records.length + coverageRecords.length >= targetLimits.included || edgeCount + candidate.edges.length > targetLimits.edges) {
        truncated = true;
        continue;
      }
      coverageRecords.push(coverageRecord(candidate, input.action));
      includeCredentialScope(candidate, credential);
      addCoverage(candidate, gaps);
      edgeCount += candidate.edges.length;
    }
    const included = [...records, ...coverageRecords];
    const retirementControls = records.flatMap(({ graph, result }) => {
      const checks = credentialRetirementChecks(graph, input, result.subject);
      return checks.length ? [{ workflow: graph.workflow, name: graph.name, checks }] : [];
    });
    const federation = records.flatMap(({ graph, result }) => {
      const bindings = federationBindings(graph, input, result.subject, scope);
      return bindings.length ? [{ workflow: graph.workflow, name: graph.name, bindings }] : [];
    });
    const delegation = records.flatMap(({ graph }) => {
      const bindings = delegatedBindings(graph, exactSubject, scope);
      return bindings.length ? [{ workflow: graph.workflow, name: graph.name, bindings }] : [];
    });
    truncated ||= included.some(record => record.result.truncated);
    const queryMeasurement = { elapsedMicros: Math.round((performance.now() - started) * 1000),
      ...queryGraphSize(included.map(record => record.graph), scanned) };
    const { targetSha256 } = scope.selected;
    const at = date(now);
    const payload = { schemaVersion: 1, kind: 'trust-target-graph-impact', targetSha256, at, input,
      scanned, truncated, records, queryMeasurement, ...(subject && { coverageRecords }),
      ...(coordinatorBuild && { coordinatorBuild }),
      ...(exactSubject?.kind === 'certificate' && { exactMtlsCertificateCoverage: true }),
      ...(!exactSubject && subject?.consumer && { includeConsumerCoverage: true }),
      ...(!exactSubject && subject?.certificateCoverage && { includeTlsCertificateCoverage: true, tlsCertificateRoles: subject.certificateRoles }) };
    return { revision: anchor?.graph.revision ?? hash({ targetSha256, at, input }), ...(exactSubject && { subject: exactSubject }),
      scanned, truncated, queryMeasurement, workflows: records.map(({ graph, result }) => ({
      ...result, name: graph.name, nodes: graph.nodes, edges: graph.edges, revision: graph.revision,
    })), ...(subject && { coverageWorkflows }), ...(coverageProtocol && { coverageProtocol }),
    ...(subject?.certificateRoles && { tlsCertificateRoles: subject.certificateRoles }),
    ...(retirementControls.length && { retirementControls }),
    ...(federation.length && { federation }),
    ...(delegation.length && { delegation }),
    ...(policyEvaluations.length && { policyEvaluations }),
    ...(credentialBindings.length && { [credentialField]: credentialBindings }),
    evidence: seal(payload, scope.privateKey) };
  }
}

function signerBindingField(subject) {
  if (subject?.purpose === artifactSignerPurpose) return 'artifactRuntimeSigners';
  return subject?.purpose === webhookSignerPurpose ? 'webhookSigners' : 'federatedCredentials';
}

function graphCoverageProtocol(subject) {
  if (subject?.kind === 'policy') return 'monitoring-policy';
  if (subject?.kind === 'consumer-digest') return 'consumer-material';
  return coverageProtocols[subject?.purpose];
}

function verifyTlsCertificateRoles(payload, subject, records) {
  if (Object.hasOwn(payload, 'tlsCertificateRoles')) {
    const roles = tlsCertificateRoles(records);
    assert.ok(payload.includeTlsCertificateCoverage === true && roles.length, 'TLS certificate roles require a supported reverse query');
    assert.deepEqual(payload.tlsCertificateRoles, roles, 'TLS certificate roles differ from the signed graph dependencies');
    return withTlsCertificateRoles(subject, roles);
  }
  if (Object.hasOwn(payload, 'includeTlsCertificateCoverage')) {
    assert.ok(payload.includeTlsCertificateCoverage === true && subject?.certificateCoverage,
      'TLS certificate coverage requires a supported reverse query');
  }
  return subject;
}

export function verifyTargetGraphImpact(payload, scope) {
  const coordinatorBuild = Object.hasOwn(payload, 'coordinatorBuild') ? validateCoordinatorBuild(payload.coordinatorBuild) : undefined;
  assert.equal(payload.targetSha256, scope.selected.targetSha256);
  assert.equal(payload.input.scope, 'target');
  assert.equal(payload.input.direction, 'consumers');
  const exactSubject = exactTargetSubject(payload.input);
  assert.ok(Array.isArray(payload.records) && (exactSubject || payload.records.length >= 1));
  const exactMtlsCoverage = Object.hasOwn(payload, 'exactMtlsCertificateCoverage');
  if (exactMtlsCoverage) assert.ok(payload.exactMtlsCertificateCoverage === true && exactSubject?.kind === 'certificate',
    'Exact mTLS coverage requires a certificate fingerprint query');
  const coverageRecords = Object.hasOwn(payload, 'coverageRecords') ? payload.coverageRecords : [];
  assert.ok(Array.isArray(coverageRecords));
  const included = [...payload.records, ...coverageRecords];
  assert.ok(included.length <= targetLimits.included && included.reduce((sum, record) => sum + record.graph.edges.length, 0) <= targetLimits.edges);
  assert.ok(Number.isSafeInteger(payload.scanned) && payload.scanned >= included.length && payload.scanned <= targetLimits.scanned);
  assert.equal(typeof payload.truncated, 'boolean');
  if (exactSubject) {
    assert.ok(validTime(payload.at), 'Invalid target query capture time');
    assert.ok(payload.truncated || included.length === payload.scanned, 'Exact target query omitted a scanned workflow');
    assert.ok(Object.hasOwn(payload, 'coverageRecords'), 'Exact target query omitted coverage scope');
    assert.ok(['includeTlsCertificateCoverage', 'tlsCertificateRoles', 'includeConsumerCoverage']
      .every(field => !Object.hasOwn(payload, field)), 'Exact target queries derive coverage from the typed query');
  } else {
    assert.deepEqual(payload.records[0].input, payload.input);
  }
  const workflows = new Set();
  const workflowDependencies = [];
  const observedAlternatives = [];
  const tlsGaps = [];
  const receiptTimingGaps = [];
  const ownershipGaps = [];
  const coverageWorkflows = [];
  const retirementControls = [];
  const federation = [];
  const delegation = [];
  const baseCoverage = !exactSubject && Object.hasOwn(payload, 'coverageRecords') ? targetCoverageSubject(payload.records[0].result.subject,
    payload.records[0].graph, payload.includeConsumerCoverage === true, payload.includeTlsCertificateCoverage === true) : null;
  const subject = exactSubject ?? withTlsServerKey(verifyTlsCertificateRoles(payload, baseCoverage, payload.records), payload.records);
  const coverageProtocol = graphCoverageProtocol(subject);
  const policyEvaluations = [];
  const credentialBindings = [];
  const credentialField = signerBindingField(subject);
  if (Object.hasOwn(payload, 'includeConsumerCoverage')) assert.ok(payload.includeConsumerCoverage === true && subject?.consumer,
    'Consumer coverage requires a supported trust material query');
  if (Object.hasOwn(payload, 'coverageRecords')) assert.ok(subject, 'Coverage-only records require a supported trust query');
  if (!exactSubject && subject?.purpose === serverKeyPurpose) {
    assert.ok(Object.hasOwn(payload, 'coverageRecords'), 'The server key query omitted coverage scope');
  }
  function verifyRecord(item) {
    if (exactSubject?.purpose === federatedCredentialPurpose || Object.hasOwn(item.graph, 'federatedCredentialLookup')) {
      assert.ok(exactSubject?.purpose === federatedCredentialPurpose && item.graph.federatedCredentialLookup?.fingerprint === exactSubject.ref,
        'Workflow verifier cache scope differs from the target credential query');
    }
    if (exactSubject?.purpose === webhookSignerPurpose || Object.hasOwn(item.graph, 'webhookSignerLookup')) {
      assert.ok(exactSubject?.purpose === webhookSignerPurpose && item.graph.webhookSignerLookup?.fingerprint === exactSubject.ref,
        'Workflow webhook signer scope differs from the target query');
    }
    if (exactSubject?.purpose === webhookSignaturePurpose || Object.hasOwn(item.graph, 'webhookAlgorithmLookup')) {
      assert.ok(exactSubject?.purpose === webhookSignaturePurpose && item.graph.webhookAlgorithmLookup?.algorithmRef === exactSubject.ref,
        'Workflow webhook signature algorithm scope differs from the target query');
    }
    if (exactSubject?.purpose === artifactSignerPurpose || Object.hasOwn(item.graph, 'artifactSignerLookup')) {
      assert.ok(exactSubject?.purpose === artifactSignerPurpose && item.graph.artifactSignerLookup?.fingerprint === exactSubject.ref,
        'Workflow artifact signer scope differs from the target query');
    }
    if (exactSubject?.purpose === artifactSignaturePurpose || Object.hasOwn(item.graph, 'artifactAlgorithmLookup')) {
      assert.ok(exactSubject?.purpose === artifactSignaturePurpose && item.graph.artifactAlgorithmLookup?.algorithmRef === exactSubject.ref,
        'Workflow artifact signature algorithm scope differs from the target query');
    }
    if (exactSubject?.kind === 'consumer-digest') assert.ok(Array.isArray(item.graph.consumerStoreEnrollments),
      'Exact consumer material query omitted the trust-store enrollment scope');
    if (exactSubject?.kind === 'policy' || Object.hasOwn(item.graph, 'policyLookup')) {
      assert.ok(exactSubject?.kind === 'policy' && item.graph.policyLookup?.fingerprint === exactSubject.ref,
        'Workflow policy scope differs from the target query');
    }
    if (exactMtlsCoverage || item.graph.mtlsCertificateQuery) {
      assert.ok(exactMtlsCoverage && item.graph.mtlsCertificateQuery?.fingerprint === exactSubject.ref,
        'Workflow mTLS coverage differs from the target certificate query');
    }
    assert.ok(!workflows.has(item.graph.workflow), 'The graph report repeats a workflow');
    workflows.add(item.graph.workflow);
    if (exactSubject && Object.hasOwn(delegatedRoles, exactSubject.purpose)) {
      assert.ok(Object.values(item.graph.delegatedEnrollments ?? {}).every(enrollment => Object.hasOwn(enrollment, 'locations')),
        'Delegated identity lookup requires enrolled observer scope');
    }
    const valid = verifyGraphImpact({ ...item, kind: 'trust-graph-impact', at: payload.at,
      ...(coordinatorBuild && { coordinatorBuild }) }, scope);
    if (valid.truncated) assert.ok(payload.truncated);
    for (const gap of valid.ownershipGaps ?? []) ownershipGaps.push({ workflow: valid.workflow, ...gap });
    for (const gap of valid.probeReceiptTimingGaps ?? []) receiptTimingGaps.push({ workflow: valid.workflow, ...gap });
    return valid;
  }
  function recordCoverage(graph, policy, credential) {
    if (policy?.evaluation) policyEvaluations.push(policy.evaluation);
    if (credential?.bindings.length) credentialBindings.push({ workflow: graph.workflow, name: graph.name, bindings: credential.bindings });
    const gaps = policy?.gaps ?? credential?.gaps ?? targetCoverageGaps(graph, subject, scope, coordinatorBuild);
    if (gaps.length) coverageWorkflows.push({ workflow: graph.workflow, name: graph.name,
      revision: graph.revision, owner: graph.owner, gaps });
    return gaps.length;
  }
  for (const item of payload.records) {
    assert.deepEqual(item.input, targetWorkflowInput(payload.input, item.graph, exactSubject));
    const valid = verifyRecord(item);
    if (exactSubject) assert.ok(exactTargetMatch(item.graph, exactSubject), 'Matched workflow lacks the requested target dependency');
    if (valid.workflowDependency) workflowDependencies.push(valid.workflowDependency);
    if (valid.retirementControls) retirementControls.push(...valid.retirementControls);
    if (valid.federation) federation.push(...valid.federation);
    const bindings = delegatedBindings(item.graph, exactSubject, scope);
    if (bindings.length) delegation.push({ workflow: valid.workflow, name: item.graph.name, bindings });
    for (const gap of valid.tlsAlgorithmGaps ?? []) tlsGaps.push({ workflow: valid.workflow, ...gap });
    observedAlternatives.push(...valid.observedAlternatives.map(alternative => ({
      workflow: valid.workflow, revision: valid.revision, ...alternative,
    })));
    recordCoverage(item.graph, valid.policyCoverage,
      valid.artifactRuntimeSignerCoverage ?? valid.webhookSignerCoverage ?? valid.federatedCredentialCoverage);
  }
  for (const item of coverageRecords) {
    assert.deepEqual(item.input, { revision: item.graph.revision, subject: item.graph.root, direction: 'dependencies', action: payload.input.action });
    const valid = verifyRecord(item);
    const gaps = recordCoverage(item.graph, valid.policyCoverage,
      valid.artifactRuntimeSignerCoverage ?? valid.webhookSignerCoverage ?? valid.federatedCredentialCoverage);
    if (exactSubject) {
      assert.ok(!exactTargetMatch(item.graph, exactSubject), 'A target dependency was classified as a nonmatch');
    } else {
      assert.ok(!item.graph.nodes.some(node => node.id === payload.input.subject) && gaps,
        'Coverage-only workflow must have an unresolved observation and no matching dependency node');
    }
  }
  verifyQueryMeasurement(payload.queryMeasurement, included.map(record => record.graph), payload.scanned);
  return { kind: payload.kind, scanned: payload.scanned, matched: payload.records.length, affectedWorkflows: workflowDependencies.length,
    ...(exactSubject && { subject: exactSubject }),
    ...(ownershipGaps.length && { ownershipGaps }),
    workflowDependencies, observedAlternatives,
    ...(tlsGaps.length && { tlsAlgorithmGaps: tlsGaps }),
    ...(receiptTimingGaps.length && { probeReceiptTimingGaps: receiptTimingGaps }),
    ...(subject && { coverageWorkflows }),
    ...(subject?.certificateRoles && { tlsCertificateRoles: subject.certificateRoles }),
    ...(coverageProtocol && { coverageProtocol }),
    ...(retirementControls.length && { retirementControls }),
    ...(federation.length && { federation }),
    ...(delegation.length && { delegation }),
    ...(policyEvaluations.length && { policyEvaluations }),
    ...(credentialBindings.length && { [credentialField]: credentialBindings }),
    truncated: payload.truncated, at: payload.at, ...(payload.queryMeasurement && { queryMeasurement: payload.queryMeasurement }),
    ...(coordinatorBuild && { coordinatorBuild }) };
}

function sourceStatus(latest, deadline, now) {
  if (!latest) return 'missing';
  if (Date.parse(latest.observedAt) > now) return 'pending';
  if (latest.coverage !== 'complete') return latest.coverage;
  return deadline <= now ? 'stale' : 'current';
}

function verifyConsumerStoreScope(graph, scope, report) {
  const enrollments = graph.consumerStoreEnrollments;
  assert.ok(Array.isArray(enrollments) && enrollments.length <= 50 && validTime(graph.consumerConfirmedAt) &&
    graph.consumerConfirmedAt <= graph.at, 'Invalid trust-store enrollment scope');
  const paths = new Map();
  const locations = {};
  for (const enrollment of enrollments) {
    requireShape(enrollment, ['rule', 'fromRef', 'toRef', 'locations']);
    const { rule, fromRef, toRef } = enrollment;
    assert.match(fromRef, refPattern);
    assert.match(toRef, refPattern);
    assert.ok(rule.path === hash({ from: fromRef, to: toRef }) && graph.workflowPathReview?.required.includes(rule.path),
      'Consumer store is outside required workflow paths');
    paths.set(rule.path, { id: rule.path });
    if (Object.hasOwn(locations, rule.path)) assert.deepEqual(locations[rule.path], enrollment.locations);
    else locations[rule.path] = enrollment.locations;
  }
  const requiredPaths = [...paths.values()];
  const vantages = validateVantages(Object.fromEntries(Object.entries(locations).filter(([, value]) => value !== null)),
    requiredPaths, scope.trust.evidenceKeys);
  const rules = validateConsumerRules(enrollments.map(item => item.rule), requiredPaths, scope.trust.evidenceKeys, vantages);
  if (report) assert.deepEqual(rules, report.consumers.map(row => row.rule), 'Graph trust stores differ from the signed consumer report');
  if (!graph.truncated) {
    const edges = new Map(graph.edges.map(edge => [edge.id, edge.sources]));
    const rows = new Map((report?.consumers ?? []).map(row => [row.rule.id, row]));
    for (const { rule, toRef } of enrollments) {
      const store = consumerStoreNode(graph.workflow, rule);
      const enrollment = edgeId({ from: added('service', toRef), to: store, relation: 'loads-from' });
      assert.ok(edges.get(enrollment)?.some(source => source.name === 'consumer-enrollment'), 'Graph omitted an enrolled trust store');
      function requireMaterial(digest, relation, kind) {
        if (!digest) return;
        const edge = edgeId({ from: store, to: consumerMaterialNode(rule, digest), relation });
        assert.ok(edges.get(edge)?.some(source => source.kind === kind && source.name === rule.id),
          'Graph omitted required consumer material evidence');
      }
      const declaration = rule.declaredBundle?.digest ?? rule.declaredDigest;
      requireMaterial(declaration, 'contains', rule.declaredBundle ? 'consumer-declaration' : 'consumer-digest-declaration');
      const stages = rows.get(rule.id)?.stages;
      requireMaterial(stages?.loaded.event?.digest, 'contains', 'consumer');
      requireMaterial(stages?.exercised.event?.digest, 'authenticates-with', 'consumer-exercised');
    }
  }
  return new Map(enrollments.map(item => [item.rule.id, item]));
}

function verifyMtlsCertificateScope(graph, scope) {
  const query = graph.mtlsCertificateQuery;
  requireShape(query, ['fingerprint', 'sources']);
  assert.match(query.fingerprint, sha256);
  assert.ok(Array.isArray(query.sources) && query.sources.length <= 50, 'Invalid mTLS listener search scope');
  const paths = new Map();
  const locations = {};
  for (const enrollment of query.sources) {
    requireShape(enrollment, ['rule', 'fromRef', 'toRef', 'locations']);
    const { rule, fromRef, toRef } = enrollment;
    assert.match(fromRef, refPattern);
    assert.match(toRef, refPattern);
    assert.ok(rule.profile === 'tls' && rule.path === hash({ from: fromRef, to: toRef }) &&
      graph.workflowPathReview?.required.includes(rule.path), 'mTLS listener is outside required workflow paths');
    paths.set(rule.path, { id: rule.path });
    if (Object.hasOwn(locations, rule.path)) assert.deepEqual(locations[rule.path], enrollment.locations,
      'mTLS sources disagree on the enrolled observers');
    else locations[rule.path] = enrollment.locations;
  }
  const requiredPaths = [...paths.values()];
  const vantages = validateVantages(Object.fromEntries(Object.entries(locations).filter(([, value]) => value !== null)),
    requiredPaths, scope.trust.evidenceKeys);
  validateTelemetryRules(query.sources.map(item => item.rule), requiredPaths, scope.trust.evidenceKeys, vantages,
    new Set(Object.values(vantages).flat().map(item => item.signer)));
  return new Map(query.sources.map(item => [item.rule.source, item]));
}

function verifyArtifactSigningScope(graph, lookup, scope, coordinatorBuild, readDeployment) {
  const algorithm = lookup === graph.artifactAlgorithmLookup;
  const hasRuntime = Object.hasOwn(lookup, 'runtimePaths');
  const hasRetirement = Object.hasOwn(lookup, 'runtimeRetirement');
  requireShape(lookup, [algorithm ? 'algorithmRef' : 'fingerprint', 'healthSha256', 'paths', 'receipts', ...(hasRuntime ? ['runtimePaths'] : []),
    ...(hasRetirement ? ['runtimeRetirement'] : [])]);
  if (hasRetirement) {
    assert.equal(lookup.runtimeRetirement, true);
    assert.ok(graph.policy && lookup.runtimePaths?.some(row => row.retired === lookup.fingerprint),
      'Artifact retirement scope must name the enrolled runtime publisher');
  }
  if (algorithm) assert.ok(hasRuntime && !hasRetirement && directAlgorithmSubject(lookup.algorithmRef).purpose === artifactSignaturePurpose,
    'Artifact algorithm scope requires signed runtime verifier paths');
  else assert.match(lookup.fingerprint, sha256);
  assert.ok(Array.isArray(lookup.paths) && Array.isArray(lookup.receipts));
  if (hasRuntime) assert.ok(Array.isArray(lookup.runtimePaths) && new Set(lookup.runtimePaths.map(item => item.path)).size === lookup.runtimePaths.length);
  const paths = new Map();
  for (const enrollment of lookup.paths) {
    requireShape(enrollment, ['path', 'fromRef', 'toRef']);
    const { path, fromRef, toRef } = enrollment;
    assert.match(fromRef, refPattern);
    assert.match(toRef, refPattern);
    assert.ok(!paths.has(path) && path === hash({ from: fromRef, to: toRef }) && graph.workflowPathReview.required.includes(path),
      'Artifact signer coverage is outside the required workflow paths');
    paths.set(path, toRef);
  }
  let health;
  if (graph.policy) {
    const evidence = graph.documents?.[lookup.healthSha256];
    assert.ok(evidence && hash(evidence) === lookup.healthSha256, 'Signed artifact workflow health is missing or mismatched');
    verifyWorkflowCoverage(evidence, scope, Date.parse(graph.at));
    health = openSignedEnvelope(evidence, 'workflow-health', [scope.coordinator]).payload;
    if (hasRuntime) assert.deepEqual(lookup.runtimePaths, signerVerifierPaths(health, 'artifact-signature'),
      'Runtime artifact scope differs from the signed workflow paths');
    assert.deepEqual([health.workflow, health.version, health.policy, health.since, health.at, health.coordinatorBuild],
      [graph.workflow, graph.version, graph.policy, graph.monitoringSince, graph.at, coordinatorBuild],
      'Artifact workflow health differs from the graph checkpoint');
    assert.ok(Object.entries(health.requiredDecisions ?? {}).every(([path, rule]) =>
      rule.profile !== 'artifact-signature' || paths.has(path)), 'Graph omitted a required artifact verifier path');
  } else {
    assert.equal(lookup.healthSha256, null, 'Artifact workflow health requires active monitoring');
  }
  const receipts = new Set(lookup.receipts);
  assert.equal(receipts.size, lookup.receipts.length, 'Artifact signer scope repeats a signed release');
  for (const reference of receipts) {
    const deployment = readDeployment(reference);
    assert.ok(paths.has(deployment.path), 'Signed artifact deployment is outside the lookup scope');
    if (graph.truncated) continue;
    const service = added('service', paths.get(deployment.path));
    const artifact = added('artifact', deployment.digest);
    const signer = added('credential', deployment.signer);
    for (const id of [edgeId({ from: service, to: artifact, relation: 'runs' }),
      edgeId({ from: artifact, to: signer, relation: 'authenticates-with' }),
      ...(algorithm ? [edgeId({ from: artifact, to: added('algorithm', artifactSignatureAlgorithm), relation: 'uses-algorithm' })] : [])]) {
      assert.ok(graph.edges.some(edge => edge.id === id && edge.sources.some(source =>
        source.kind === 'artifact-deployment' && source.reference === reference)), 'Graph omitted a signed artifact deployment relationship');
    }
  }
  for (const edge of graph.edges) for (const source of edge.sources.filter(item => item.kind === 'artifact-deployment')) {
    assert.ok(receipts.has(source.reference), 'Artifact deployment relationship has no scoped receipt');
  }
  return health;
}

export function verifyGraphImpact(payload, scope) {
  const coordinatorBuild = Object.hasOwn(payload, 'coordinatorBuild') ? validateCoordinatorBuild(payload.coordinatorBuild) : undefined;
  const { graph, input, result } = payload;
  const { revision, at, name, configuration, evidenceSources, documents, consumerCoverageEvidence, ...projection } = graph;
  assert.equal(graph.targetSha256, scope.selected.targetSha256);
  assert.equal(graph.at, payload.at);
  assert.equal(hash(projection), revision);
  assert.equal(input.revision, revision);
  assert.match(graph.workflow, identifier);
  assert.match(graph.version, sha256);
  const now = Date.parse(at);
  assert.ok(validTime(at) && graph.edges.length <= limits.collected);
  const receiptTimes = graph.workflowEvidenceReceiptTimes;
  if (receiptTimes !== undefined) assert.ok(receiptTimes && typeof receiptTimes === 'object' && !Array.isArray(receiptTimes),
    'Invalid graph receipt times');
  const verifiedReceiptReferences = new Set();
  const mtlsEnrollments = graph.mtlsCertificateQuery ? verifyMtlsCertificateScope(graph, scope) : null;
  const policyCoverage = Object.hasOwn(graph, 'policyLookup') ? policyLookupEvidence(graph, scope) : null;
  const cacheLookup = graph.federatedCredentialLookup;
  const federatedCache = Object.hasOwn(graph, 'federatedCredentialLookup') ? graphFederatedCache(graph, scope, coordinatorBuild) : null;
  const consumerReport = graphConsumerReport(graph, scope, coordinatorBuild);
  const consumerEnrollments = Object.hasOwn(graph, 'consumerStoreEnrollments') ? verifyConsumerStoreScope(graph, scope, consumerReport) : null;
  const httpsLocations = graph.requiredHttpsLocations ?? {};
  const httpsPaths = Object.keys(httpsLocations);
  assert.ok(httpsPaths.length <= 100 && httpsPaths.every(path => sha256.test(path)), 'Invalid graph HTTPS enrollment paths');
  validateVantages(httpsLocations, httpsPaths.map(id => ({ id })), scope.trust.evidenceKeys);
  assert.ok(Object.values(httpsLocations).flat().every(location => hasHttpsEndpointPin(location.endpoint)),
    'Graph HTTPS enrollments must pin the request target');
  if (Object.hasOwn(graph, 'tlsServerKeyEvidence')) {
    assert.ok(graph.tlsServerKeyEvidence === true && receiptTimes, 'Server key evidence requires recorded receipt coverage');
  }
  const ldapsLocations = graph.requiredLdapsLocations ?? {};
  const ldapsPaths = Object.keys(ldapsLocations);
  assert.ok(ldapsPaths.length <= 100 && ldapsPaths.every(path => sha256.test(path) && !Object.hasOwn(httpsLocations, path)),
    'Invalid graph LDAPS enrollment paths');
  validateVantages(ldapsLocations, ldapsPaths.map(id => ({ id })), scope.trust.evidenceKeys);
  assert.ok(Object.values(ldapsLocations).flat().every(location => location.endpoint?.operation === ldapsOperation),
    'Graph LDAPS enrollments must pin the directory endpoint');
  const sshEnrollments = graph.requiredSshLocations ?? {};
  const sshPaths = Object.keys(sshEnrollments);
  assert.ok(sshPaths.length <= 100 && sshPaths.every(path => sha256.test(path) &&
    !Object.hasOwn(httpsLocations, path) && !Object.hasOwn(ldapsLocations, path)), 'Invalid graph SSH enrollment paths');
  validateVantages(sshEnrollments, sshPaths.map(id => ({ id })), scope.trust.evidenceKeys);
  assert.ok(Object.values(sshEnrollments).flat().every(location => location.endpoint?.operation === sshOperation),
    'Graph SSH enrollments must pin the SSH endpoint');
  const delegatedEnrollments = graph.delegatedEnrollments ?? {};
  assert.ok(typeof delegatedEnrollments === 'object' && !Array.isArray(delegatedEnrollments), 'Invalid delegated graph enrollments');
  const delegatedPaths = Object.entries(delegatedEnrollments);
  assert.ok(delegatedPaths.length <= 100);
  for (const [path, enrollment] of delegatedPaths) {
    requireShape(enrollment, ['fromRef', 'toRef', 'confirmedAt', 'rule',
      ...(Object.hasOwn(enrollment, 'locations') ? ['locations'] : [])]);
    const { fromRef, toRef, confirmedAt, rule } = enrollment;
    assert.match(fromRef, refPattern);
    assert.match(toRef, refPattern);
    assert.equal(path, hash({ from: fromRef, to: toRef }));
    assert.ok(validTime(confirmedAt) && confirmedAt <= at);
    assert.equal(rule.profile, 'delegated-action');
    if (Object.hasOwn(enrollment, 'locations')) {
      assert.ok(graph.workflowPathReview?.required.includes(path), 'Delegated coverage is outside required paths');
    }
  }
  const delegatedScopePaths = delegatedPaths.map(([id]) => ({ id }));
  const delegatedLocations = validateVantages(Object.fromEntries(delegatedPaths.filter(([, item]) => item.locations != null)
    .map(([path, { locations }]) => [path, locations])), delegatedScopePaths, scope.trust.evidenceKeys);
  validateDecisionRequirements(Object.fromEntries(delegatedPaths.map(([path, { rule }]) => [path, rule])),
    delegatedScopePaths, scope.trust.evidenceKeys, delegatedLocations);
  assert.ok(!graph.federatedEnrollments || !graph.tokenSignatureEnrollments, 'Use one federation enrollment format');
  const scopedFederation = Object.hasOwn(graph, 'federatedEnrollments');
  const federatedEnrollments = graph.federatedEnrollments ?? graph.tokenSignatureEnrollments ?? {};
  assert.ok(typeof federatedEnrollments === 'object' && !Array.isArray(federatedEnrollments), 'Invalid federation enrollments');
  const federatedPaths = Object.entries(federatedEnrollments);
  assert.ok(federatedPaths.length <= 100);
  if (Object.hasOwn(graph, 'federatedAudienceEvidence')) {
    assert.ok(graph.federatedAudienceEvidence === true && scopedFederation && federatedPaths.length > 0,
      'Audience evidence requires path-scoped federation enrollment');
  }
  for (const [path, enrollment] of federatedPaths) {
    requireShape(enrollment, ['fromRef', 'toRef', 'rule', 'locations', ...(scopedFederation ? ['confirmedAt'] : [])]);
    assert.match(enrollment.fromRef, refPattern);
    assert.match(enrollment.toRef, refPattern);
    assert.equal(path, hash({ from: enrollment.fromRef, to: enrollment.toRef }));
    assert.ok(graph.workflowPathReview?.required.includes(path), 'Federation coverage is outside required paths');
    assert.equal(enrollment.rule.profile, 'federated-session');
    if (scopedFederation) assert.ok(validTime(enrollment.confirmedAt) && enrollment.confirmedAt <= graph.at);
  }
  const federationPaths = federatedPaths.map(([id]) => ({ id }));
  const federationLocations = validateVantages(Object.fromEntries(federatedPaths.filter(([, { locations }]) => locations !== null)
    .map(([path, { locations }]) => [path, locations])), federationPaths, scope.trust.evidenceKeys);
  validateDecisionRequirements(Object.fromEntries(federatedPaths.map(([path, { rule }]) => [path, rule])),
    federationPaths, scope.trust.evidenceKeys, federationLocations);
  const retirementEnrollments = graph.retirementEnrollments ?? {};
  assert.ok(typeof retirementEnrollments === 'object' && !Array.isArray(retirementEnrollments), 'Invalid credential retirement enrollments');
  const retirementPaths = Object.entries(retirementEnrollments);
  assert.ok(retirementPaths.length <= 100);
  for (const [path, enrollment] of retirementPaths) {
    requireShape(enrollment, ['fromRef', 'toRef', 'confirmedAt', 'rule', 'locations']);
    assert.match(enrollment.fromRef, refPattern);
    assert.match(enrollment.toRef, refPattern);
    assert.equal(path, hash({ from: enrollment.fromRef, to: enrollment.toRef }));
    assert.ok(validTime(enrollment.confirmedAt) && enrollment.confirmedAt <= graph.at);
    assert.ok(graph.workflowPathReview?.required.includes(path), 'Retired credential is outside required paths');
    assert.match(enrollment.rule.retiredCredentialSha256, sha256);
    const samePath = federatedEnrollments[path] ?? delegatedEnrollments[path];
    if (samePath) assert.deepEqual(enrollment.rule, samePath.rule, 'Retired credential differs from the enrolled verifier rule');
  }
  const retirementScopePaths = retirementPaths.map(([id]) => ({ id }));
  const retirementLocations = validateVantages(Object.fromEntries(retirementPaths.filter(([, { locations }]) => locations !== null)
    .map(([path, { locations }]) => [path, locations])), retirementScopePaths, scope.trust.evidenceKeys);
  validateDecisionRequirements(Object.fromEntries(retirementPaths.map(([path, { rule }]) => [path, rule])),
    retirementScopePaths, scope.trust.evidenceKeys, retirementLocations);
  if (Object.hasOwn(graph, 'connectorOriginSha256')) {
    requireShape(graph.connectorOriginSha256, ['dynatrace', 'serviceNow']);
    assert.match(graph.connectorOriginSha256.dynatrace, sha256);
    assert.match(graph.connectorOriginSha256.serviceNow, sha256);
  }
  if (graph.traceCoverage) {
    requireShape(graph.traceCoverage, ['status', 'reason', 'at']);
    assert.equal(graph.traceCoverage.status, 'unknown');
    assert.ok(Object.hasOwn(traceGapReasons, graph.traceCoverage.reason));
    assert.ok(validTime(graph.traceCoverage.at) && graph.traceCoverage.at <= at);
    assert.ok(graph.gaps.some(gap => hash(gap) === hash(traceGap(graph.root, graph.traceCoverage))), 'Trace coverage gap is missing');
  }
  const staleDiscovery = discoveryIsUnverified(graph.discoveryHealth);
  if (graph.discoveryHealth) {
    verifyDiscoveryHealth({ ...graph.discoveryHealth, schemaVersion: 1, kind: discoveryHealthKind,
      targetSha256: graph.targetSha256, at }, scope);
    if (currentDiscoveryCoverage(graph.discoveryHealth)) {
      const { snapshotAt, success } = graph.discoveryHealth;
      assert.deepEqual(graph.traceCoverage ?? null, success.traceGap ? { status: 'unknown', reason: success.traceGap, at: snapshotAt } : null,
        'Graph trace coverage differs from the recorded connector refresh');
    } else assert.ok(staleDiscovery, 'Retained discovery health must describe the graph topology');
    assert.equal(graph.gaps.some(gap => hash(gap) === hash(discoveryGap(graph.root))), staleDiscovery,
      'Graph discovery gap differs from the retained connector coverage');
  }
  assert.ok(Number.isSafeInteger(graph.maxAgeSeconds) && graph.maxAgeSeconds >= 60 && graph.maxAgeSeconds <= 86400);
  if (graph.policy !== null) {
    assert.match(graph.policy, sha256);
    assert.ok(validTime(graph.monitoringSince) && graph.monitoringSince <= at);
  }
  const nodes = new Map(graph.nodes.map(node => {
    assert.equal(node.id, nodeId(node));
    assert.ok(nodeKinds.includes(node.kind) || (node.kind === 'policy' && policyCoverage?.evaluation &&
      node.ref === graph.policyLookup.fingerprint), 'Unexpected trust graph node kind');
    if (node.kind === 'audience') assert.match(node.ref, sha256, 'Token audience references must be opaque digests');
    if (Object.hasOwn(node, 'currentOwnership')) {
      assert.equal(node.kind, 'service', 'Current CI ownership belongs to a service');
      validateCurrentOwnership(node.currentOwnership);
      if (node.ownershipIssue === 'ambiguous-ci') assert.equal(node.currentOwnership, null, 'Ambiguous service ownership cannot resolve a CI');
    }
    return [node.id, node];
  }));
  assert.ok(nodes.size === graph.nodes.length && nodes.has(graph.root));
  const ownershipGaps = graph.nodes.filter(node => Object.hasOwn(node, 'ownershipIssue')).map(node => {
    assert.ok(node.kind === 'service' && node.owner === null && Object.hasOwn(ownershipGapReasons, node.ownershipIssue),
      'Unresolved service ownership must use the workflow support group');
    return ownershipGap(node);
  });
  assert.deepEqual(graph.gaps.filter(gap => gap.source === 'ServiceNow ownership'), ownershipGaps, 'ServiceNow ownership gaps differ from graph nodes');
  assert.equal(new Set(graph.edges.map(edge => edge.id)).size, graph.edges.length);
  verifyWorkflowPathReview(graph);
  verifyReviewedGraphPathStates(graph);
  const opened = new Map();
  function readDeployment(id) {
    const cache = 'artifact-deployment:' + id;
    if (opened.has(cache)) return opened.get(cache);
    assert.ok(typeof id === 'string' && Object.hasOwn(documents, id), 'Artifact release proof is missing');
    const document = documents[id];
    assert.equal(hash(document), id);
    const release = verifyReleaseExport(document, scope, now);
    const { artifact, deployedArtifact } = release;
    assert.ok(artifact && deployedArtifact?.status === 'verified' && release.exportedAt <= at && deployedArtifact.observedAt <= at,
      'Artifact release does not prove the installed bytes at the graph timestamp');
    assert.equal(artifact.workflow.id, graph.workflow);
    assert.equal(artifact.workflow.version, graph.version);
    const intent = release.timeline.findLast(event => ['promote', 'rollback'].includes(event.action));
    assert.ok(intent, 'Artifact deployment intent is missing');
    const admitted = intent.action === 'rollback' ? artifact.recovery : artifact.candidate;
    assert.ok(admitted.status === 'accepted' && admitted.sha256 === deployedArtifact.sha256, 'Installed artifact differs from the signed admission');
    const proof = { releaseId: release.releaseId, path: artifact.workflow.path, digest: deployedArtifact.sha256, signer: admitted.signer,
      observedAt: deployedArtifact.observedAt,
      status: Date.parse(deployedArtifact.observedAt) + scope.trust.maxObservationAgeSeconds * 1000 > now ? 'observed' : 'unknown' };
    opened.set(cache, proof);
    return proof;
  }
  assert.ok(!graph.artifactSignerLookup || !graph.artifactAlgorithmLookup, 'Artifact lookup scope must identify one subject');
  const artifactLookup = graph.artifactSignerLookup ?? graph.artifactAlgorithmLookup;
  const artifactSignerHealth = artifactLookup && verifyArtifactSigningScope(graph, artifactLookup, scope, coordinatorBuild, readDeployment);
  const readProof = (id, kind) => {
    const cache = kind + ':' + id;
    if (opened.has(cache)) return opened.get(cache);
    assert.ok(typeof id === 'string' && Object.hasOwn(documents, id), 'Graph evidence document is missing');
    assert.equal(hash(documents[id]), id);
    const parsed = openSignedEnvelope(documents[id], kind, scope.trust.evidenceKeys);
    assert.equal(parsed.payload.targetSha256, graph.targetSha256);
    assert.equal(parsed.payload.workflow, graph.workflow);
    assert.equal(parsed.payload.version, graph.version);
    assert.ok(validTime(parsed.payload.observedAt) && Date.parse(parsed.payload.observedAt) <= now + 5000);
    if (receiptTimes && (kind === 'workflow-check' || kind === 'workflow-verifier')) {
      assert.ok(Object.hasOwn(receiptTimes, id), 'Graph omitted workflow evidence receipt timing');
      const receivedAt = receiptTimes[id];
      assert.ok(parsed.payload.observedAt <= at, 'Workflow evidence observation is after the graph cutoff');
      assert.ok(kind === 'workflow-check' && receivedAt === null ||
        validTime(receivedAt) && receivedAt <= at && Date.parse(parsed.payload.observedAt) <= Date.parse(receivedAt) + 5000,
      'Workflow evidence receipt is outside the graph cutoff');
      verifiedReceiptReferences.add(id);
    }
    opened.set(cache, parsed);
    return parsed;
  };
  function readProbe(id) {
    const parsed = readProof(id, 'workflow-check');
    assert.equal(parsed.payload.policy, graph.policy);
    assert.equal(parsed.payload.lane, 'live');
    assert.ok(parsed.payload.observedAt >= graph.monitoringSince);
    const locations = httpsLocations[parsed.payload.path];
    const location = locations?.find(item => item.id === parsed.payload.vantage);
    verifyHttpsEndpointPin(parsed.payload, parsed.signer, location ?? locations?.[0]);
    validateTlsAnchorObservation(parsed.payload);
    verifyLdapsAnchorEnrollment(parsed.payload, parsed.signer,
      ldapsLocations[parsed.payload.path]?.find(item => item.id === parsed.payload.vantage));
    const ssh = sshEnrollments[parsed.payload.path];
    if (ssh || (graph.requiredSshLocations && parsed.payload.endpoint?.operation === sshOperation)) {
      const enrollment = ssh?.find(item => item.id === parsed.payload.vantage);
      assert.ok(enrollment && enrollment.signer === parsed.signer, 'Use the enrolled SSH graph observer');
      assert.deepEqual(parsed.payload.endpoint, enrollment.endpoint, 'Use the enrolled SSH graph endpoint');
      validateSshObservation(parsed.payload);
    }
    return parsed.payload;
  }
  function probeCurrent(check, reference) {
    return receiptTimes?.[reference] !== null && Date.parse(check.observedAt) + graph.maxAgeSeconds * 1000 > now;
  }
  validateSources(configuration.sources.map(({ enrollment, ...rule }) => rule), scope.trust.evidenceKeys);
  validateEdges(configuration.declared, limits.declarations);
  assert.deepEqual(graph.sources, evidenceSources.map(({ receipt, completeReceipt, ...source }) => source));
  assert.equal(evidenceSources.length, configuration.sources.length);
  const snapshots = new Map();
  const sourceStates = new Map();
  const sshLocations = new Set();
  function snapshot(receipt, source) {
    const { payload: event, signer } = readProof(receipt, 'trust-graph-source');
    validateGraphSnapshot(event);
    assert.equal(event.source, source.id);
    assert.equal(event.enrollment, source.enrollment);
    assert.equal(signer, source.signer);
    if (!snapshots.has(receipt)) snapshots.set(receipt, new Set(event.edges.map(edgeId)));
    return event;
  }
  for (const [index, source] of evidenceSources.entries()) {
    const { receipt, completeReceipt, status, observedAt, completeAt, ...rule } = source;
    assert.deepEqual(rule, configuration.sources[index]);
    const latest = receipt ? snapshot(receipt, source) : null;
    const complete = completeReceipt ? snapshot(completeReceipt, source) : null;
    assert.equal(observedAt, latest?.observedAt ?? null);
    assert.equal(completeAt, complete?.observedAt ?? null);
    if (complete) assert.equal(complete.coverage, 'complete');
    if (latest?.coverage === 'complete') assert.equal(completeAt, observedAt);
    else if (completeAt !== null) assert.ok(validTime(completeAt) && completeAt < observedAt);
    assert.equal(status, sourceStatus(latest, completeAt === null ? null : Date.parse(completeAt) + rule.maxAgeSeconds * 1000, now));
    sourceStates.set(source.id, source);
  }
  const reported = new Map(graph.edges.map(edge => [edge.id, edge.sources]));
  if (Object.hasOwn(graph, 'cbomImports')) {
    const { confirmedAt, declarations } = graph.cbomImports;
    requireShape(graph.cbomImports, ['confirmedAt', 'declarations']);
    assert.ok(validTime(confirmedAt) && confirmedAt <= at, 'Invalid CycloneDX import time');
    assert.ok(Array.isArray(declarations) && declarations.length > 0 && declarations.length <= 8, 'Invalid CycloneDX imports');
    const normalized = declarations.map(({ fromRef, toRef, ...entry }) => {
      assert.match(fromRef, refPattern);
      assert.match(toRef, refPattern);
      assert.equal(entry.path, hash({ from: fromRef, to: toRef }), 'CycloneDX import differs from the signed workflow path');
      if (!graph.truncated) assert.ok(reported.has(edgeId({ from: added('service', fromRef), to: added('service', toRef), relation: 'calls' })),
        'CycloneDX import path is absent from the signed graph');
      return entry;
    });
    validateCbomDeclarations(normalized, new Set(graph.workflowPathReview?.required ?? []));
  }
  const cbomLinks = new Set(cbomGraphLinks(graph.cbomImports).map(({ edge, source }) => hash({ id: edgeId(edge), source })));
  const seenRetiredChecks = new Set();
  const observedConsumers = new Map((consumerReport?.consumers ?? []).map(row => [row.rule.id, row]));
  const cachedCredential = new Map((federatedCache?.sources ?? []).filter(row => row.credentials?.includes(cacheLookup.fingerprint))
    .map(row => [hash({ path: row.path, vantage: row.observer }), row]));
  const verifiedCacheEdges = new Set();
  for (const edge of graph.edges) {
    const from = nodes.get(edge.from);
    const to = nodes.get(edge.to);
    assert.ok(from && to && edge.from !== edge.to && edge.sources.length && (relations.includes(edge.relation) ||
      (edge.relation === policyRelation && policyCoverage?.evaluation && edge.sources.length === 1 && edge.sources[0].kind === 'monitoring-policy')));
    assert.equal(edge.relation === policyRelation, from.kind === 'policy' || to.kind === 'policy',
      'Policy nodes must use the signed monitoring relationship');
    assert.equal(edge.id, edgeId({ from, to, relation: edge.relation }));
    for (const source of edge.sources) {
      assert.ok(['observed', 'declared', 'unknown'].includes(source.status));
      if (source.kind === 'federated-cache') {
        const key = hash({ path: source.path, vantage: source.vantage });
        const row = cachedCredential.get(key);
        assert.ok(row && from.id === nodeId(federatedVerifier(row.path, row.source)) && to.kind === 'credential' &&
          to.ref === cacheLookup.fingerprint && edge.relation === 'contains', 'Credential differs from the signed verifier cache');
        assert.deepEqual(source, federatedCacheSource(row, cacheLookup.reportSha256), 'Cache relationship differs from signed evidence');
        verifiedCacheEdges.add(key);
      } else if (source.kind === 'monitoring-policy') {
        assert.ok(policyCoverage?.evaluation && from.id === graph.root && from.kind === 'service' &&
          from.ref === 'entry:' + graph.workflow && to.kind === 'policy' && edge.relation === policyRelation,
          'Policy relationship is outside the matched monitoring workflow');
        assert.deepEqual(source, { name: 'monitoring-policy', kind: 'monitoring-policy', status: 'declared',
          at: graph.monitoringSince, reference: graph.policyLookup.evidenceSha256 }, 'Policy relationship differs from signed health');
      } else if (['runtime', 'configuration'].includes(source.kind)) {
        const state = sourceStates.get(source.name);
        assert.equal(state.kind, source.kind);
        const event = snapshot(source.reference, state);
        assert.equal(source.at, event.observedAt);
        assert.ok(snapshots.get(source.reference).has(edge.id), 'Graph relationship is missing from its claimed source');
        assert.ok((event.coverage === 'complete' && event.observedAt === state.completeAt) ||
          (event.coverage === 'partial' && source.reference === state.receipt));
        const expected = state.status !== 'current' ? 'unknown' : state.kind === 'runtime' ? 'observed' : 'declared';
        assert.equal(source.status, expected);
      } else if (source.kind === 'probe') {
        const event = readProbe(source.reference);
        assert.equal(event.path, hash({ from: source.fromRef, to: source.toRef }));
        assert.equal(event.path, source.path);
        assert.equal(event.vantage ?? null, source.vantage);
        assert.equal(event.observedAt, source.at);
        assert.equal(source.status, probeCurrent(event, source.reference) && event.trust === 'accepted' ? 'observed' : 'unknown');
        if (edge.relation === 'calls') assert.ok(from.kind === 'service' && from.ref === source.fromRef && to.kind === 'service' && to.ref === source.toRef);
        else if (edge.relation === 'trusts') {
          assert.ok(from.kind === 'service' && from.ref === source.fromRef && to.kind === 'certificate' &&
            event.transport?.trustAnchorSha256 === to.ref, 'CA dependency differs from the signed client trust anchor');
        } else {
          assert.ok(from.kind === 'service' && from.ref === source.toRef);
          if (edge.relation === 'authenticates-with' && to.kind === 'credential') {
            assert.ok(graph.tlsServerKeyEvidence && hasHttpsEndpointPin(event.endpoint) && event.transport?.publicKeySha256 === to.ref,
              'Server key dependency differs from the signed HTTPS peer key');
          } else if (edge.relation === 'authenticates-with') {
            assert.ok(!event.ssh && to.kind === 'certificate' && event.identitySha256 === to.ref);
          }
          else {
            assert.equal(edge.relation, 'uses-algorithm');
            assert.ok(to.kind === 'algorithm' && probeAlgorithms(event.transport).some(item => item.ref === to.ref));
          }
        }
      } else if (source.kind === 'mtls') {
        const { rule } = source;
        if (mtlsEnrollments) {
          const enrollment = mtlsEnrollments.get(source.name);
          assert.deepEqual([rule, source.fromRef, source.toRef], [enrollment?.rule, enrollment?.fromRef, enrollment?.toRef],
            'mTLS association differs from the enrolled listener scope');
        }
        assert.equal(source.name, rule.source);
        assert.equal(source.path, hash({ from: source.fromRef, to: source.toRef }));
        assert.ok(source.status === 'observed' && source.at >= graph.monitoringSince && to.kind === 'certificate');
        const receipt = documents[source.reference];
        assert.ok(receipt && hash(receipt) === source.reference, 'mTLS graph receipt is missing or mismatched');
        assert.ok(['authenticates-with', 'issued-by'].includes(edge.relation));
        const role = edge.relation === 'issued-by' ? 'verified-issuer' : 'client';
        const binding = { targetSha256: graph.targetSha256, workflow: graph.workflow, version: graph.version, policy: graph.policy,
          path: source.path, vantage: source.vantage };
        const peer = verifyPeerAssociation({ rule, role, observedAt: source.at, event: source.event, receipt,
          ...(mtlsEnrollments && { receivedAt: source.receivedAt }) }, binding, to.ref, scope, graph.at);
        if (mtlsEnrollments) assert.ok([peer.certificateSha256, peer.verifiedIssuerSha256].includes(graph.mtlsCertificateQuery.fingerprint),
          'mTLS receipt differs from the searched certificate');
        if (role === 'client') assert.ok(from.kind === 'service' && from.ref === source.toRef);
        else assert.ok(from.kind === 'certificate' && from.ref === peer.certificateSha256, 'mTLS issuer edge has a different client');
      } else if (source.kind === 'ssh') {
        const { location } = source;
        assert.equal(location?.endpoint?.operation, sshOperation);
        assert.equal(source.vantage, location.id);
        if (graph.requiredSshLocations) assert.deepEqual(location, sshEnrollments[source.path]?.find(item => item.id === source.vantage),
          'SSH dependency differs from the graph enrollment');
        assert.ok(from.kind === 'service' && from.ref === source.toRef);
        assert.equal(source.path, hash({ from: source.fromRef, to: from.ref }));
        const ruleId = hash({ path: source.path, location });
        if (!sshLocations.has(ruleId)) {
          validateVantages({ [source.path]: [location] }, [{ id: source.path }], scope.trust.evidenceKeys);
          sshLocations.add(ruleId);
        }
        assert.ok(validTime(source.at) && source.at <= graph.at);
        let event;
        if (source.reference !== null) {
          event = readProbe(source.reference);
          assert.equal(readProof(source.reference, 'workflow-check').signer, location.signer);
          assert.equal(event.path, source.path);
          assert.equal(event.vantage, location.id);
          assert.equal(event.observedAt, source.at);
          assert.deepEqual(event.endpoint, location.endpoint);
          validateSshObservation(event);
        }
        assert.ok(sshDependencies(location.endpoint, event?.ssh, event && probeCurrent(event, source.reference), now).some(link =>
          link.subject.kind === to.kind && link.subject.ref === to.ref && link.relation === edge.relation &&
          link.name === source.name && link.status === source.status), 'SSH dependency differs from the enrolled observation');
      } else if (['credential-retirement-enrollment', 'retired-credential-check'].includes(source.kind)) {
        const enrollment = retirementEnrollments[source.path];
        assert.ok(enrollment, 'Retired credential relationship has no enrollment');
        const { rule } = enrollment;
        assert.equal(edge.relation, 'trusts');
        assert.equal(from.id, nodeId(added('service', enrollment.toRef)));
        assert.equal(to.id, nodeId(added('credential', rule.retiredCredentialSha256)));
        assert.equal(source.name, rule.source);
        if (source.kind === 'credential-retirement-enrollment') {
          requireShape(source, ['name', 'kind', 'status', 'at', 'path', 'reference']);
          assert.equal(source.reference, null);
          assert.equal(source.at, enrollment.confirmedAt);
          assert.equal(source.status, 'unknown');
        } else {
          requireShape(source, ['name', 'kind', 'status', 'at', 'path', 'vantage', 'purpose', 'outcome', 'probe', 'reference']);
          const { payload: event, signer } = readProof(source.reference, 'workflow-verifier');
          validateDecision(event);
          matchDecisionRule(event, signer, rule);
          assert.ok(event.purpose === 'retirement' || event.result === 'accepted');
          const probe = readProbe(source.probe);
          assert.ok(probe.operationSha256, 'Credential control has no matching probe operation');
          for (const field of ['operationSha256', 'path', 'policy', 'vantage', 'lane']) {
            assert.equal(event[field], probe[field], 'Credential control differs from its probe ' + field);
          }
          assert.equal(event.purpose, source.purpose);
          assert.equal(event.path, source.path);
          assert.equal(event.vantage ?? null, source.vantage);
          const key = hash({ path: source.path, vantage: source.vantage, purpose: source.purpose });
          assert.ok(!seenRetiredChecks.has(key), 'Credential report repeats a check for one observer and purpose');
          seenRetiredChecks.add(key);
          assert.equal(event.credentialSha256, rule.retiredCredentialSha256);
          assert.equal(event.observedAt, source.at);
          assert.ok(event.observedAt >= graph.monitoringSince && event.observedAt <= at && probe.observedAt <= at,
            'Credential control is outside the graph observation window');
          const location = retirementLocations[event.path]?.find(item => item.id === event.vantage);
          if (enrollment.locations !== null) {
            assert.ok(location && readProof(source.probe, 'workflow-check').signer === location.signer,
              'Use the enrolled credential control observer');
            assert.deepEqual(probe.endpoint, location.endpoint);
          } else assert.equal(event.vantage, undefined, 'Use the default credential control observer');
          const decision = evaluateDecision(rule, event, now, graph.maxAgeSeconds);
          assert.equal(source.outcome, credentialControlStatus(decision, event.purpose, probeCurrent(probe, source.probe)), 'Credential control outcome differs from its receipt');
          assert.equal(source.status, source.outcome === 'still-accepted' ? 'observed' : 'unknown');
          if (!graph.truncated) {
            const call = { from: added('service', enrollment.fromRef), to: from, relation: 'calls' };
            const observed = reported.get(edgeId(call))?.filter(item => item.kind === 'probe' &&
              item.path === source.path && item.vantage === source.vantage) ?? [];
            assert.ok(observed.length === 1 && observed[0].reference === source.probe,
              'Credential control does not use the current probe for its enrolled path and observer');
          }
        }
      } else if (source.kind === 'verifier') {
        const { payload: event, signer } = readProof(source.reference, 'workflow-verifier');
        validateDecision(event);
        matchDecisionRule(event, signer, source.rule);
        const probe = readProbe(source.probe);
        for (const field of ['operationSha256', 'path', 'policy', 'vantage', 'lane']) assert.equal(event[field], probe[field]);
        assert.equal(source.path, event.path);
        assert.equal(source.name, event.source);
        assert.equal(source.at, event.observedAt);
        assert.equal(event.purpose, 'operation');
        assert.equal(source.status, probeCurrent(probe, source.probe) && evaluateDecision(source.rule, event, now, graph.maxAgeSeconds) === 'accepted' ? 'observed' : 'unknown',
          'Verifier coverage differs from the signed decision');
        const federation = event.profile === 'federated-session' && (scopedFederation || graph.tokenSignatureEnrollments);
        const verifier = scopedFederation && federation ? federatedVerifier(event.path, event.source) : added('verifier', event.source);
        if (federation) {
          const enrollment = federatedEnrollments[event.path];
          assert.ok(enrollment, 'Federation receipt is outside the enrolled path');
          assert.deepEqual(source.rule, enrollment.rule, 'Federation receipt differs from the enrolled verifier rule');
          assert.equal(source.toRef, enrollment.toRef);
          assert.equal(source.vantage, event.vantage ?? null);
          assert.ok(event.observedAt >= graph.monitoringSince && event.observedAt <= graph.at,
            'Federation receipt falls outside the graph observation window');
          const location = federationLocations[event.path]?.find(item => item.id === event.vantage);
          if (enrollment.locations !== null) {
            assert.ok(location && readProof(source.probe, 'workflow-check').signer === location.signer,
              'Use the enrolled federation observer');
            assert.deepEqual(probe.endpoint, location.endpoint);
          } else assert.equal(event.vantage, undefined, 'Use the default federation observer');
          if (!graph.truncated) {
            const attached = (from, to, relation) => reported.get(edgeId({ from, to, relation }))
              ?.some(item => item.kind === 'verifier' && item.reference === source.reference);
            if (scopedFederation) {
              const destination = added('service', enrollment.toRef);
              assert.ok(attached(destination, verifier, 'verifies-with'), 'Federation receipt is detached from its enrolled path');
              if (event.issuerSha256) assert.ok(attached(verifier, added('issuer', event.issuerSha256), 'federates-with'),
                'Graph omitted the signed verifier issuer');
              if (graph.federatedAudienceEvidence && event.audienceSha256) {
                assert.ok(attached(verifier, added('audience', event.audienceSha256), 'accepts-audience'), 'Graph omitted the signed verifier audience');
              }
            }
            if (event.tokenSignatureAlgorithm) {
              const algorithm = added('algorithm', tokenSignaturePurpose + ':' + event.tokenSignatureAlgorithm);
              assert.ok(attached(verifier, algorithm, 'uses-algorithm'), 'Graph omitted the signed token signing algorithm');
            }
          }
        }
        const enrollment = delegatedEnrollments[event.path];
        const identityVerifier = enrollment && delegatedVerifier(event.path, event.source);
        if (enrollment) {
          assert.deepEqual(source.rule, enrollment.rule, 'Delegated receipt differs from the enrolled verifier rule');
          assert.equal(source.toRef, enrollment.toRef);
          assert.ok(event.observedAt >= graph.monitoringSince && event.observedAt <= graph.at,
            'Delegated receipt falls outside the graph observation window');
          if (Object.hasOwn(enrollment, 'locations')) {
            assert.equal(source.vantage, event.vantage ?? null);
            const location = delegatedLocations[event.path]?.find(item => item.id === event.vantage);
            if (enrollment.locations !== null) {
              assert.ok(location && readProof(source.probe, 'workflow-check').signer === location.signer,
                'Use the enrolled delegated observer');
              assert.deepEqual(probe.endpoint, location.endpoint);
            } else assert.equal(event.vantage, undefined, 'Use the default delegated observer');
          }
        }
        if (edge.relation === 'acts-as') assert.ok(!enrollment && from.kind === 'workload' && from.ref === event.actorSha256 &&
          to.kind === 'service-account' && to.ref === event.principalSha256);
        else if (edge.relation === 'verifies-with') {
          assert.ok(from.kind === 'service' && to.kind === 'verifier' &&
            (to.ref === verifier.ref || to.ref === identityVerifier?.ref) && from.ref === source.toRef);
          assert.ok(graph.edges.some(call => call.to === from.id && call.sources.some(origin => origin.reference === source.probe && origin.path === event.path)) ||
            graph.truncated);
          if (to.ref === identityVerifier?.ref && !graph.truncated) {
            for (const dependency of delegatedIdentityEdges(identityVerifier, event)) {
              assert.ok(reported.get(edgeId(dependency))?.some(item => item.kind === 'verifier' && item.reference === source.reference),
                'Graph omitted a signed delegated identity');
            }
          }
        } else if (from.ref === identityVerifier?.ref) {
          assert.ok(delegatedIdentityEdges(identityVerifier, event).some(item => edge.id === edgeId(item)),
            'Delegated relationship differs from the signed receipt');
          const binding = { from: added('service', enrollment.toRef), to: identityVerifier, relation: 'verifies-with' };
          assert.ok(graph.truncated || reported.get(edgeId(binding))?.some(item => item.kind === 'verifier' && item.reference === source.reference),
            'Signed delegated identity is detached from its workflow path');
        } else {
          assert.ok(from.kind === 'verifier' && from.ref === verifier.ref);
          const expected = { trusts: ['credential', event.credentialSha256], 'federates-with': ['issuer', event.issuerSha256],
            ...(!enrollment && { 'authenticates-with': ['workload', event.actorSha256] }),
            ...(graph.federatedAudienceEvidence && federation && event.audienceSha256 &&
              { 'accepts-audience': ['audience', event.audienceSha256] }),
            ...(event.tokenSignatureAlgorithm && { 'uses-algorithm': ['algorithm', 'token-signature:' + event.tokenSignatureAlgorithm] }),
            ...(event.artifactSignatureAlgorithm && { 'uses-algorithm': ['algorithm', artifactSignaturePurpose + ':' + event.artifactSignatureAlgorithm] }),
            ...(graph.webhookAlgorithmLookup && event.webhookSignatureAlgorithm &&
              { 'uses-algorithm': ['algorithm', webhookSignaturePurpose + ':' + event.webhookSignatureAlgorithm] }) };
          assert.deepEqual([to.kind, to.ref], expected[edge.relation]);
        }
      } else if (source.kind === 'federated-enrollment') {
        requireShape(source, ['name', 'kind', 'path', 'at', 'status', 'reference']);
        const enrollment = scopedFederation && federatedEnrollments[source.path];
        assert.ok(enrollment, 'Configured issuer or audience relationship has no federation enrollment');
        const { rule, confirmedAt } = enrollment;
        assert.equal(source.name, rule.source);
        assert.equal(source.at, confirmedAt);
        assert.equal(source.status, 'unknown');
        assert.equal(source.reference, null);
        const audience = edge.relation === 'accepts-audience';
        assert.ok(audience ? graph.federatedAudienceEvidence && rule.audienceSha256 :
          edge.relation === 'federates-with' && rule.issuerSha256, 'Issuer or audience relationship is outside the enrolled scope');
        assert.equal(from.id, nodeId(federatedVerifier(source.path, rule.source)), 'Issuer or audience relationship differs from its enrolled verifier path');
        const node = audience ? added('audience', rule.audienceSha256) : added('issuer', rule.issuerSha256);
        assert.equal(to.id, nodeId(node), 'Issuer or audience relationship differs from the enrolled digest');
      } else if (source.kind === 'delegated-enrollment') {
        requireShape(source, ['name', 'kind', 'path', 'at', 'status', 'reference']);
        const enrollment = delegatedEnrollments[source.path];
        assert.ok(enrollment, 'Delegated relationship has no path enrollment');
        const { rule, confirmedAt, toRef } = enrollment;
        assert.equal(source.name, rule.source);
        assert.equal(source.at, confirmedAt);
        assert.equal(source.reference, null);
        const verifier = delegatedVerifier(source.path, rule.source);
        if (edge.relation === 'verifies-with') {
          assert.equal(source.status, 'declared');
          assert.ok(from.kind === 'service' && from.ref === toRef && to.id === nodeId(verifier));
        } else {
          assert.equal(source.status, 'unknown');
          assert.ok(delegatedIdentityEdges(verifier, rule).some(item => edge.id === edgeId(item)),
            'Delegated relationship differs from the enrolled identity');
        }
      } else if (source.kind === 'consumer-digest-declaration' || source.kind === 'consumer-exercised') {
        const enrollment = consumerEnrollments?.get(source.name);
        assert.ok(enrollment && from.id === nodeId(consumerStoreNode(graph.workflow, enrollment.rule)),
          'Consumer material is outside the signed trust-store enrollment');
        const { rule } = enrollment;
        const { path, vantage } = rule;
        if (source.kind === 'consumer-digest-declaration') {
          assert.ok(rule.declaredDigest && !rule.declaredBundle && edge.relation === 'contains' &&
            to.id === nodeId(consumerMaterialNode(rule, rule.declaredDigest)), 'Material differs from the declared digest');
          assert.deepEqual(source, { name: rule.id, kind: 'consumer-digest-declaration', status: 'declared',
            at: graph.consumerConfirmedAt, path, vantage, reference: null });
        } else {
          const row = observedConsumers.get(rule.id);
          const use = row?.stages.exercised;
          assert.ok(use?.event?.digest && use.evidence && edge.relation === 'authenticates-with' &&
            to.id === nodeId(consumerMaterialNode(rule, use.event.digest)), 'Material differs from the signed consumer use');
          const status = currentConsumerStage(row, 'exercised', consumerReport) && typeof use.receivedAt === 'string' ? 'observed' : 'unknown';
          assert.deepEqual(source, { name: rule.id, kind: 'consumer-exercised', status,
            at: use.event.observedAt, path, vantage, reference: hash(use.evidence) });
          assert.deepEqual(documents[source.reference], use.evidence, 'Graph omitted the signed consumer use receipt');
        }
      } else if (source.kind === 'consumer') {
        const { payload: event, signer } = readProof(source.reference, 'workflow-consumer');
        const { rule } = source;
        if (consumerEnrollments) {
          assert.deepEqual(rule, consumerEnrollments.get(source.name)?.rule, 'Load evidence differs from the enrolled store');
          const loaded = observedConsumers.get(rule.id)?.stages.loaded;
          assert.ok(loaded?.evidence && source.reference === hash(loaded.evidence),
            'Graph load differs from the current signed consumer report');
        }
        validateConsumerEvidence(event);
        matchConsumer(event, signer, rule);
        assert.ok(event.stage === 'loaded' && event.lane === 'live' && event.policy === graph.policy && event.observedAt <= graph.at);
        assert.ok(source.name === event.consumer && source.path === event.path && source.vantage === event.vantage);
        const kind = rule.store === 'certificate-pin' ? 'certificate' : rule.store === 'public-key-pin' ? 'credential' : 'bundle';
        const store = graph.workflow + ':' + event.consumer;
        if (edge.relation === 'loads-from') {
          assert.ok(bundleStores.includes(rule.store) && loadedBundleMembers(rule, event).length && source.status === 'observed');
          assert.ok(from.kind === 'service' && to.kind === 'trust-store' && to.ref === store);
          assert.equal(event.path, hash({ from: source.fromRef, to: from.ref }));
        } else if (from.kind === 'bundle') {
          assert.ok(bundleStores.includes(rule.store) && edge.relation === 'contains' && from.ref === event.digest &&
            to.kind === 'certificate' && loadedBundleMembers(rule, event).includes(to.ref), 'CA membership differs from the signed loaded bundle');
        } else {
          assert.ok(edge.relation === 'contains' && to.kind === kind && to.ref === event.digest && from.kind === 'trust-store' && from.ref === store);
        }
        assert.equal(source.at, event.observedAt);
        assert.equal(source.status, event.observedAt >= graph.monitoringSince && Date.parse(event.observedAt) + graph.maxAgeSeconds * 1000 > now
          ? 'observed' : 'unknown');
      } else if (source.kind === 'artifact-deployment') {
        const deployment = readDeployment(source.reference);
        assert.equal(source.name, deployment.releaseId);
        assert.equal(source.path, deployment.path);
        assert.equal(source.path, hash({ from: source.fromRef, to: source.toRef }), 'Artifact source is on a different workflow path');
        assert.equal(source.at, deployment.observedAt);
        assert.equal(source.status, deployment.status);
        if (edge.relation === 'runs') {
          assert.ok(from.kind === 'service' && from.ref === source.toRef && to.kind === 'artifact' && to.ref === deployment.digest);
        } else {
          assert.ok(from.kind === 'artifact' && from.ref === deployment.digest);
          const expected = { 'authenticates-with': ['credential', deployment.signer], 'uses-algorithm': ['algorithm', artifactSignatureAlgorithm] };
          assert.deepEqual([to.kind, to.ref], expected[edge.relation], 'Artifact signer or algorithm differs from the signed release');
        }
      } else if (source.kind === 'cbom-import') {
        assert.ok(cbomLinks.delete(hash({ id: edge.id, source })), 'CycloneDX relationship differs from the signed declaration');
      } else if (source.kind === 'consumer-declaration') {
        const { rule } = source;
        if (consumerEnrollments) assert.deepEqual(rule, consumerEnrollments.get(source.name)?.rule,
          'Bundle declaration differs from the enrolled store');
        assert.match(rule.id, identifier);
        assert.match(rule.path, sha256);
        assert.ok(bundleStores.includes(rule.store) && source.name === rule.id && source.path === rule.path && source.vantage === rule.vantage);
        assert.ok(validTime(source.at) && source.at <= graph.at);
        assert.equal(source.reference, null);
        requireShape(rule.declaredBundle, ['digest', 'members']);
        const { digest, members } = rule.declaredBundle;
        assert.match(digest, sha256);
        validateBundleMembers(members);
        assert.equal(edge.relation, 'contains');
        if (from.kind === 'trust-store') {
          assert.ok(from.ref === graph.workflow + ':' + rule.id && to.kind === 'bundle' && to.ref === digest && source.status === 'unknown');
        } else {
          assert.ok(from.kind === 'bundle' && from.ref === digest && to.kind === 'certificate' && members.includes(to.ref) && source.status === 'declared');
        }
      } else {
        const kinds = ['configured-entry', 'topology', 'cmdb', 'manual', 'rule', 'artifact-release', 'trace', 'synthetic'];
        assert.ok(kinds.includes(source.kind), 'Unknown graph evidence type');
        if (Object.hasOwn(source, 'relationshipSha256')) {
          assert.ok(source.name === 'cmdb' && source.kind === 'cmdb' && edge.relation === 'calls' &&
            from.kind === 'service' && to.kind === 'service', 'ServiceNow relationship digests require a service call from CMDB');
          const fingerprints = source.relationshipSha256;
          assert.ok(Array.isArray(fingerprints) && fingerprints.length, 'Missing ServiceNow relationship digests');
          assert.deepEqual(fingerprints, [...new Set(fingerprints)].sort(), 'Duplicate or unordered ServiceNow relationship digests');
          for (const fingerprint of fingerprints) assert.match(fingerprint, sha256);
        }
        if (source.kind === 'manual' && source.name === 'manual' && source.reference !== null) {
          assert.ok(typeof source.reference === 'string' && Object.hasOwn(documents, source.reference), 'Manual path declaration receipt is missing');
          const document = documents[source.reference];
          assert.equal(hash(document), source.reference, 'Manual path declaration reference differs from the signed receipt');
          const { payload: declaration } = openSignedEnvelope(document, 'trust-path-declaration', [scope.coordinator]);
          requireShape(declaration, ['schemaVersion', 'kind', 'targetSha256', 'workflow', 'path', 'from', 'to', 'actor', 'at']);
          assert.equal(declaration.targetSha256, graph.targetSha256);
          assert.equal(declaration.workflow, graph.workflow);
          assert.match(declaration.actor, identifier);
          assert.ok(validTime(declaration.at) && declaration.at === source.at && declaration.at <= graph.at);
          assert.ok(edge.relation === 'calls' && from.kind === 'service' && to.kind === 'service');
          assert.equal(declaration.from, from.ref);
          assert.equal(declaration.to, to.ref);
          assert.equal(declaration.path, hash({ from: from.ref, to: to.ref }));
        } else assert.equal(source.reference, null);
        if (source.kind === 'manual' && source.name === 'operator') {
          assert.ok(configuration.declared.some(item => edgeId(item) === edge.id), 'Graph declaration is missing');
        }
        if (source.kind === 'synthetic') {
          assert.ok(typeof source.monitor === 'string' && /^[A-Za-z0-9:_./-]{1,180}$/.test(source.monitor) && source.name === 'synthetic');
          assert.equal(graph.workflow, 'synthetic-' + hash(source.monitor).slice(0, 24), 'Synthetic monitor differs from the workflow enrollment');
          assert.ok(edge.from === graph.root && from.ref === 'entry:' + graph.workflow && from.kind === 'service' &&
            to.kind === 'service' && edge.relation === 'calls', 'Synthetic monitor must describe the workflow entry');
        }
        if (staleDiscovery && connectorSources.has(source.kind)) {
          assert.equal(source.status, 'unknown', 'Retained connector evidence cannot confirm a dependency');
        } else if (source.kind === 'trace') {
          assert.equal(source.status, source.name === 'trace' && !graph.traceCoverage &&
            Date.parse(source.at) + graph.maxAgeSeconds * 1000 > now ? 'observed' : 'unknown');
        } else if (source.kind !== 'artifact-release') assert.equal(source.status, 'declared');
      }
    }
  }
  if (!graph.truncated) assert.equal(verifiedCacheEdges.size, cachedCredential.size, 'Graph omitted a signed verifier cache relationship');
  if (graph.tlsServerKeyEvidence) assert.ok(httpsPaths.length, 'Server key evidence requires enrolled HTTPS observers');
  if (!graph.truncated) assert.equal(cbomLinks.size, 0, 'Graph omitted an imported CycloneDX trust relationship');
  assert.deepEqual(graph.gaps.filter(gap => gap.source === 'delegated-identities'), delegatedIdentityGaps(delegatedEnrollments, graph.edges),
    'Delegated identity gaps differ from the signed verifier observations');
  const hasAlgorithmCoverage = Object.hasOwn(graph, 'tlsAlgorithmGaps');
  const hasAnchorCoverage = Object.hasOwn(graph, 'tlsTrustAnchorGaps');
  if (hasAlgorithmCoverage || hasAnchorCoverage || graph.tlsServerKeyEvidence) {
    const { algorithms, anchors } = tlsCoverageGaps(graph.edges, httpsLocations, ldapsLocations, readProbe);
    if (hasAlgorithmCoverage) {
      assert.deepEqual(graph.tlsAlgorithmGaps, algorithms, 'TLS algorithm gaps differ from signed client observations');
      assert.deepEqual(graph.gaps.filter(gap => gap.source === 'TLS algorithms'), algorithms, 'TLS algorithm gaps are missing from the graph');
    }
    if (!graph.truncated) {
      const checked = new Set();
      for (const edge of graph.edges) {
        for (const source of edge.sources.filter(item => item.kind === 'probe')) {
          if (checked.has(source.reference)) continue;
          checked.add(source.reference);
          const event = readProbe(source.reference);
          const from = { kind: 'service', ref: source.fromRef };
          const to = { kind: 'service', ref: source.toRef };
          const explains = id => reported.get(id)?.some(item => item.kind === 'probe' && item.reference === source.reference);
          assert.ok(explains(edgeId({ from, to, relation: 'calls' })), 'Graph omitted the path of a signed client observation');
          if (hasAnchorCoverage && event.transport?.trustAnchorSha256) {
            const anchor = { kind: 'certificate', ref: event.transport.trustAnchorSha256 };
            assert.ok(explains(edgeId({ from, to: anchor, relation: 'trusts' })), 'Graph omitted a signed TLS trust anchor');
          }
          if (graph.tlsServerKeyEvidence && event.transport?.publicKeySha256) {
            const key = { kind: 'credential', ref: event.transport.publicKeySha256 };
            assert.ok(explains(edgeId({ from: to, to: key, relation: 'authenticates-with' })), 'Graph omitted a signed TLS server public key');
          }
          if (sshEnrollments[source.path] && event.ssh?.keyExchange) {
            const exchange = { kind: 'algorithm', ref: sshKeyExchangePurpose + ':' + event.ssh.keyExchange };
            const exchangeEdge = edgeId({ from: to, to: exchange, relation: 'uses-algorithm' });
            assert.ok(reported.get(exchangeEdge)?.some(item => item.kind === 'ssh' && item.reference === source.reference),
              'Graph omitted a signed SSH key exchange');
          }
          for (const algorithm of probeAlgorithms(event.transport)) {
            assert.ok(explains(edgeId({ from: to, to: algorithm, relation: 'uses-algorithm' })),
              'Graph omitted a signed TLS algorithm observation');
          }
        }
      }
    }
    if (hasAnchorCoverage) {
      assert.deepEqual(graph.tlsTrustAnchorGaps, anchors, 'TLS trust anchor gaps differ from signed client observations');
      assert.deepEqual(graph.gaps.filter(gap => gap.source === 'TLS trust anchor'), anchors, 'TLS trust anchor gaps are missing from the graph');
    }
  }
  if (!graph.truncated) {
    for (const [path, { fromRef, toRef, rule }] of retirementPaths) {
      const destination = added('service', toRef);
      assert.ok(reported.has(edgeId({ from: added('service', fromRef), to: destination, relation: 'calls' })),
        'Retired credential enrollment path is missing');
      assert.ok(reported.get(edgeId({ from: destination, to: added('credential', rule.retiredCredentialSha256), relation: 'trusts' }))
        ?.some(source => source.kind === 'credential-retirement-enrollment' && source.path === path), 'Graph omitted the enrolled retired credential');
    }
    for (const [path, { fromRef, toRef, rule }] of federatedPaths) {
      const from = added('service', fromRef);
      const destination = added('service', toRef);
      const verifier = scopedFederation ? federatedVerifier(path, rule.source) : added('verifier', rule.source);
      assert.ok(reported.has(edgeId({ from, to: destination, relation: 'calls' })), 'Federation enrollment path is missing');
      assert.ok(reported.get(edgeId({ from: destination, to: verifier, relation: 'verifies-with' }))
        ?.some(item => item.kind === 'rule' && item.name === 'configured-verifier'),
      'Federation enrollment is missing its configured verifier');
      if (scopedFederation && rule.issuerSha256) {
        const issuer = added('issuer', rule.issuerSha256);
        assert.ok(reported.get(edgeId({ from: verifier, to: issuer, relation: 'federates-with' }))
          ?.some(item => item.kind === 'federated-enrollment' && item.path === path), 'Graph omitted the enrolled issuer');
      }
      if (graph.federatedAudienceEvidence && rule.audienceSha256) {
        const audience = added('audience', rule.audienceSha256);
        assert.ok(reported.get(edgeId({ from: verifier, to: audience, relation: 'accepts-audience' }))
          ?.some(item => item.kind === 'federated-enrollment' && item.path === path), 'Graph omitted the enrolled audience');
      }
    }
    for (const [path, { fromRef, toRef, rule }] of delegatedPaths) {
      const from = added('service', fromRef);
      const destination = added('service', toRef);
      assert.ok(reported.has(edgeId({ from, to: destination, relation: 'calls' })), 'Delegated enrollment path is missing');
      const verifier = delegatedVerifier(path, rule.source);
      for (const edge of [{ from: destination, to: verifier, relation: 'verifies-with' }, ...delegatedIdentityEdges(verifier, rule)]) {
        assert.ok(reported.get(edgeId(edge))?.some(source => source.kind === 'delegated-enrollment' && source.path === path),
          'Graph omitted an enrolled delegated relationship');
      }
    }
    for (const state of sourceStates.values()) {
      const receipts = [state.completeReceipt, ...(state.status === 'partial' ? [state.receipt] : [])].filter(Boolean);
      for (const receipt of new Set(receipts)) {
        for (const id of snapshots.get(receipt)) assert.ok(reported.get(id)?.some(source => source.reference === receipt),
          'Graph omitted a signed source relationship');
      }
    }
    for (const edge of configuration.declared) assert.ok(reported.get(edgeId(edge))?.some(source => source.name === 'operator' && source.kind === 'manual'),
      'Graph omitted a declared relationship');
  }
  const receiptTimingGaps = probeReceiptTimingGaps(graph.edges, receiptTimes);
  if (receiptTimes) {
    assert.equal(verifiedReceiptReferences.size, Object.keys(receiptTimes).length, 'Graph includes unrelated receipt times');
    assert.deepEqual(graph.gaps.filter(gap => gap.source === 'workflow-probe receipt timing'), receiptTimingGaps,
      'Probe receipt timing gaps differ from the signed graph evidence');
  }
  if (policyCoverage?.evaluation) assert.ok(graph.edges.some(edge => edge.relation === policyRelation),
    'Graph omitted the active workflow policy relationship');
  assert.deepEqual(result, traverseGraph(graph, input), 'Graph traversal differs from the signed dependency snapshot');
  const consumerGaps = input.direction === 'consumers' ?
    graphConsumerGaps(graph, graphConsumerSubject(result.subject, graph), consumerReport) : [];
  verifyQueryMeasurement(payload.queryMeasurement, [graph], 1);
  const matchesByConfidence = { confirmed: 0, potential: 0, unknown: 0 };
  for (const match of result.matches) matchesByConfidence[match.confidence]++;
  const matches = new Map(result.matches.map(match => [match.node.id, match]));
  const observedAlternatives = result.alternatives.flatMap(({ edge, consumer, alternative }) => {
    const observations = reported.get(edge).filter(source => source.status === 'observed' && source.reference).map(source => ({
      source: source.name, sourceKind: source.kind, observedAt: source.at, evidenceSha256: source.reference,
    }));
    if (!observations.length) return [];
    const match = matches.get(consumer.id);
    return [{ consumer, alternative, edge, owner: consumer.owner ?? graph.owner, ownerSource: consumer.owner ? 'node' : 'workflow',
      consumerConfidence: match?.confidence ?? null, consumerRoute: match?.route ?? [], observations }];
  });
  const root = input.direction === 'consumers' && matches.get(graph.root);
  const workflowDependency = root ? { workflow: graph.workflow, confidence: root.confidence, owner: root.owner, route: root.route } : null;
  const reverse = input.direction === 'consumers';
  const records = reverse ? [{ graph, result }] : [];
  const scopedCoverage = withTlsServerKey(verifyTlsCertificateRoles(payload, reverse &&
    targetCoverageSubject(result.subject, graph, false, payload.includeTlsCertificateCoverage === true), records), records);
  const federationCoverage = scopedFederation && federationScopes[scopedCoverage?.purpose] ? federatedCoverageGaps(graph, scopedCoverage, scope) : [];
  const bindings = federationBindings(graph, input, result.subject, scope);
  const retirementChecks = credentialRetirementChecks(graph, input, result.subject);
  return { kind: payload.kind, workflow: graph.workflow, revision, direction: input.direction, affected: result.matches.length,
    rootAffected: result.rootAffected, matchesByConfidence, workflowDependency, observedAlternatives, truncated: result.truncated, at,
    ...(graph.tlsAlgorithmGaps && { tlsAlgorithmGaps: graph.tlsAlgorithmGaps }),
    ...(receiptTimingGaps.length && { probeReceiptTimingGaps: receiptTimingGaps }),
    ...(graph.reviewedGraphPathStates && { reviewedGraphPathStates: graph.reviewedGraphPathStates }),
    ...(graph.tlsTrustAnchorGaps && { tlsTrustAnchorGaps: graph.tlsTrustAnchorGaps }),
    ...(ownershipGaps.length && { ownershipGaps }),
    ...(consumerGaps.length && { consumerCoverageGaps: consumerGaps }),
    ...(scopedCoverage?.certificateRoles && { tlsCertificateRoles: scopedCoverage.certificateRoles }),
    ...(scopedCoverage?.certificateCoverage && { tlsCertificateCoverageGaps: targetCoverageGaps(graph, scopedCoverage, scope) }),
    ...(scopedCoverage?.purpose === serverKeyPurpose && { tlsServerKeyCoverageGaps: targetCoverageGaps(graph, scopedCoverage, scope) }),
    ...(federationCoverage.length && (scopedCoverage.purpose === issuerPurpose ?
      { issuerCoverageGaps: federationCoverage } : { audienceCoverageGaps: federationCoverage })),
    ...(bindings.length && { federation: [{ workflow: graph.workflow, name, bindings }] }),
    ...(retirementChecks.length && { retirementControls: [{ workflow: graph.workflow, name, checks: retirementChecks }] }),
    ...(graph.discoveryHealth && { discoveryCoverage: graph.discoveryHealth.coverage }),
    ...(graph.discoveryHealth?.coverage.reason === 'refresh-failed' && graph.discoveryHealth.failure?.issues &&
      { discoveryFailureIssues: graph.discoveryHealth.failure.issues }),
    ...(payload.queryMeasurement && { queryMeasurement: payload.queryMeasurement }),
    ...(coordinatorBuild && { coordinatorBuild }), ...(policyCoverage && { policyCoverage }),
    ...(graph.artifactSignerLookup?.runtimePaths && { artifactRuntimeSignerCoverage: artifactRuntimeSignerCoverage(graph, {
      kind: 'credential', purpose: artifactSignerPurpose, ref: graph.artifactSignerLookup.fingerprint,
      id: nodeId(added('credential', graph.artifactSignerLookup.fingerprint)),
    }, artifactSignerHealth) }),
    ...(graph.webhookSignerLookup && { webhookSignerCoverage: webhookSignerCoverage(graph, {
      kind: 'credential', purpose: webhookSignerPurpose, ref: graph.webhookSignerLookup.fingerprint,
      id: nodeId(added('credential', graph.webhookSignerLookup.fingerprint)),
    }, scope, coordinatorBuild) }),
    ...(cacheLookup && { federatedCredentialCoverage: federatedCredentialCoverage(graph, {
      kind: 'credential', purpose: federatedCredentialPurpose, ref: cacheLookup.fingerprint,
      id: nodeId(added('credential', cacheLookup.fingerprint)),
    }, scope, federatedCache) }) };
}

export function traverseGraph(graph, input) {
  assert.ok(['consumers', 'dependencies'].includes(input.direction) && impactActions.includes(input.action), 'Choose an impact direction and action');
  const nodes = new Map(graph.nodes.map(node => [node.id, node]));
  let subject;
  let starts;
  const exactSigningKey = ['federatedCredentialSha256', 'artifactSignerSha256', 'webhookSignerSha256'].find(field => Object.hasOwn(input, field));
  if (exactSigningKey) {
    assert.ok(input.direction === 'consumers' && !Object.hasOwn(input, 'subject'), 'Trace consumers from a signing-key fingerprint');
    subject = exactTargetSubject({ scope: 'target', direction: input.direction, action: input.action,
      [exactSigningKey]: input[exactSigningKey] });
    starts = new Set(nodes.has(subject.id) ? [subject.id] : []);
  } else if (Object.hasOwn(input, 'consumerDigestSha256')) {
    assert.ok(input.direction === 'consumers' && !Object.hasOwn(input, 'subject'), 'Trace consumers from a trust-store digest');
    subject = exactTargetSubject({ scope: 'target', direction: input.direction, action: input.action,
      consumerDigestSha256: input.consumerDigestSha256 });
    starts = new Set(matchingConsumerMaterials(graph, subject.ref));
  } else if (Object.hasOwn(input, 'algorithmRef')) {
    assert.ok(input.direction === 'consumers' && !Object.hasOwn(input, 'subject'), 'Trace consumers from an algorithm reference');
    subject = directAlgorithmSubject(input.algorithmRef);
    starts = new Set(matchingAlgorithmNodes(graph, subject).map(node => node.id));
  } else {
    assert.match(input.subject, sha256);
    subject = nodes.get(input.subject);
    starts = new Set(subject ? [subject.id] : []);
  }
  assert.ok(starts.size, 'Choose a current graph subject');
  const identity = Object.hasOwn(input, 'identityRole') ? { ...subject, purpose: input.identityRole } : null;
  if (identity) {
    assert.ok(input.direction === 'consumers' && Object.hasOwn(delegatedRoles, identity.purpose) &&
      subject.kind === (identity.purpose === 'delegated-actor' ? 'workload' : 'service-account'),
    'Trace consumers from a delegated identity');
    assert.ok(graph.edges.some(edge => delegatedIdentityEdge(edge, identity)), 'Choose an enrolled or observed delegated identity');
  }
  const connections = new Map();
  const reverse = input.direction === 'consumers';
  for (const edge of graph.edges) {
    const vertex = reverse ? edge.to : edge.from;
    if (!connections.has(vertex)) connections.set(vertex, []);
    connections.get(vertex).push(edge);
  }
  const result = new Map();
  const alternatives = new Map();
  let truncated = graph.truncated;
  const queue = [...starts].map(id => ({ id, level: 0, route: [] }));
  const seen = new Set();
  while (queue.length) {
    queue.sort((a, b) => a.level - b.level || a.route.length - b.route.length);
    const state = queue.shift();
    if (seen.has(state.id)) continue;
    seen.add(state.id);
    if (!starts.has(state.id)) {
      const node = nodes.get(state.id);
      result.set(state.id, { node, owner: node.owner ?? graph.owner, ownerSource: node.owner ? 'node' : 'workflow',
        confidence: resultStates[state.level], route: state.route });
    }
    if (result.size === limits.matches) { truncated = queue.length > 0 || connections.has(state.id) || truncated; break; }
    for (const edge of connections.get(state.id) ?? []) {
      if (edge.relation === 'alternative') continue;
      if (starts.has(state.id) && ((identity && !delegatedIdentityEdge(edge, identity)) ||
        (subject.kind === 'consumer-digest' && !consumerMaterialEdge(edge, nodes, subject.ref)))) continue;
      const artifactStart = starts.has(state.id) && subject.purpose === artifactSignerPurpose;
      const webhookStart = starts.has(state.id) && subject.purpose === webhookSignerPurpose;
      const artifactAlgorithmStart = starts.has(state.id) && subject.purpose === artifactSignaturePurpose;
      const webhookAlgorithmStart = starts.has(state.id) && subject.purpose === webhookSignaturePurpose;
      let sources = edge.sources;
      if (starts.has(state.id) && subject.purpose === federatedCredentialPurpose) sources = federatedCredentialSources(edge, graph, subject);
      if (artifactStart) sources = artifactSignerSources(edge, graph, subject);
      if (webhookStart) sources = webhookSignerSources(edge, graph, subject);
      if (artifactAlgorithmStart) sources = artifactAlgorithmSources(edge, graph);
      if (webhookAlgorithmStart) sources = webhookAlgorithmSources(edge, graph);
      if (state.signerLink) sources = edge.relation === state.signerLink.relation ?
        sources.filter(source => source.kind === state.signerLink.kind && state.signerLink.receipts.has(source.reference)) : [];
      if (!sources.length) continue;
      const id = reverse ? edge.from : edge.to;
      if (seen.has(id)) continue;
      if (state.route.length >= limits.depth) { truncated = true; continue; }
      const edgeLevel = sources.some(source => source.status === 'observed') ? 0 :
        sources.some(source => source.status === 'declared') ? 1 : 2;
      const status = (nodes.get(id).kind === 'partner' || nodes.get(state.id).kind === 'partner') && edgeLevel !== 0 ? 2 : edgeLevel;
      const next = { id, level: Math.max(state.level, status), route: [...state.route, edge.id] };
      if ((artifactStart || artifactAlgorithmStart) && nodes.get(id).kind === 'artifact') {
        next.signerLink = { relation: 'runs', kind: 'artifact-deployment', receipts: new Set(sources.map(source => source.reference)) };
      }
      if ((artifactStart || webhookStart || artifactAlgorithmStart || webhookAlgorithmStart) && nodes.get(id).kind === 'verifier') {
        next.signerLink = { relation: 'verifies-with', kind: 'verifier', receipts: new Set(sources.map(source => source.reference)) };
      }
      queue.push(next);
    }
  }
  for (const edge of graph.edges) {
    if (edge.relation !== 'alternative' || starts.has(edge.to) || (identity && starts.has(edge.from)) ||
      (!result.has(edge.from) && !starts.has(edge.from)) || !edge.sources.some(source => source.status === 'observed')) continue;
    alternatives.set(edge.id, { consumer: nodes.get(edge.from), alternative: nodes.get(edge.to), edge: edge.id });
  }
  return { workflow: graph.workflow, rootAffected: result.has(graph.root), subject, direction: input.direction,
    action: input.action, matches: [...result.values()], alternatives: [...alternatives.values()], gaps: graph.gaps, truncated };
}
