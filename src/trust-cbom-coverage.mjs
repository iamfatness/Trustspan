import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { openSignedEnvelope } from './operator-evidence.mjs';
import { verificationScope, verifyReleaseExport } from './release-journal.mjs';
import { hash, requireShape } from './release-state.mjs';
import { artifactRuntimeProfile, artifactRuntimeProperty, cbomArtifactRuntime, cbomDeclaredComponent, cbomDeclarationProperty,
  cbomDelegatedIdentity, cbomProbeReceipt, cbomReference, cbomSshComponents, isRuntimeArtifactRef,
  cbomTlsComponents, cbomTlsServerKey, cbomVerifierComponents, cbomWorkflowReference,
  cbomWorkflowScope, delegatedIdentityProfile, delegatedIdentityProperty, isSshHostKeyRef, tlsAnchorCoverageProfile,
  tlsServerKeyCoverageProfile, tlsServerKeyProperty, workflowCbomEvidenceKind, workflowProbeReceiptProfile, workflowProbeReceiptProperty,
  cbomWebhookSignature, webhookSignatureProfile, webhookSignatureProperty } from './trust-cbom.mjs';
import { evaluateDecision } from './trust-decisions.mjs';
import { sshOperation } from './trust-ssh.mjs';
import { verifyCbomPeerBatches } from './trust-telemetry.mjs';
import { pathChecks } from './trust-vantages.mjs';
import { verifyTrustExport } from './trust-verify.mjs';

const tlsAlgorithmPurposes = new Set(['certificate-signature', 'server-public-key', 'key-establishment']);

function verifySshAsset(scope, expected, components) {
  const actual = components.get(expected['bom-ref']);
  const attributes = expected.cryptoProperties.relatedCryptoMaterialProperties;
  const message = 'CBOM SSH component details differ from signed health';
  if (!isSshHostKeyRef(expected['bom-ref']) || attributes.size != null) {
    assert.deepEqual(actual, expected, message);
    return;
  }
  // A raw pin and a certificate subject can reference the same key across enrolled paths.
  assert.equal(actual?.type, expected.type, message);
  assert.equal(actual.name, expected.name, message);
  const material = actual.cryptoProperties?.relatedCryptoMaterialProperties;
  assert.equal(actual.cryptoProperties?.assetType, expected.cryptoProperties.assetType, message);
  assert.equal(material?.type, attributes.type, message);
  if (attributes.algorithmRef) {
    const algorithm = components.get(attributes.algorithmRef);
    const detail = material.size == null ? {} : { 'public-key-bits': material.size };
    assert.ok(algorithm && material.algorithmRef === cbomReference(scope, 'algorithm',
      { purpose: 'ssh-host-public-key', value: algorithm.name, detail }) && components.get(material.algorithmRef)?.name === algorithm.name,
    message);
  }
}

function verifySshCoverage({ scope, endpoint, observation, observedAt, properties, used, components }) {
  const sshProperties = properties.filter(item => item.name.startsWith('trustspan:ssh-'));
  const sshUses = used.filter(ref => ref.startsWith('urn:trustspan:ssh-') ||
    components.get(ref)?.cryptoProperties?.protocolProperties?.type === 'ssh' ||
    components.get(ref)?.properties?.some(item => item.name === 'trustspan:use' && item.value.startsWith('ssh-')));
  if (!endpoint) {
    assert.ok(!sshProperties.length && !sshUses.length, 'CBOM claims SSH on a path without signed SSH enrollment');
    return null;
  }
  const projection = cbomSshComponents(scope, endpoint, observation, observedAt);
  const entries = items => new Map(items.map(({ name, value }) => [name, value]));
  assert.equal(entries(sshProperties).size, sshProperties.length, 'Duplicate CBOM SSH property');
  assert.deepEqual(entries(sshProperties), entries(projection.properties), 'CBOM SSH pins, checks, or provenance differ from signed health');
  assert.deepEqual([...sshUses].sort(), [...projection.uses].sort(), 'CBOM SSH runtime dependencies differ from signed health');
  for (const component of projection.assets) verifySshAsset(scope, component, components);
  return { hostTrust: observation?.hostTrust ?? 'unverified', userTrust: observation?.userTrust ?? 'unverified',
    ...(observation && { observedAt }), ...(observation?.keyExchange && { keyExchange: observation.keyExchange }) };
}

function verifyCredentialCoverage({ scope, rule, decisions, millis, freshnessSeconds, currentProbe, properties, used, components, tokenSignatures }) {
  const verifiers = (decisions ?? []).map(({ purpose, decision, observedAt, evidence }) => ({
    purpose, status: evaluateDecision(rule, decision, millis, freshnessSeconds), observedAt,
    ...(decision && { profile: decision.profile, credential: decision.credentialSha256 }),
    ...(decision?.tokenSignatureAlgorithm && evidence && { tokenSignatureAlgorithm: decision.tokenSignatureAlgorithm, receiptSha256: hash(evidence) }),
  }));
  const hasSignedAlgorithm = (decisions ?? []).some(item => item.decision && Object.hasOwn(item.decision, 'tokenSignatureAlgorithm'));
  const projection = cbomVerifierComponents(scope, verifiers, currentProbe, rule?.profile === 'federated-session' && (tokenSignatures || hasSignedAlgorithm));
  const reported = properties.filter(item => ['trustspan:verifier-coverage', 'trustspan:verifier-evidence',
    'trustspan:token-signature-coverage', 'trustspan:token-signature-evidence'].includes(item.name));
  assert.deepEqual(reported.map(hash).sort(), projection.properties.map(hash).sort(), 'CBOM verifier decisions differ from signed health');
  const links = used.filter(reference => reference.startsWith('urn:trustspan:credential:'));
  assert.deepEqual(links.sort(), projection.uses.map(item => item.reference).sort(), 'CBOM credential runtime dependencies differ from signed health');
  const algorithmLinks = used.filter(reference => reference.startsWith('urn:trustspan:token-signature:') ||
    components.get(reference)?.properties?.some(property => property.name === 'trustspan:use' && property.value === 'token-signature'));
  assert.deepEqual(algorithmLinks.sort(), projection.algorithmUses.sort(), 'CBOM token signature dependencies differ from signed health');
  for (const asset of projection.assets) {
    assert.deepEqual(components.get(asset['bom-ref']), asset, 'CBOM verifier asset differs from signed health');
  }
  return projection.decisions;
}

function verifyWebhookSignature(projection, properties, uses, components) {
  const coverage = projection?.coverage;
  assert.deepEqual(properties.filter(item => item.name === webhookSignatureProperty).map(item => JSON.parse(item.value)),
    coverage ? [coverage] : [], 'CBOM webhook signature differs from the signed workflow decision');
  const references = uses.filter(reference => reference.startsWith('urn:trustspan:webhook-signature:') ||
    components.get(reference)?.properties?.some(item => item.name === 'trustspan:use' && item.value === webhookSignatureProfile));
  assert.deepEqual(references, coverage?.algorithmRef ? [coverage.algorithmRef] : [],
    'CBOM webhook signature dependencies differ from signed health');
  if (coverage?.algorithmRef) assert.deepEqual(components.get(coverage.algorithmRef), projection.component,
    'CBOM webhook signature component differs from signed health');
  return coverage;
}

function verifyArtifactRuntime({ projection, properties, uses, components }) {
  assert.deepEqual(properties.filter(item => item.name === artifactRuntimeProperty).map(item => JSON.parse(item.value)),
    projection ? [projection.coverage] : [], 'CBOM runtime artifact signing differs from the signed verifier or enrollment');
  const links = uses.filter(reference => isRuntimeArtifactRef(reference) ||
    components.get(reference)?.properties?.some(item => item.name === 'trustspan:use' && item.value === 'artifact-signature'));
  assert.deepEqual(links.sort(), [...(projection?.uses ?? [])].sort(),
    'CBOM runtime artifact dependencies differ from signed workflow health');
  for (const component of projection?.assets ?? []) {
    assert.deepEqual(components.get(component['bom-ref']), component, 'CBOM runtime artifact asset differs from signed workflow health');
  }
  return projection?.coverage;
}

function verifyMtlsCoverage({ rules, receipts, properties, uses, components, tlsCertificateRefs, snapshot, scope, at }) {
  const values = name => properties.filter(item => item.name === 'trustspan:' + name).map(item => item.value);
  const sources = values('mtls-source');
  if (!receipts) return rules.length || properties.some(item => item.name.startsWith('trustspan:mtls-'))
    ? { peersVerified: 0, status: 'unverified' } : null;
  const coverage = values('mtls-source-coverage').map(value => JSON.parse(value));
  assert.deepEqual([...sources].sort(), [...receipts.keys()].sort(), 'CBOM mTLS source receipts differ from the included sources');
  assert.deepEqual(coverage.map(record => record.source).sort(), [...sources].sort(), 'CBOM mTLS source coverage differs from the included sources');

  const observations = [];
  const certificateRefs = new Set(tlsCertificateRefs);
  const certificateRef = fingerprint => {
    const ref = cbomReference(snapshot.targetSha256, 'certificate', fingerprint);
    const component = components.get(ref);
    assert.ok(component?.cryptoProperties?.assetType === 'certificate' && component.hashes?.some(
      item => item.alg === 'SHA-256' && item.content === fingerprint), 'CBOM mTLS asset differs from the signed peer');
    certificateRefs.add(ref);
    return ref;
  };
  const sourceResults = rules.map(rule => {
    const batches = receipts.get(rule.source);
    if (!batches) return { source: rule.source, status: 'unknown', peersVerified: 0 };
    const reported = coverage.find(record => record.source === rule.source);
    assert.ok(['partial', 'insufficient', 'degraded', 'within-threshold'].includes(reported.status) && typeof reported.truncated === 'boolean',
      'Invalid CBOM mTLS source coverage');
    const peers = verifyCbomPeerBatches(batches, snapshot, rule, scope, at);
    assert.ok(!reported.truncated || peers.length === 20, 'Truncated CBOM mTLS source must include twenty peers');
    for (const peer of peers) observations.push({ source: rule.source, client: certificateRef(peer.certificateSha256),
      verifiedIssuer: certificateRef(peer.verifiedIssuerSha256), observedAt: peer.observedAt });
    return { source: rule.source, status: 'verified-observations', peersVerified: peers.length,
      reportedStatus: reported.status, reportedTruncated: reported.truncated };
  });
  assert.deepEqual(values('mtls-verified-peer').map(value => hash(JSON.parse(value))).sort(), observations.map(hash).sort(),
    'CBOM mTLS peer pairs differ from signed telemetry');
  assert.deepEqual(uses.filter(ref => ref.startsWith('urn:trustspan:certificate:')).sort(), [...certificateRefs].sort(),
    'CBOM certificate dependencies differ from signed TLS and mTLS observations');
  return sourceResults.length ? { peersVerified: observations.length, sources: sourceResults } : null;
}

function verifyArtifactDeployment(document, snapshot, scope, at, pairs, components, dependencies, now) {
  const release = verifyReleaseExport(document, scope, now);
  const { artifact, deployedArtifact } = release;
  assert.ok(artifact && deployedArtifact?.status === 'verified' && ['verified', 'rolled-back'].includes(release.status),
    'CBOM artifact coverage requires a verified deployment or rollback');
  assert.equal(artifact.workflow.id, snapshot.workflow, 'Artifact release is outside the CBOM workflow');
  assert.equal(artifact.workflow.version, snapshot.version, 'Artifact release is outside the CBOM workflow revision');
  const observers = pairs.filter(pair => pair.path === artifact.workflow.path);
  assert.ok(observers.length, 'Artifact release is outside the required CBOM paths');
  const role = release.status === 'rolled-back' ? 'recovery' : 'candidate';
  const admitted = artifact[role];
  assert.ok(admitted.status === 'accepted' && deployedArtifact.sha256 === admitted.sha256, 'Deployed artifact differs from the signed admission');
  assert.ok(release.exportedAt <= at && deployedArtifact.observedAt <= at &&
    Date.parse(at) - Date.parse(deployedArtifact.observedAt) < scope.trust.maxObservationAgeSeconds * 1000,
    'Artifact deployment receipt is outside the CBOM freshness window');

  const ref = (kind, value) => cbomReference(snapshot.targetSha256, kind, value);
  for (const [kind, admission] of [['candidate', artifact.candidate], ['recovery', artifact.recovery]]) {
    const file = components.get(ref('artifact', admission.sha256));
    assert.ok(file?.type === 'file' && file.properties?.some(item => item.name === 'trustspan:artifact-admission' &&
      item.value === [kind, admission.reason, admission.observedAt].join(':')), 'CBOM artifact admission differs from the signed release');
  }
  const deploymentRef = ref('artifact', deployedArtifact.sha256);
  const signer = ref('artifact-signer', admitted.signer);
  const algorithm = ref('algorithm', { purpose: 'artifact-signature', value: 'Ed25519', detail: {} });
  const file = components.get(deploymentRef);
  assert.ok(file.properties.some(item =>
    item.name === 'trustspan:deployment-evidence' && item.value === 'observed:' + deployedArtifact.observedAt),
    'CBOM deployment evidence differs from the signed observation');
  const signingAssets = dependencies.get(deploymentRef) ?? [];
  assert.ok(signingAssets.includes(signer) && signingAssets.includes(algorithm) &&
    components.get(signer)?.cryptoProperties?.relatedCryptoMaterialProperties?.type === 'public-key' &&
    components.get(algorithm)?.name === 'Ed25519', 'CBOM artifact signer differs from the signed release');
  for (const { path, observer } of observers) {
    const pathRef = ref('path', { workflow: snapshot.workflow, path, ...(observer && { vantage: observer }) });
    const artifacts = (dependencies.get(pathRef) ?? []).filter(link => link.startsWith('urn:trustspan:artifact:'));
    assert.deepEqual(artifacts, [deploymentRef], 'CBOM path artifact dependencies differ from the signed deployment');
  }
  return { release: release.releaseId, path: artifact.workflow.path, role, artifactRef: deploymentRef, observedAt: deployedArtifact.observedAt };
}

export function verifyCbomCoverage(inventory, health, scope, now = Date.now(), artifactRelease) {
  const inventoryReview = verifyTrustExport(inventory, 'trust-cbom', scope, new Map(), now);
  const { bom, at, targetSha256, mtlsReceipts, workflowHealthSha256, consumerEvidence, coordinatorBuild } =
    openSignedEnvelope(inventory, 'trust-cbom', [scope.coordinator]).payload;
  verifyTrustExport(health, 'workflow-health', scope, new Map(), now);
  const snapshot = openSignedEnvelope(health, 'workflow-health', [scope.coordinator]).payload;
  const healthDigest = hash(health);
  if (workflowHealthSha256 !== undefined) {
    assert.equal(workflowHealthSha256, healthDigest, 'CBOM was captured with a different signed workflow health export');
    assert.equal(at, snapshot.at, 'Bound CBOM and workflow health have different capture times');
    assert.deepEqual(coordinatorBuild, snapshot.coordinatorBuild, 'Bound CBOM and workflow health identify different coordinator builds');
    if (snapshot.consumerRulesSha256) assert.ok(consumerEvidence, 'CBOM is missing signed workflow consumer evidence');
  }
  if (consumerEvidence) {
    const { payload: report } = openSignedEnvelope(consumerEvidence, 'trust-consumer-report', [scope.coordinator]);
    assert.equal(hash(report.consumers.map(row => row.rule)), snapshot.consumerRulesSha256, 'CBOM consumer enrollment differs from signed workflow health');
    assert.deepEqual(report.requiredLocations, snapshot.requiredLocations ?? {}, 'CBOM consumer observer enrollment differs from signed workflow health');
    assert.equal(report.maxAgeSeconds, snapshot.maxAgeSeconds, 'CBOM consumer freshness differs from signed workflow health');
  }
  const millis = Date.parse(at);
  const freshnessSeconds = snapshot.maxAgeSeconds;
  assert.ok(millis >= Date.parse(snapshot.at) && millis < Date.parse(snapshot.at) + freshnessSeconds * 1000,
    'Export the CBOM after signed workflow health within the workflow freshness window');
  const ref = (kind, value) => cbomReference(targetSha256, kind, value);
  const workflowScope = cbomWorkflowScope(bom);
  if (workflowScope !== undefined) {
    assert.equal(workflowScope, cbomWorkflowReference(targetSha256, snapshot.workflow, snapshot.version, snapshot.policy, snapshot.since),
      'CBOM workflow scope differs from signed workflow health');
  }
  const services = new Map(bom.services.map(service => [service['bom-ref'], service]));
  assert.equal(services.size, bom.services.length, 'Duplicate CBOM path reference');
  const components = new Map(bom.components.map(component => [component['bom-ref'], component]));
  assert.equal(components.size, bom.components.length, 'Duplicate CBOM component reference');
  const dependencies = new Map(bom.dependencies.map(dependency => [dependency.ref, dependency.dependsOn]));
  assert.equal(dependencies.size, bom.dependencies.length, 'Duplicate CBOM dependency reference');
  const receiptsByPath = new Map();
  if (mtlsReceipts !== undefined) {
    assert.ok(Array.isArray(mtlsReceipts) && mtlsReceipts.length <= services.size * 50, 'Invalid CBOM mTLS receipt groups');
    for (const { pathRef, source, batches } of mtlsReceipts) {
      const sources = receiptsByPath.get(pathRef) ?? new Map();
      assert.ok(services.has(pathRef) && !sources.has(source), 'Invalid or duplicate CBOM mTLS receipt group');
      sources.set(source, batches);
      receiptsByPath.set(pathRef, sources);
    }
  }
  const tokenSignatures = bom.metadata.properties.some(item => item.name === 'trustspan:profile' && item.value === 'token-signature');
  const delegatedIdentities = bom.metadata.properties.some(item => item.name === 'trustspan:profile' && item.value === delegatedIdentityProfile);
  const artifactRuntimeEvidence = bom.metadata.properties.some(item => item.name === 'trustspan:profile' && item.value === artifactRuntimeProfile);
  const webhookSignatureEvidence = bom.metadata.properties.some(item => item.name === 'trustspan:profile' && item.value === webhookSignatureProfile);
  const anchorCoverage = bom.metadata.properties.some(item => item.name === 'trustspan:profile' && item.value === tlsAnchorCoverageProfile);
  const serverKeyCoverage = bom.metadata.properties.some(item => item.name === 'trustspan:profile' && item.value === tlsServerKeyCoverageProfile);
  const probeReceiptCoverage = bom.metadata.properties.some(item => item.name === 'trustspan:profile' && item.value === workflowProbeReceiptProfile);
  if (probeReceiptCoverage) assert.equal(snapshot.probeReceiptCutoff, true, 'CBOM probe receipt coverage requires signed workflow health with receipt timing');
  const pairs = snapshot.paths.flatMap(item => pathChecks(item).map(check => {
    const binding = { workflow: snapshot.workflow, path: item.path.id, ...(check.vantage && { vantage: check.vantage }) };
    const pathRef = ref('path', binding);
    const service = services.get(pathRef);
    assert.ok(service, 'Missing CBOM service for required workflow path and observer');
    const observedProperties = new Map(service.properties.map(({ name, value }) => [name, value]));
    const property = name => observedProperties.get('trustspan:' + name);
    assert.equal(property('workflow-revision'), snapshot.version, 'CBOM workflow revision differs from signed health');
    assert.equal(property('observer'), check.vantage ? ref('observer', binding) : 'default', 'CBOM observer differs from signed health');
    assert.equal(property('freshness-seconds'), String(freshnessSeconds), 'CBOM freshness differs from signed health');
    if (workflowHealthSha256 !== undefined) {
      assert.deepEqual(service.properties.filter(item => item.name === 'trustspan:path-status').map(item => item.value),
        [check.status], 'CBOM path status differs from bound workflow health');
    }
    const probeReceipt = probeReceiptCoverage ? cbomProbeReceipt(check) : null;
    if (probeReceipt) {
      assert.deepEqual(JSON.parse(observedProperties.get(workflowProbeReceiptProperty)), probeReceipt,
        'CBOM probe receipt differs from signed workflow health');
    }

    const sameObservation = check.evidence && (!probeReceipt || probeReceipt.timing === 'known') &&
      Date.parse(check.observedAt) + freshnessSeconds * 1000 > millis;
    const transport = sameObservation ? check.transport : null;
    const endpoint = snapshot.requiredLocations?.[binding.path]?.find(item => item.id === check.vantage)?.endpoint;
    const ssh = endpoint?.operation === sshOperation;
    const tlsCoverage = transport ? 'observed' : ssh ? 'not-applicable' : 'unknown';
    assert.equal(property('tls-coverage'), tlsCoverage, 'CBOM TLS coverage differs from signed health');
    const uses = dependencies.get(pathRef) ?? [];
    const cbomDeclarations = (snapshot.cbomDeclarations ?? []).filter(declaration => declaration.path === binding.path).map(declaration => ({
      bomSha256: declaration.bomSha256,
      references: declaration.assets.map(asset => {
        const expected = cbomDeclaredComponent(targetSha256, asset);
        const reference = expected['bom-ref'];
        assert.deepEqual(components.get(reference), expected, 'CycloneDX import component differs from signed workflow health');
        return reference;
      }),
    }));
    const imported = service.properties.filter(item => item.name === cbomDeclarationProperty).map(item => JSON.parse(item.value));
    assert.deepEqual(imported, cbomDeclarations, 'CycloneDX imports differ from signed workflow health');
    const anchorSha256 = transport?.trustAnchorSha256;
    const tlsTrustAnchorCoverage = ssh ? 'not-applicable' : anchorSha256 ? 'observed' : 'unknown';
    if (anchorCoverage) assert.equal(property(tlsAnchorCoverageProfile), tlsTrustAnchorCoverage,
      'CBOM TLS trust anchor coverage differs from signed health');
    const anchorRef = anchorSha256 && ref('certificate', anchorSha256);
    const certificateRef = transport && ref('certificate', check.identitySha256);
    assert.deepEqual(service.properties.filter(item => item.name === 'trustspan:tls-trust-anchor').map(item => item.value),
      anchorRef ? [anchorRef] : [], 'CBOM trust anchor differs from signed health');
    if (anchorRef) {
      const anchor = components.get(anchorRef);
      assert.ok(uses.includes(anchorRef) && anchor?.cryptoProperties?.assetType === 'certificate' &&
        anchor.hashes?.some(item => item.alg === 'SHA-256' && item.content === anchorSha256),
      'CBOM path is missing the signed TLS trust anchor');
    }
    const serverKey = serverKeyCoverage && cbomTlsServerKey(targetSha256, endpoint, check.trust === 'accepted' ? transport : null);
    if (serverKey) {
      assert.equal(property(tlsServerKeyCoverageProfile), serverKey.coverage, 'CBOM TLS server key coverage differs from signed health');
      assert.equal(observedProperties.get(tlsServerKeyProperty), serverKey.reference, 'CBOM TLS server key differs from signed health');
      if (serverKey.reference) {
        assert.deepEqual(components.get(serverKey.reference), serverKey.component, 'CBOM TLS server key asset differs from the signed probe');
      }
    }
    const rules = (snapshot.requiredTelemetry ?? []).filter(rule =>
      rule.profile === 'tls' && rule.path === binding.path && rule.vantage === (check.vantage ?? null));
    const receipts = mtlsReceipts === undefined ? null : receiptsByPath.get(pathRef) ?? new Map();
    if (receipts) assert.ok([...receipts.keys()].every(source => rules.some(rule => rule.source === source)), 'CBOM mTLS source is unenrolled');
    const mtls = verifyMtlsCoverage({ rules, receipts, properties: service.properties, uses, components,
      tlsCertificateRefs: [certificateRef, anchorRef].filter(Boolean), snapshot, scope, at });
    const sshCoverage = verifySshCoverage({ scope: targetSha256, endpoint: ssh ? endpoint : null,
      observation: sameObservation ? check.ssh : null, observedAt: check.observedAt, properties: service.properties, used: uses, components });
    const decisionRule = snapshot.requiredDecisions?.[binding.path];
    const webhookSignature = verifyWebhookSignature(webhookSignatureEvidence &&
      cbomWebhookSignature(targetSha256, decisionRule, check, millis, freshnessSeconds), service.properties, uses, components);
    const artifactRuntime = verifyArtifactRuntime({ projection: artifactRuntimeEvidence && cbomArtifactRuntime(targetSha256, decisionRule,
      check, millis, freshnessSeconds), properties: service.properties, uses, components });
    const verifiers = verifyCredentialCoverage({ scope: targetSha256, rule: decisionRule,
      decisions: check.decisions, millis, freshnessSeconds, currentProbe: sameObservation, properties: service.properties, used: uses, components,
      tokenSignatures });
    const decision = check.decisions?.find(record => record.purpose === 'operation');
    const delegatedIdentity = delegatedIdentities && cbomDelegatedIdentity(targetSha256, decisionRule, decision && {
      ...decision, status: evaluateDecision(decisionRule, decision.decision, millis, freshnessSeconds),
    }, sameObservation && check.trust === 'accepted');
    assert.deepEqual(service.properties.filter(item => item.name === delegatedIdentityProperty).map(item => JSON.parse(item.value)),
      delegatedIdentity ? [delegatedIdentity] : [], 'CBOM delegated identity differs from the signed enrollment or receipt');
    const tlsUses = uses.filter(reference => reference.startsWith('urn:trustspan:tls:') ||
      components.get(reference)?.cryptoProperties?.protocolProperties?.type === 'tls');
    const tlsAlgorithms = uses.filter(reference => components.get(reference)?.properties?.some(item =>
      item.name === 'trustspan:use' && tlsAlgorithmPurposes.has(item.value))).sort();
    if (transport) {
      assert.equal(property('source'), 'signed-live-client-check', 'CBOM TLS source does not identify the signed probe');
      assert.equal(property('observed-at'), check.observedAt, 'CBOM TLS timestamp differs from signed health');
      const { signature, tls, assets } = cbomTlsComponents(targetSha256, transport);
      const expectedRefs = [certificateRef, ...assets.map(asset => asset['bom-ref'])];
      assert.ok(expectedRefs.every(reference => uses.includes(reference) && components.has(reference)),
        'CBOM path is missing cryptographic assets from the signed TLS probe');
      assert.deepEqual(tlsUses, [tls['bom-ref']], 'CBOM path has unexpected TLS protocol dependencies');
      assert.deepEqual(tlsAlgorithms, assets.filter(asset => asset.cryptoProperties.assetType === 'algorithm').map(asset => asset['bom-ref']).sort(),
        'CBOM path has unexpected TLS algorithm dependencies');
      for (const asset of assets) {
        assert.deepEqual(components.get(asset['bom-ref']), asset, 'CBOM TLS component details differ from the signed probe');
      }
      const certificate = components.get(certificateRef);
      assert.ok(certificate.hashes?.some(item => item.alg === 'SHA-256' && item.content === check.identitySha256),
        'CBOM certificate fingerprint differs from the signed TLS probe');
      if (signature) {
        assert.equal(certificate.cryptoProperties?.certificateProperties?.signatureAlgorithmRef, signature['bom-ref'],
          'CBOM certificate signature link differs from the signed TLS probe');
      }
    } else {
      assert.ok(!property('source') && !property('observed-at'), 'CBOM claims TLS provenance without a current observation');
      assert.equal(tlsUses.length, 0, 'CBOM claims a TLS protocol without a current observation');
      assert.equal(tlsAlgorithms.length, 0, 'CBOM claims TLS algorithms without a current observation');
    }
    return { path: binding.path, observer: check.vantage ?? null, supportGroup: item.owner?.id ?? null,
      ownerSource: item.ownerSource ?? null, tlsCoverage, tlsTrustAnchorCoverage,
      ...(cbomDeclarations.length && { cbomDeclarations }),
      ...(serverKey && { tlsServerKeyCoverage: serverKey.coverage, ...(serverKey.reference && { tlsServerKeyRef: serverKey.reference }) }),
      ...(probeReceipt && { probeReceipt }),
      ...(mtls && { mtls }),
      ...(sshCoverage && { ssh: sshCoverage }),
      ...(verifiers.length && { verifiers }),
      ...(delegatedIdentity && { delegatedIdentity }),
      ...(artifactRuntime && { artifactRuntime }),
      ...(webhookSignature && { webhookSignature }),
      ...(transport && { observedAt: check.observedAt, certificateSha256: check.identitySha256, transport }) };
  }));
  if (workflowScope !== undefined) assert.equal(services.size, pairs.length, 'Workflow CBOM includes services outside signed health');
  const sshPairs = pairs.filter(pair => pair.ssh);
  const artifactDeployment = artifactRelease && verifyArtifactDeployment(artifactRelease, snapshot, scope, at, pairs, components, dependencies, now);
  return { targetSha256, environment: scope.selected.environment, workflow: snapshot.workflow, workflowRevision: snapshot.version,
    policy: snapshot.policy, at, healthAt: snapshot.at, freshnessSeconds, requiredPairs: pairs.length,
    ...(workflowScope !== undefined && { workflowScoped: true }),
    ...(workflowHealthSha256 !== undefined && { workflowHealthBound: true }),
    ...(inventoryReview.consumerBundles && { consumerBundles: inventoryReview.consumerBundles }),
    observedPairs: pairs.filter(pair => pair.tlsCoverage === 'observed').length,
    unknownPairs: pairs.filter(pair => pair.tlsCoverage === 'unknown').length,
    ...(probeReceiptCoverage && { unknownProbeReceiptPairs: pairs.filter(pair => pair.probeReceipt.timing === 'unknown').length }),
    ...(serverKeyCoverage && { observedServerKeyPairs: pairs.filter(pair => pair.tlsServerKeyCoverage === 'observed').length,
      unknownServerKeyPairs: pairs.filter(pair => pair.tlsServerKeyCoverage === 'unknown').length }),
    observedTrustAnchorPairs: pairs.filter(pair => pair.tlsTrustAnchorCoverage === 'observed').length,
    unknownTrustAnchorPairs: pairs.filter(pair => pair.tlsTrustAnchorCoverage === 'unknown').length, pairs,
    ...(sshPairs.length && { sshRequiredPairs: sshPairs.length, sshHostVerifiedPairs: sshPairs.filter(pair => pair.ssh.hostTrust === 'verified').length,
      sshUserVerifiedPairs: sshPairs.filter(pair => pair.ssh.userTrust === 'accepted').length }),
    ...(artifactDeployment && { artifactDeployment }),
    evidenceSha256: { inventory: hash(inventory), health: healthDigest, ...(artifactDeployment && { artifactRelease: hash(artifactRelease) }) } };
}

export function verifyWorkflowCbomEvidence(bundle, scope, now = Date.now(), artifactRelease) {
  requireShape(bundle, ['schemaVersion', 'kind', 'inventory', 'health']);
  assert.equal(bundle.schemaVersion, 1, 'Unsupported workflow CBOM evidence version');
  assert.equal(bundle.kind, workflowCbomEvidenceKind, 'Supply a workflow CBOM evidence packet');
  const coverage = verifyCbomCoverage(bundle.inventory, bundle.health, scope, now, artifactRelease);
  assert.ok(coverage.workflowHealthBound, 'Workflow CBOM evidence requires a signed health commitment');
  return coverage;
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  try {
    const args = process.argv.slice(2);
    const strict = args.includes('--require-delegated-identities');
    const [inventory, health, verification, artifactRelease, ...extra] = args.filter(arg => arg !== '--require-delegated-identities');
    const read = file => JSON.parse(readFileSync(file, 'utf8'));
    assert.ok(inventory && health && verification && !extra.length,
      'Usage: node src/trust-cbom-coverage.mjs [cbom.json workflow-health.json | --bundle workflow-cbom-evidence.json] verification.json ' +
      '[artifact-release.json] [--require-delegated-identities]');
    const scope = verificationScope(read(verification));
    const release = artifactRelease ? read(artifactRelease) : undefined;
    const review = inventory === '--bundle' ? verifyWorkflowCbomEvidence(read(health), scope, Date.now(), release) :
      verifyCbomCoverage(read(inventory), read(health), scope, Date.now(), release);
    if (strict) assert.ok(review.pairs.some(pair => pair.delegatedIdentity), 'Missing signed delegated identity inventory');
    console.log(JSON.stringify(review));
  } catch (error) {
    console.error(error.message.split('\n')[0]);
    process.exitCode = 2;
  }
}
