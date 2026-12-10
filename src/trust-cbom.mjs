import { randomUUID } from 'node:crypto';
import assert from 'node:assert/strict';
import { validateCoordinatorBuild } from './coordinator-build.mjs';
import { openSignedEnvelope, seal } from './operator-evidence.mjs';
import { hash, requireShape, sha256 } from './release-state.mjs';
import { hasHttpsEndpointPin, pathChecks } from './trust-vantages.mjs';
import { sshKeyExchangePurpose, sshOperation } from './trust-ssh.mjs';
import { consumerBundles, verifyConsumerReport } from './trust-consumers.mjs';
import { bundleStores } from './trust-bundles.mjs';
import { assertCycloneDxSchema } from './trust-cbom-schema.mjs';
import { evaluateDecision, unknownArtifactSignerSha256 } from './trust-decisions.mjs';

const property = (name, value) => ({ name: 'trustspan:' + name, value: String(value) });
const conclusiveVerifier = new Set(['accepted', 'denied', 'rejected', 'policy-violation']);
const workflowScopeProperty = 'trustspan:workflow-scope';
const declaredAssetsProperty = 'trustspan:workflow-declared-assets';
export const cbomDeclarationProperty = 'trustspan:cyclonedx-declaration';
const declaredCbomRef = /^urn:trustspan:declared-cyclonedx-(?:certificate|public-key):[a-f0-9]{64}$/;
const caBundleProperty = 'trustspan:ca-bundle';
export const tlsAnchorCoverageProfile = 'tls-trust-anchor-coverage';
export const tlsAnchorCoverageProperty = 'trustspan:' + tlsAnchorCoverageProfile;
export const tlsServerKeyCoverageProfile = 'tls-server-key-coverage';
export const tlsServerKeyProperty = 'trustspan:tls-server-key';
export const workflowProbeReceiptProfile = 'workflow-probe-receipt';
export const workflowProbeReceiptProperty = 'trustspan:' + workflowProbeReceiptProfile;
export const delegatedIdentityProfile = 'delegated-identity';
export const delegatedIdentityProperty = 'trustspan:' + delegatedIdentityProfile;
export const webhookSignatureProfile = 'webhook-signature';
export const webhookSignatureProperty = 'trustspan:' + webhookSignatureProfile;
export const artifactRuntimeProfile = 'runtime-artifact-signing';
export const artifactRuntimeProperty = 'trustspan:' + artifactRuntimeProfile;
export const isRuntimeArtifactRef = reference => /^urn:trustspan:runtime-artifact(?:-signer)?:/.test(reference);
const asset = (name, reference, cryptoProperties, properties = []) =>
  ({ type: 'cryptographic-asset', name, 'bom-ref': reference, cryptoProperties, ...(properties.length && { properties }) });
export const cbomReference = (scope, kind, value) => 'urn:trustspan:' + kind + ':' + hash({ scope, value });
export const cbomWorkflowScope = bom => bom.metadata.properties.find(item => item.name === workflowScopeProperty)?.value;
export const workflowCbomEvidenceKind = 'workflow-cbom-evidence';
export const cbomWorkflowReference = (scope, id, version, policy, monitoringSince) =>
  cbomReference(scope, 'workflow', { id, version, policy, monitoringSince });
const bundleRef = (scope, { digest, members }) => cbomReference(scope, 'trust-bundle', { digest, members });
const bundleProperty = (reference, { consumer, sources, current }) =>
  ({ name: caBundleProperty, value: JSON.stringify({ ref: reference, consumer, sources, current }) });

function scopedAssetRefs(services, components, dependencies) {
  const refs = new Set();
  const queue = services.flatMap(service => {
    const declared = service.properties.find(item => item.name === declaredAssetsProperty);
    const values = declared ? JSON.parse(declared.value) : [];
    assert.ok(Array.isArray(values) && values.every(value => typeof value === 'string'), 'Invalid workflow asset declarations');
    return [...(dependencies.get(service['bom-ref']) ?? []), ...values];
  });
  while (queue.length) {
    const reference = queue.pop();
    if (refs.has(reference)) continue;
    const component = components.get(reference);
    assert.ok(component, 'Workflow CBOM refers to an asset outside its inventory');
    refs.add(reference);
    queue.push(...(dependencies.get(reference) ?? []));
    const material = component.cryptoProperties?.relatedCryptoMaterialProperties;
    if (material?.algorithmRef) queue.push(material.algorithmRef);
  }
  return refs;
}

function algorithmAsset(scope, purpose, value, detail) {
  if (!value) return null;
  const kind = ['token-signature', webhookSignatureProfile].includes(purpose) ? purpose : 'algorithm';
  return asset(value, cbomReference(scope, kind, { purpose, value, detail }),
    { assetType: 'algorithm', ...(purpose === 'certificate-signature' && { oid: value }) },
    [property('use', purpose), ...Object.entries(detail).filter(([, content]) => content != null).map(([name, content]) => property(name, content))]);
}

export function cbomTlsComponents(scope, transport) {
  const { protocol, cipher, signatureOid, publicKeyAlgorithm, rsaBits, curve, keyExchange } = transport;
  const signature = algorithmAsset(scope, 'certificate-signature', signatureOid, {});
  const publicKey = algorithmAsset(scope, 'server-public-key', publicKeyAlgorithm, { 'rsa-modulus-bits': rsaBits, curve });
  const exchange = algorithmAsset(scope, 'key-establishment', keyExchange, {});
  const tls = asset(cipher ?? protocol, cbomReference(scope, 'tls', { protocol, cipher }),
    { assetType: 'protocol', protocolProperties: { type: 'tls', version: protocol.slice(4) } });
  return { signature, tls, assets: [signature, publicKey, exchange, tls].filter(Boolean) };
}

export function cbomTlsServerKey(scope, endpoint, transport) {
  if (!hasHttpsEndpointPin(endpoint)) return { coverage: 'not-applicable' };
  if (!transport?.publicKeySha256) return { coverage: 'unknown' };
  assert.match(transport.publicKeySha256, sha256, 'Invalid HTTPS server public-key digest');
  const reference = cbomReference(scope, 'tls-server-key', transport.publicKeySha256);
  return { coverage: 'observed', reference, component: asset('TLS server public key ' + reference.slice(-12), reference,
    { assetType: 'related-crypto-material', relatedCryptoMaterialProperties: { type: 'public-key' } },
    [property('source', 'signed-live-client-check')]) };
}

export function cbomDeclaredComponent(scope, { kind, digest }) {
  const reference = cbomReference(scope, 'declared-cyclonedx-' + kind, digest);
  return asset('Declared ' + kind + ' ' + reference.slice(-12), reference, kind === 'certificate' ?
    { assetType: 'certificate', certificateProperties: { certificateFormat: 'X.509' } } :
    { assetType: 'related-crypto-material', relatedCryptoMaterialProperties: { type: 'public-key' } },
  [property('source', 'cyclonedx-declaration')]);
}

export function cbomSshComponents(scope, endpoint, observation, observedAt) {
  const ref = (kind, value) => cbomReference(scope, kind, value);
  const authority = Boolean(endpoint.hostCaSha256);
  const hostRef = authority ? ref('ssh-host-ca', endpoint.hostCaSha256) : ref('ssh-host-key', endpoint.hostKeySha256);
  const caRef = ref('ssh-user-ca', endpoint.userCaSha256);
  const properties = [property(authority ? 'ssh-host-ca-pin' : 'ssh-host-key-pin', hostRef), property('ssh-user-ca-pin', caRef),
    property('ssh-host-check', observation?.hostTrust ?? 'unverified'), property('ssh-user-check', observation?.userTrust ?? 'unverified')];
  const assets = [];
  const uses = [];
  const key = (name, reference, material = {}) => asset(name + ' ' + reference.slice(-12), reference,
    { assetType: 'related-crypto-material', relatedCryptoMaterialProperties: { type: 'public-key', ...material } });
  const algorithm = (purpose, value, detail) => {
    const component = algorithmAsset(scope, purpose, value, detail);
    assets.push(component);
    return component['bom-ref'];
  };
  const hostKey = observation?.hostKey;
  const algorithmRef = hostKey ? algorithm('ssh-host-public-key', hostKey.algorithm, { 'public-key-bits': hostKey.bits }) : null;
  assets.push(key(authority ? 'SSH host CA' : 'SSH host key', hostRef, algorithmRef ? { algorithmRef, size: hostKey.bits } : {}));
  assets.push(key('SSH user CA', caRef));
  if (!observation) return { properties, assets, uses };
  properties.push(property('ssh-check-observed-at', observedAt), property('ssh-source', 'signed-live-client-check'));
  if (observation.hostTrust !== 'verified') return { properties, assets, uses };
  const protocol = ref('ssh-protocol', '2.0');
  assets.push(asset('SSH 2.0', protocol, { assetType: 'protocol', protocolProperties: { type: 'ssh', version: '2.0' } }));
  uses.push(...[protocol, hostRef, algorithmRef].filter(Boolean));
  if (observation.keyExchange) uses.push(algorithm(sshKeyExchangePurpose, observation.keyExchange, {}));
  if (observation.hostCertificate) {
    const certificate = observation.hostCertificate;
    const subjectRef = ref('ssh-host-key', certificate.publicKeyFingerprint);
    const certRef = ref('ssh-host-certificate', certificate);
    const hostAlgorithm = algorithm('ssh-host-public-key', certificate.algorithm, {});
    assets.push(key('SSH host key', subjectRef, { algorithmRef: hostAlgorithm }));
    assets.push(asset('SSH host certificate ' + certRef.slice(-12), certRef,
      { assetType: 'certificate', certificateProperties: { certificateFormat: 'OpenSSH', subjectPublicKeyRef: subjectRef } },
      [property('ssh-issuing-key', hostRef)]));
    uses.push(certRef, subjectRef, hostAlgorithm);
  }
  const user = observation.userCertificate;
  const userRef = ref('ssh-user-certificate', user.fingerprint);
  const userKeyRef = algorithm('ssh-user-public-key', user.algorithm, { 'public-key-bits': user.bits });
  assets.push(asset('SSH user certificate ' + userRef.slice(-12), userRef,
    { assetType: 'certificate', certificateProperties: { certificateFormat: 'OpenSSH', ...(user.expiresAt && { notValidAfter: user.expiresAt }) } },
    [property('ssh-issuing-key', caRef), property('ssh-subject-key-algorithm', userKeyRef)]));
  properties.push(property('ssh-user-certificate-tested', userRef));
  if (observation.userTrust === 'accepted') uses.push(userRef, caRef, userKeyRef);
  return { properties, assets, uses };
}

export const isSshHostKeyRef = reference => reference.startsWith('urn:trustspan:ssh-host-key:');
const keyDetail = component => component?.cryptoProperties?.relatedCryptoMaterialProperties?.size != null ? 2 :
  component?.cryptoProperties?.relatedCryptoMaterialProperties?.algorithmRef ? 1 : 0;

export function cbomVerifierComponents(scope, verifiers, currentProbe, tokenSignatures = false) {
  const properties = [];
  const assets = [];
  const uses = [];
  const algorithmUses = [];
  const decisions = verifiers.map(({ purpose, status, profile, credential, observedAt, tokenSignatureAlgorithm, receiptSha256 }) => {
    properties.push(property('verifier-coverage', purpose + ':' + status));
    const runtimeUse = Boolean(currentProbe && purpose === 'operation' && status === 'accepted');
    const algorithm = tokenSignatures && runtimeUse && receiptSha256 && algorithmAsset(scope, 'token-signature', tokenSignatureAlgorithm, {});
    const signature = tokenSignatures && purpose === 'operation' ? { tokenSignatureCoverage: algorithm ? 'observed' : 'unknown' } : {};
    if (signature.tokenSignatureCoverage) properties.push(property('token-signature-coverage', signature.tokenSignatureCoverage));
    if (algorithm) {
      const reference = algorithm['bom-ref'];
      assets.push(algorithm);
      algorithmUses.push(reference);
      Object.assign(signature, { tokenSignatureAlgorithm, tokenSignatureRef: reference, verifierReceiptSha256: receiptSha256 });
      properties.push(property('token-signature-evidence', JSON.stringify({ reference, receiptSha256 })));
    }
    if (!credential) return { purpose, status, ...signature };
    const reference = cbomReference(scope, 'credential', credential);
    assets.push(asset('Verifier credential ' + reference.slice(-12), reference,
      { assetType: 'related-crypto-material', relatedCryptoMaterialProperties: { type: 'credential' } }));
    properties.push(property('verifier-evidence', [profile, purpose, status, reference].join(':')));
    if (runtimeUse) uses.push({ credential, reference });
    return { purpose, status, profile, credentialRef: reference, observedAt, runtimeUse, ...signature };
  });
  return { properties, assets, uses, algorithmUses, decisions };
}

export function cbomWebhookSignature(scope, rule, check, at, maxAgeSeconds) {
  if (rule?.profile !== 'signed-webhook') return null;
  const cutoff = new Date(at).toISOString();
  const record = check.decisions?.find(item => item.purpose === 'operation');
  const event = record?.decision;
  const current = check.evidence && check.probeReceivedAt && check.probeReceivedAt <= cutoff && check.expiresAt > cutoff &&
    record?.evidence && record.receivedAt && record.receivedAt <= cutoff && record.expiresAt > cutoff &&
    event?.operationSha256 === check.operationSha256 && evaluateDecision(rule, event, at, maxAgeSeconds) === 'accepted';
  const component = current && algorithmAsset(scope, webhookSignatureProfile, event.webhookSignatureAlgorithm, {});
  if (!component) return { coverage: { source: rule.source, status: 'unknown' }, component: null };
  return { coverage: { source: rule.source, status: 'observed', algorithm: event.webhookSignatureAlgorithm,
    algorithmRef: component['bom-ref'], operationSha256: event.operationSha256,
    probeReceiptSha256: hash(check.evidence), probeReceivedAt: check.probeReceivedAt,
    verifierReceiptSha256: hash(record.evidence), verifierReceivedAt: record.receivedAt }, component };
}

export function cbomArtifactRuntime(scope, rule, check, at, maxAgeSeconds) {
  if (rule?.profile !== 'artifact-signature') return null;
  const cutoff = new Date(at).toISOString();
  const probeCurrent = check.evidence && check.probeReceivedAt && check.probeReceivedAt <= cutoff && check.expiresAt > cutoff;
  const operation = currentDecision('operation');
  const control = currentDecision('retirement');
  const accepted = operation?.status === 'accepted' && operation.signerRef;
  const algorithm = accepted && algorithmAsset(scope, 'artifact-signature', operation.signatureAlgorithm, {});
  const assets = [];
  if (accepted) {
    assets.push({ type: 'file', name: 'Runtime artifact ' + operation.artifactRef.slice(-12), 'bom-ref': operation.artifactRef,
      properties: [property('source', 'signed-workflow-verifier')] });
    assets.push(asset('Runtime artifact signer ' + operation.signerRef.slice(-12), operation.signerRef,
      { assetType: 'related-crypto-material', relatedCryptoMaterialProperties: { type: 'public-key' } },
      [property('source', 'signed-workflow-verifier')]));
    if (algorithm) assets.push(algorithm);
  }
  const coverage = { source: rule.source, coverage: accepted ? 'observed' : 'unknown',
    algorithmCoverage: algorithm ? 'observed' : 'unknown',
    ...(operation && { operation }), ...(algorithm && { algorithmRef: algorithm['bom-ref'] }),
    ...(rule.retiredCredentialSha256 && { retirement: control?.status === 'policy-violation' ? 'still-accepted' :
      control?.status === 'rejected' ? 'rejected' : 'unknown', ...(control && { control }) }) };
  return { coverage, assets, uses: assets.map(item => item['bom-ref']) };

  function currentDecision(purpose) {
    if (!probeCurrent) return null;
    const record = check.decisions?.find(item => item.purpose === purpose);
    const event = record?.decision;
    if (!event || !record.evidence || !record.receivedAt || record.receivedAt > cutoff || record.expiresAt <= cutoff) return null;
    const status = evaluateDecision(rule, event, at, maxAgeSeconds);
    if (status === 'stale') return null;
    return { status, artifactRef: cbomReference(scope, 'runtime-artifact', event.artifactSha256),
      ...(event.credentialSha256 !== unknownArtifactSignerSha256 && { signerRef: cbomReference(scope, 'runtime-artifact-signer', event.credentialSha256) }),
      ...(event.artifactSignatureAlgorithm && { signatureAlgorithm: event.artifactSignatureAlgorithm }),
      receiptSha256: hash(record.evidence), receivedAt: record.receivedAt };
  }
}

export function cbomProbeReceipt(check) {
  if (!check.evidence) return { timing: 'missing' };
  return {
    timing: check.probeReceivedAt ? 'known' : 'unknown',
    probeSha256: hash(check.evidence),
    observedAt: check.observedAt,
    ...(check.probeReceivedAt && { receivedAt: check.probeReceivedAt }),
  };
}

export function cbomDelegatedIdentity(scope, rule, record, currentProbe) {
  if (rule?.profile !== 'delegated-action' || !rule.actorSha256) return null;
  const references = identity => ({
    actorRef: cbomReference(scope, 'delegated-agent', identity.actorSha256),
    principalRef: cbomReference(scope, 'represented-principal', identity.principalSha256),
  });
  const receipt = currentProbe && record?.decision && record.evidence && conclusiveVerifier.has(record.status) ?
    { ...references(record.decision), status: record.status, observedAt: record.decision.observedAt, receiptSha256: hash(record.evidence) } : null;
  return { ...references(rule), source: rule.source, coverage: receipt?.status === 'accepted' ? 'observed' : 'unknown',
    ...(receipt && { presented: receipt }) };
}

export function inventoryCbom(trust, topology, target, now = Date.now(), artifactInventory = { releases: [], truncated: false },
  managedKeys = [], includePeerReceipts = false, { workflowId = null } = {}) {
  const scope = trust.scope(target).selected.targetSha256;
  const certificates = workflowId === null ? topology.map(target).certificates : [];
  const workflows = trust.view(target, now, workflowId).workflows;
  const scoped = workflowId !== null;
  const selectedWorkflow = scoped ? workflows[0] : null;
  const workflowScope = selectedWorkflow && cbomWorkflowReference(scope, selectedWorkflow.id, selectedWorkflow.version,
    selectedWorkflow.policy, selectedWorkflow.monitoringSince);
  const ref = (kind, value) => cbomReference(scope, kind, value);
  const components = new Map();
  const dependencies = new Map();
  const services = [];
  const rows = [];
  const consumers = new Map();
  const managedVersions = new Map();
  const managedSources = new Map();
  const declarations = new Map();
  const mtlsReceipts = [];
  const tokenSignatures = workflows.some(workflow => Object.values(workflow.decisions ?? {}).some(rule => rule.profile === 'federated-session'));

  function addCertificate(item) {
    const reference = ref('certificate', item.sha256);
    const properties = (item.sources ?? []).map(source => property('source', source.kind + (source.coverage ? ':' + source.coverage : '')));
    if (item.keyType) properties.push(property('inventory:public-key-algorithm', item.keyType));
    if (item.rsaBits) properties.push(property('inventory:rsa-modulus-bits', item.rsaBits));
    const certificate = asset('X.509 ' + item.sha256.slice(0, 12), reference,
      { assetType: 'certificate', certificateProperties: { certificateFormat: 'X.509', ...(item.expiresAt && { notValidAfter: item.expiresAt }) } }, properties);
    certificate.hashes = [{ alg: 'SHA-256', content: item.sha256 }];
    components.set(reference, certificate);
    return certificate;
  }

  function addAlgorithm(purpose, value, detail) {
    const algorithm = algorithmAsset(scope, purpose, value, detail);
    if (!algorithm) return null;
    components.set(algorithm['bom-ref'], algorithm);
    return algorithm['bom-ref'];
  }

  function addUses(reference, values) {
    const uses = dependencies.get(reference) ?? new Set();
    for (const value of values.filter(Boolean)) uses.add(value);
    dependencies.set(reference, uses);
  }

  function recordDeclarations(pathRef, references) {
    if (!scoped || !references.length) return;
    const declared = declarations.get(pathRef) ?? new Set();
    for (const reference of references) declared.add(reference);
    declarations.set(pathRef, declared);
  }

  for (const item of certificates) addCertificate(item);
  for (const source of managedKeys) {
    const observation = source.observation;
    if (!observation) continue;
    const aws = source.kind === 'aws-kms';
    for (const version of observation.versions) {
      if (!version.fingerprint) continue;
      const reference = ref('managed-key', { source: source.id, version: version.version, fingerprint: version.fingerprint });
      managedSources.set(reference, source);
      const algorithmRef = addAlgorithm('managed-signing-key', version.algorithm ?? observation.algorithm, {});
      components.set(reference, asset('Managed public key ' + reference.slice(-12), reference,
        { assetType: 'related-crypto-material', relatedCryptoMaterialProperties: { type: 'public-key', algorithmRef } }, [
          property('source', (aws ? 'aws-kms:' : 'vault-transit:') + source.coverage),
          ...(aws ? [property('kms-state-coverage', version.stateCoverage),
            ...(version.stateCoverage === 'current' && ['current', 'partial'].includes(source.coverage) ? [property('kms-state', version.providerState)] : [])] :
            [property('key-version', version.version), property('vault-verification-floor', observation.minVerify)]),
          property('observed-at', observation.observedAt),
          property('key-version-retained', Boolean(version.retained)),
        ]));
      if (['current', 'partial'].includes(source.coverage)) {
        for (const identity of [version.fingerprint, version.jwkThumbprint]) {
          const references = managedVersions.get(identity) ?? new Set();
          references.add(reference);
          managedVersions.set(identity, references);
        }
      }
    }
  }
  for (const workflow of workflows) {
    const peerSources = workflow.runtimeStatus?.length ? trust.telemetry.verifiedPeers(workflow, scope, now, includePeerReceipts) : [];
    const bundleContext = { at: new Date(now).toISOString(), since: workflow.monitoringSince, maxAgeSeconds: workflow.maxAgeSeconds };
    const checks = workflow.health.paths.flatMap(item => pathChecks(item).map(check => ({ ...check, path: item.path })));
    for (const check of checks) {
      const probeReceipt = cbomProbeReceipt(check);
      const fresh = probeReceipt.timing === 'known' && Date.parse(check.expiresAt) > now;
      const transport = fresh ? check.transport : null;
      const enrollment = workflow.vantages?.[check.path.id]?.find(item => item.id === check.vantage)?.endpoint;
      const serverKey = cbomTlsServerKey(scope, enrollment, check.trust === 'accepted' ? transport : null);
      const ssh = enrollment?.operation === sshOperation ? {
        ...(enrollment.hostCaSha256 && { hostAuthority: true }),
        hostTrust: fresh ? (check.ssh?.hostTrust ?? 'unverified') : 'unverified',
        userTrust: fresh ? (check.ssh?.userTrust ?? 'unverified') : 'unverified',
        ...(fresh && check.ssh && { hostKey: check.ssh.hostKey, hostCertificate: check.ssh.hostCertificate, userCertificate: check.ssh.userCertificate }),
      } : null;
      const decisionRule = workflow.decisions?.[check.path.id];
      const artifactRuntime = cbomArtifactRuntime(scope, decisionRule, check, now, workflow.maxAgeSeconds);
      const webhookSignature = cbomWebhookSignature(scope, decisionRule, check, now, workflow.maxAgeSeconds);
      const federated = decisionRule?.profile === 'federated-session';
      const delegatedIdentity = cbomDelegatedIdentity(scope, decisionRule, check.decisions?.find(record => record.purpose === 'operation'),
        fresh && check.evidence && check.trust === 'accepted');
      const verifiers = (check.decisions ?? []).map(({ decision, purpose, status, observedAt, evidence }) => ({ purpose, status, observedAt,
        ...(decision && { profile: decision.profile, credential: decision.credentialSha256, artifact: decision.artifactSha256 ?? null }),
        ...(decision?.tokenSignatureAlgorithm && evidence && { tokenSignatureAlgorithm: decision.tokenSignatureAlgorithm, receiptSha256: hash(evidence) }),
      }));
      const peerEvidence = peerSources.filter(item => item.path === check.path.id && item.vantage === (check.vantage ?? null));
      const bundles = (workflow.consumerState ?? []).filter(({ rule }) =>
        rule.path === check.path.id && rule.vantage === (check.vantage ?? null)).flatMap(row => consumerBundles(row, bundleContext));
      const row = { workflow: workflow.name, from: check.path.from.name, to: check.path.to.name,
        status: check.status, observedAt: check.observedAt, probeReceipt, transport, verifiers, ...(ssh && { ssh }),
        ...(delegatedIdentity && { delegatedIdentity }),
        ...(artifactRuntime && { artifactRuntime: artifactRuntime.coverage }),
        ...(webhookSignature && { webhookSignature: webhookSignature.coverage }),
        ...(peerEvidence.length && { peerEvidence: peerEvidence.map(({ batches, ...source }) => source) }),
        ...(bundles.length && { bundles }),
        ...(check.vantage && { vantage: check.vantage }) };
      rows.push(row);
      const pathRef = ref('path', { workflow: workflow.id, path: check.path.id, ...(check.vantage && { vantage: check.vantage }) });
      const workflowPath = ref('workflow-path', { id: workflow.id, version: workflow.version, path: check.path.id });
      if (!consumers.has(workflowPath)) consumers.set(workflowPath, []);
      consumers.get(workflowPath).push(pathRef);
      const app = { name: 'Workflow path ' + pathRef.slice(-12), 'bom-ref': pathRef, properties: [
        property('workflow-revision', workflow.version),
        property('observer', check.vantage ? ref('observer', { workflow: workflow.id, path: check.path.id, vantage: check.vantage }) : 'default'),
        property('freshness-seconds', workflow.maxAgeSeconds),
        property('path-status', check.status),
        property(workflowProbeReceiptProfile, JSON.stringify(probeReceipt)),
        property('tls-coverage', transport ? 'observed' : ssh ? 'not-applicable' : 'unknown'),
        property(tlsAnchorCoverageProfile, ssh ? 'not-applicable' : transport?.trustAnchorSha256 ? 'observed' : 'unknown'),
        property(tlsServerKeyCoverageProfile, serverKey.coverage),
        ...(delegatedIdentity ? [property(delegatedIdentityProfile, JSON.stringify(delegatedIdentity))] : []),
      ] };
      services.push(app);
      for (const declaration of workflow.cbomDeclarations ?? []) {
        if (declaration.path !== check.path.id) continue;
        const references = declaration.assets.map(item => {
          const component = cbomDeclaredComponent(scope, item);
          const reference = component['bom-ref'];
          components.set(reference, component);
          return reference;
        });
        recordDeclarations(pathRef, references);
        app.properties.push({ name: cbomDeclarationProperty,
          value: JSON.stringify({ bomSha256: declaration.bomSha256, references }) });
      }
      if (ssh) {
        const projection = cbomSshComponents(scope, enrollment, fresh ? check.ssh : null, check.observedAt);
        recordDeclarations(pathRef, projection.assets.map(component => component['bom-ref']));
        app.properties.push(...projection.properties);
        if (projection.uses.length) addUses(pathRef, projection.uses);
        for (const component of projection.assets) {
          const reference = component['bom-ref'];
          if (!isSshHostKeyRef(reference) || keyDetail(component) >= keyDetail(components.get(reference))) {
            components.set(reference, component);
          }
        }
      }
      for (const bundle of bundles) {
        const reference = bundleRef(scope, bundle);
        recordDeclarations(pathRef, [reference]);
        if (!components.has(reference)) {
          const component = asset('CA trust bundle ' + bundle.digest.slice(0, 12), reference,
            { assetType: 'related-crypto-material', relatedCryptoMaterialProperties: { type: 'credential' } });
          component.hashes = [{ alg: 'SHA-256', content: bundle.digest }];
          components.set(reference, component);
        }
        const memberRefs = bundle.members.map(sha256 => {
          const member = ref('certificate', sha256);
          if (!components.has(member)) addCertificate({ sha256 });
          return member;
        });
        addUses(reference, memberRefs);
        app.properties.push(bundleProperty(reference, bundle));
        if (bundle.current) addUses(pathRef, [reference]);
      }
      for (const source of peerEvidence) {
        if (includePeerReceipts) mtlsReceipts.push({ pathRef, source: source.source, batches: source.batches });
        app.properties.push(property('mtls-source', source.source), property('mtls-source-coverage', JSON.stringify({
          source: source.source, status: source.status, truncated: source.truncated,
        })));
        for (const peer of source.peers) {
          const leaf = ref('certificate', peer.certificateSha256);
          const issuer = ref('certificate', peer.verifiedIssuerSha256);
          if (!components.has(leaf)) addCertificate({ sha256: peer.certificateSha256 });
          if (!components.has(issuer)) addCertificate({ sha256: peer.verifiedIssuerSha256 });
          app.properties.push(property('mtls-verified-peer', JSON.stringify({
            source: source.source, client: leaf, verifiedIssuer: issuer, observedAt: peer.observedAt,
          })));
          addUses(pathRef, [leaf, issuer]);
        }
      }
      const verifierProjection = cbomVerifierComponents(scope, verifiers, fresh && check.evidence, federated);
      recordDeclarations(pathRef, verifierProjection.assets.map(component => component['bom-ref']));
      app.properties.push(...verifierProjection.properties);
      for (const component of verifierProjection.assets) components.set(component['bom-ref'], component);
      for (const { credential, reference } of verifierProjection.uses) {
        addUses(pathRef, [reference, ...(managedVersions.get(credential) ?? [])]);
      }
      if (verifierProjection.algorithmUses.length) addUses(pathRef, verifierProjection.algorithmUses);
      if (webhookSignature) {
        const { component, coverage } = webhookSignature;
        app.properties.push(property(webhookSignatureProfile, JSON.stringify(coverage)));
        if (component) {
          components.set(coverage.algorithmRef, component);
          addUses(pathRef, [coverage.algorithmRef]);
        }
      }
      if (artifactRuntime) {
        app.properties.push(property(artifactRuntimeProfile, JSON.stringify(artifactRuntime.coverage)));
        for (const component of artifactRuntime.assets) components.set(component['bom-ref'], component);
        if (artifactRuntime.uses.length) addUses(pathRef, artifactRuntime.uses);
      }
      if (!transport || !check.identitySha256) continue;
      const certificateRef = ref('certificate', check.identitySha256);
      const certificate = components.get(certificateRef) ?? addCertificate({ sha256: check.identitySha256 });
      const { signature, assets } = cbomTlsComponents(scope, transport);
      for (const component of assets) components.set(component['bom-ref'], component);
      if (signature) certificate.cryptoProperties.certificateProperties.signatureAlgorithmRef = signature['bom-ref'];
      app.properties.push(property('source', 'signed-live-client-check'), property('observed-at', check.observedAt));
      addUses(pathRef, [certificateRef, ...assets.map(component => component['bom-ref'])]);
      if (serverKey.reference) {
        components.set(serverKey.reference, serverKey.component);
        app.properties.push({ name: tlsServerKeyProperty, value: serverKey.reference });
        addUses(pathRef, [serverKey.reference]);
      }
      if (transport.trustAnchorSha256) {
        const anchorRef = ref('certificate', transport.trustAnchorSha256);
        if (!components.has(anchorRef)) addCertificate({ sha256: transport.trustAnchorSha256 });
        app.properties.push(property('tls-trust-anchor', anchorRef));
        addUses(pathRef, [anchorRef]);
      }
    }
  }
  const artifactPath = ({ id, version, path }) => ref('workflow-path', { id, version, path });
  const artifactReleases = scoped ? artifactInventory.releases.filter(({ workflow }) => consumers.has(artifactPath(workflow))) : artifactInventory.releases;
  function addFile(sha256) {
    const reference = ref('artifact', sha256);
    if (!components.has(reference)) components.set(reference, { type: 'file', name: 'Build artifact ' + reference.slice(-12),
      'bom-ref': reference, properties: [] });
    return components.get(reference);
  }
  for (const { workflow, candidate, recovery, deployment } of artifactReleases) {
    const paths = consumers.get(artifactPath(workflow)) ?? [];
    for (const [role, admission] of [['candidate', candidate], ['recovery', recovery]]) {
      const file = addFile(admission.sha256);
      for (const pathRef of paths) recordDeclarations(pathRef, [file['bom-ref']]);
      file.properties.push(property('artifact-admission', [role, admission.reason, admission.observedAt].join(':')));
      if (!admission.signer) continue;
      const signer = ref('artifact-signer', admission.signer);
      if (!components.has(signer)) components.set(signer, asset('Artifact signer ' + signer.slice(-12), signer,
        { assetType: 'related-crypto-material', relatedCryptoMaterialProperties: { type: 'public-key' } },
        [property('use', 'artifact-signature'), property('source', 'signed-release-journal')]));
      if (['accepted', 'retired-signer'].includes(admission.reason)) {
        const algorithm = addAlgorithm('artifact-signature', 'Ed25519', {});
        addUses(file['bom-ref'], [signer, algorithm]);
      }
    }
    if (!deployment?.sha256) continue;
    const file = addFile(deployment.sha256);
    for (const pathRef of paths) recordDeclarations(pathRef, [file['bom-ref']]);
    file.properties.push(property('deployment-evidence', deployment.status + ':' + deployment.observedAt));
    if (deployment.status === 'observed') for (const consumer of paths) addUses(consumer, [file['bom-ref']]);
  }
  let reportedManagedKeys = managedKeys;
  if (scoped) {
    for (const service of services) {
      const declared = declarations.get(service['bom-ref']);
      if (declared) service.properties.push({ name: declaredAssetsProperty, value: JSON.stringify([...declared].sort()) });
    }
    const used = scopedAssetRefs(services, components, dependencies);
    reportedManagedKeys = [...new Set([...used].map(reference => managedSources.get(reference)).filter(Boolean))];
    for (const reference of components.keys()) {
      if (used.has(reference)) continue;
      components.delete(reference);
      dependencies.delete(reference);
    }
  }
  const covered = rows.filter(item => item.transport).length;
  const verifierChecks = rows.flatMap(row => row.verifiers);
  const sshRows = rows.filter(row => row.ssh);
  const coverage = { covered, required: rows.length, tlsRequired: rows.length - sshRows.length,
    sshRequired: sshRows.length, sshHostVerified: sshRows.filter(row => row.ssh.hostTrust === 'verified').length,
    sshUserVerified: sshRows.filter(row => row.ssh.userTrust === 'accepted').length, inventoryCertificates: certificates.length,
    verifierRequired: verifierChecks.length,
    verifierObserved: verifierChecks.filter(item => conclusiveVerifier.has(item.status)).length,
    releaseRecords: artifactReleases.length, releaseHistoryTruncated: artifactInventory.truncated,
    managedKeySources: reportedManagedKeys.length, managedKeySourcesCurrent: reportedManagedKeys.filter(source => source.coverage === 'current').length };
  const bom = { $schema: 'https://cyclonedx.org/schema/bom-1.6.schema.json', bomFormat: 'CycloneDX',
    specVersion: '1.6', serialNumber: 'urn:uuid:' + randomUUID(), version: 1,
    metadata: { timestamp: new Date(now).toISOString(), properties: [
      property('profile', 'tls-x509'), property('profile', tlsAnchorCoverageProfile), property('profile', tlsServerKeyCoverageProfile),
      property('profile', 'signed-verifier'), property('profile', 'signed-artifact-release'), property('target', scope),
      property('profile', workflowProbeReceiptProfile),
      ...(scoped ? [{ name: workflowScopeProperty, value: workflowScope }] : []),
      ...(tokenSignatures ? [property('profile', 'token-signature')] : []),
      ...(rows.some(row => row.delegatedIdentity) ? [property('profile', delegatedIdentityProfile)] : []),
      ...(rows.some(row => row.artifactRuntime) ? [property('profile', artifactRuntimeProfile)] : []),
      ...(rows.some(row => row.webhookSignature) ? [property('profile', webhookSignatureProfile)] : []),
      ...(coverage.sshRequired ? [property('profile', 'ssh-access'), property('ssh-required-paths', coverage.sshRequired),
        property('ssh-host-verified', coverage.sshHostVerified), property('ssh-user-verified', coverage.sshUserVerified)] : []),
      property('runtime-covered-paths', covered), property('required-paths', rows.length),
      property('unobserved-paths', rows.length - covered), property('required-verifier-decisions', coverage.verifierRequired),
      property('observed-verifier-decisions', coverage.verifierObserved), property('artifact-release-records', coverage.releaseRecords),
      property('artifact-release-history-truncated', coverage.releaseHistoryTruncated),
      property('managed-key-sources', coverage.managedKeySources),
      property('current-managed-key-sources', coverage.managedKeySourcesCurrent),
    ] },
    components: [...components.values()], services, dependencies: [...dependencies].map(([ref, values]) => ({ ref, dependsOn: [...values] })) };
  assertCycloneDxSchema(bom);
  return { coverage, rows, artifactReleases, ...(includePeerReceipts && { mtlsReceipts }), bom };
}

export function signCbom(bom, scope, mtlsReceipts, coordinatorBuild, { workflowHealthSha256, consumerEvidence } = {}) {
  return seal({ schemaVersion: 1, kind: 'trust-cbom', at: bom.metadata.timestamp,
    targetSha256: scope.selected.targetSha256, environment: scope.selected.environment, bom,
    ...(mtlsReceipts !== undefined && { mtlsReceipts }), ...(coordinatorBuild && { coordinatorBuild }),
    ...(workflowHealthSha256 !== undefined && { workflowHealthSha256 }),
    ...(consumerEvidence !== undefined && { consumerEvidence }) }, scope.privateKey);
}

export function captureWorkflowCbom(trust, target, workflowId, inventory, now) {
  const health = trust.healthReport(target, workflowId, now);
  const consumerEvidence = trust.workflow(target, workflowId).consumers?.length ?
    trust.consumerReport(target, workflowId, now, { includeFirstUse: false }).evidence : undefined;
  const document = signCbom(inventory.bom, trust.scope(target), inventory.mtlsReceipts, trust.coordinatorBuild,
    { workflowHealthSha256: hash(health), consumerEvidence });
  return { schemaVersion: 1, kind: workflowCbomEvidenceKind, inventory: document, health };
}

function verifyCbomBundles(payload, scope, components, dependencies) {
  const { bom, targetSha256, consumerEvidence } = payload;
  assert.ok(payload.workflowHealthSha256, 'CBOM bundle receipts require a bound workflow export');
  const { payload: report } = openSignedEnvelope(consumerEvidence, 'trust-consumer-report', [scope.coordinator]);
  verifyConsumerReport(report, scope);
  assert.equal(report.at, payload.at, 'CBOM and consumer evidence have different capture times');
  assert.equal(cbomWorkflowScope(bom), cbomWorkflowReference(targetSha256, report.workflow, report.version, report.policy, report.since),
    'CBOM consumer evidence belongs to a different workflow scope');
  assert.deepEqual(report.coordinatorBuild, payload.coordinatorBuild, 'CBOM and consumer evidence identify different coordinator builds');

  const pathRef = (path, vantage) => cbomReference(targetSha256, 'path', { workflow: report.workflow, path, ...(vantage && { vantage }) });
  const byPath = new Map(report.paths.flatMap(path =>
    (report.requiredLocations?.[path]?.map(location => location.id) ?? [null]).map(vantage => [pathRef(path, vantage), []])));
  const gaps = [];
  for (const row of report.consumers) {
    const { id, path, vantage, store } = row.rule;
    const entries = byPath.get(pathRef(path, vantage));
    assert.ok(entries, 'CBOM consumer evidence belongs to a different observer');
    const bundles = consumerBundles(row, report);
    entries.push(...bundles);
    if (bundleStores.includes(store) && !bundles.some(bundle => bundle.current)) {
      gaps.push({ consumer: id, path, observer: vantage, load: row.stages.loaded.status, use: row.stages.exercised.status });
    }
  }
  assert.deepEqual(new Set(bom.services.map(service => service['bom-ref'])), new Set(byPath.keys()),
    'CBOM observer scope differs from signed consumer evidence');

  const bundleRefs = refs => refs.filter(reference => reference.startsWith('urn:trustspan:trust-bundle:')).sort();
  let verified = 0;
  let current = 0;
  let declaredOnly = 0;
  function verifyAsset(reference, digest, type) {
    const component = components.get(reference);
    assert.ok(component?.cryptoProperties?.assetType === type && component.hashes?.some(item => item.alg === 'SHA-256' && item.content === digest),
      'CBOM bundle or member fingerprint differs from signed consumer evidence');
  }
  for (const service of bom.services) {
    const reference = service['bom-ref'];
    const bundles = byPath.get(reference);
    const pairs = bundles.map(bundle => [bundleRef(targetSha256, bundle), bundle]);
    assert.deepEqual(service.properties.filter(item => item.name === caBundleProperty).map(item => item.value).sort(),
      pairs.map(([ref, bundle]) => bundleProperty(ref, bundle).value).sort(), 'CBOM CA bundle provenance differs from signed consumer evidence');
    const declarations = service.properties.filter(item => item.name === declaredAssetsProperty);
    assert.ok(declarations.length <= 1, 'Duplicate CBOM workflow asset declarations');
    assert.deepEqual(bundleRefs(declarations.length ? JSON.parse(declarations[0].value) : []), [...new Set(pairs.map(([ref]) => ref))].sort(),
      'CBOM CA bundle declarations differ from signed consumer evidence');
    assert.deepEqual(bundleRefs(dependencies.get(reference) ?? []), [...new Set(pairs.filter(([, bundle]) => bundle.current)
      .map(([ref]) => ref))].sort(), 'CBOM active CA bundle dependencies differ from signed consumer evidence');
    for (const [ref, bundle] of pairs) {
      verifyAsset(ref, bundle.digest, 'related-crypto-material');
      const members = bundle.members.map(digest => {
        const member = cbomReference(targetSha256, 'certificate', digest);
        verifyAsset(member, digest, 'certificate');
        return member;
      });
      assert.deepEqual([...(dependencies.get(ref) ?? [])].sort(), members.sort(), 'CBOM CA bundle membership differs from signed consumer evidence');
      verified++;
      if (bundle.current) current++;
      if (bundle.sources.length === 1 && bundle.sources[0] === 'declared') declaredOnly++;
    }
  }
  return { verified, current, declaredOnly, gaps };
}

export function verifyCbom(payload, scope) {
  if (Object.hasOwn(payload, 'coordinatorBuild')) validateCoordinatorBuild(payload.coordinatorBuild);
  const { bom } = payload;
  assert.equal(payload.schemaVersion, 1);
  assert.equal(payload.targetSha256, scope.selected.targetSha256);
  assert.equal(payload.environment, scope.selected.environment);
  assert.equal(bom.bomFormat, 'CycloneDX');
  assert.equal(bom.specVersion, '1.6');
  assertCycloneDxSchema(bom);
  assert.equal(bom.metadata.timestamp, payload.at);
  const metadata = new Map(bom.metadata.properties.map(({ name, value }) => [name, value]));
  assert.equal(metadata.get('trustspan:target'), payload.targetSha256);
  const workflowScope = cbomWorkflowScope(bom);
  const components = new Map(bom.components.map(item => [item['bom-ref'], item]));
  const dependencies = new Map(bom.dependencies.map(item => [item.ref, item.dependsOn]));
  let bundleCoverage;
  if (Object.hasOwn(payload, 'workflowHealthSha256')) {
    assert.ok(workflowScope, 'Bound workflow health requires a workflow-scoped CBOM');
    assert.match(payload.workflowHealthSha256, sha256, 'Invalid workflow health digest');
  }
  if (Object.hasOwn(payload, 'consumerEvidence')) assert.ok(workflowScope, 'CBOM bundle receipts require a workflow scope');
  if (workflowScope !== undefined) {
    assert.equal(bom.metadata.properties.filter(item => item.name === workflowScopeProperty).length, 1, 'Duplicate CBOM workflow scope');
    assert.match(workflowScope, /^urn:trustspan:workflow:[a-f0-9]{64}$/, 'Invalid CBOM workflow scope');
    const used = scopedAssetRefs(bom.services, components, dependencies);
    const serviceRefs = new Set(bom.services.map(service => service['bom-ref']));
    assert.ok(used.size === bom.components.length && [...dependencies.keys()].every(ref => used.has(ref) || serviceRefs.has(ref)),
      'Workflow CBOM contains assets outside its declared services');
    if (Object.hasOwn(payload, 'consumerEvidence')) {
      assert.ok(serviceRefs.size === bom.services.length && dependencies.size === bom.dependencies.length, 'Duplicate CBOM service or dependency reference');
      bundleCoverage = verifyCbomBundles(payload, scope, components, dependencies);
    }
  }
  assert.equal(metadata.get('trustspan:required-paths'), String(bom.services.length));
  const delegationProfiles = bom.metadata.properties.filter(item => item.name === 'trustspan:profile' && item.value === delegatedIdentityProfile);
  const identityCounts = bom.services.map(service => service.properties.filter(item => item.name === delegatedIdentityProperty).length);
  assert.ok(identityCounts.every(count => count <= 1), 'Duplicate CBOM delegated identity on a workflow path');
  assert.equal(delegationProfiles.length, identityCounts.some(count => count > 0) ? 1 : 0,
    'CBOM delegated identity profile differs from the included paths');
  const states = bom.services.map(service => service.properties.find(item => item.name === 'trustspan:tls-coverage')?.value);
  assert.ok(states.every(state => ['observed', 'unknown', 'not-applicable'].includes(state)), 'Missing TLS coverage classification');
  const receiptProfiles = bom.metadata.properties.filter(item => item.name === 'trustspan:profile' && item.value === workflowProbeReceiptProfile);
  assert.ok(receiptProfiles.length <= 1, 'Duplicate CBOM workflow probe receipt profile');
  for (const [index, service] of bom.services.entries()) {
    const receipts = service.properties.filter(item => item.name === workflowProbeReceiptProperty);
    assert.equal(receipts.length, receiptProfiles.length, 'CBOM workflow probe receipt differs from the inventory profile');
    if (!receipts.length) continue;
    const receipt = JSON.parse(receipts[0].value);
    const { timing, observedAt, receivedAt, probeSha256 } = receipt;
    assert.ok(['known', 'unknown', 'missing'].includes(timing), 'Invalid CBOM workflow probe receipt timing');
    requireShape(receipt, ['timing', ...(timing !== 'missing' ? ['probeSha256', 'observedAt'] : []),
      ...(timing === 'known' ? ['receivedAt'] : [])]);
    if (timing !== 'missing') {
      assert.match(probeSha256, sha256);
      const observed = Date.parse(observedAt);
      assert.ok(Number.isFinite(observed) && observedAt === new Date(observed).toISOString() && observedAt <= payload.at,
        'CBOM workflow probe observation is outside the capture cutoff');
      if (timing === 'known') {
        const received = Date.parse(receivedAt);
        assert.ok(Number.isFinite(received) && receivedAt === new Date(received).toISOString() &&
          receivedAt <= payload.at && observed <= received + 5000, 'CBOM workflow probe receipt is outside the capture cutoff');
      }
    }
    assert.ok(states[index] !== 'observed' || timing === 'known', 'CBOM claims TLS coverage without a known probe receipt time');
  }
  const anchorProfiles = bom.metadata.properties.filter(item => item.name === 'trustspan:profile' && item.value === tlsAnchorCoverageProfile);
  assert.ok(anchorProfiles.length <= 1, 'Duplicate CBOM TLS trust anchor coverage profile');
  for (const [index, service] of bom.services.entries()) {
    const projection = service.properties.filter(item => item.name === tlsAnchorCoverageProperty).map(item => item.value);
    const hasAnchor = service.properties.some(item => item.name === 'trustspan:tls-trust-anchor');
    const classification = states[index] === 'not-applicable' ? 'not-applicable' : hasAnchor ? 'observed' : 'unknown';
    assert.deepEqual(projection, anchorProfiles.length ? [classification] : [], 'Invalid CBOM TLS trust anchor coverage');
  }
  const serverKeyProfiles = bom.metadata.properties.filter(item => item.name === 'trustspan:profile' && item.value === tlsServerKeyCoverageProfile);
  assert.ok(serverKeyProfiles.length <= 1, 'Duplicate CBOM TLS server key profile');
  if (serverKeyProfiles.length) assert.equal(receiptProfiles.length, 1, 'CBOM TLS server key coverage requires recorded probe receipts');
  const serverKeyRef = /^urn:trustspan:tls-server-key:[a-f0-9]{64}$/;
  const serverKeys = bom.components.filter(item => serverKeyRef.test(item['bom-ref']));
  const observedKeys = new Set();
  for (const [index, service] of bom.services.entries()) {
    const coverage = service.properties.filter(item => item.name === 'trustspan:' + tlsServerKeyCoverageProfile).map(item => item.value);
    const references = service.properties.filter(item => item.name === tlsServerKeyProperty).map(item => item.value);
    const uses = (dependencies.get(service['bom-ref']) ?? []).filter(ref => serverKeyRef.test(ref));
    assert.ok(coverage.length === serverKeyProfiles.length &&
      coverage.every(state => ['observed', 'unknown', 'not-applicable'].includes(state)), 'Invalid CBOM TLS server key coverage');
    assert.equal(references.length, coverage[0] === 'observed' ? 1 : 0, 'Invalid CBOM TLS server key reference');
    assert.deepEqual(references, uses, 'CBOM service and TLS server key dependency differ');
    for (const ref of references) {
      const key = components.get(ref);
      assert.ok(states[index] === 'observed' && key?.type === 'cryptographic-asset' &&
        key.cryptoProperties?.assetType === 'related-crypto-material' &&
        key.cryptoProperties.relatedCryptoMaterialProperties?.type === 'public-key', 'Invalid CBOM TLS server key asset');
      observedKeys.add(ref);
    }
  }
  assert.equal(observedKeys.size, serverKeys.length, 'Duplicate or unreferenced CBOM TLS server key');
  const importedComponents = bom.components.filter(item => declaredCbomRef.test(item['bom-ref']));
  const imported = new Set();
  for (const service of bom.services) {
    const sources = service.properties.filter(item => item.name === cbomDeclarationProperty).map(item => JSON.parse(item.value));
    assert.ok(sources.length <= 8 && new Set(sources.map(item => item.bomSha256)).size === sources.length, 'Invalid CycloneDX declarations');
    const declarations = service.properties.find(item => item.name === declaredAssetsProperty);
    const declaredRefs = new Set(declarations ? JSON.parse(declarations.value).filter(ref => declaredCbomRef.test(ref)) : []);
    const serviceImports = new Set();
    for (const source of sources) {
      requireShape(source, ['bomSha256', 'references']);
      assert.match(source.bomSha256, sha256);
      assert.ok(Array.isArray(source.references) && source.references.length && source.references.length <= 24 &&
        new Set(source.references).size === source.references.length, 'Invalid CycloneDX declaration component list');
      for (const ref of source.references) {
        assert.ok(declaredCbomRef.test(ref) && components.has(ref), 'CycloneDX declaration component is missing');
        serviceImports.add(ref);
        imported.add(ref);
      }
    }
    if (workflowScope !== undefined) assert.deepEqual(serviceImports, declaredRefs, 'CycloneDX imports differ from workflow declarations');
  }
  assert.equal(imported.size, importedComponents.length, 'Duplicate or unreferenced CycloneDX declaration component');
  assert.ok(bom.dependencies.every(edge => !edge.dependsOn.some(ref => declaredCbomRef.test(ref))),
    'Imported CycloneDX declarations cannot be runtime dependencies');
  const covered = states.filter(state => state === 'observed').length;
  assert.equal(metadata.get('trustspan:runtime-covered-paths'), String(covered));
  assert.equal(metadata.get('trustspan:unobserved-paths'), String(bom.services.length - covered));
  const ssh = bom.services.filter((_, index) => states[index] === 'not-applicable');
  const sshHostVerified = ssh.filter(service => service.properties.some(item => item.name === 'trustspan:ssh-host-check' && item.value === 'verified')).length;
  const sshUserVerified = ssh.filter(service => service.properties.some(item => item.name === 'trustspan:ssh-user-check' && item.value === 'accepted')).length;
  if (ssh.length || metadata.has('trustspan:ssh-required-paths')) {
    assert.equal(metadata.get('trustspan:ssh-required-paths'), String(ssh.length), 'CBOM SSH enrollment count differs from the included paths');
    assert.equal(metadata.get('trustspan:ssh-host-verified'), String(sshHostVerified), 'CBOM SSH host count differs from the included paths');
    assert.equal(metadata.get('trustspan:ssh-user-verified'), String(sshUserVerified), 'CBOM SSH user count differs from the included paths');
  }
  const verifierChecks = bom.services.flatMap(service => service.properties.filter(item => item.name === 'trustspan:verifier-coverage')
    .map(item => item.value.split(':')[1]));
  if (verifierChecks.length || metadata.has('trustspan:required-verifier-decisions')) {
    assert.equal(metadata.get('trustspan:required-verifier-decisions'), String(verifierChecks.length),
      'CBOM verifier decision count differs from the included paths');
    assert.equal(metadata.get('trustspan:observed-verifier-decisions'),
      String(verifierChecks.filter(status => conclusiveVerifier.has(status)).length), 'CBOM observed decision count differs from the included paths');
  }
  return { kind: payload.kind, targetSha256: payload.targetSha256, environment: payload.environment,
    at: payload.at, required: bom.services.length, covered, tlsUnknown: states.filter(state => state === 'unknown').length,
    ...(workflowScope !== undefined && { workflowScope }),
    ...(bundleCoverage && { consumerBundles: bundleCoverage }),
    ...(ssh.length && { sshRequired: ssh.length, sshHostVerified, sshUserVerified }),
    bomSha256: hash(bom) };
}
