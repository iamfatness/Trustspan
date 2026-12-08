import { randomUUID } from 'node:crypto';
import assert from 'node:assert/strict';
import { validateCoordinatorBuild } from './coordinator-build.mjs';
import { seal } from './operator-evidence.mjs';
import { hash } from './release-state.mjs';
import { pathChecks } from './trust-vantages.mjs';
import { sshOperation } from './trust-ssh.mjs';
import { consumerBundles } from './trust-consumers.mjs';

const property = (name, value) => ({ name: 'trustspan:' + name, value: String(value) });
const conclusiveVerifier = new Set(['accepted', 'denied', 'rejected', 'policy-violation']);
const asset = (name, reference, cryptoProperties, properties = []) =>
  ({ type: 'cryptographic-asset', name, 'bom-ref': reference, cryptoProperties, ...(properties.length && { properties }) });
export const cbomReference = (scope, kind, value) => 'urn:trustspan:' + kind + ':' + hash({ scope, value });

function algorithmAsset(scope, purpose, value, detail) {
  if (!value) return null;
  const kind = purpose === 'token-signature' ? purpose : 'algorithm';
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

export function inventoryCbom(trust, topology, target, now = Date.now(), artifactInventory = { releases: [], truncated: false },
  managedKeys = [], includePeerReceipts = false) {
  const scope = trust.scope(target).selected.targetSha256;
  const inventory = topology.map(target);
  const workflows = trust.view(target, now).workflows;
  const ref = (kind, value) => cbomReference(scope, kind, value);
  const components = new Map();
  const dependencies = new Map();
  const services = [];
  const rows = [];
  const consumers = new Map();
  const managedVersions = new Map();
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

  for (const item of inventory.certificates) addCertificate(item);
  for (const source of managedKeys) {
    const observation = source.observation;
    if (!observation) continue;
    const aws = source.kind === 'aws-kms';
    for (const version of observation.versions) {
      if (!version.fingerprint) continue;
      const reference = ref('managed-key', { source: source.id, version: version.version, fingerprint: version.fingerprint });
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
      const fresh = Date.parse(check.expiresAt) > now;
      const transport = fresh ? check.transport : null;
      const enrollment = workflow.vantages?.[check.path.id]?.find(item => item.id === check.vantage)?.endpoint;
      const ssh = enrollment?.operation === sshOperation ? {
        ...(enrollment.hostCaSha256 && { hostAuthority: true }),
        hostTrust: fresh ? (check.ssh?.hostTrust ?? 'unverified') : 'unverified',
        userTrust: fresh ? (check.ssh?.userTrust ?? 'unverified') : 'unverified',
        ...(fresh && check.ssh && { hostKey: check.ssh.hostKey, hostCertificate: check.ssh.hostCertificate, userCertificate: check.ssh.userCertificate }),
      } : null;
      const federated = workflow.decisions?.[check.path.id]?.profile === 'federated-session';
      const verifiers = (check.decisions ?? []).map(({ decision, purpose, status, observedAt, evidence }) => ({ purpose, status, observedAt,
        ...(decision && { profile: decision.profile, credential: decision.credentialSha256, artifact: decision.artifactSha256 ?? null }),
        ...(decision?.tokenSignatureAlgorithm && evidence && { tokenSignatureAlgorithm: decision.tokenSignatureAlgorithm, receiptSha256: hash(evidence) }),
      }));
      const peerEvidence = peerSources.filter(item => item.path === check.path.id && item.vantage === (check.vantage ?? null));
      const bundles = (workflow.consumerState ?? []).filter(({ rule }) =>
        rule.path === check.path.id && rule.vantage === (check.vantage ?? null)).flatMap(row => consumerBundles(row, bundleContext));
      const row = { workflow: workflow.name, from: check.path.from.name, to: check.path.to.name,
        status: check.status, observedAt: check.observedAt, transport, verifiers, ...(ssh && { ssh }),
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
        property('tls-coverage', transport ? 'observed' : ssh ? 'not-applicable' : 'unknown'),
      ] };
      services.push(app);
      if (ssh) {
        const projection = cbomSshComponents(scope, enrollment, fresh ? check.ssh : null, check.observedAt);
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
        const reference = ref('trust-bundle', { digest: bundle.digest, members: bundle.members });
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
        app.properties.push(property('ca-bundle', JSON.stringify({
          ref: reference, consumer: bundle.consumer, sources: bundle.sources, current: bundle.current,
        })));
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
      app.properties.push(...verifierProjection.properties);
      for (const component of verifierProjection.assets) components.set(component['bom-ref'], component);
      for (const { credential, reference } of verifierProjection.uses) {
        addUses(pathRef, [reference, ...(managedVersions.get(credential) ?? [])]);
      }
      if (verifierProjection.algorithmUses.length) addUses(pathRef, verifierProjection.algorithmUses);
      if (!transport || !check.identitySha256) continue;
      const certificateRef = ref('certificate', check.identitySha256);
      const certificate = components.get(certificateRef) ?? addCertificate({ sha256: check.identitySha256 });
      const { signature, assets } = cbomTlsComponents(scope, transport);
      for (const component of assets) components.set(component['bom-ref'], component);
      if (signature) certificate.cryptoProperties.certificateProperties.signatureAlgorithmRef = signature['bom-ref'];
      app.properties.push(property('source', 'signed-live-client-check'), property('observed-at', check.observedAt));
      addUses(pathRef, [certificateRef, ...assets.map(component => component['bom-ref'])]);
    }
  }
  const artifactReleases = artifactInventory.releases;
  function addFile(sha256) {
    const reference = ref('artifact', sha256);
    if (!components.has(reference)) components.set(reference, { type: 'file', name: 'Build artifact ' + reference.slice(-12),
      'bom-ref': reference, properties: [] });
    return components.get(reference);
  }
  for (const { workflow, candidate, recovery, deployment } of artifactReleases) {
    for (const [role, admission] of [['candidate', candidate], ['recovery', recovery]]) {
      const file = addFile(admission.sha256);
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
    file.properties.push(property('deployment-evidence', deployment.status + ':' + deployment.observedAt));
    const workflowPath = ref('workflow-path', { id: workflow.id, version: workflow.version, path: workflow.path });
    if (deployment.status === 'observed') for (const consumer of consumers.get(workflowPath) ?? []) addUses(consumer, [file['bom-ref']]);
  }
  const covered = rows.filter(item => item.transport).length;
  const verifierChecks = rows.flatMap(row => row.verifiers);
  const sshRows = rows.filter(row => row.ssh);
  const coverage = { covered, required: rows.length, tlsRequired: rows.length - sshRows.length,
    sshRequired: sshRows.length, sshHostVerified: sshRows.filter(row => row.ssh.hostTrust === 'verified').length,
    sshUserVerified: sshRows.filter(row => row.ssh.userTrust === 'accepted').length, inventoryCertificates: inventory.certificates.length,
    verifierRequired: verifierChecks.length,
    verifierObserved: verifierChecks.filter(item => conclusiveVerifier.has(item.status)).length,
    releaseRecords: artifactReleases.length, releaseHistoryTruncated: artifactInventory.truncated,
    managedKeySources: managedKeys.length, managedKeySourcesCurrent: managedKeys.filter(source => source.coverage === 'current').length };
  return { coverage, rows, artifactReleases, ...(includePeerReceipts && { mtlsReceipts }),
    bom: { $schema: 'https://cyclonedx.org/schema/bom-1.6.schema.json', bomFormat: 'CycloneDX',
    specVersion: '1.6', serialNumber: 'urn:uuid:' + randomUUID(), version: 1,
    metadata: { timestamp: new Date(now).toISOString(), properties: [property('profile', 'tls-x509'), property('profile', 'signed-verifier'),
      property('profile', 'signed-artifact-release'), property('target', scope),
      ...(tokenSignatures ? [property('profile', 'token-signature')] : []),
      ...(coverage.sshRequired ? [property('profile', 'ssh-access'), property('ssh-required-paths', coverage.sshRequired),
        property('ssh-host-verified', coverage.sshHostVerified), property('ssh-user-verified', coverage.sshUserVerified)] : []),
      property('runtime-covered-paths', covered), property('required-paths', rows.length),
      property('unobserved-paths', rows.length - covered), property('required-verifier-decisions', coverage.verifierRequired),
      property('observed-verifier-decisions', coverage.verifierObserved), property('artifact-release-records', coverage.releaseRecords),
      property('artifact-release-history-truncated', coverage.releaseHistoryTruncated),
      property('managed-key-sources', coverage.managedKeySources),
      property('current-managed-key-sources', coverage.managedKeySourcesCurrent)] },
    components: [...components.values()], services, dependencies: [...dependencies].map(([ref, values]) => ({ ref, dependsOn: [...values] })) } };
}

export function signCbom(bom, scope, mtlsReceipts, coordinatorBuild) {
  return seal({ schemaVersion: 1, kind: 'trust-cbom', at: bom.metadata.timestamp,
    targetSha256: scope.selected.targetSha256, environment: scope.selected.environment, bom,
    ...(mtlsReceipts !== undefined && { mtlsReceipts }), ...(coordinatorBuild && { coordinatorBuild }) }, scope.privateKey);
}

export function verifyCbom(payload, scope) {
  if (Object.hasOwn(payload, 'coordinatorBuild')) validateCoordinatorBuild(payload.coordinatorBuild);
  const { bom } = payload;
  assert.equal(payload.schemaVersion, 1);
  assert.equal(payload.targetSha256, scope.selected.targetSha256);
  assert.equal(payload.environment, scope.selected.environment);
  assert.equal(bom.bomFormat, 'CycloneDX');
  assert.equal(bom.specVersion, '1.6');
  assert.equal(bom.metadata.timestamp, payload.at);
  const metadata = new Map(bom.metadata.properties.map(({ name, value }) => [name, value]));
  assert.equal(metadata.get('trustspan:target'), payload.targetSha256);
  assert.equal(metadata.get('trustspan:required-paths'), String(bom.services.length));
  const states = bom.services.map(service => service.properties.find(item => item.name === 'trustspan:tls-coverage')?.value);
  assert.ok(states.every(state => ['observed', 'unknown', 'not-applicable'].includes(state)), 'Missing TLS coverage classification');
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
    ...(ssh.length && { sshRequired: ssh.length, sshHostVerified, sshUserVerified }),
    bomSha256: hash(bom) };
}
