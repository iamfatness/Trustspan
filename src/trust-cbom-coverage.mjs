import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { openSignedEnvelope } from './operator-evidence.mjs';
import { verificationScope } from './release-journal.mjs';
import { hash } from './release-state.mjs';
import { cbomReference, cbomTlsComponents } from './trust-cbom.mjs';
import { sshOperation } from './trust-ssh.mjs';
import { pathChecks } from './trust-vantages.mjs';
import { verifyTrustExport } from './trust-verify.mjs';

export function verifyCbomCoverage(inventory, health, scope, now = Date.now()) {
  function verify(document, kind) {
    verifyTrustExport(document, kind, scope, new Map(), now);
    return openSignedEnvelope(document, kind, [scope.coordinator]).payload;
  }
  const { bom, at, targetSha256 } = verify(inventory, 'trust-cbom');
  const snapshot = verify(health, 'workflow-health');
  const millis = Date.parse(at);
  const freshnessSeconds = snapshot.maxAgeSeconds;
  assert.ok(millis >= Date.parse(snapshot.at) && millis < Date.parse(snapshot.at) + freshnessSeconds * 1000,
    'Export the CBOM after signed workflow health within the workflow freshness window');
  const ref = (kind, value) => cbomReference(targetSha256, kind, value);
  const services = new Map(bom.services.map(service => [service['bom-ref'], service]));
  assert.equal(services.size, bom.services.length, 'Duplicate CBOM path reference');
  const components = new Map(bom.components.map(component => [component['bom-ref'], component]));
  assert.equal(components.size, bom.components.length, 'Duplicate CBOM component reference');
  const dependencies = new Map(bom.dependencies.map(dependency => [dependency.ref, dependency.dependsOn]));
  assert.equal(dependencies.size, bom.dependencies.length, 'Duplicate CBOM dependency reference');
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

    const sameObservation = check.evidence && Date.parse(check.expiresAt) > millis;
    const transport = sameObservation ? check.transport : null;
    const ssh = snapshot.vantages?.[binding.path]?.find(item => item.id === check.vantage)?.endpoint?.operation === sshOperation;
    const tlsCoverage = transport ? 'observed' : ssh ? 'not-applicable' : 'unknown';
    assert.equal(property('tls-coverage'), tlsCoverage, 'CBOM TLS coverage differs from signed health');
    const uses = dependencies.get(pathRef) ?? [];
    const tlsUses = uses.filter(reference => reference.startsWith('urn:trustspan:tls:') ||
      components.get(reference)?.cryptoProperties?.protocolProperties?.type === 'tls');
    if (transport) {
      assert.equal(property('source'), 'signed-live-client-check', 'CBOM TLS source does not identify the signed probe');
      assert.equal(property('observed-at'), check.observedAt, 'CBOM TLS timestamp differs from signed health');
      const certificateRef = ref('certificate', check.identitySha256);
      const { signature, tls, assets } = cbomTlsComponents(targetSha256, transport);
      const expectedRefs = [certificateRef, ...assets.map(asset => asset['bom-ref'])];
      assert.ok(expectedRefs.every(reference => uses.includes(reference) && components.has(reference)),
        'CBOM path is missing cryptographic assets from the signed TLS probe');
      assert.deepEqual(tlsUses, [tls['bom-ref']], 'CBOM path has unexpected TLS protocol dependencies');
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
    }
    return { path: binding.path, observer: check.vantage ?? null, supportGroup: item.owner?.id ?? null,
      ownerSource: item.ownerSource ?? null, tlsCoverage,
      ...(transport && { observedAt: check.observedAt, certificateSha256: check.identitySha256, transport }) };
  }));
  return { targetSha256, environment: scope.selected.environment, workflow: snapshot.workflow, workflowRevision: snapshot.version,
    policy: snapshot.policy, at, healthAt: snapshot.at, freshnessSeconds, requiredPairs: pairs.length,
    observedPairs: pairs.filter(pair => pair.tlsCoverage === 'observed').length,
    unknownPairs: pairs.filter(pair => pair.tlsCoverage === 'unknown').length, pairs,
    evidenceSha256: { inventory: hash(inventory), health: hash(health) } };
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  try {
    const [inventory, health, verification, ...extra] = process.argv.slice(2);
    assert.ok(inventory && health && verification && !extra.length,
      'Usage: node src/trust-cbom-coverage.mjs cbom.json workflow-health.json verification.json');
    const read = file => JSON.parse(readFileSync(file, 'utf8'));
    console.log(JSON.stringify(verifyCbomCoverage(read(inventory), read(health), verificationScope(read(verification)))));
  } catch (error) {
    console.error(error.message.split('\n')[0]);
    process.exitCode = 2;
  }
}
