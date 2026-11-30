import { randomUUID } from 'node:crypto';
import { hash } from './release-state.mjs';
import { pathChecks } from './trust-vantages.mjs';

const property = (name, value) => ({ name: 'trustspan:' + name, value: String(value) });
const asset = (name, reference, cryptoProperties, properties = []) =>
  ({ type: 'cryptographic-asset', name, 'bom-ref': reference, cryptoProperties, ...(properties.length && { properties }) });

export function inventoryCbom(trust, topology, target, now = Date.now()) {
  const scope = trust.scope(target).selected.targetSha256;
  const inventory = topology.map(target);
  const workflows = trust.view(target, now).workflows;
  const ref = (kind, value) => 'urn:trustspan:' + kind + ':' + hash({ scope, value });
  const components = new Map();
  const dependencies = new Map();
  const services = [];
  const rows = [];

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
    if (!value) return null;
    const reference = ref('algorithm', { purpose, value, detail });
    components.set(reference, asset(value, reference, { assetType: 'algorithm', ...(purpose === 'certificate-signature' && { oid: value }) },
      [property('use', purpose), ...Object.entries(detail).filter(([, content]) => content != null).map(([name, content]) => property(name, content))]));
    return reference;
  }

  for (const item of inventory.certificates) addCertificate(item);
  for (const workflow of workflows) {
    const checks = workflow.health.paths.flatMap(item => pathChecks(item).map(check => ({ ...check, path: item.path })));
    for (const check of checks) {
      const transport = check.status === 'unverified' ? null : check.transport;
      const row = { workflow: workflow.name, from: check.path.from.name, to: check.path.to.name,
        status: check.status, observedAt: check.observedAt, transport, ...(check.vantage && { vantage: check.vantage }) };
      rows.push(row);
      if (!transport || !check.identitySha256) continue;
      const certificateRef = ref('certificate', check.identitySha256);
      const certificate = components.get(certificateRef) ?? addCertificate({ sha256: check.identitySha256 });
      const signature = addAlgorithm('certificate-signature', transport.signatureOid, {});
      const auth = addAlgorithm('server-public-key', transport.publicKeyAlgorithm, { 'rsa-modulus-bits': transport.rsaBits, curve: transport.curve });
      const exchange = addAlgorithm('key-establishment', transport.keyExchange, {});
      const cipher = ref('tls', { protocol: transport.protocol, cipher: transport.cipher });
      components.set(cipher, asset(transport.cipher ?? transport.protocol, cipher, { assetType: 'protocol',
        protocolProperties: { type: 'tls', version: transport.protocol.slice(4) } }));
      if (signature) certificate.cryptoProperties.certificateProperties.signatureAlgorithmRef = signature;
      const uses = [certificateRef, cipher, signature, auth, exchange].filter(Boolean);
      const pathRef = ref('path', { workflow: workflow.id, path: check.path.id, ...(check.vantage && { vantage: check.vantage }) });
      const at = check.observedAt;
      services.push({ name: 'Workflow path ' + pathRef.slice(-12), 'bom-ref': pathRef,
        properties: [property('source', 'signed-live-client-check'), property('observed-at', at)] });
      dependencies.set(pathRef, uses);
    }
  }
  const covered = rows.filter(item => item.transport).length;
  const coverage = { covered, required: rows.length, inventoryCertificates: inventory.certificates.length };
  return { coverage, rows, bom: { $schema: 'https://cyclonedx.org/schema/bom-1.6.schema.json', bomFormat: 'CycloneDX',
    specVersion: '1.6', serialNumber: 'urn:uuid:' + randomUUID(), version: 1,
    metadata: { timestamp: new Date(now).toISOString(), properties: [property('profile', 'tls-x509'), property('target', scope),
      property('runtime-covered-paths', covered), property('required-paths', rows.length),
      property('unobserved-paths', rows.length - covered)] },
    components: [...components.values()], services, dependencies: [...dependencies].map(([ref, dependsOn]) => ({ ref, dependsOn })) } };
}
