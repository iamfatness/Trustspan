import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { X509Certificate } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { inventory } from '../src/certificate-inventory.mjs';

const directory = mkdtempSync(join(tmpdir(), 'trustspan-certificate-inventory-'));
const issued = (id, algorithm) => {
  const opts = algorithm === 'rsa' ? ['rsa:2048'] : ['ec', '-pkeyopt', 'ec_paramgen_curve:P-256'];
  execFileSync('openssl', ['req', '-x509', '-newkey', ...opts, '-noenc', '-days', '1',
    '-subj', '/CN=private-' + id + '.test', '-keyout', join(directory, id + '.key'), '-out', join(directory, id + '.pem')], {
    stdio: ['ignore', 'ignore', 'pipe'],
  });
  const pem = readFileSync(join(directory, id + '.pem'), 'utf8');
  const cert = new X509Certificate(pem);
  return { pem, sha256: cert.fingerprint256.replaceAll(':', '').toLowerCase() };
};

try {
  const first = issued('old', 'rsa');
  const second = issued('replacement', 'ec');
  const root = issued('anchor', 'ec');
  const target = { id: 'gateway', environment: 'stage', owner: 'platform',
    endpoint: { url: 'https://private.example.test/health', policy: 'dual-compatible' },
    certificate: { context: 'test', namespace: 'stage', name: 'gateway', request: 'gateway-1' },
    bundle: { context: 'test', namespace: 'stage', name: 'fleet', key: 'ca.pem' },
  };
  const directoryURL = pathToFileURL(join(directory, 'inventory.json'));
  const certificate = { metadata: { uid: 'cert-id', name: 'gateway', namespace: 'stage', generation: 1 },
    status: { revision: 1, conditions: [{ type: 'Ready', status: 'True', observedGeneration: 1 }] } };
  const request = { metadata: { name: 'gateway-1', namespace: 'stage', annotations: { 'cert-manager.io/certificate-revision': '1' },
    ownerReferences: [{ apiVersion: 'cert-manager.io/v1', kind: 'Certificate', uid: 'cert-id', name: 'gateway', controller: true }] },
  status: { certificate: Buffer.from(first.pem).toString('base64'), conditions: [{ type: 'Ready', status: 'True' }] } };
  const bundle = { metadata: { uid: 'bundle-id', name: 'fleet', generation: 1 },
    spec: { target: { configMap: { key: 'ca.pem' } } },
    status: { conditions: [{ type: 'Synced', status: 'True', observedGeneration: 1 }] } };
  const configMap = { metadata: { name: 'fleet', namespace: 'stage',
    ownerReferences: [{ apiVersion: 'trust.cert-manager.io/v1alpha1', kind: 'Bundle', name: 'fleet', uid: 'bundle-id' }] },
  data: { 'ca.pem': root.pem } };
  const objects = { certificates: certificate, requests: request, bundles: bundle, configmaps: configMap };
  const calls = [];
  const read = async (...args) => {
    calls.push(args);
    return structuredClone(objects[args[2]]);
  };
  const transport = (leaf, anchor) => ({ peerCertificateSha256: leaf.sha256,
    serverAuthentication: { complete: true, chain: [{ sha256: leaf.sha256 }, { sha256: anchor.sha256 }] } });
  const assess = async entries => {
    assert.equal(entries[0].serverAuthenticationPolicy, 'report-only');
    return { endpoints: [{ id: 'gateway', hybrid: transport(first, root), classical: null }] };
  };
  const snapshot = async previous => inventory({ schemaVersion: 1, targets: [target] }, directoryURL, { previous, read, assess });
  const before = await snapshot();
  const { issued: published, trust, active } = before.targets[0];
  assert.equal(published.certificate.rsaBits, 2048);
  assert.equal(trust.status, 'observed');
  assert.equal(active.hybrid.leafComparison, 'matched');
  assert.equal(active.hybrid.anchorComparison, 'matched');
  assert.equal(active.classical.leafComparison, 'unknown');
  assert.deepEqual(calls.map(args => args.slice(1)).sort(), [
    [null, 'bundles', 'fleet'], ['stage', 'certificates', 'gateway'],
    ['stage', 'configmaps', 'fleet'], ['stage', 'requests', 'gateway-1'],
  ].sort());
  assert.doesNotMatch(JSON.stringify(before), /private-example|private\.example\.test|private-old|BEGIN CERTIFICATE|cert-id|gateway-1/);

  certificate.status.revision = 2;
  const stale = (await snapshot(before)).targets[0];
  assert.equal(stale.issued.verification, 'request-unverified');
  assert.equal(stale.active.hybrid.leafComparison, 'unknown');
  request.metadata.name = target.certificate.request = 'gateway-2';
  request.metadata.annotations['cert-manager.io/certificate-revision'] = '2';
  request.status.certificate = Buffer.from(second.pem).toString('base64');
  const renewed = (await snapshot(before)).targets[0];
  assert.equal(renewed.issuanceChange, 'changed');
  assert.equal(renewed.active.hybrid.leafComparison, 'different');

  request.metadata.ownerReferences[0].uid = 'another-cert';
  configMap.metadata.ownerReferences[0].uid = 'another-bundle';
  const unverified = (await snapshot(before)).targets[0];
  assert.equal(unverified.issued.verification, 'request-unverified');
  assert.equal(unverified.trust.status, 'unverified');
  assert.equal(unverified.active.hybrid.anchorComparison, 'unknown');
  console.log('Inventory correlates enrolled certificate revisions, renewal drift, trusted bundle metadata, and observed TLS.');
} finally {
  rmSync(directory, { recursive: true, force: true });
}
