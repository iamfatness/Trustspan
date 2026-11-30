import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { createHash, X509Certificate } from 'node:crypto';
import { promisify } from 'node:util';
import { assessHttps } from './https-assessment.mjs';

const run = promisify(execFile);
const label = /^[a-z][a-z0-9-]{0,62}$/;
const name = /^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$/;
const contextName = /^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}$/;
const dataKey = /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$/;
const sha = /^[a-f0-9]{64}$/;
const fingerprint = value => typeof value === 'string' ? value.replaceAll(':', '').toLowerCase() : '';
const kinds = {
  certificates: 'certificates.cert-manager.io',
  requests: 'certificaterequests.cert-manager.io',
  bundles: 'bundles.trust.cert-manager.io',
  configmaps: 'configmaps',
};

function source(value, fields) {
  assert.ok(value && typeof value.context === 'string' && contextName.test(value.context), 'Invalid Kubernetes context');
  for (const field of fields) assert.ok(typeof value[field] === 'string' && name.test(value[field]), 'Invalid resource name');
  return value;
}

async function kubernetes(context, namespace, kind, resource) {
  const { stdout } = await run('kubectl', ['--context', context, ...(namespace ? ['--namespace', namespace] : []),
    'get', kinds[kind], resource, '-o', 'json'], { timeout: 8000, maxBuffer: 1024 * 1024 });
  return JSON.parse(stdout);
}

async function readNamed(read, config, kind, resource, namespace = config.namespace) {
  try {
    const object = await read(config.context, namespace, kind, resource);
    return object?.metadata?.name === resource && (!namespace || object.metadata.namespace === namespace) ? object : null;
  } catch {
    return null;
  }
}

function certificateInfo(value) {
  const certificates = value.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g) ?? [];
  return certificates.map(pem => {
    const cert = new X509Certificate(pem);
    const { asymmetricKeyType, asymmetricKeyDetails } = cert.publicKey;
    return { sha256: fingerprint(cert.fingerprint256), keyType: asymmetricKeyType ?? null,
      rsaBits: ['rsa', 'rsa-pss'].includes(asymmetricKeyType) ? asymmetricKeyDetails?.modulusLength ?? null : null,
      expiresAt: cert.validToDate.toISOString() };
  });
}

function condition(resource, type) {
  const observed = resource.status?.conditions?.find(item => item.type === type);
  if (!observed || (observed.observedGeneration !== undefined && observed.observedGeneration !== resource.metadata.generation)) return null;
  return observed.status === 'True' ? 'true' : observed.status === 'False' ? 'false' : null;
}

async function issuance(read, ref) {
  const certificate = await readNamed(read, ref, 'certificates', ref.name);
  if (!certificate) return { status: 'unavailable' };
  const revision = certificate.status?.revision;
  const status = condition(certificate, 'Issuing') === 'true' ? 'issuing' :
    condition(certificate, 'Ready') === 'true' ? 'ready' : 'unknown';
  if (!Number.isSafeInteger(revision) || revision < 1) return { status, revision: null, certificate: null, verification: 'revision-unavailable' };
  const request = await readNamed(read, ref, 'requests', ref.request);
  const owner = request?.metadata?.ownerReferences?.some(row => row.apiVersion === 'cert-manager.io/v1' &&
    row.kind === 'Certificate' && row.uid === certificate.metadata.uid && row.name === ref.name && row.controller === true);
  if (!owner || !certificate.metadata.uid || request.metadata.annotations?.['cert-manager.io/certificate-revision'] !== String(revision) ||
      condition(request, 'Ready') !== 'true') return { status, revision, certificate: null, verification: 'request-unverified' };
  let leaf;
  try {
    [leaf] = certificateInfo(Buffer.from(request.status.certificate, 'base64').toString('utf8'));
  } catch { /* No matching publicly issued certificate was observable. */ }
  return { status, revision, certificate: leaf ?? null, verification: leaf ? 'observed' : 'request-unverified' };
}

async function trustBundle(read, ref) {
  const resource = await readNamed(read, ref, 'bundles', ref.name, null);
  if (!resource) return { status: 'unavailable', anchors: [] };
  if (condition(resource, 'Synced') !== 'true' || resource.spec?.target?.configMap?.key !== ref.key) {
    return { status: 'unverified', anchors: [] };
  }
  const output = await readNamed(read, ref, 'configmaps', ref.name);
  const linked = output?.metadata?.ownerReferences?.some(row => row.apiVersion === 'trust.cert-manager.io/v1alpha1' &&
    row.kind === 'Bundle' && row.uid === resource.metadata.uid && row.name === ref.name);
  if (!linked || !resource.metadata.uid) return { status: 'unverified', anchors: [] };
  try {
    const anchors = certificateInfo(output.data[ref.key]);
    if (anchors.length) return { status: 'observed', anchors };
  } catch { /* A published bundle without valid public PEM is unknown. */ }
  return { status: 'unverified', anchors: [] };
}

function correlate(probe, configured, bundle) {
  const evidence = probe?.serverAuthentication;
  const leaf = fingerprint(probe?.peerCertificateSha256);
  const anchor = evidence?.complete ? fingerprint(evidence.chain.at(-1)?.sha256) : '';
  return {
    transport: probe,
    leafComparison: !sha.test(leaf) || !configured?.certificate ? 'unknown'
      : leaf === configured.certificate.sha256 ? 'matched' : 'different',
    anchorComparison: !sha.test(anchor) || bundle?.status !== 'observed' ? 'unknown'
      : bundle.anchors.some(row => row.sha256 === anchor) ? 'matched' : 'different',
  };
}

export async function inventory(config, directory, { previous, read = kubernetes, assess = assessHttps, now = Date.now() } = {}) {
  assert.equal(config.schemaVersion, 1, 'Unsupported inventory schema');
  assert.ok(Array.isArray(config.targets) && config.targets.length >= 1 && config.targets.length <= 30,
    'Specify 1–30 explicitly enrolled targets');
  assert.ok(previous === undefined || (previous.schemaVersion === 1 && Array.isArray(previous.targets)), 'Invalid previous inventory');
  const old = new Map((previous?.targets ?? []).map(value => [value.id, value]));
  const targets = config.targets.map(item => {
    for (const field of ['id', 'environment', 'owner']) {
      assert.ok(typeof item[field] === 'string' && label.test(item[field]), 'Expected a bounded enrollment identifier');
    }
    const certificate = item.certificate && source(item.certificate, ['namespace', 'name', 'request']);
    const bundle = item.bundle && source(item.bundle, ['namespace', 'name']);
    if (bundle) assert.ok(typeof bundle.key === 'string' && dataKey.test(bundle.key), 'Invalid ConfigMap certificate key');
    assert.ok(item.endpoint && typeof item.endpoint === 'object', 'Expected an explicit endpoint');
    const endpoint = { ...item.endpoint, id: item.id, serverAuthenticationPolicy: 'report-only' };
    const enrollment = createHash('sha256').update(JSON.stringify([item.id, item.environment, item.owner, endpoint.url,
      certificate?.context, certificate?.namespace, certificate?.name, bundle?.context, bundle?.namespace, bundle?.name])).digest('hex');
    return { id: item.id, owner: item.owner, environment: item.environment, enrollment, certificate, bundle, endpoint };
  });
  const assessment = await assess(targets.map(row => row.endpoint), directory);
  const probes = new Map(assessment.endpoints.map(item => [item.id, item]));
  const results = [];
  for (const { id, owner, environment, enrollment, certificate, bundle } of targets) {
    const [issued, trust] = await Promise.all([certificate && issuance(read, certificate), bundle && trustBundle(read, bundle)]);
    const result = probes.get(id);
    const prior = old.get(id);
    const before = prior?.enrollment === enrollment ? prior.issued?.certificate : null;
    const after = issued?.certificate;
    const issuanceChange = !before || !after ? 'unknown' : before.sha256 === after.sha256 ? 'unchanged' : 'changed';
    const active = Object.fromEntries(['hybrid', 'classical'].map(mode => [mode, correlate(result?.[mode] ?? null, issued, trust)]));
    results.push({ id, owner, environment, enrollment, issued: issued ?? null, trust: trust ?? null, issuanceChange, active });
  }
  return { schemaVersion: 1, observedAt: new Date(now).toISOString(), targets: results };
}
