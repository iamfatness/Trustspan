import assert from 'node:assert/strict';
import { X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { seal } from './operator-evidence.mjs';
import { identifier, requireShape, sha256 } from './release-state.mjs';

export const caConfigName = /^(?=.{3,180}$)[a-zA-Z0-9][a-zA-Z0-9.-]*\\[^\\\x00-\x1f]{1,100}$/;

function certRecord(record) {
  requireShape(record, ['certificate', 'template', 'requestId', 'disposition', 'revokedAt', 'revocationReason']);
  assert.ok(typeof record.certificate === 'string' && /^[A-Za-z0-9+/]+={0,2}$/.test(record.certificate) &&
    record.certificate.length <= 65536, 'Invalid public certificate data');
  const certificate = new X509Certificate(Buffer.from(record.certificate, 'base64'));
  const revoked = record.disposition === 'revoked';
  assert.ok(revoked || record.disposition === 'issued', 'Only issued and revoked certificates are supported');
  return {
    fingerprint: certificate.fingerprint256.replaceAll(':', '').toLowerCase(),
    serial: certificate.serialNumber.toLowerCase(), subject: certificate.subject.replaceAll('\n', ', ').slice(0, 360),
    issuer: certificate.issuer.replaceAll('\n', ', ').slice(0, 360), names: certificate.subjectAltName?.slice(0, 1200) ?? '',
    validFrom: certificate.validFromDate.toISOString(), expiresAt: certificate.validToDate.toISOString(), externalId: String(record.requestId),
    providerStatus: record.disposition, template: record.template || null, revokedAt: revoked ? record.revokedAt : null,
    reason: revoked && record.revocationReason === 1 ? 'key-compromise' :
      revoked && record.revocationReason === 2 ? 'ca-compromise' : null,
  };
}

function utc(value) {
  return typeof value === 'string' && Number.isFinite(Date.parse(value)) && new Date(value).toISOString() === value;
}

export function validateAdcsInventory(value) {
  requireShape(value, ['ca', 'directory', 'templates', 'complete', 'certificates']);
  assert.match(value.ca, caConfigName, 'Enter an AD CS machine\\CA configuration');
  assert.ok(['observed', 'unverified'].includes(value.directory), 'Invalid directory coverage');
  assert.ok(typeof value.complete === 'boolean' && Array.isArray(value.certificates) && value.certificates.length <= 160,
    'Invalid CA inventory coverage');
  assert.ok(Array.isArray(value.templates) && value.templates.length <= 256 &&
    value.templates.every(template => typeof template === 'string' && template.length > 0 && template.length <= 160), 'Invalid AD CS templates');
  assert.ok(value.directory === 'observed' || value.templates.length === 0, 'Unverified directory data cannot assert templates');
  const seen = new Set();
  for (const record of value.certificates) {
    requireShape(record, ['fingerprint', 'serial', 'subject', 'issuer', 'names', 'validFrom', 'expiresAt', 'externalId',
      'providerStatus', 'template', 'revokedAt', 'reason']);
    assert.match(record.fingerprint, sha256);
    assert.ok(!seen.has(record.fingerprint), 'Duplicate CA certificate');
    seen.add(record.fingerprint);
    assert.match(record.serial, /^[a-f0-9]{1,128}$/);
    for (const [field, limit] of [['subject', 360], ['issuer', 360], ['names', 1200]]) {
      assert.ok(typeof record[field] === 'string' && record[field].length <= limit, 'Invalid certificate ' + field);
    }
    assert.match(record.externalId, /^[1-9][0-9]{0,12}$/);
    assert.ok(utc(record.validFrom) && utc(record.expiresAt) && record.validFrom < record.expiresAt, 'Invalid certificate validity');
    assert.ok(record.template === null || (typeof record.template === 'string' && record.template.length <= 160), 'Invalid certificate template');
    assert.ok(['issued', 'revoked'].includes(record.providerStatus) && [null, 'key-compromise', 'ca-compromise'].includes(record.reason),
      'Invalid certificate disposition');
    assert.ok(record.revokedAt === null || utc(record.revokedAt), 'Invalid revocation date');
    if (record.providerStatus !== 'revoked') assert.ok(record.revokedAt === null && record.reason === null, 'Issued certificate carries revocation data');
  }
  return value;
}

export function signAdcsInventory(config, raw, privateKey) {
  requireShape(raw, ['ca', 'directory', 'templates', 'complete', 'records']);
  assert.match(config.targetSha256, sha256);
  assert.match(config.provider, identifier);
  assert.match(config.revision, sha256);
  assert.ok(Array.isArray(raw.records) && raw.records.length <= 160, 'Too many CA records');
  const certificates = new Map();
  for (const row of raw.records) {
    const record = certRecord(row);
    const prior = certificates.get(record.fingerprint);
    if (!prior || record.providerStatus === 'revoked') certificates.set(record.fingerprint, record);
  }
  const inventory = validateAdcsInventory({ ca: raw.ca, directory: raw.directory, templates: raw.templates, complete: raw.complete,
    certificates: [...certificates.values()] });
  return seal({ schemaVersion: 1, kind: 'adcs-inventory', targetSha256: config.targetSha256, provider: config.provider,
    revision: config.revision, observedAt: new Date().toISOString(), inventory }, privateKey);
}

export async function windowsCollector(sign, action, success = 'Submitted signed Windows certificate inventory') {
  const [file] = process.argv.slice(2);
  assert.ok(file, 'Send the collector JSON to the signer with a collector-config.json argument');
  const config = JSON.parse(readFileSync(file, 'utf8'));
  const parts = [];
  let length = 0;
  for await (const part of process.stdin) {
    length += part.length;
    assert.ok(length <= 12 * 1024 * 1024, 'Collector input exceeded its size limit');
    parts.push(part);
  }
  const raw = JSON.parse(Buffer.concat(parts).toString('utf8').replace(/^\uFEFF/, ''));
  const document = sign(config, raw, readFileSync(config.signingKeyFile));
  if (!config.coordinator) return process.stdout.write(JSON.stringify(document) + '\n');
  const origin = new URL(config.coordinator.origin);
  assert.ok(origin.href === origin.origin + '/' &&
    (origin.protocol === 'https:' || (origin.protocol === 'http:' && origin.hostname === '127.0.0.1')), 'Use an HTTPS coordinator or loopback');
  assert.match(config.coordinator.target, identifier);
  const token = process.env[config.coordinator.tokenEnv];
  assert.ok(token, 'Coordinator credential unavailable');
  const route = '/api/v1/trust-settings/' + config.coordinator.target + '/' + action;
  const response = await fetch(new URL(route, origin), { method: 'POST', redirect: 'error', signal: AbortSignal.timeout(10000),
    headers: { authorization: 'Bearer ' + token, 'content-type': 'application/json' }, body: JSON.stringify(document) });
  assert.ok(response.ok, 'Coordinator rejected the collection with HTTP ' + response.status);
  process.stdout.write(success + '\n');
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  windowsCollector(signAdcsInventory, 'adcs-observation').catch(error => { process.stderr.write(error.message + '\n'); process.exitCode = 1; });
}
