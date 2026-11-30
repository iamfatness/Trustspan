import assert from 'node:assert/strict';
import { identifier, requireShape, sha256 } from './release-state.mjs';

export const ctOrigin = 'https://api.certspotter.com';
const limit = 500;
const hostname = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const privateSuffix = /\.(?:local|localhost|internal|test|invalid|example|onion|lan|home|corp|arpa)$/;
const cursorPattern = /^[!-~]{1,120}$/;
const date = value => new Date(value).toISOString();
export const isPublicCtHostname = value => typeof value === 'string' && hostname.test(value) && !privateSuffix.test(value);

export function ctPolicy(input) {
  requireShape(input, ['domain', 'expectedKeys', 'expectedIssuances']);
  assert.ok(typeof input.domain === 'string', 'Enter a public workflow hostname');
  const domain = input.domain.toLowerCase().replace(/\.$/, '');
  assert.ok(isPublicCtHostname(domain), 'Use a public workflow hostname');
  for (const values of [input.expectedKeys, input.expectedIssuances]) {
    assert.ok(Array.isArray(values) && values.length <= 100 && values.every(value => typeof value === 'string' && sha256.test(value)),
      'Use SHA-256 digests for expected keys and issuances');
  }
  assert.ok(input.expectedKeys.length || input.expectedIssuances.length, 'Enroll an expected key or approved issuance');
  return { domain, expectedKeys: [...new Set(input.expectedKeys)].sort(), expectedIssuances: [...new Set(input.expectedIssuances)].sort() };
}

function dnsMatch(name, domain) {
  if (typeof name !== 'string') return false;
  const value = name.toLowerCase().replace(/\.$/, '');
  return value === domain || (value.startsWith('*.') && value.slice(2) === domain.split('.').slice(1).join('.'));
}

function issuance(value, domain, at) {
  assert.ok(Array.isArray(value?.dns_names) && value.dns_names.length <= 1000, 'Certificate log omitted DNS names');
  const matchedName = value.dns_names.filter(name => dnsMatch(name, domain)).sort()[0]?.toLowerCase().replace(/\.$/, '');
  assert.ok(matchedName, 'Certificate log returned a name outside the enrolled host');
  const row = { issuance: value.tbs_sha256, fingerprint: value.cert_sha256, key: value.pubkey_sha256,
    matchedName, validFrom: date(Date.parse(value.not_before)), expiresAt: date(Date.parse(value.not_after)), seenAt: at };
  validateIssuance(row, domain);
  return row;
}

function validateIssuance(row, domain) {
  requireShape(row, ['issuance', 'fingerprint', 'key', 'matchedName', 'validFrom', 'expiresAt', 'seenAt']);
  for (const value of [row.issuance, row.fingerprint, row.key]) assert.match(value, sha256);
  for (const value of [row.validFrom, row.expiresAt, row.seenAt]) assert.equal(value, date(Date.parse(value)));
  assert.ok(dnsMatch(row.matchedName, domain) && row.validFrom < row.expiresAt, 'Invalid certificate log issuance scope');
}

export async function readCertificateTransparency(policy, token, fetcher, previous, now = Date.now()) {
  const url = new URL('/v1/issuances', ctOrigin);
  url.searchParams.set('domain', policy.domain);
  url.searchParams.set('match_wildcards', 'true');
  url.searchParams.append('expand', 'dns_names');
  if (previous?.cursor) url.searchParams.set('after', previous.cursor);
  const response = await fetcher(url, { redirect: 'error', signal: AbortSignal.timeout(12_000),
    headers: { accept: 'application/json', authorization: 'Bearer ' + token } });
  if (!response.ok) throw Object.assign(new Error('Certificate log unavailable'), { status: response.status });
  const chunks = [];
  let bytes = 0;
  for await (const chunk of response.body) {
    bytes += chunk.length;
    assert.ok(bytes <= 4 * 1024 * 1024, 'Certificate log response is too large');
    chunks.push(chunk);
  }
  const page = JSON.parse(Buffer.concat(chunks).toString('utf8'));
  assert.ok(Array.isArray(page) && page.length <= limit, 'Invalid certificate log page');
  const seen = new Set(previous?.cursor ? [previous.cursor] : []);
  const entries = new Map((previous?.issuances ?? []).filter(row => Date.parse(row.expiresAt) > now).map(row => [row.issuance, row]));
  for (const item of page) {
    assert.ok(typeof item?.id === 'string' && cursorPattern.test(item.id) && !seen.has(item.id), 'Certificate log cursor repeated');
    seen.add(item.id);
    const row = issuance(item, policy.domain, date(now));
    const prior = entries.get(row.issuance);
    if (prior) assert.equal(row.key, prior.key, 'Certificate log changed the key for an existing issuance');
    entries.delete(row.issuance);
    if (Date.parse(row.expiresAt) > now) entries.set(row.issuance, { ...row, seenAt: prior?.seenAt ?? row.seenAt });
  }
  return { cursor: page.at(-1)?.id ?? previous?.cursor ?? null, issuances: [...entries.values()].slice(-limit),
    complete: page.length === 0, certificates: [] };
}

export function ctFinding(policy, row, paths) {
  const observed = paths.some(path => path.knownFingerprints.includes(row.fingerprint));
  const expected = policy.expectedIssuances.includes(row.issuance) || policy.expectedKeys.includes(row.key);
  return { status: expected ? 'expected' : 'unexpected-issuance', observed };
}

export function verifyCertificateTransparencyReport(payload, scope) {
  requireShape(payload, ['schemaVersion', 'kind', 'targetSha256', 'source', 'revision', 'policy', 'at', 'observedAt', 'intervalMinutes',
    'complete', 'error', 'coverage', 'paths', 'issuances']);
  assert.equal(payload.targetSha256, scope.selected.targetSha256);
  assert.match(payload.source, identifier);
  assert.match(payload.revision, sha256);
  assert.deepEqual(payload.policy, ctPolicy(payload.policy));
  assert.ok(Number.isInteger(payload.intervalMinutes) && payload.intervalMinutes >= 5 && payload.intervalMinutes <= 1440);
  assert.equal(typeof payload.complete, 'boolean');
  assert.equal(typeof payload.error, 'boolean');
  if (payload.observedAt) assert.ok(payload.observedAt === date(Date.parse(payload.observedAt)) && payload.observedAt <= payload.at);
  const coverage = !payload.observedAt ? 'unverified' : payload.error ||
    Date.parse(payload.at) - Date.parse(payload.observedAt) > payload.intervalMinutes * 120000 ? 'stale' : payload.complete ? 'current' : 'partial';
  assert.equal(payload.coverage, coverage);
  assert.ok(Array.isArray(payload.paths) && payload.paths.length <= 10000);
  const paths = new Set();
  for (const path of payload.paths) {
    requireShape(path, ['workflow', 'version', 'path', 'owner', 'knownFingerprints']);
    assert.match(path.workflow, identifier);
    assert.match(path.version, sha256);
    assert.match(path.path, sha256);
    assert.ok(typeof path.owner === 'string' && path.owner.length <= 200 && path.owner.length);
    assert.ok(Array.isArray(path.knownFingerprints) && path.knownFingerprints.length <= 64 && path.knownFingerprints.every(value => sha256.test(value)));
    const key = path.workflow + ':' + path.path;
    assert.ok(!paths.has(key), 'Duplicate certificate log path');
    paths.add(key);
  }
  assert.ok(Array.isArray(payload.issuances) && payload.issuances.length <= limit && (!payload.issuances.length || payload.observedAt));
  const ids = new Set();
  for (const { finding, ...row } of payload.issuances) {
    validateIssuance(row, payload.policy.domain);
    assert.ok(!ids.has(row.issuance) && row.seenAt <= payload.observedAt, 'Invalid certificate log observation time or duplicate issuance');
    ids.add(row.issuance);
    assert.deepEqual(finding, ctFinding(payload.policy, row, payload.paths), 'Certificate log finding differs from the enrolled policy and observations');
  }
  return { kind: payload.kind, domain: payload.policy.domain, coverage,
    unexpected: payload.issuances.filter(row => row.finding.status === 'unexpected-issuance').length, at: payload.at };
}
