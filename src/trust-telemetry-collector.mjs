import assert from 'node:assert/strict';
import { readFileSync, statSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { hash, identifier, requireShape, sha256 } from './release-state.mjs';
import { grailCollectionIssue, grailLogCredential, queryGrail } from './trust-discovery.mjs';
import { signTelemetry } from './trust-telemetry.mjs';

const maximum = 250;
const maximumFileBytes = 8 * 1024 * 1024;
const envName = /^[A-Z][A-Z0-9_]{1,100}$/;

function token(name, env) {
  assert.match(name, envName, 'Specify a credential environment variable');
  const value = env[name];
  assert.ok(value && !/[\r\n]/.test(value), 'Collector credential unavailable');
  return value;
}

function envoy(row, binding, requirePeer = false) {
  assert.ok(typeof row.id === 'string' && row.id.length >= 1 && row.id.length <= 200, 'Envoy projection requires a durable event ID');
  const failed = typeof row.transportFailure === 'string' && row.transportFailure.trim() && row.transportFailure !== '-';
  const protocol = /^TLSv1(?:\.[0-3])?$/.test(row.tlsVersion ?? '') ? row.tlsVersion.toLowerCase() : null;
  const fingerprint = typeof row.peerFingerprint === 'string' ? row.peerFingerprint.toLowerCase() : null;
  const issuer = typeof row.verifiedIssuerFingerprint === 'string' ? row.verifiedIssuerFingerprint.toLowerCase() : null;
  const peer = requirePeer && !failed && protocol && sha256.test(fingerprint ?? '') && sha256.test(issuer ?? '') ?
    { certificateSha256: fingerprint, verifiedIssuerSha256: issuer } : null;
  const result = failed ? ['failed', 'handshake-rejected'] : protocol && (!requirePeer || peer) ? ['passed', 'accepted'] : ['unknown', 'unobserved'];
  return { id: hash({ binding, record: row.id }), at: new Date(row.at).toISOString(), algorithm: protocol,
    outcome: result[0], reason: result[1], lifetimeSeconds: null,
    operationSha256: sha256.test(row.operationSha256 ?? '') ? row.operationSha256 : null, ...(peer && { tlsPeer: peer }) };
}

export function telemetryBatch(binding, input, format, observedAt, sourceCoverage = 'complete', sourceCoverageReason) {
  requireShape(binding, ['targetSha256', 'workflow', 'version', 'path', 'vantage', 'policy', 'lane', 'source', 'profile']);
  assert.ok(['envoy', 'envoy-mtls', 'normalized'].includes(format), 'Select Envoy, Envoy mTLS or normalized telemetry');
  if (format !== 'normalized') assert.equal(binding.profile, 'tls', 'Envoy access logs use the TLS profile');
  assert.ok(Array.isArray(input), 'Source must provide an array of records');
  assert.ok(sourceCoverage !== 'unavailable' || input.length === 0, 'An unavailable source cannot supply runtime results');
  const coverage = input.length > maximum ? 'partial' : sourceCoverage;
  let coverageReason = input.length > maximum ? 'record-limit' : sourceCoverageReason;
  let partial = coverage === 'partial';
  const normalized = new Map();
  for (const row of input.slice(0, maximum)) {
    const item = format === 'normalized' ? row : envoy(row, binding, format === 'envoy-mtls');
    const previous = normalized.get(item.id);
    if (previous && hash(previous) !== hash(item)) assert.fail('Conflicting telemetry rows with the same event ID');
    if (!previous) normalized.set(item.id, item);
  }
  const events = [...normalized.values()].filter(item => {
    if (Date.parse(item.at) <= Date.parse(observedAt) && Date.parse(item.at) >= Date.parse(observedAt) - 86_400_000) return true;
    partial = true;
    coverageReason ??= 'event-outside-window';
    return false;
  });
  const payload = { ...binding, observedAt, events, coverage: partial ? 'partial' : coverage,
    ...(coverageReason !== undefined && { coverageReason }) };
  return { ...payload, batchSha256: hash(payload) };
}

export async function readTelemetrySource(config, { fetcher = fetch, env = process.env } = {}) {
  if (config.type === 'grail') {
    requireShape(config, ['type', 'origin', 'query', Object.hasOwn(config, 'oauth') ? 'oauth' : 'tokenEnv', 'format']);
    let credential;
    try {
      credential = await grailLogCredential(config, fetcher, env);
    } catch {
      return { rows: [], coverage: 'unavailable', coverageReason: 'grail-authentication-unavailable' };
    }
    try {
      const rows = await queryGrail(config, config.query, credential, fetcher);
      // A projection returning the limit cannot certify that its result was complete.
      return rows.length < maximum ? { rows, coverage: 'complete' } : { rows, coverage: 'partial', coverageReason: 'record-limit' };
    } catch (error) {
      return { rows: [], coverage: 'unavailable', coverageReason: grailCollectionIssue(error) };
    }
  }
  assert.equal(config.type, 'file', 'Choose a Grail query or file source');
  requireShape(config, ['type', 'filename', 'format', 'coverage']);
  assert.ok(typeof config.filename === 'string' && config.filename.trim(), 'Specify a telemetry input filename');
  assert.ok(['complete', 'partial', 'unavailable'].includes(config.coverage), 'Invalid file coverage');
  if (config.coverage === 'unavailable') return { rows: [], coverage: 'unavailable', coverageReason: 'source-reported-unavailable' };
  try {
    const file = statSync(config.filename);
    assert.ok(file.isFile() && file.size <= maximumFileBytes, 'Invalid telemetry input file');
    const rows = JSON.parse(readFileSync(config.filename, 'utf8'));
    assert.ok(Array.isArray(rows), 'Telemetry input must contain an array');
    return { rows, coverage: config.coverage, ...(config.coverage === 'partial' && { coverageReason: 'source-reported-partial' }) };
  } catch (error) {
    const coverageReason = error instanceof SyntaxError || error instanceof assert.AssertionError ? 'invalid-input-file' : 'input-file-unavailable';
    return { rows: [], coverage: 'unavailable', coverageReason };
  }
}

async function main() {
  const [filename, ...extra] = process.argv.slice(2);
  assert.ok(filename && !extra.length, 'Usage: node src/trust-telemetry-collector.mjs telemetry-config.json');
  const config = JSON.parse(readFileSync(filename, 'utf8'));
  const observed = await readTelemetrySource(config.source);
  const signingKey = readFileSync(config.signingKeyFile);
  const observedAt = new Date().toISOString();
  const sign = (rows, coverage, coverageReason) => {
    const batch = telemetryBatch(config.binding, rows, config.source.format, observedAt, coverage, coverageReason);
    return { batch, document: signTelemetry(batch, signingKey) };
  };
  let signed;
  try {
    signed = sign(observed.rows, observed.coverage, observed.coverageReason);
  } catch (error) {
    // A bad source projection must replace the prior heartbeat without asserting any runtime results.
    if (observed.coverage === 'unavailable' ||
        !(error instanceof assert.AssertionError || error instanceof TypeError || error instanceof RangeError)) throw error;
    signed = sign([], 'unavailable', 'invalid-projection');
  }
  const { batch, document } = signed;
  if (!config.coordinator) {
    process.stdout.write(JSON.stringify(document) + '\n');
    return;
  }
  const base = new URL(config.coordinator.origin);
  assert.ok((base.protocol === 'https:' || (base.protocol === 'http:' && base.hostname === '127.0.0.1')) &&
    base.href === base.origin + '/', 'Use a coordinator HTTPS origin or loopback');
  assert.match(config.coordinator.target, identifier);
  assert.match(batch.workflow, identifier);
  const route = '/api/v1/trust-workflows/' + config.coordinator.target + '/' + batch.workflow + '/telemetry';
  const response = await fetch(new URL(route, base), { method: 'POST', redirect: 'error', signal: AbortSignal.timeout(10000),
    headers: { authorization: 'Bearer ' + token(config.coordinator.tokenEnv, process.env), 'content-type': 'application/json' },
    body: JSON.stringify(document) });
  assert.ok(response.ok, 'Coordinator rejected telemetry with HTTP ' + response.status);
  process.stdout.write('Submitted runtime source heartbeat · ' + batch.coverage + ' · ' + batch.events.length + ' events\n');
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  main().catch(error => {
    process.stderr.write(error.message.split('\n')[0] + '\n');
    process.exitCode = 2;
  });
}
