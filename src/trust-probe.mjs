import assert from 'node:assert/strict';
import { createHash, randomBytes, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { request } from 'node:https';
import { isIP } from 'node:net';
import { setTimeout as delay } from 'node:timers/promises';
import { checkServerIdentity, connect } from 'node:tls';
import { pathToFileURL } from 'node:url';
import { seal } from './operator-evidence.mjs';
import { hash, identifier, sha256 } from './release-state.mjs';
import { checkWorkflowDns, observedLookup } from './trust-dns.mjs';
import { ldapsEndpoint, ldapsOperation, rootDseRequest, rootDseResponse } from './trust-ldaps.mjs';
import { inspectTrustBundle } from './trust-bundles.mjs';
import { probeSsh, sshEndpoint, sshOperation } from './trust-ssh.mjs';
import { httpsProbeAuthority, httpsProbeUrl } from './trust-vantages.mjs';

const authErrors = new Set(['CERT_HAS_EXPIRED', 'CERT_NOT_YET_VALID', 'CERT_REVOKED', 'DEPTH_ZERO_SELF_SIGNED_CERT',
  'ERR_TLS_CERT_ALTNAME_INVALID', 'SELF_SIGNED_CERT_IN_CHAIN', 'UNABLE_TO_GET_ISSUER_CERT',
  'UNABLE_TO_GET_ISSUER_CERT_LOCALLY', 'UNABLE_TO_VERIFY_LEAF_SIGNATURE', 'CERT_SIGNATURE_FAILURE',
  'CERT_UNTRUSTED', 'INVALID_CA', 'PATH_LENGTH_EXCEEDED', 'ERR_SSL_TLSV13_ALERT_CERTIFICATE_REQUIRED',
  'ERR_SSL_TLSV1_ALERT_UNKNOWN_CA', 'ERR_SSL_SSLV3_ALERT_BAD_CERTIFICATE']);

const fingerprint = cert => new X509Certificate(cert.raw).fingerprint256.replaceAll(':', '').toLowerCase();
const caRejected = new Set(['SELF_SIGNED_CERT_IN_CHAIN', 'DEPTH_ZERO_SELF_SIGNED_CERT', 'UNABLE_TO_GET_ISSUER_CERT',
  'UNABLE_TO_GET_ISSUER_CERT_LOCALLY', 'UNABLE_TO_VERIFY_LEAF_SIGNATURE', 'CERT_UNTRUSTED']);

function chain(socket) {
  const fingerprints = [];
  let current = socket.getPeerCertificate(true);
  while (current?.raw && fingerprints.length < 15) {
    const digest = fingerprint(current);
    if (fingerprints.includes(digest)) break;
    fingerprints.push(digest);
    current = current.issuerCertificate;
  }
  return fingerprints;
}

function requirePinnedCa(ca, identity) {
  assert.match(identity, sha256);
  assert.ok(ca, 'Supply the pinned TLS CA in caFile');
  assert.deepEqual(inspectTrustBundle(ca.toString('latin1')).members, [identity], 'caFile must contain only the pinned TLS CA');
}

function tlsOptions(config) {
  assert.equal(Boolean(config.clientCertFile), Boolean(config.clientKeyFile), 'Supply both client certificate and key');
  const ca = config.caFile && readFileSync(config.caFile);
  const pinned = Object.hasOwn(config, 'trustAnchorSha256');
  if (pinned) requirePinnedCa(ca, config.trustAnchorSha256);
  return {
    minVersion: 'TLSv1.2',
    ...(ca && { ca }),
    ...(pinned && { allowPartialTrustChain: true }),
    ...((pinned || config.bindEndpoint) && { rejectUnauthorized: true }),
    ...(config.crlFile && { crl: readFileSync(config.crlFile) }),
    ...(config.clientCertFile && { cert: readFileSync(config.clientCertFile), key: readFileSync(config.clientKeyFile) }),
  };
}

function transportEvidence(socket, recordPeerKey = false) {
  try {
    const leaf = socket.getPeerX509Certificate();
    const key = leaf.publicKey;
    const details = key.asymmetricKeyDetails;
    return { protocol: socket.getProtocol(), cipher: socket.getCipher()?.standardName ?? null,
      keyExchange: socket.getEphemeralKeyInfo()?.name ?? null, publicKeyAlgorithm: key.asymmetricKeyType ?? null,
      rsaBits: ['rsa', 'rsa-pss'].includes(key.asymmetricKeyType) ? details?.modulusLength ?? null : null,
      curve: details?.namedCurve ?? null, signatureOid: leaf.signatureAlgorithmOid ?? null,
      ...(recordPeerKey && { publicKeySha256: createHash('sha256').update(key.export({ type: 'spki', format: 'der' })).digest('hex') }) };
  } catch {
    return null;
  }
}

const soapNamespace = 'http://www.w3.org/2003/05/soap-envelope';
const identityNamespace = 'http://schemas.dmtf.org/wbem/wsman/identity/1/wsmanidentity.xsd';
const identify = '<s:Envelope xmlns:s="' + soapNamespace + '" xmlns:i="' + identityNamespace +
  '"><s:Body><i:Identify/></s:Body></s:Envelope>';

function identifiesWsMan(xml) {
  if (xml.includes('<!')) return false;
  const message = /^\s*(?:<\?xml[^?]*\?>\s*)?<([\w.-]+:|)Envelope\b([^>]*)>\s*(?:<\1Header\b[^>]*>[\s\S]*?<\/\1Header>\s*|<\1Header\s*\/>\s*)?<\1Body\b[^>]*>\s*<([\w.-]+:|)IdentifyResponse\b([^>]*)>([\s\S]*?)<\/\3IdentifyResponse>\s*<\/\1Body>\s*<\/\1Envelope>\s*$/.exec(xml);
  if (!message) return false;
  const [, soap, envelope, identity, result, fields] = message;
  const namespace = (prefix, attributes) => [...attributes.matchAll(/(?:^|\s)xmlns(?::([\w.-]+))?\s*=\s*(['"])([^'"]+)\2/g)]
    .findLast(match => (match[1] ?? '') === prefix.slice(0, -1))?.[3];
  const identityUri = namespace(identity, envelope + ' ' + result);
  return namespace(soap, envelope) === soapNamespace &&
    [identityNamespace, identityNamespace.replace('http:', 'https:')].includes(identityUri) &&
    /<([\w.-]+:|)ProtocolVersion>\s*https?:\/\/schemas\.dmtf\.org\/wbem\/wsman\/1\/wsman\.xsd\s*<\/\1ProtocolVersion>/.test(fields);
}

function operation(url, config, options) {
  return new Promise(resolve => {
    let identities = [];
    let transport = null;
    let verifiedAnchor = null;
    const wsman = config.operation === 'wsman-identify';
    const headers = wsman ? { ...options.headers, 'content-type': 'application/soap+xml;charset=UTF-8',
      'content-length': Buffer.byteLength(identify) } : options.headers;
    const req = request(url, { ...options, headers, agent: false, method: wsman ? 'POST' : 'GET', signal: AbortSignal.timeout(10000) }, response => {
      const digest = createHash('sha256');
      let length = 0;
      const soap = [];
      response.on('data', part => {
        length += part.length;
        if (length > (wsman ? 32768 : 1024 * 1024)) req.destroy(new Error('response-size'));
        else {
          digest.update(part);
          if (wsman) soap.push(part);
        }
      });
      response.on('end', () => {
        const served = identities[0] ?? null;
        if (!served) return resolve({ trust: 'unknown', operation: 'unverified', identitySha256: null, detail: 'No peer identity observed' });
        const disallowed = identities.some(value => config.disallowedIdentities.includes(value)) ||
          (verifiedAnchor && config.disallowedIdentities.includes(verifiedAnchor)) ||
          (config.expectedIdentity && !identities.includes(config.expectedIdentity));
        const passed = response.statusCode === config.expectedStatus &&
          (!config.expectedBodySha256 || digest.digest('hex') === config.expectedBodySha256) &&
          (!wsman || identifiesWsMan(Buffer.concat(soap).toString('utf8')));
        if (transport && !disallowed && verifiedAnchor) transport.trustAnchorSha256 = verifiedAnchor;
        return resolve({ trust: disallowed ? 'disallowed' : 'accepted', operation: passed ? 'passed' : 'failed',
          identitySha256: served, ...(transport && { transport }), detail: disallowed ? 'Observed a peer identity outside policy' :
            (wsman ? 'WS-Management Identify · HTTP ' : 'HTTP ') + response.statusCode + (passed ? ' matched the workflow criterion' : ' failed the workflow criterion') });
      });
      response.on('error', () => resolve({ trust: identities.length ? 'accepted' : 'unknown',
        operation: 'unverified', identitySha256: identities[0] ?? null, detail: 'Incomplete response' }));
    });
    req.on('socket', socket => socket.once('secureConnect', () => {
      identities = chain(socket);
      transport = transportEvidence(socket, config.bindEndpoint && socket.authorized && !socket.isSessionReused());
      if (socket.authorized && !socket.isSessionReused()) verifiedAnchor = config.trustAnchorSha256;
    }));
    req.on('error', error => {
      const failure = authErrors.has(error.code);
      resolve({ trust: failure ? 'rejected' : 'unknown', operation: 'unverified', identitySha256: null,
        detail: failure ? String(error.code) : 'Client could not complete the probe' });
    });
    req.end(wsman ? identify : undefined);
  });
}

function directoryOperation(endpoint, config, options) {
  const { hostname, port } = endpoint;
  return new Promise(resolve => {
    const socket = connect({ ...options, host: hostname, servername: hostname, port, rejectUnauthorized: true });
    const response = rootDseResponse(hostname);
    let identitySha256 = null;
    let trust = 'unknown';
    let transport;
    const finish = (operation, detail) => {
      clearTimeout(timer);
      socket.destroy();
      resolve({ trust, operation, identitySha256, detail, ...(transport && { transport }) });
    };
    const timer = setTimeout(() => finish('unverified', 'LDAPS probe timed out'), 10000);
    socket.once('secureConnect', () => {
      const identities = chain(socket);
      identitySha256 = identities[0] ?? null;
      if (!identitySha256) return finish('unverified', 'No peer identity observed');
      transport = transportEvidence(socket);
      trust = identities.some(value => config.disallowedIdentities.includes(value)) ||
        (config.expectedIdentity && identitySha256 !== config.expectedIdentity) ? 'disallowed' : 'accepted';
      if (trust === 'disallowed') return finish('unverified', 'Observed an LDAPS peer identity outside policy');
      if (config.trustAnchorSha256 && socket.authorized && !socket.isSessionReused()) {
        transport.trustAnchorSha256 = config.trustAnchorSha256;
      }
      socket.write(rootDseRequest);
    });
    socket.on('data', chunk => {
      try {
        const passed = response(chunk);
        if (passed !== null) finish(passed ? 'passed' : 'failed',
          passed ? 'AD DS root DSE matched the enrolled directory host' : 'AD DS root DSE did not meet the workflow criterion');
      } catch {
        finish('failed', 'Invalid LDAP response to the root DSE search');
      }
    });
    socket.once('error', error => {
      if (authErrors.has(error.code) && !identitySha256) {
        trust = 'rejected';
        finish('unverified', String(error.code));
      } else finish('unverified', 'Client could not complete the LDAPS probe');
    });
    socket.once('close', () => finish('unverified', 'Incomplete LDAP response'));
  });
}

function retiredControl(config, options, directory) {
  if (!config) return null;
  const url = directory ? ldapsEndpoint(config.url) : httpsProbeUrl(config.url);
  assert.match(config.identitySha256, sha256);
  return new Promise(resolve => {
    const socket = connect({ ...options, host: url.hostname, servername: url.hostname,
      port: Number(url.port || '443'), rejectUnauthorized: false, timeout: 8000 });
    const finish = (outcome, reason) => {
      socket.destroy();
      resolve({ identitySha256: config.identitySha256, outcome, ...(reason && { reason }) });
    };
    socket.once('timeout', () => finish('unverified'));
    socket.once('error', () => finish('unverified'));
    socket.once('close', () => resolve({ identitySha256: config.identitySha256, outcome: 'unverified' }));
    socket.once('secureConnect', () => {
      if (!chain(socket).includes(config.identitySha256)) return finish('unverified');
      if (socket.authorized) return finish('accepted');
      const peer = socket.getPeerCertificate(true);
      const certificate = new X509Certificate(peer.raw);
      const now = Date.now();
      if (checkServerIdentity(url.hostname, peer) || now < certificate.validFromDate.getTime() ||
        now > certificate.validToDate.getTime()) return finish('unverified');
      if (socket.authorizationError === 'CERT_REVOKED') {
        return fingerprint(peer) === config.identitySha256 ? finish('rejected', 'certificate-revoked') : finish('unverified');
      }
      return finish(caRejected.has(socket.authorizationError) || socket.authorizationError === 'INVALID_CA' ? 'rejected' : 'unverified');
    });
  });
}

function retiredCaConfig(config, candidateAnchorSha256) {
  assert.ok(candidateAnchorSha256 && config.identitySha256 !== candidateAnchorSha256,
    'Use different pinned CAs for the workflow and retired control');
  const ca = config.caFile && readFileSync(config.caFile);
  requirePinnedCa(ca, config.identitySha256);
  return { url: httpsProbeUrl(config.url), ca, identitySha256: config.identitySha256, candidateAnchorSha256 };
}

async function retiredCaControl({ url, ca, identitySha256, candidateAnchorSha256 }, options) {
  const { hostname, port } = httpsProbeAuthority(url);
  const issuer = new X509Certificate(ca);
  const destination = { host: hostname, port, ...(isIP(hostname) === 0 && { servername: hostname }),
    minVersion: options.minVersion, allowPartialTrustChain: true };
  const unverified = { identitySha256, outcome: 'unverified' };
  function observe(tls, inspect) {
    return new Promise(resolve => {
      const socket = connect({ ...destination, ...tls, signal: AbortSignal.timeout(8000) });
      const finish = value => {
        socket.destroy();
        resolve(value);
      };
      socket.once('error', () => finish(null));
      socket.once('close', () => resolve(null));
      socket.once('secureConnect', () => {
        const peer = socket.getPeerCertificate();
        const leaf = peer.raw && new X509Certificate(peer.raw);
        const now = Date.now();
        if (!leaf || socket.isSessionReused() || checkServerIdentity(hostname, peer) ||
            now < leaf.validFromDate.getTime() || now > leaf.validToDate.getTime()) return finish(null);
        finish(inspect(socket, leaf));
      });
    });
  }
  const leafSha256 = await observe({ ca, rejectUnauthorized: true }, (socket, leaf) => {
    if (!socket.authorized || leaf.ca || !leaf.checkIssued(issuer) || !leaf.verify(issuer.publicKey)) return null;
    return fingerprint(leaf);
  });
  if (!leafSha256) return unverified;
  const outcome = await observe({ ca: options.ca, crl: options.crl, rejectUnauthorized: false }, (socket, leaf) => {
    if (fingerprint(leaf) !== leafSha256) return null;
    if (socket.authorized) return 'accepted';
    return caRejected.has(socket.authorizationError) ? 'rejected' : null;
  });
  return outcome ? { identitySha256, outcome,
    anchorControl: { leafSha256, endpointSha256: hash({ hostname, port }), candidateAnchorSha256 } } : unverified;
}

export async function runTrustProbe(config, dependencies) {
  for (const field of ['targetSha256', 'version', 'path', 'policy']) assert.match(config[field], sha256);
  assert.match(config.workflow, identifier);
  if (Object.hasOwn(config, 'vantage')) assert.match(config.vantage, identifier);
  if (Object.hasOwn(config, 'operationSha256')) assert.match(config.operationSha256, sha256);
  assert.ok(!Object.hasOwn(config, 'correlateOutcome') || typeof config.correlateOutcome === 'boolean', 'Choose whether to correlate application outcomes');
  assert.ok(!config.correlateOutcome || !config.operationSha256, 'Use a generated or a supplied operation reference');
  const operationSha256 = config.correlateOutcome ? randomBytes(32).toString('hex') : config.operationSha256;
  assert.ok(['live', 'rehearsal'].includes(config.lane), 'Choose the check lane');
  assert.ok(config.bindEndpoint === undefined || typeof config.bindEndpoint === 'boolean', 'Choose whether to bind the HTTPS endpoint');
  if ([sshOperation, ldapsOperation].includes(config.operation)) {
    assert.ok(!config.bindEndpoint, 'Use HTTPS endpoint binding on an HTTPS workflow probe');
  }
  if (config.operation === sshOperation) {
    assert.ok(!Object.hasOwn(config, 'trustAnchorSha256'), 'SSH checks do not use a TLS trust anchor');
    assert.ok(operationSha256 === undefined && !config.dns && !config.retiredChallenge,
      'Use SSH authentication on its own workflow path with the enrolled endpoint and host key');
    const endpoint = sshEndpoint(config.url, config.hostKeySha256, config.userCaSha256, config.hostCaSha256);
    const result = await probeSsh(config, endpoint, dependencies?.sshConnection);
    return seal({ schemaVersion: 1, kind: 'workflow-check', targetSha256: config.targetSha256, workflow: config.workflow,
      version: config.version, path: config.path, policy: config.policy, lane: config.lane, observedAt: new Date().toISOString(),
      ...result, endpoint, ...(config.vantage && { vantage: config.vantage }) }, readFileSync(config.signingKeyFile));
  }
  const directory = config.operation === ldapsOperation;
  if (directory) {
    assert.ok(!config.retiredChallenge || !Object.hasOwn(config.retiredChallenge, 'caFile'), 'CA retirement controls require HTTPS');
    assert.ok(config.expectedStatus === undefined && config.expectedBodySha256 === undefined && operationSha256 === undefined,
      'An LDAPS root DSE probe uses the enrolled hostname and directory response');
  } else {
    assert.ok(config.operation === undefined || config.operation === 'wsman-identify', 'Unknown probe operation');
    assert.ok(Number.isInteger(config.expectedStatus) && config.expectedStatus >= 200 && config.expectedStatus < 300,
      'Configure the expected successful HTTP status');
    if (config.expectedBodySha256) assert.match(config.expectedBodySha256, sha256);
  }
  if (config.expectedIdentity) assert.match(config.expectedIdentity, sha256);
  assert.ok(Array.isArray(config.disallowedIdentities) && config.disallowedIdentities.every(value => sha256.test(value)),
    'Configure disallowed certificate fingerprints');
  const url = directory ? ldapsEndpoint(config.url) : httpsProbeUrl(config.url);
  const options = tlsOptions(config);
  const retired = config.retiredChallenge && Object.hasOwn(config.retiredChallenge, 'caFile') ?
    retiredCaConfig(config.retiredChallenge, config.trustAnchorSha256) : null;
  const dns = config.dns ? await checkWorkflowDns(config.dns, url.hostname, dependencies) : null;
  const operationOptions = { ...options, ...(dns && { lookup: observedLookup.bind(null, dns) }),
    ...(operationSha256 && { headers: { 'x-trustspan-operation': operationSha256 } }) };
  const [result, control] = dns && dns.status !== 'resolved' ? [{ trust: 'unknown', operation: 'unverified',
    identitySha256: null, detail: dns.detail }, null] : await Promise.all([
    directory ? directoryOperation(url, config, operationOptions) : operation(url, config, operationOptions),
    retired ? retiredCaControl(retired, options) : retiredControl(config.retiredChallenge, options, directory),
  ]);
  const retirement = control?.anchorControl && !result.transport?.trustAnchorSha256 ?
    { identitySha256: control.identitySha256, outcome: 'unverified' } : control;
  return seal({ schemaVersion: 1, kind: 'workflow-check', targetSha256: config.targetSha256, workflow: config.workflow,
    version: config.version, path: config.path, policy: config.policy, lane: config.lane, observedAt: new Date().toISOString(),
    ...result, endpoint: { ...(directory ? { hostname: url.hostname, port: url.port } : httpsProbeAuthority(url)),
      ...(config.bindEndpoint && { requestTargetSha256: createHash('sha256').update(url.pathname + url.search).digest('hex') }),
      ...(config.operation && { operation: config.operation }) }, ...(retirement && { retirement }), ...(dns && { dns }),
    ...(config.vantage && { vantage: config.vantage }), ...(operationSha256 && { operationSha256 }) }, readFileSync(config.signingKeyFile));
}

async function submit(config) {
  const document = await runTrustProbe(config);
  if (!config.coordinator) return process.stdout.write(JSON.stringify(document) + '\n');
  const base = new URL(config.coordinator.origin);
  assert.ok(base.protocol === 'https:' || (base.protocol === 'http:' && base.hostname === '127.0.0.1'), 'Use HTTPS or loopback');
  assert.equal(base.href, base.origin + '/');
  assert.match(config.coordinator.target, identifier);
  const token = process.env[config.coordinator.tokenEnv];
  assert.ok(token, 'Coordinator credential unavailable');
  const route = '/api/v1/trust-workflows/' + config.coordinator.target + '/' + config.workflow + '/check';
  const response = await fetch(new URL(route, base), { method: 'POST', redirect: 'error', signal: AbortSignal.timeout(10000),
    headers: { authorization: 'Bearer ' + token, 'content-type': 'application/json', 'idempotency-key': hash(document) },
    body: JSON.stringify(document) });
  assert.ok(response.ok, 'Coordinator rejected observation with HTTP ' + response.status);
  process.stdout.write('Submitted signed workflow observation\n');
}

async function cli() {
  const [filename, flag, seconds, ...extra] = process.argv.slice(2);
  assert.ok(filename && !extra.length, 'Usage: node src/trust-probe.mjs probe-config.json [--interval seconds]');
  if (!flag) return submit(JSON.parse(readFileSync(filename, 'utf8')));
  const interval = Number(seconds);
  assert.ok(flag === '--interval' && Number.isSafeInteger(interval) && interval >= 15 && interval <= 43200,
    'Continuous probe interval must be 15–43200 seconds');
  const lifecycle = new AbortController();
  for (const signal of ['SIGINT', 'SIGTERM']) process.once(signal, () => lifecycle.abort());
  while (!lifecycle.signal.aborted) {
    try {
      const config = JSON.parse(readFileSync(filename, 'utf8'));
      assert.ok(config.coordinator, 'Continuous monitoring requires the coordinator submission destination');
      assert.ok(!config.operationSha256, 'Set correlateOutcome for continuous monitoring with application outcomes');
      await submit(config);
    } catch (error) {
      process.stderr.write(error.message + '\n');
    }
    await delay(interval * 1000, undefined, { signal: lifecycle.signal }).catch(error => {
      if (error.name !== 'AbortError') throw error;
    });
  }
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  cli().catch(error => { process.stderr.write(error.message + '\n'); process.exitCode = 1; });
}
