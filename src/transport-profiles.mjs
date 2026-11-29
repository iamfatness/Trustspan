import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import https from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { parseArgs, promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { writeEvidence } from './evidence.mjs';
import { command } from './process.mjs';
import { GROUP, listen, observedConnection } from './tls.mjs';

const { values } = parseArgs({ options: { output: { type: 'string' } } });
const profile = { minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', ecdhCurve: GROUP };
const workspace = mkdtempSync(join(tmpdir(), 'trustspan-transport-'));
const openssl = (...args) => command(process.env.TRUSTSPAN_OPENSSL ?? 'openssl', args);
const body = '<!doctype html><title>Trustspan lab origin</title><p>Trustspan website fixture</p>';
const objectBytes = 4 * 1024 * 1024;
const chunkBytes = 64 * 1024;

function identity(name, usage, issuer) {
  const key = join(workspace, name + '-key.pem');
  const cert = join(workspace, name + '.pem');
  const common = ['-newkey', 'rsa:3072', '-noenc', '-subj', '/CN=' + name, '-keyout', key];
  if (issuer) {
    const csr = join(workspace, name + '.csr');
    const extensions = join(workspace, name + '.cnf');
    writeFileSync(extensions, 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n');
    openssl('req', '-new', ...common, '-out', csr);
    openssl('x509', '-req', '-in', csr, '-CA', issuer.certPath, '-CAkey', issuer.keyPath,
      '-set_serial', '1', '-days', '1', '-extfile', extensions, '-out', cert);
  } else {
    const extensions = usage === 'ca'
      ? ['-addext', 'basicConstraints=critical,CA:TRUE,pathlen:0', '-addext', 'keyUsage=critical,keyCertSign']
      : ['-addext', 'basicConstraints=critical,CA:FALSE', '-addext', 'extendedKeyUsage=serverAuth',
        '-addext', 'subjectAltName=DNS:' + name];
    openssl('req', '-x509', ...common, '-days', '1', ...extensions, '-out', cert);
  }
  return { name, keyPath: key, certPath: cert, key: readFileSync(key), cert: readFileSync(cert) };
}

async function serve(identity, handler, work, options = {}) {
  const server = https.createServer({ ...profile, key: identity.key, cert: identity.cert, ...options }, handler);
  const port = await listen(server);
  try {
    return await work(port);
  } finally {
    server.closeAllConnections();
    await new Promise(resolve => server.close(resolve));
  }
}

async function request(port, server, { path = '/', method = 'GET', headers, payload, client,
  group = GROUP, consume = readResponse } = {}) {
  return new Promise((resolve, reject) => {
    const req = https.request({ ...profile, ecdhCurve: group, host: '127.0.0.1', port,
      servername: server.name, ca: server.cert, agent: false, path, method, headers,
      ...(client && { cert: client.cert, key: client.key }),
      signal: AbortSignal.timeout(15_000),
    }, response => {
      consume(response).then(data => resolve({ status: response.statusCode, headers: response.headers, data }), reject);
    });
    req.once('error', reject);
    if (payload) pipeline(payload, req).catch(reject);
    else req.end();
  });
}

async function readResponse(response) {
  const chunks = [];
  for await (const chunk of response) chunks.push(chunk);
  return Buffer.concat(chunks).toString('utf8');
}

async function verifiedHop(port, client) {
  const wire = await observedConnection(port, client);
  return { response: wire.verdictCode, group: wire.negotiatedGroup, codePoint: wire.wireCodePoint };
}

const handshakeRefused = error =>
  /^(ERR_SSL_NO_SUITABLE_KEY_SHARE|ERR_SSL_SSLV3_ALERT_HANDSHAKE_FAILURE|ERR_SSL_TLSV13_ALERT_CERTIFICATE_REQUIRED|ERR_SSL_TLSV1_ALERT_UNKNOWN_CA)$/.test(error.code ?? '')
    || (error.code === 'EPROTO' && /\bSSL alert number (40|48|116)\b/.test(error.message));

async function websiteProfile() {
  const origin = identity('origin.trustspan.test', 'server');
  const edge = identity('edge.trustspan.test', 'server');
  let originRequests = 0;
  const serveOrigin = (_, response) => {
    originRequests++;
    response.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' }).end(body);
  };
  return serve(origin, serveOrigin, async originPort => {
    const direct = await verifiedHop(originPort, port => request(port, origin));
    assert.equal(direct.response.status, 200);
    assert.match(direct.response.headers['content-type'], /^text\/html/);
    assert.equal(direct.response.data, body);
    await assert.rejects(request(originPort, { ...origin, name: 'other.trustspan.test' }),
      { code: 'ERR_TLS_CERT_ALTNAME_INVALID' });
    let upstreamGroup;
    const proxies = (port, target) => async (_, response) => {
      try {
        const hop = await verifiedHop(port, forwarded => request(forwarded, target));
        upstreamGroup = hop.group;
        response.writeHead(hop.response.status, { 'Content-Type': hop.response.headers['content-type'] });
        response.end(hop.response.data);
      } catch {
        response.writeHead(502).end('Origin TLS policy refused the connection');
      }
    };

    const result = await serve(edge, proxies(originPort, origin), async edgePort => {
      const hop = await verifiedHop(edgePort, port => request(port, edge));
      assert.equal(hop.response.status, 200);
      assert.equal(hop.response.data, body);
      assert.equal(upstreamGroup, GROUP);
      await assert.rejects(request(edgePort, edge, { group: 'X25519' }), handshakeRefused);
      return { clientToEdge: hop.group, edgeToOrigin: upstreamGroup };
    });

    const requestsBeforeFailures = originRequests;
    const rejected = async (port, target) => serve(edge, proxies(port, target), async edgePort => {
      const hop = await verifiedHop(edgePort, wirePort => request(wirePort, edge));
      assert.equal(hop.response.status, 502);
      assert.match(hop.response.data, /Origin TLS policy refused/);
      return hop.response.status;
    });
    const untrustedOrigin = await rejected(originPort, { ...origin, cert: edge.cert });
    const classicalOrigin = await serve(origin, serveOrigin, port => rejected(port, origin), { ecdhCurve: 'X25519' });
    assert.equal(originRequests, requestsBeforeFailures, 'Rejected TLS attempts reached the origin application');
    return { direct: direct.group, ...result, wrongHostname: 'rejected', classicalClient: 'rejected',
      untrustedOriginStatus: untrustedOrigin, classicalOriginStatus: classicalOrigin };
  });
}

function* dataChunks() {
  for (let i = 0; i < objectBytes / chunkBytes; i++) yield Buffer.alloc(chunkBytes, i);
}

async function digest(stream) {
  const hash = createHash('sha256');
  let bytes = 0;
  for await (const buffer of stream) {
    bytes += buffer.length;
    if (bytes > objectBytes) throw new Error('Transfer exceeded the lab object limit');
    hash.update(buffer);
  }
  return { bytes, field: 'sha-256=:' + hash.digest('base64') + ':' };
}

async function dataTransportProfile() {
  const service = identity('data.trustspan.test', 'server');
  const issuer = identity('Trustspan-Data-Client-CA', 'ca');
  const client = identity('Trustspan-Data-Client', 'client', issuer);
  const expected = await digest(dataChunks());
  let authenticatedRequests = 0;
  return serve(service, async (incoming, response) => {
    try {
      if (!incoming.socket.authorized || incoming.socket.getPeerCertificate().subject?.CN !== client.name) {
        response.writeHead(403).end();
        return;
      }
      authenticatedRequests++;
      if (incoming.method === 'PUT' && incoming.url === '/object') {
        const observed = await digest(incoming);
        if (observed.bytes !== objectBytes || incoming.headers['content-digest'] !== observed.field) {
          response.writeHead(422).end('Content digest or length mismatch');
          return;
        }
        response.writeHead(200, { 'Content-Type': 'application/json' }).end(JSON.stringify(observed));
        return;
      }
      if (incoming.method === 'GET' && incoming.url === '/object') {
        response.writeHead(200, { 'Content-Length': objectBytes, 'Content-Digest': expected.field });
        await pipeline(Readable.from(dataChunks()), response);
        return;
      }
      response.writeHead(404).end();
    } catch {
      response.destroy();
    }
  }, async servicePort => {
    const upload = field => verifiedHop(servicePort, port => request(port, service,
      { method: 'PUT', path: '/object', headers: { 'Content-Length': objectBytes, 'Content-Digest': field },
        payload: Readable.from(dataChunks()), client }));
    const uploaded = await upload(expected.field);
    assert.equal(uploaded.response.status, 200);
    assert.deepEqual(JSON.parse(uploaded.response.data), expected);
    const rejected = await upload('sha-256=:' + Buffer.alloc(32).toString('base64') + ':');
    assert.equal(rejected.response.status, 422);
    const downloaded = await verifiedHop(servicePort, port => request(port, service,
      { path: '/object', client, consume: digest }));
    assert.equal(downloaded.response.status, 200);
    assert.deepEqual(downloaded.response.data, expected);
    assert.equal(downloaded.response.headers['content-digest'], expected.field);
    const before = authenticatedRequests;
    await assert.rejects(request(servicePort, service, { path: '/object' }), handshakeRefused);
    assert.equal(authenticatedRequests, before, 'Unauthenticated traffic reached the application');
    return { upload: { bytes: expected.bytes, group: uploaded.group }, download: { bytes: expected.bytes, group: downloaded.group },
      contentDigest: expected.field, incorrectDigestStatus: rejected.response.status, missingClientCertificate: 'rejected' };
  }, { requestCert: true, rejectUnauthorized: true, ca: issuer.cert });
}

async function assessmentProfile() {
  const service = identity('localhost', 'server');
  const issuer = identity('Trustspan-Assessment-CA', 'ca');
  const client = identity('Trustspan-Assessment-Client', 'client', issuer);
  const handler = (request, response) => {
    assert.equal(request.method, 'HEAD');
    response.writeHead(204).end();
  };
  const input = join(workspace, 'assessment-config.json');
  const output = join(workspace, 'assessment-report.json');
  const cli = fileURLToPath(new URL('./assess.mjs', import.meta.url));
  const run = promisify(execFile);
  const endpoint = (id, port, policy, extra = {}) => ({
    id, policy, expectedStatus: 204, url: `https://localhost:${port}/health?synthetic=private`,
    caFile: 'localhost.pem', ...extra,
  });
  return serve(service, handler, strict => serve(service, handler, dual =>
    serve(service, handler, classical => serve(service, handler, async mtls => {
      const endpoints = [
        endpoint('strict-website', strict, 'hybrid-required'),
        endpoint('compatible-website', dual, 'dual-compatible'),
        endpoint('private-api', mtls, 'hybrid-required', {
          clientCertFile: client.name + '.pem', clientKeyFile: client.name + '-key.pem',
        }),
      ];
      writeFileSync(input, JSON.stringify({ endpoints }));
      const args = [cli, '--config', input, '--output', output];
      await run(process.execPath, args);
      const pass = JSON.parse(readFileSync(output, 'utf8'));
      assert.equal(pass.verdict, 'pass');
      assert.deepEqual(pass.endpoints.map(row => row.hybrid.codePoint), [4588, 4588, 4588]);
      assert.equal(pass.endpoints[1].classical.codePoint, 29);
      assert.equal(pass.endpoints[2].clientCertificateConfigured, true);
      for (const row of pass.endpoints) {
        assert.equal(row.hybrid.tlsVersion, 'TLSv1.3');
        assert.match(row.hybrid.peerCertificateSha256, /^(?:[0-9A-F]{2}:){31}[0-9A-F]{2}$/);
      }
      assert.ok(!JSON.stringify(pass).includes('synthetic=private'));
      writeFileSync(input, JSON.stringify({ endpoints: [
        endpoint('classical-only', classical, 'hybrid-required'),
        endpoint('dual-under-strict-policy', dual, 'hybrid-required'),
        endpoint('private-api-without-identity', mtls, 'hybrid-required'),
        { ...endpoint('untrusted', strict, 'hybrid-required'), caFile: undefined },
        { ...endpoint('unexpected-http-status', strict, 'hybrid-required'), expectedStatus: 200 },
      ] }));
      await assert.rejects(run(process.execPath, args), { code: 1 });
      const fail = JSON.parse(readFileSync(output, 'utf8'));
      assert.equal(fail.verdict, 'fail');
      assert.ok(fail.endpoints.every(row => row.verdict === 'fail'));
      assert.equal(fail.endpoints.find(row => row.id === 'untrusted').hybrid.outcome, 'probe-error');
      return { passingPolicies: pass.endpoints, rejectedPolicies: fail.endpoints };
    }, { requestCert: true, rejectUnauthorized: true, ca: issuer.cert }),
    { ecdhCurve: 'X25519' }), { ecdhCurve: GROUP + ':X25519' }));
}

try {
  const report = JSON.stringify({ environment: 'isolated loopback HTTPS using Node/OpenSSL, RSA lab authentication',
    website: await websiteProfile(), dataTransport: await dataTransportProfile(),
    configuredEndpointAssessment: await assessmentProfile() }, null, 2) + '\n';
  writeEvidence(values.output, report);
  process.stdout.write(report);
} finally {
  rmSync(workspace, { recursive: true, force: true });
}
