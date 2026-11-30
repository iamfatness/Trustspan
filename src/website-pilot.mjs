import assert from 'node:assert/strict';
import { X509Certificate } from 'node:crypto';
import { once } from 'node:events';
import { mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { command } from './process.mjs';
import { GROUP, listen, observeServerHello } from './tls-observation.mjs';

const managedHostname = 'trustspan-pilot.iamfatness.us';
const workspace = process.env.TRUSTSPAN_PILOT_DIR ?? '/tmp/trustspan-website-pilot';
const mode = process.argv[2];
const quickHostname = process.env.TRUSTSPAN_QUICK_HOSTNAME;
const activeOriginFile = join(workspace, 'active-origin');
const profile = { minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3' };
const modes = {
  hybrid: { port: 8443, groups: GROUP },
  classical: { port: 8444, groups: 'X25519' },
  compatible: { port: 8445, groups: GROUP + ':X25519' },
};

function identity() {
  mkdirSync(workspace, { recursive: true, mode: 0o700 });
  const source = name => join(workspace, name);
  const openssl = (...args) => command('openssl', args);
  const ca = source('origin-ca.pem');
  const key = source('origin-key.pem');
  const cert = source('origin.pem');
  openssl('req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-noenc', '-days', '1', '-subj', '/CN=Trustspan Pilot CA',
    '-addext', 'basicConstraints=critical,CA:TRUE,pathlen:0', '-keyout', source('origin-ca-key.pem'), '-out', ca);
  openssl('req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-noenc', '-subj', '/CN=origin.trustspan.test',
    '-keyout', key, '-out', source('origin.csr'));
  writeFileSync(source('origin.cnf'),
    'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:origin.trustspan.test\n');
  openssl('x509', '-req', '-in', source('origin.csr'), '-CA', ca, '-CAkey', source('origin-ca-key.pem'),
    '-set_serial', '1', '-days', '1', '-extfile', source('origin.cnf'), '-out', cert);
  return { cert: readFileSync(cert), key: readFileSync(key) };
}

function group(state) {
  if (state.error) throw state.error;
  assert.ok(Number.isInteger(state.group), 'TLS ServerHello group missing');
  return { name: { 29: 'X25519', 23: 'secp256r1', 24: 'secp384r1', 4588: GROUP }[state.group] ?? null,
    codePoint: state.group };
}

function observe(stream, state) {
  stream.on('data', chunk => {
    try { observeServerHello(state, chunk); } catch (error) { state.error = error; }
  });
}

function observation() {
  return { records: Buffer.alloc(0), handshakes: Buffer.alloc(0) };
}

function relaySockets(client, upstream) {
  client.on('error', () => upstream.destroy());
  upstream.on('error', () => client.destroy());
  client.on('close', () => upstream.destroy());
  upstream.on('close', () => client.destroy());
  client.pipe(upstream).pipe(client);
}

async function startOrigins() {
  const material = identity();
  const x509 = new X509Certificate(material.cert);
  await Promise.all(Object.entries(modes).map(async ([name, config]) => {
    const connections = new Map();
    const server = https.createServer({ ...profile, ...material, ecdhCurve: config.groups }, (req, res) => {
      const url = new URL(req.url, 'https://origin.trustspan.test');
      const testCase = url.searchParams.get('case') ?? '';
      if (req.method !== 'GET' || url.pathname !== '/__trustspan/' + name || !/^[A-Za-z0-9-]{1,80}$/.test(testCase)) {
        res.writeHead(404).end();
        return;
      }
      try {
        const result = {
          case: testCase, mode: name, tls: req.socket.getProtocol(), group: group(connections.get(req.socket.remotePort) ?? {}),
          certificate: { subject: x509.subject, issuer: x509.issuer, fingerprint256: x509.fingerprint256,
            publicKey: x509.publicKey.asymmetricKeyType },
        };
        console.log(JSON.stringify(result));
        res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store', 'Connection': 'close' })
          .end(JSON.stringify(result));
      } catch {
        res.writeHead(500).end();
      }
    });

    const port = await listen(server);
    const relay = net.createServer(client => {
      const upstream = net.connect(port, '127.0.0.1');
      const state = observation();
      let localPort;
      upstream.once('connect', () => {
        localPort = upstream.localPort;
        connections.set(localPort, state);
      });
      upstream.once('close', () => connections.delete(localPort));
      observe(upstream, state);
      relaySockets(client, upstream);
    });
    relay.listen(config.port, '127.0.0.1');
    await once(relay, 'listening');
  }));
  if (process.env.TRUSTSPAN_USE_QUICK_ORIGIN === 'true') {
    writeFileSync(activeOriginFile, 'compatible');
    const relay = net.createServer(client => {
      const selected = readFileSync(activeOriginFile, 'utf8');
      const origin = Object.hasOwn(modes, selected) ? modes[selected] : null;
      if (!origin) {
        client.destroy();
        return;
      }
      relaySockets(client, net.connect(origin.port, '127.0.0.1'));
    });
    relay.listen(8446, '127.0.0.1');
    await once(relay, 'listening');
  }
  console.log('TRUSTSPAN_ORIGINS_READY');
}

async function withEdgeObserver(hostname, work) {
  const traces = [];
  const sockets = new Set();
  const server = http.createServer((_, response) => response.writeHead(403).end());
  server.on('connect', (req, socket, head) => {
    if (req.url !== hostname + ':443') {
      socket.end('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n');
      return;
    }
    const upstream = net.connect(443, hostname);
    const record = observation();
    traces.push(record);
    for (const connection of [socket, upstream]) {
      sockets.add(connection);
      connection.once('close', () => sockets.delete(connection));
    }
    observe(upstream, record);
    relaySockets(socket, upstream);
    upstream.once('connect', () => {
      socket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      if (head.length) upstream.write(head);
    });
  });
  const port = await listen(server);
  try {
    const result = await work(port);
    const observed = traces.filter(trace => Number.isInteger(trace.group)).map(group);
    assert.ok(observed.length > 0, 'No browser-to-edge ServerHello observed');
    return { ...result, edgeGroups: [...new Map(observed.map(item => [item.codePoint, item])).values()] };
  } finally {
    for (const socket of sockets) socket.destroy();
    await new Promise(resolve => server.close(resolve));
  }
}

function compatible(result) {
  assert.equal(result.status, 200, 'Compatible origin path must be reachable');
  assert.equal(result.origin?.mode, 'compatible');
  assert.ok([29, 4588].includes(result.origin?.group?.codePoint));
}

function originResult(status, responseBody, policy, name) {
  let origin;
  if (status === 200) {
    origin = JSON.parse(responseBody);
    assert.equal(origin.case, name, 'Origin observation was not correlated to the request');
    assert.equal(origin.mode, policy);
    assert.equal(origin.tls, 'TLSv1.3');
    assert.ok(origin.certificate?.fingerprint256, 'Origin certificate is missing');
    if (policy === 'hybrid') assert.equal(origin.group.codePoint, 4588);
    if (policy === 'classical') assert.equal(origin.group.codePoint, 29);
  }
  return origin ?? null;
}

async function browserCase(engine, engineName, policy, hostname, attempt) {
  return withEdgeObserver(hostname, async port => {
    const browser = await engine.launch({ ...(engineName === 'Chrome' && { channel: 'chrome' }),
      proxy: { server: 'http://127.0.0.1:' + port } });
    try {
      const page = await browser.newPage();
      const name = `${engineName.toLowerCase()}-${policy}-${attempt}`;
      const response = await page.goto(`https://${hostname}/__trustspan/${policy}?case=${name}`,
        { waitUntil: 'commit', timeout: 20_000 });
      assert.ok(response, 'Browser navigation did not produce an HTTP response');
      const timing = response.request().timing();
      const auth = await response.securityDetails();
      assert.ok(auth?.protocol, 'Missing browser TLS version and certificate details');
      assert.match(auth.protocol, /1\.3/);
      const status = response.status();
      const headers = response.headers();
      return { browser: engineName, version: browser.version(), policy, hostname, attempt, status, edgeAuthentication: auth,
        cloudflare: { ray: headers['cf-ray'] ?? null, challenge: headers['cf-mitigated'] ?? null },
        browserConnectMs: timing.connectStart >= 0 && timing.connectEnd >= 0 ? timing.connectEnd - timing.connectStart : null,
        origin: status === 200 ? originResult(status, await response.text(), policy, name) : null };
    } finally {
      await browser.close();
    }
  });
}

function httpsProbe(options) {
  return new Promise((resolve, reject) => {
    const req = https.get({ ...options, signal: AbortSignal.timeout(15_000) }, async res => {
      try {
        const chunks = [];
        for await (const chunk of res) chunks.push(chunk);
        resolve({ status: res.statusCode, data: Buffer.concat(chunks).toString('utf8') });
      } catch (error) { reject(error); }
    });
    req.once('error', reject);
  });
}

async function probeClassicalClient(hostname) {
  const name = 'classical-edge-client';
  const started = performance.now();
  const options = { ...profile, ecdhCurve: 'X25519', hostname, path: '/__trustspan/compatible?case=' + name, agent: false };
  const result = await httpsProbe(options);
  const elapsedMs = performance.now() - started;
  const wire = command('openssl', ['s_client','-connect', hostname + ':443', '-servername', hostname,
    '-verify_hostname', hostname, '-verify_return_error', '-tls1_3', '-groups', 'X25519', '-brief']);
  assert.match(wire.stderr + wire.stdout, /X25519/i);
  const origin = result.status === 200 ? originResult(200, result.data, 'compatible', name) : null;
  return { offeredGroup: 'X25519', status: result.status, origin, elapsedMs };
}

async function localOriginControls() {
  const ca = readFileSync(join(workspace, 'origin-ca.pem'));
  const base = { ...profile, ecdhCurve: 'X25519', hostname: '127.0.0.1', servername: 'origin.trustspan.test', ca, agent: false };
  await assert.rejects(httpsProbe({ ...base, port: modes.hybrid.port, path: '/__trustspan/hybrid?case=local-classical-strict' }),
    error => /handshake failure|no suitable key share/i.test(error.message));
  const reply = await httpsProbe({ ...base, port: modes.compatible.port, path: '/__trustspan/compatible?case=local-classical-compat' });
  assert.equal(reply.status, 200);
  assert.equal(originResult(reply.status, reply.data, 'compatible', 'local-classical-compat').group.codePoint, 29);
  const strict = await httpsProbe({ ...base, ecdhCurve: GROUP, port: modes.hybrid.port,
    path: '/__trustspan/hybrid?case=local-hybrid-strict' });
  assert.equal(strict.status, 200);
  assert.equal(originResult(strict.status, strict.data, 'hybrid', 'local-hybrid-strict').group.codePoint, 4588);
  return { classicalToStrictOrigin: 'refused', classicalToCompatibleOrigin: 'accepted', hybridToStrictOrigin: 'accepted' };
}

async function measure() {
  const playwright = process.env.TRUSTSPAN_PLAYWRIGHT;
  assert.ok(playwright, 'Set TRUSTSPAN_PLAYWRIGHT to the installed Playwright index.mjs path');
  const { chromium, firefox } = await import(pathToFileURL(playwright));
  const hostname = quickHostname ?? managedHostname;
  assert.ok(hostname === managedHostname || /^[a-z0-9-]+\.trycloudflare\.com$/.test(hostname),
    'Unexpected Cloudflare pilot hostname');
  const selectOrigin = policy => {
    if (!quickHostname) return;
    const next = activeOriginFile + '.next';
    writeFileSync(next, policy);
    renameSync(next, activeOriginFile);
  };
  const result = {
    browsers: [],
    classicalEdge: null,
    directOriginControls: null,
    evidenceScope: 'Browser to edge and connector to origin were observed on the wire. Edge to connector uses a separate QUIC tunnel.',
  };
  function record() {
    if (process.argv[3]) writeFileSync(process.argv[3], JSON.stringify(result, null, 2) + '\n');
  }
  result.directOriginControls = await localOriginControls();
  record();
  for (const [engine, name] of [[chromium, 'Chrome'], [firefox, 'Firefox']]) {
    for (const policy of ['compatible', 'hybrid', 'classical']) {
      selectOrigin(policy);
      let firstTimeout;
      for (const attempt of [1, 2]) {
        try {
          const observed = await browserCase(engine, name, policy, hostname, attempt);
          result.browsers.push({ ...observed, ...(firstTimeout && { firstTimeout }) });
          break;
        } catch (error) {
          if (attempt === 1 && error.name === 'TimeoutError') {
            firstTimeout = error.message;
            continue;
          }
          result.browsers.push({ browser: name, policy, hostname, attempt, error: error.message, firstTimeout });
          break;
        }
      }
      record();
    }
  }
  try {
    selectOrigin('compatible');
    result.classicalEdge = await probeClassicalClient(hostname);
  } catch (error) {
    result.classicalEdge = { error: error.message };
  }
  record();
  console.log(JSON.stringify(result, null, 2));
  for (const browser of result.browsers) {
    assert.ok(!browser.error, browser.error);
    assert.equal(browser.status, 200, `${browser.browser} ${browser.policy} origin was not reached`);
    assert.deepEqual(browser.edgeGroups.map(observed => observed.codePoint), [4588], 'Expected hybrid browser-to-edge key agreement');
    const expectedOriginGroup = browser.policy === 'classical' ? 29 : 4588;
    assert.equal(browser.origin?.group?.codePoint, expectedOriginGroup, `Unexpected key agreement on the ${browser.policy} origin`);
  }
  assert.ok(!result.classicalEdge.error, result.classicalEdge.error);
  compatible(result.classicalEdge);
}

if (mode === 'origins') await startOrigins();
else if (mode === 'measure') await measure();
else throw new Error('Choose origins or measure');
