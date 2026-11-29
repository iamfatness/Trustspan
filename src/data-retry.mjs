import assert from 'node:assert/strict';
import { execFile, execFileSync } from 'node:child_process';
import { createHash, X509Certificate } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import https from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { parseArgs, promisify } from 'node:util';
import { retrySummary, saveReport } from './profile-report.mjs';
import { GROUP, listen, observedConnection } from './tls.mjs';

const paths = parseArgs({ options: {
  output: { type: 'string', default: 'artifacts/data-retry.json' },
  summary: { type: 'string', default: 'artifacts/data-retry.md' },
} }).values;
const openssl = process.env.TRUSTSPAN_OPENSSL ?? 'openssl';
const curl = process.env.TRUSTSPAN_CURL ?? 'curl';
const run = promisify(execFile);
const blockSize = 65536;
const fixture = Buffer.concat(Array.from({ length: 64 }, (_, index) => Buffer.alloc(blockSize, index)));
const hash = data => createHash('sha256').update(data);
const digest = data => 'sha-256=:' + hash(data).digest('base64') + ':';
const expected = digest(fixture);
const hostname = 'retry.trustspan.test';
const interruptedAt = 8 * blockSize;

function credentials(workspace, id, usage) {
  const cert = join(workspace, id + '.crt');
  const key = join(workspace, id + '.key');
  const args = ['req', '-new', '-x509', '-newkey', 'rsa:2048', '-noenc', '-days', '1',
    '-subj', '/CN=' + id, '-keyout', key, '-out', cert,
    '-addext', 'basicConstraints=critical,CA:FALSE',
    '-addext', 'extendedKeyUsage=' + usage];
  if (usage === 'serverAuth') args.push('-addext', 'subjectAltName=DNS:' + id);
  execFileSync(openssl, args, { stdio: 'ignore', timeout: 10000 });
  return { cert, key, pem: readFileSync(cert) };
}

async function exercise(workspace) {
  const sender = (await run(curl, ['--version'], { timeout: 5000 })).stdout.split(/\r?\n/)[0];
  const client = credentials(workspace, 'Trustspan retry client', 'clientAuth');
  const serverIdentity = credentials(workspace, hostname, 'serverAuth');
  const fingerprint = new X509Certificate(client.pem).fingerprint256;
  const input = join(workspace, 'fixture.bin');
  const output = join(workspace, 'response.bin');
  writeFileSync(input, fixture);

  let saved;
  let receivedBeforeCut = 0;
  let writes = 0;
  const server = https.createServer({
    cert: serverIdentity.pem, key: readFileSync(serverIdentity.key), ca: client.pem,
    requestCert: true, rejectUnauthorized: true, minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', ecdhCurve: GROUP,
  }, async (request, response) => {
    try {
      if (!request.socket.authorized || request.socket.getPeerCertificate().fingerprint256 !== fingerprint) {
        response.writeHead(403).end();
        return;
      }
      if (request.url !== '/object') {
        response.writeHead(404).end();
        return;
      }
      if (request.method === 'GET') {
        if (!saved) response.writeHead(404).end();
        else response.writeHead(200, { 'Content-Length': saved.length, 'Content-Digest': digest(saved) }).end(saved);
        return;
      }
      if (request.method !== 'PUT') {
        response.writeHead(405, { Allow: 'GET, PUT' }).end();
        return;
      }
      if (request.headers['content-length'] !== String(fixture.length) || request.headers['content-digest'] !== expected) {
        response.writeHead(422).end();
        return;
      }
      const chunks = [];
      let bytes = 0;
      for await (const chunk of request) {
        bytes += chunk.length;
        if (writes === 0 && receivedBeforeCut === 0 && bytes >= interruptedAt) {
          receivedBeforeCut = bytes;
          request.socket.destroy();
          return;
        }
        chunks.push(chunk);
      }
      const candidate = Buffer.concat(chunks);
      if (!request.complete || bytes !== fixture.length || digest(candidate) !== expected) {
        response.writeHead(422).end();
        return;
      }
      saved = candidate;
      writes++;
      response.writeHead(201).end();
    } catch {
      response.destroy();
    }
  });

  async function request(port, upload = false) {
    return observedConnection(port, async relay => {
      const args = ['-q', '--silent', '--show-error', '--max-time', '12', '--noproxy', '*',
        '--tlsv1.3', '--tls-max', '1.3', '--curves', GROUP,
        '--cacert', serverIdentity.cert, '--cert', client.cert, '--key', client.key,
        '--resolve', hostname + ':' + relay + ':127.0.0.1', '--output', output, '--write-out', '%{http_code}'];
      if (upload) args.push('--header', 'Expect:', '--header', 'Content-Digest: ' + expected, '--upload-file', input);
      args.push('https://' + hostname + ':' + relay + '/object');
      try {
        const result = await run(curl, args, { timeout: 14000 });
        return { exitCode: 0, status: Number(result.stdout) };
      } catch (error) {
        if (typeof error.code !== 'number') throw error;
        return { exitCode: error.code, status: Number(error.stdout ?? '0') };
      }
    });
  }

  try {
    const port = await listen(server);
    const first = await request(port, true);
    assert.notEqual(first.verdictCode.exitCode, 0, 'Interrupted upload unexpectedly succeeded');
    assert.ok(receivedBeforeCut >= interruptedAt && receivedBeforeCut < fixture.length,
      'Receiver must observe a partial transfer');
    assert.equal((await request(port)).verdictCode.status, 404, 'Partial data became visible');
    const retry = await request(port, true);
    assert.deepEqual(retry.verdictCode, { exitCode: 0, status: 201 });
    assert.equal(writes, 1, 'Expected exactly one committed object');
    assert.deepEqual((await request(port)).verdictCode, { exitCode: 0, status: 200 });
    const retrieved = readFileSync(output);
    assert.equal(retrieved.length, fixture.length);
    assert.equal(digest(retrieved), expected);
    assert.deepEqual(retrieved, fixture);
    return { sender, receiver: 'Node ' + process.version + ' / OpenSSL ' + process.versions.openssl,
      keyExchangeGroup: retry.negotiatedGroup, clientIdentity: 'Trustspan retry client', serverIdentity: hostname,
      interrupted: { receivedBytes: receivedBeforeCut, curlExit: first.verdictCode.exitCode, readbackStatus: 404 },
      retry: { httpStatus: 201, readbackStatus: 200, verifiedBytes: retrieved.length,
        contentDigest: digest(retrieved), sha256: hash(retrieved).digest('hex'), committedObjects: writes },
    };
  } finally {
    server.closeAllConnections();
    if (server.listening) await new Promise(resolve => server.close(resolve));
  }
}

const workspace = mkdtempSync(join(tmpdir(), 'trustspan-retry-'));
const report = { schemaVersion: 1, profile: 'authenticated-data-transport', recordedAt: new Date().toISOString() };
try {
  Object.assign(report, await exercise(workspace), { verdict: 'pass' });
} catch (error) {
  const verdict = error.code === 'ERR_ASSERTION' ? 'fail' : 'unknown';
  Object.assign(report, { verdict, error: String(error.message).split('\n')[0] });
  process.exitCode = 1;
} finally {
  rmSync(workspace, { recursive: true, force: true });
}
saveReport(report, retrySummary(report), paths);
