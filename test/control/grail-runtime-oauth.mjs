import assert from 'node:assert/strict';
import 'reflect-metadata';
import { BasicConstraintsExtension, SubjectAlternativeNameExtension, X509CertificateGenerator } from '@peculiar/x509';
import { execFile } from 'node:child_process';
import { createPublicKey, KeyObject, randomBytes, webcrypto } from 'node:crypto';
import { once } from 'node:events';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { openSignedEnvelope } from '../../src/operator-evidence.mjs';

export async function exerciseGrailOAuth(binding, signingKey) {
  const directory = mkdtempSync(join(tmpdir(), 'trustspan-grail-oauth-'));
  const servers = [];
  const failures = [];
  const secrets = ['fixture-original-client-secret', 'fixture-denied-client-secret', 'fixture-rotated-client-secret'];
  const tokens = ['fixture-first-grail-bearer', 'fixture-second-grail-bearer'];
  const queries = [];
  let tokenRequests = 0;
  let currentToken;
  try {
    const keys = await webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
    const now = Date.now();
    const cert = (await X509CertificateGenerator.createSelfSigned({
      name: 'CN=trustspan-grail-oauth',
      serialNumber: randomBytes(16).toString('hex'),
      notBefore: new Date(now - 60_000),
      notAfter: new Date(now + 86_400_000),
      signingAlgorithm: { name: 'ECDSA', hash: 'SHA-256' },
      keys,
      extensions: [new BasicConstraintsExtension(true, undefined, true),
        new SubjectAlternativeNameExtension([{ type: 'ip', value: '127.0.0.1' }])],
    }, webcrypto)).toString('pem');
    const tls = { cert, key: KeyObject.from(keys.privateKey).export({ format: 'pem', type: 'pkcs8' }) };
    const listen = async handler => {
      const server = createServer(tls, async (request, response) => {
        try {
          const chunks = [];
          for await (const chunk of request) chunks.push(chunk);
          const { status = 200, body } = handler(request, Buffer.concat(chunks).toString('utf8'));
          response.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body));
        } catch (error) {
          failures.push(error);
          response.writeHead(500).end();
        }
      });
      servers.push(server);
      server.listen(0, '127.0.0.1');
      await once(server, 'listening');
      return 'https://127.0.0.1:' + server.address().port;
    };
    const resource = 'urn:dtaccount:fixture-runtime';
    const sso = await listen((request, body) => {
      assert.equal(request.method, 'POST');
      assert.equal(request.url, '/sso/oauth2/token');
      assert.equal(request.headers.authorization, undefined);
      const params = Object.fromEntries(new URLSearchParams(body));
      const attempt = tokenRequests++;
      assert.deepEqual(params, { grant_type: 'client_credentials', client_id: 'fixture-runtime-client',
        client_secret: secrets[attempt], scope: 'storage:logs:read storage:buckets:read', resource });
      if (attempt === 1) return { status: 401, body: { error: 'invalid_client' } };
      currentToken = tokens[attempt === 0 ? 0 : 1];
      return { body: { access_token: currentToken, token_type: 'Bearer', expires_in: 300 } };
    });
    const query = 'fetch logs | filter fixture == true | fields id, at, tlsVersion';
    const grail = await listen((request, body) => {
      assert.equal(request.method, 'POST');
      assert.equal(request.url, '/platform/storage/query/v1/query:execute');
      assert.equal(request.headers.authorization, 'Bearer ' + currentToken);
      assert.equal(JSON.parse(body).query, query);
      queries.push(currentToken);
      return { body: { state: 'SUCCEEDED', result: { records: [{
        id: 'fixture-log-' + queries.length, at: new Date().toISOString(), tlsVersion: 'TLSv1.3',
      }] } } };
    });
    const ca = join(directory, 'tls.pem');
    const key = join(directory, 'source.pem');
    const configFile = join(directory, 'collector.json');
    writeFileSync(ca, cert);
    writeFileSync(key, signingKey, { mode: 0o600 });
    writeFileSync(configFile, JSON.stringify({ binding, signingKeyFile: key, source: {
      type: 'grail', format: 'envoy', origin: grail, query,
      oauth: { origin: sso, clientIdEnv: 'TRUSTSPAN_FIXTURE_GRAIL_CLIENT', clientSecretEnv: 'TRUSTSPAN_FIXTURE_GRAIL_SECRET', resource },
    } }));
    const documents = [];
    const collectorKey = createPublicKey(signingKey);
    for (const secret of secrets) {
      const { stdout, stderr } = await promisify(execFile)(process.execPath, ['src/trust-telemetry-collector.mjs', configFile], {
        encoding: 'utf8', env: { ...process.env, NODE_EXTRA_CA_CERTS: ca,
          TRUSTSPAN_FIXTURE_GRAIL_CLIENT: 'fixture-runtime-client', TRUSTSPAN_FIXTURE_GRAIL_SECRET: secret },
      });
      assert.deepEqual(failures, []);
      const document = JSON.parse(stdout);
      const { payload } = openSignedEnvelope(document, 'workflow-telemetry', [collectorKey]);
      const evidence = JSON.stringify(payload);
      assert.ok([...secrets, ...tokens, resource].every(value => !evidence.includes(value) && !stderr.includes(value)));
      documents.push(document);
    }
    assert.equal(tokenRequests, 3);
    assert.deepEqual(queries, tokens);
    return documents;
  } finally {
    await Promise.all(servers.map(server => new Promise(resolve => server.close(resolve))));
    rmSync(directory, { recursive: true, force: true });
  }
}
