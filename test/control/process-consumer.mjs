import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash, generateKeyPairSync, randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer as httpServer } from 'node:http';
import { createServer as httpsServer, request } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { evidenceKeyId, target as enrolledTarget } from '../../src/operator-evidence.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { hash } from '../../src/release-state.mjs';
import { collectRuntimeConsumer, processConsumerResponder } from '../../src/trust-consumer-collector.mjs';
import { signConsumerEvidence } from '../../src/trust-consumers.mjs';
import { TrustOperations } from '../../src/trust-operations.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';

const pemDirectory = mkdtempSync(join(tmpdir(), 'trustspan-process-'));
const socketPath = join(pemDirectory, 'state.sock');
const stamp = () => new Date().toISOString();
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const pem = name => readFileSync(join(pemDirectory, name + '.pem'));
const shell = args => execFileSync('openssl', args, { cwd: pemDirectory, stdio: 'pipe' });
function root(name) {
  shell(['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '2', '-subj', '/CN=' + name,
    '-keyout', name + '-key.pem', '-out', name + '.pem']);
}
function certificate(name, issuer, extension) {
  shell(['req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-subj', '/CN=' + name,
    '-keyout', name + '-key.pem', '-out', name + '.csr']);
  writeFileSync(join(pemDirectory, name + '.ext'), extension + '\n');
  shell(['x509', '-req', '-days', '2', '-in', name + '.csr', '-CA', issuer + '.pem', '-CAkey', issuer + '-key.pem',
    '-CAcreateserial', '-extfile', name + '.ext', '-out', name + '.pem']);
}

const target = 'process-fixture';
const manifest = { schemaVersion: 1, targetId: target, environment: 'isolated-process', topology: 'operator-runner',
  profile: 'gateway-tls', policySha256: hash('process runtime fixture') };
const binding = { targetSha256: enrolledTarget(manifest).targetSha256, workflow: 'checkout', version: hash('plan'), path: hash('checkout application'),
  policy: hash('test release policy'), lane: 'live', vantage: 'storefront', consumer: 'payment-verifier' };
const makeKey = () => generateKeyPairSync('ed25519', { privateKeyEncoding: { type: 'pkcs8', format: 'pem' } });
const [issuer, distribution, runtime] = [makeKey(), makeKey(), makeKey()];
const rule = { id: binding.consumer, path: binding.path, vantage: binding.vantage, store: 'static-bundle', refresh: 'manual',
  issuer: evidenceKeyId(issuer.publicKey), distribution: evidenceKeyId(distribution.publicKey), runtime: evidenceKeyId(runtime.publicKey) };
const observer = makeKey();
const coordinator = makeKey();
const publicKey = key => key.publicKey.export({ format: 'pem', type: 'spki' });
const verification = { manifest, mode: 'report', deploymentBinding: null, coordinatorKey: publicKey(coordinator), trust: {
  schemaVersion: 1, environment: manifest.environment, targetSha256: binding.targetSha256, maxObservationAgeSeconds: 120,
  maxApprovalAgeSeconds: 120, approvalKeys: [publicKey(makeKey())],
  evidenceKeys: [issuer, distribution, runtime, observer].map(publicKey),
} };
const scope = { ...verificationScope(verification), privateKey: coordinator.privateKey };
const database = new DatabaseSync(':memory:');
const trust = new TrustOperations(database, new Map([[target, scope]]));
const servers = [];
const start = stamp();
const group = { id: 'payments-support', name: 'Payments support' };
const from = { id: 'entry:checkout', name: 'Storefront' };
const entry = { id: 'checkout', name: 'Payment verifier', ci: { id: 'checkout', support: group, owner: group } };
binding.path = rule.path = hash({ from: from.id, to: entry.id });
const graph = trust.discover(target, { workflows: [{ id: binding.workflow, name: 'Checkout', entry,
  edges: [{ id: binding.path, from, to: entry, sources: ['configured-entry'] }] }] }, Date.parse(start));
const workflow = trust.confirm(target, binding.workflow, 'fixture-operator', { snapshot: hash(graph),
  requiredPaths: [binding.path], successCriterion: 'Checkout accepted', maxAgeSeconds: 120, consumers: [rule],
  vantages: { [binding.path]: [{ id: binding.vantage, signer: evidenceKeyId(observer.publicKey) }] } }, Date.parse(start));
binding.version = workflow.version;
trust.monitor(target, binding.workflow, 'fixture-operator', { version: workflow.version, policy: binding.policy }, Date.parse(start));
let loaded;
let exercised = null;
const signed = (event, key = runtime) => signConsumerEvidence(event, key.privateKey);
const record = (event, key) => trust.observeConsumer(target, binding.workflow, signed(event, key));
const assess = expected => trust.consumers.assess(workflow, scope, binding.policy, 'live', Date.now(), start, { [rule.id]: expected }, true)[0];
const report = ready => {
  const result = trust.consumerReport(target, binding.workflow);
  assert.equal(verifyTrustExport(result.evidence, 'trust-consumer-report', scope).ready, ready);
  return result.evidence;
};
const collect = async () => {
  const events = await collectRuntimeConsumer(binding, socketPath);
  trust.observeConsumerRuntime(target, binding.workflow, events.map(event => signed(event)));
  return events;
};
try {
  root('server-root');
  root('old-root');
  root('new-root');
  certificate('checkout', 'server-root', 'extendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1');
  certificate('old-client', 'old-root', 'extendedKeyUsage=clientAuth');
  certificate('new-client', 'new-root', 'extendedKeyUsage=clientAuth');
  const bundle = join(pemDirectory, 'checkout-trust.pem');
  writeFileSync(bundle, pem('old-root'));
  const identity = { key: pem('checkout-key'), cert: pem('checkout') };
  const seen = new WeakMap();
  const service = httpsServer({ ...identity, ca: readFileSync(bundle), requestCert: true, rejectUnauthorized: true },
    (incoming, response) => {
      if (incoming.method !== 'GET' || incoming.url !== '/checkout') {
        response.writeHead(404).end();
        return;
      }
      const effective = seen.get(incoming.socket);
      response.end('checkout accepted', () => { exercised = { digest: effective, stateAt: stamp() }; });
    });
  loaded = { digest: digest(readFileSync(bundle)), stateAt: stamp() };
  service.on('secureConnection', socket => seen.set(socket, loaded.digest));
  service.listen(0, '127.0.0.1');
  servers.push(service);
  await once(service, 'listening');
  const stateService = httpServer(processConsumerResponder(binding, () => ({ loaded, exercised })));
  stateService.listen(socketPath);
  servers.push(stateService);
  await once(stateService, 'listening');
  chmodSync(socketPath, 0o600);
  const checkout = name => new Promise((resolve, reject) => {
    const connection = request({ hostname: '127.0.0.1', port: service.address().port, path: '/checkout',
      key: pem(name + '-key'), cert: pem(name), ca: pem('server-root'), agent: false, signal: AbortSignal.timeout(2000) }, response => {
      response.setEncoding('utf8');
      let body = '';
      response.on('data', chunk => { body += chunk; });
      response.on('end', () => resolve(body));
    });
    connection.on('error', reject);
    connection.end();
  });

  assert.equal(await checkout('old-client'), 'checkout accepted');
  const oldDigest = loaded.digest;
  const newDigest = digest(pem('new-root'));
  for (const [stage, key] of [['issued', issuer], ['distributed', distribution]]) {
    const observedAt = stamp();
    if (stage === 'distributed') writeFileSync(bundle, pem('new-root'));
    record({ ...binding, stage, digest: newDigest, stateAt: observedAt, observedAt, validUntil: null }, key);
  }
  assert.equal(digest(readFileSync(bundle)), newDigest);
  assert.equal(await checkout('old-client'), 'checkout accepted');
  await assert.rejects(checkout('new-client'));
  await collect();
  assert.equal(assess(newDigest).status, 'loaded-different-digest');
  assert.equal(assess(newDigest).stages.exercised.event.digest, oldDigest);
  const awaitingLoad = report(0);
  await assert.rejects(collectRuntimeConsumer({ ...binding, vantage: 'other-location' }, socketPath), /another enrollment/);

  const next = readFileSync(bundle);
  service.setSecureContext({ ...identity, ca: next });
  service.setTicketKeys(randomBytes(48));
  loaded = { digest: digest(next), stateAt: stamp() };
  await collect();
  assert.equal(assess(newDigest).status, 'exercised-different-digest');
  const awaitingUse = report(0);
  await assert.rejects(checkout('old-client'));
  assert.equal(await checkout('new-client'), 'checkout accepted');
  await collect();
  assert.equal(assess(newDigest).status, 'ready');
  const ready = report(1);
  const missing = await collectRuntimeConsumer(binding, join(pemDirectory, 'missing.sock'));
  assert.ok(missing.every(event => event.digest === null && event.stateAt === null));
  assert.throws(() => trust.observeConsumerRuntime(target, binding.workflow, missing.map(event => signed(event, issuer))), /enrolled/);
  assert.throws(() => trust.observeConsumerRuntime(target, binding.workflow, missing.map((event, index) =>
    signed(index ? { ...event, vantage: 'other-location' } : event))), /share one enrollment/);
  assert.equal(assess(newDigest).status, 'ready');
  if (process.env.TRUSTSPAN_PROCESS_EVIDENCE) writeFileSync(process.env.TRUSTSPAN_PROCESS_EVIDENCE, JSON.stringify({
    scope: 'Loopback Linux Node.js mTLS application with manual verifier bundle reload and a private runtime socket',
    verification, awaitingLoad, awaitingUse, ready,
  }, null, 2) + '\n');
  console.log('Verified file delivery, manual TLS process reload, independent use, and unknown state when the collector is unavailable.');
} finally {
  for (const server of servers) await new Promise(resolve => server.close(resolve));
  database.close();
  rmSync(pemDirectory, { recursive: true, force: true });
}
