import assert from 'node:assert/strict';
import 'reflect-metadata';
import { BasicConstraintsExtension, SubjectAlternativeNameExtension, X509CertificateGenerator } from '@peculiar/x509';
import { spawn } from 'node:child_process';
import { generateKeyPairSync, KeyObject, randomBytes, randomUUID, webcrypto } from 'node:crypto';
import { once } from 'node:events';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { digest, evidenceKeyId, seal, target } from '../src/operator-evidence.mjs';
import { verificationScope } from '../src/release-journal.mjs';
import { hash, sha256 } from '../src/release-state.mjs';
import { signDecision } from '../src/trust-decisions.mjs';
import { signWorkflowOutcome } from '../src/trust-outcomes.mjs';
import { runTrustProbe } from '../src/trust-probe.mjs';
import { verifyTrustExport } from '../src/trust-verify.mjs';

const casework = [
  { id: 'checkout', name: 'Customer checkout', operation: 'Customers can pay for an order', related: true },
  { id: 'invoice', name: 'Invoice approval', operation: 'Finance can approve an invoice', related: true },
  { id: 'shipment', name: 'Shipment release', operation: 'Fulfillment can release a paid order', related: true },
  { id: 'refund', name: 'Refund control', operation: 'Support can issue a refund', related: false },
];
const targetId = 'enterprise-demo';
const issuer = hash('demo authorization issuer');
const audience = hash('demo order services');
const retired = hash('retired demo authorization');
const replacement = hash('replacement demo authorization');
const control = hash('unaffected demo authorization');
const policy = hash('demo enterprise incident');
const key = () => generateKeyPairSync('ed25519', { privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  publicKeyEncoding: { type: 'spki', format: 'pem' } });
const ci = value => hash(value).slice(0, 32);
const reference = name => ({ value: ci(name), display_value: name });
const send = (res, value) => {
  res.setHeader('content-type', 'application/json');
  res.end(JSON.stringify(value));
};
const entity = item => 'SERVICE-' + item.id;
const cutoff = 10_000;

async function until(description, check) {
  const deadline = Date.now() + cutoff;
  do {
    const value = await check();
    if (value) return value;
    await delay(80);
  } while (Date.now() < deadline);
  throw new Error('Timed out waiting for ' + description);
}

export async function createEnterpriseDemo() {
  const dir = mkdtempSync(join(tmpdir(), 'trustspan-operator-demo-'));
  const [coordinator, probe, verifier, outcomes, reviewer] = Array.from({ length: 5 }, key);
  const token = randomBytes(32).toString('hex');
  const fixtureToken = randomBytes(32).toString('hex');
  const manifest = { schemaVersion: 1, targetId, environment: 'demo', topology: 'operator-runner', profile: 'gateway-tls', policySha256: policy };
  const verification = { manifest, mode: 'report', deploymentBinding: null, coordinatorKey: coordinator.publicKey,
    trust: { schemaVersion: 1, environment: manifest.environment, targetSha256: target(manifest).targetSha256,
      evidenceKeys: [probe, verifier, outcomes].map(item => item.publicKey), approvalKeys: [reviewer.publicKey],
      maxObservationAgeSeconds: 60, maxApprovalAgeSeconds: 60 } };
  const files = (name, body) => {
    const path = join(dir, name);
    if (body !== undefined) writeFileSync(path, typeof body === 'string' ? body : JSON.stringify(body), { mode: 0o600 });
    return path;
  };
  let fixture;
  let child;
  let exited;
  let base;
  let preferredPort;
  let sequence = 0;
  let mode;
  let start;
  let failures;
  let definitions;
  const observed = new Map();
  const ledger = new Set();
  const notices = new Map();
  async function stopCoordinator() {
    if (!child) return;
    if (child.exitCode === null && child.signalCode === null) child.kill();
    await exited;
    child = null;
  }
  async function close() {
    await stopCoordinator();
    if (fixture?.listening) await new Promise(resolve => fixture.close(resolve));
    rmSync(dir, { recursive: true, force: true });
  }
  try {
    const keys = await webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
    const now = Date.now();
    const certificate = await X509CertificateGenerator.createSelfSigned({
      name: 'CN=trustspan-demo',
      serialNumber: randomBytes(16).toString('hex'),
      notBefore: new Date(now - 60_000),
      notAfter: new Date(now + 86_400_000),
      signingAlgorithm: { name: 'ECDSA', hash: 'SHA-256' },
      keys,
      extensions: [new BasicConstraintsExtension(true, undefined, true),
        new SubjectAlternativeNameExtension([{ type: 'ip', value: '127.0.0.1' }])],
    }, webcrypto);
    const cert = certificate.toString('pem');
    const ca = files('fixture.pem', cert);
    const probeKey = files('probe.pem', probe.privateKey);
    fixture = createServer({
      key: KeyObject.from(keys.privateKey).export({ format: 'pem', type: 'pkcs8' }), cert,
    }, async (req, res) => {
      try {
        const url = new URL(req.url, 'https://127.0.0.1');
        if (url.pathname === '/platform/storage/query/v1/query:execute') {
          assert.equal(req.headers.authorization, 'Bearer ' + fixtureToken);
          const buffers = [];
          for await (const chunk of req) buffers.push(chunk);
          const { query } = JSON.parse(Buffer.concat(buffers));
          const records = query === 'demo-topology'
            ? casework.map(item => ({ from: entity(item), to: 'SERVICE-authorization' }))
            : casework.flatMap(item => [
              { trace: item.id, span: item.id + '-entry', entity: entity(item), route: '/' + item.id, at: new Date().toISOString() },
              { trace: item.id, span: item.id + '-verifier', parent: item.id + '-entry', entity: 'SERVICE-authorization', at: new Date().toISOString() },
            ]);
          assert.ok(['demo-topology', 'demo-traces'].includes(query));
          return send(res, { state: 'SUCCEEDED', result: { records } });
        }
        if (url.pathname.startsWith('/api/now/table/')) {
          assert.equal(req.headers.authorization, 'Bearer ' + fixtureToken);
          const services = [...casework, { id: 'authorization', name: 'Order authorization' }];
          return send(res, { result: url.pathname.endsWith('/cmdb_rel_ci') ? [] : services.map(item => ({
            sys_id: ci(item.id), name: item.name, correlation_id: entity(item),
            owned_by: reference('Commerce platform'), support_group: reference('Payments support'), business_criticality: 'High',
          })) });
        }
        if (url.pathname === '/notifications') {
          assert.equal(req.headers.authorization, 'Bearer ' + fixtureToken);
          const chunks = [];
          for await (const chunk of req) chunks.push(chunk);
          notices.set(req.headers['idempotency-key'], JSON.parse(Buffer.concat(chunks)));
          res.writeHead(204);
          return res.end();
        }
        const item = casework.find(item => url.pathname === '/operation/' + item.id);
        const operation = req.headers['x-trustspan-operation'];
        assert.ok(item && typeof operation === 'string' && sha256.test(operation));
        const presented = !item.related ? control : mode === 'restored' ? replacement : retired;
        if (presented !== retired) ledger.add(operation);
        observed.set(operation, { presented, accepted: presented !== retired });
        return send(res, { received: true });
      } catch {
        res.writeHead(400);
        res.end();
      }
    });
    fixture.listen(0, '127.0.0.1');
    await once(fixture, 'listening');
    const origin = 'https://127.0.0.1:' + fixture.address().port;
    const config = files('coordinator.json', { schemaVersion: 1,
      targets: [{ verification, argo: null, coordinatorKeyPath: files('coordinator.pem', coordinator.privateKey) }],
      principals: [{ id: 'demo-operator', role: 'operator', targets: [targetId], approvalKeyId: null, tokenSha256: digest(token) }] });
    const integrations = files('integrations.json', { schemaVersion: 1, targets: { [targetId]: {
      entries: casework.map(item => ({ id: item.id, name: item.name, entity: entity(item), route: '/' + item.id })),
      dynatrace: { origin, tokenEnv: 'TRUSTSPAN_DEMO_CONNECTOR', topologyQuery: 'demo-topology', traceQuery: 'demo-traces' },
      serviceNow: { origin, tokenEnv: 'TRUSTSPAN_DEMO_CONNECTOR', ciIds: [...casework.map(item => ci(item.id)), ci('authorization')] },
      notifications: { webhook: { url: origin + '/notifications', tokenEnv: 'TRUSTSPAN_DEMO_CONNECTOR' } },
    } } });
    const request = async (route, body) => {
      const response = await fetch(base + '/api/v1' + route, { headers: { authorization: 'Bearer ' + token,
        ...(body !== undefined && { 'content-type': 'application/json' }) }, signal: AbortSignal.timeout(cutoff),
        ...(body !== undefined && { method: 'POST', body: JSON.stringify(body) }) });
      const payload = await response.json();
      assert.ok(response.ok, payload.error ?? 'Demo API returned HTTP ' + response.status);
      return payload;
    };
    const api = (path = '', body) => request('/trust-workflows/' + targetId + path, body);
    const inbox = state => request('/trust-incidents?state=' + state);
    const decisionRule = { profile: 'federated-session', action: 'authorize-operation', source: 'demo-verifier',
      signer: evidenceKeyId(verifier.publicKey), issuerSha256: issuer, audienceSha256: audience, retiredCredentialSha256: retired };
    const outcomeRule = { assertion: 'operation-recorded', source: 'demo-business-ledger', signer: evidenceKeyId(outcomes.publicKey), provenance: 'application' };
    async function exercise(item) {
      const { workflow, path } = definitions.get(item.id);
      const operation = hash(randomUUID());
      const route = '/' + item.id;
      const common = { targetSha256: verification.trust.targetSha256, workflow: item.id, version: workflow.version,
        policy, lane: 'live' };
      const transport = await runTrustProbe({ ...common, path, url: origin + '/operation/' + item.id,
        operationSha256: operation, expectedStatus: 200, caFile: ca, signingKeyFile: probeKey, disallowedIdentities: [] });
      const sample = observed.get(operation);
      assert.ok(sample, 'The probe must reach the fixture service');
      await api(route + '/check', transport);
      const shared = { ...common, path, operationSha256: operation, issuerSha256: issuer, audienceSha256: audience,
        profile: decisionRule.profile, action: decisionRule.action, source: decisionRule.source };
      for (const [purpose, credentialSha256, accepted] of [
        ['operation', sample.presented, sample.accepted], ['retirement', retired, false],
      ]) {
        await api(route + '/verifier', signDecision({ ...shared, purpose, credentialSha256, result: accepted ? 'accepted' : 'denied',
          reason: accepted ? 'authorized' : 'revoked', observedAt: new Date().toISOString(), eventSha256: hash(randomUUID()) }, verifier.privateKey));
      }
      await api(route + '/outcome', signWorkflowOutcome({ ...common, path, operationSha256: operation, eventSha256: hash(randomUUID()),
        assertion: outcomeRule.assertion, source: outcomeRule.source, provenance: outcomeRule.provenance,
        observedAt: new Date().toISOString(), result: ledger.has(operation) ? 'passed' : 'failed' }, outcomes.privateKey));
    }
    async function reset() {
      await stopCoordinator();
      mode = 'revoked';
      observed.clear();
      ledger.clear();
      notices.clear();
      definitions = new Map();
      child = spawn(process.execPath, [fileURLToPath(new URL('../src/release-server.mjs', import.meta.url)), config, files('state-' + ++sequence + '.sqlite')], {
        windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'],
        env: { ...process.env, TRUSTSPAN_HOST: '127.0.0.1', TRUSTSPAN_PORT: String(preferredPort ?? 0),
          TRUSTSPAN_TLS_CERT: '', TRUSTSPAN_TLS_KEY: '', NODE_EXTRA_CA_CERTS: ca, TRUSTSPAN_INTEGRATIONS_CONFIG: integrations,
          TRUSTSPAN_DEMO_CONNECTOR: fixtureToken },
      });
      exited = once(child, 'close');
      let log = '';
      child.stderr.on('data', chunk => { log = (log + chunk).slice(-2000); });
      child.stdout.on('data', chunk => { log = (log + chunk).slice(-2000); });
      await until('the coordinator listener', () => {
        if (child.exitCode !== null) throw new Error('Demo coordinator exited: ' + log);
        const port = /listening on port (\d+)/.exec(log)?.[1];
        if (!port || port === '0') return null;
        preferredPort = Number(port);
        base = 'http://127.0.0.1:' + port;
        return base;
      });
      const discovery = await until('Dynatrace and ServiceNow discovery', async () => {
        const data = await api();
        return data.snapshot?.workflows.length === casework.length ? data : null;
      });
      for (const item of casework) {
        const draft = discovery.snapshot.workflows.find(row => row.id === item.id);
        const paths = draft.edges.map(path => path.id);
        const affectedPath = draft.edges.find(path => path.to.id === 'SERVICE-authorization');
        assert.ok(affectedPath?.sources.includes('trace'), 'Demo workflow must be discovered through the fixture traces');
        const workflow = await api('/' + item.id + '/confirm', { snapshot: discovery.snapshotHash, requiredPaths: paths,
          successCriterion: item.operation, maxAgeSeconds: 1800,
          decisions: { [affectedPath.id]: decisionRule }, outcomes: { [affectedPath.id]: outcomeRule } });
        definitions.set(item.id, { workflow, path: affectedPath.id });
        await api('/' + item.id + '/monitor', { version: workflow.version, policy });
        for (const path of paths.filter(path => path !== affectedPath.id)) {
          await api('/' + item.id + '/check', seal({ schemaVersion: 1, kind: 'workflow-check', workflow: item.id,
            targetSha256: verification.trust.targetSha256, version: workflow.version, path, policy, lane: 'live',
            observedAt: new Date().toISOString(), identitySha256: hash(origin), trust: 'accepted', operation: 'passed',
            detail: 'Demo ingress reached' }, probe.privateKey));
        }
        await exercise(item);
      }
      failures = await inbox('open');
      assert.equal(failures.incidents.length, 3);
      assert.equal(new Set(failures.incidents.map(item => item.sharedCause?.cause)).size, 1);
      assert.ok(failures.incidents.every(item => item.sharedCause?.reason === 'revoked'));
      await until('delivery of the three opening notifications', () =>
        [...notices.values()].filter(item => item.kind === 'trust-incident-opened').length === 3);
      start = Date.now();
      return { url: base + '/incidents', token, incidents: failures.incidents };
    }
    async function recover() {
      assert.equal(mode, 'revoked', 'Reset the demo before replaying recovery');
      mode = 'restored';
      for (const item of casework.filter(item => item.related)) await exercise(item);
      const pending = await inbox('open');
      assert.deepEqual(pending.incidents, []);
      const recovered = (await inbox('recovered')).incidents;
      assert.equal(recovered.length, 3);
      for (const incident of recovered) {
        const report = await api('/' + incident.workflow + '/incident-export?id=' + incident.id);
        assert.equal(verifyTrustExport(report, 'trust-incident', verificationScope(verification)).recoveryVerified, true);
      }
      await until('delivery of the three recovery notifications', () =>
        [...notices.values()].filter(item => item.kind === 'trust-incident-recovered').length === 3);
      return { verifiedRecoveries: recovered.length, notifications: notices.size, elapsedMs: Date.now() - start };
    }
    return { reset, recover, close };
  } catch (error) {
    await close();
    throw error;
  }
}

async function main() {
  assert.ok(process.argv.length <= 3 && (!process.argv[2] || process.argv[2] === '--verify'), 'Usage: node fixtures/enterprise-operator-demo.mjs [--verify]');
  const demo = await createEnterpriseDemo();
  try {
    const initial = await demo.reset();
    if (process.argv[2] === '--verify') {
      const first = await demo.recover();
      const reset = await demo.reset();
      assert.equal(initial.url, reset.url);
      assert.ok(reset.incidents.every(item => !initial.incidents.some(prior => prior.id === item.id)));
      const second = await demo.recover();
      assert.equal(first.notifications, 6);
      assert.equal(second.notifications, 6);
      process.stdout.write(JSON.stringify({ scenario: 'enterprise-operator-demo', openIncidents: initial.incidents.length,
        first, second, evidence: 'Local Dynatrace and ServiceNow fixtures with signed business outcomes' }) + '\n');
      return;
    }
    process.stdout.write('Open ' + initial.url + '\nOperator token: ' + initial.token + '\nCommands: recover, reset, quit\n');
    const input = createInterface({ input: process.stdin, output: process.stdout });
    for await (const command of input) {
      if (command === 'quit') break;
      if (command === 'reset') {
        await demo.reset();
        process.stdout.write('Demo reset. Refresh the incident inbox.\n');
      } else if (command === 'recover') {
        const result = await demo.recover();
        process.stdout.write(result.verifiedRecoveries + ' verified recoveries. Select Recovered in the inbox.\n');
      } else process.stdout.write('Commands: recover, reset, quit\n');
    }
    input.close();
  } finally {
    await demo.close();
  }
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  main().catch(error => { console.error(error.message); process.exitCode = 1; });
}
