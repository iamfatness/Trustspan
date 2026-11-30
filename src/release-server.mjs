import assert from 'node:assert/strict';
import { createPublicKey, timingSafeEqual } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { digest, openSignedEnvelope, readJson, rsaRetirementProfile } from './operator-evidence.mjs';
import { argoConfig, reconcileArgo } from './release-argo.mjs';
import { verificationScope, summary } from './release-journal.mjs';
import { assertIncidentDispatch, hash, identifier, releaseId, requireShape, sha256 } from './release-state.mjs';
import { ReleaseStore } from './release-store.mjs';

const permissions = {
  propose: 'operator', approve: 'approver', promote: 'operator', observe: 'operator', complete: 'operator',
  rollback: 'operator', expire: 'operator',
};
const consoleFiles = {
  '/': ['../console/index.html', 'text/html; charset=utf-8'],
  '/console.css': ['../console/style.css', 'text/css; charset=utf-8'],
  '/console.js': ['../console/app.js', 'text/javascript; charset=utf-8'],
};
const headers = { 'cache-control': 'no-store', 'x-content-type-options': 'nosniff',
  'content-security-policy': "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
  'referrer-policy': 'no-referrer' };

class RequestError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

const problem = (status, message) => { throw new RequestError(status, message); };

function loadConfig(filename) {
  const config = readJson(filename);
  requireShape(config, ['schemaVersion', 'principals', 'targets']);
  assert.equal(config.schemaVersion, 1);
  assert.ok(Array.isArray(config.targets) && config.targets.length);
  assert.ok(Array.isArray(config.principals) && config.principals.length);
  const targets = new Map();
  for (const entry of config.targets) {
    requireShape(entry, ['verification', 'coordinatorKeyPath', 'argo']);
    const scope = verificationScope(entry.verification);
    const key = readFileSync(entry.coordinatorKeyPath);
    assert.ok(createPublicKey(key).equals(scope.coordinator), 'Coordinator private key does not match its configuration');
    const id = scope.selected.targetId;
    assert.ok(!targets.has(id), 'Duplicate target ID');
    assert.equal(Boolean(entry.argo), scope.mode === 'deploy', 'Deployment targets require a pinned Argo CD application');
    const argo = entry.argo && argoConfig(entry.argo);
    if (argo) assert.equal(hash(argo), scope.deploymentBinding, 'Argo CD application differs from its enrollment');
    targets.set(id, { ...scope, privateKey: key, argo });
  }
  for (const entry of config.principals) {
    requireShape(entry, ['id', 'role', 'targets', 'tokenSha256', 'approvalKeyId']);
    assert.match(entry.id, identifier, 'Invalid principal ID');
    assert.notEqual(entry.id, 'deployment-worker', 'Principal ID is reserved');
    assert.match(entry.tokenSha256, sha256, 'Invalid token hash');
    assert.ok(['operator', 'approver', 'reviewer'].includes(entry.role), 'Unknown principal role');
    assert.ok(Array.isArray(entry.targets) && entry.targets.length && entry.targets.every(key => targets.has(key)), 'Unknown authorized target');
    if (entry.role === 'approver') assert.match(entry.approvalKeyId, sha256, 'Approver requires a signing key fingerprint');
    else assert.equal(entry.approvalKeyId, null);
  }
  for (const field of ['id', 'tokenSha256']) {
    assert.equal(new Set(config.principals.map(entry => entry[field])).size, config.principals.length, 'Duplicate principal or token');
  }
  return { principals: config.principals, targets };
}

function authenticate(req, principals) {
  const token = /^Bearer ([a-f0-9]{64})$/.exec(req.headers.authorization ?? '')?.[1];
  if (!token) problem(401, 'A role token is required');
  const actual = Buffer.from(digest(token), 'hex');
  const principal = principals.find(item => timingSafeEqual(actual, Buffer.from(item.tokenSha256, 'hex')));
  if (!principal) problem(401, 'Unknown role token');
  return principal;
}

function allow(principal, target, role) {
  if (!principal.targets.includes(target) || (role && role !== principal.role)) problem(403, 'Role lacks access to this target or operation');
}

function json(res, code, body) {
  res.writeHead(code, { ...headers, 'content-type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(body) + '\n');
}

async function body(req) {
  if (req.headers['content-type'] !== 'application/json') problem(415, 'Expected application/json');
  const parts = [];
  let length = 0;
  for await (const part of req) {
    length += part.length;
    if (length > 512 * 1024) problem(413, 'Request exceeds the evidence limit');
    parts.push(part);
  }
  try {
    return JSON.parse(Buffer.concat(parts));
  } catch {
    problem(400, 'Invalid JSON request');
  }
}

const [configPath, dbPath] = process.argv.slice(2);
if (!configPath || !dbPath) throw new Error('Usage: node src/release-server.mjs config.json release.sqlite');
const { principals, targets } = loadConfig(configPath);
const store = new ReleaseStore(dbPath, targets);
const port = Number(process.env.TRUSTSPAN_PORT ?? 8788);
assert.ok(Number.isInteger(port) && port > 0 && port <= 65535, 'Invalid listener port');

async function handle(req, res) {
  const path = new URL(req.url, 'http://localhost').pathname;
  if (req.method === 'GET' && Object.hasOwn(consoleFiles, path)) {
    const [file, type] = consoleFiles[path];
    res.writeHead(200, { ...headers, 'content-type': type });
    res.end(readFileSync(new URL(file, import.meta.url)));
    return;
  }
  if (path === '/health' && req.method === 'GET') return json(res, 200, { status: 'ready' });
  if (!path.startsWith('/api/v1/')) problem(404, 'Unknown endpoint');
  const principal = authenticate(req, principals);
  if (path === '/api/v1/session' && req.method === 'GET') return json(res, 200, { role: principal.role });
  if (path === '/api/v1/releases' && req.method === 'GET') {
    return json(res, 200, { releases: store.list().filter(item => principal.targets.includes(item.target)) });
  }
  const idempotency = req.headers['idempotency-key'];
  if (path === '/api/v1/releases' && req.method === 'POST') {
    const input = await body(req);
    requireShape(input, ['target', 'proposal']);
    allow(principal, input.target, 'operator');
    return json(res, 200, store.append({ target: input.target, actor: principal.id, action: 'propose',
      data: input.proposal, idempotency }));
  }
  const [, , , type, id, action, excess] = path.split('/');
  if (type !== 'releases' || !releaseId.test(id ?? '') || excess !== undefined) problem(404, 'Unknown release endpoint');
  const history = store.read(id);
  if (!history) problem(404, 'Unknown release');
  const { state } = history;
  allow(principal, state.target);
  if (req.method === 'GET') {
    if (!action) return json(res, 200, { ...summary(state), timeline: history.timeline, proposal: {
      sourceCommit: state.proposal.sourceCommit, baselineGit: state.proposal.baselineGit, candidateGit: state.proposal.candidateGit,
      expectedRevision: state.proposal.expectedRevision, baselineRevision: state.baselineRevision,
      ...(state.profile === rsaRetirementProfile && { baselineVerdict: state.baselineVerdict,
        recoveryGit: state.proposal.recoveryGit, recoveryRevision: state.proposal.recoveryRevision }),
    } });
    if (action === 'export') return json(res, 200, store.export(id));
    if (action === 'verification') return json(res, 200, history.scope.verification);
    if (action === 'approval-request') {
      allow(principal, state.target, 'approver');
      return json(res, 200, { releaseId: id, targetSha256: state.targetSha256, proposalSha256: state.proposalSha256,
        ...(state.profile === rsaRetirementProfile ? { proposal: state.proposal } : { baseline: state.proposal.baseline }) });
    }
  }
  if (req.method === 'POST' && Object.hasOwn(permissions, action)) {
    allow(principal, state.target, permissions[action]);
    const data = await body(req);
    if (action === 'approve') {
      const { signer } = openSignedEnvelope(data.approval, 'release-approval', history.scope.trust.approvalKeys);
      if (signer !== principal.approvalKeyId) problem(403, 'Approval used a different reviewer key');
    }
    return json(res, 200, store.append({ id, target: state.target, actor: principal.id, action, data, idempotency }));
  }
  problem(404, 'Unknown endpoint');
}

let reconciling = false;
async function reconcile() {
  if (reconciling) return;
  reconciling = true;
  try {
    for (const state of store.pending()) {
      const scope = targets.get(state.target);
      try {
        const receipt = await reconcileArgo(scope.argo, state.intent, () => assertIncidentDispatch(state, scope, Date.now()));
        if (receipt) store.append({ id: state.releaseId, target: state.target, actor: 'deployment-worker',
          action: 'receipt', data: receipt, idempotency: hash({ receipt: state.intent.operationId }) });
      } catch (err) {
        process.stderr.write('Argo CD reconciliation deferred for ' + state.releaseId + ': ' +
          (err.code === 'ERR_ASSERTION' ? err.message.split('\n')[0] : 'check the operator-side Kubernetes connection') + '\n');
      }
    }
  } finally {
    reconciling = false;
  }
}

const server = createServer({ requestTimeout: 20000 }, async (req, res) => {
  try {
    await handle(req, res);
  } catch (error) {
    if (res.destroyed) return;
    const expected = error instanceof RequestError || error.code === 'ERR_ASSERTION';
    if (!expected) process.stderr.write('Internal release coordinator error\n');
    json(res, error.status ?? (expected ? 409 : 500), { error: expected ? error.message.split('\n')[0] : 'Internal coordinator error' });
  }
});
server.listen(port, '127.0.0.1', () => process.stdout.write('Trustspan release coordinator listening on loopback port ' + port + '\n'));
const interval = setInterval(() => {
  reconcile().catch(() => process.stderr.write('Release reconciliation deferred\n'));
}, 1000);
for (const signal of ['SIGINT', 'SIGTERM']) {
  process.on(signal, () => {
    clearInterval(interval);
    server.close(() => {
      if (!reconciling) store.close();
      process.exit(0);
    });
  });
}
