import assert from 'node:assert/strict';
import { once } from 'node:events';
import { X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:https';
import { join } from 'node:path';
import { digest, evidenceKeyId, openSignedEnvelope, seal } from '../../src/operator-evidence.mjs';
import { accessSessionKind } from '../../src/release-identity.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { gitCommit, hash, requireShape } from '../../src/release-state.mjs';
import { runTrustProbe } from '../../src/trust-probe.mjs';
import { httpsProbeAuthority, pathChecks } from '../../src/trust-vantages.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';

const primary = 'fixture';
const peer = 'fixture-peer';
const targetIds = [primary, peer];
const workflow = 'checkout-scope';
const denialKind = 'installed-impact-access-observation';
const fields = ['certificateSha256', 'tlsServerKeySha256'];
const readJSON = file => JSON.parse(readFileSync(file, 'utf8'));
const lookup = (field, fingerprint) => ({ [field]: fingerprint, scope: 'target', direction: 'consumers', action: 'rotate' });
const settings = target => '/trust-settings/' + target;
const reviewer = target => target === primary ? 'reviewer' : 'peer-reviewer';
const operator = target => target === primary ? 'operator' : 'peer-operator';

function deniedRequests(observations) {
  const result = [];
  for (const id of targetIds) {
    const outside = targetIds.find(target => target !== id);
    const body = lookup('certificateSha256', observations[outside].certificateSha256);
    for (const candidate of [outside, 'fixture-missing']) {
      result.push({ actor: reviewer(id), path: settings(candidate) + '/graph-impact', body },
        { actor: reviewer(id), path: '/session/evidence?target=' + candidate });
    }
    result.push({ actor: reviewer(id), path: settings(id) + '/graph?workflow=' + workflow, body: {} });
  }
  result.push({ actor: 'collector', path: settings(primary) + '/graph-impact',
    body: lookup('tlsServerKeySha256', observations[primary].tlsServerKeySha256) });
  return result;
}

function verify(packet, revision) {
  requireShape(packet, ['targets', 'access']);
  requireShape(packet.targets, targetIds);
  const scopes = Object.fromEntries(targetIds.map(id => [id, verificationScope(packet.targets[id].verification)]));
  const observations = {};
  const sessionDigests = {};
  const sessions = {};
  for (const id of targetIds) {
    const { session, health, queries } = packet.targets[id];
    const scope = scopes[id];
    const outside = scopes[targetIds.find(target => target !== id)];
    assert.equal(scope.selected.environment, 'staging');
    assert.equal(scope.selected.targetId, id);
    assert.ok(!scope.coordinator.equals(outside.coordinator), 'Enroll a separate coordinator key for each test target');
    const verifiedSession = verifyTrustExport(session, accessSessionKind, scope);
    const verifiedHealth = verifyTrustExport(health, 'workflow-health', scope);
    assert.equal(verifiedSession.principal, reviewer(id));
    assert.equal(verifiedSession.role, 'reviewer');
    assert.equal(verifiedSession.coordinatorBuild?.sourceRevision, revision);
    assert.deepEqual(verifiedHealth.coordinatorBuild, verifiedSession.coordinatorBuild);
    assert.equal(verifiedHealth.workflow, workflow);
    assert.equal(verifiedHealth.status, 'healthy');
    assert.throws(() => verifyTrustExport(session, accessSessionKind, outside));
    assert.throws(() => verifyTrustExport(health, 'workflow-health', outside));
    assert.ok(verifiedSession.at <= verifiedHealth.at);
    const { payload } = openSignedEnvelope(health, 'workflow-health', [scope.coordinator]);
    assert.equal(payload.paths.length, 1);
    const [path] = payload.paths;
    const [check] = pathChecks(path);
    assert.equal(path.owner.id, id + '-support');
    assert.equal(check.vantage, 'checkout-observer');
    assert.ok(check.evidence && check.probeReceivedAt);
    observations[id] = { health: payload, check, path: path.path.id, certificateSha256: check.identitySha256,
      tlsServerKeySha256: check.transport.publicKeySha256 };
    sessions[id] = verifiedSession;
    sessionDigests[id] = hash(session);
    requireShape(queries, fields);
  }
  assert.equal(observations[primary].path, observations[peer].path);
  for (const field of fields) assert.notEqual(observations[primary][field], observations[peer][field]);

  const { payload: access } = openSignedEnvelope(packet.access, denialKind, scopes[primary].trust.evidenceKeys.slice(0, 1));
  requireShape(access, ['schemaVersion', 'kind', 'sourceRevision', 'at', 'sessionDigests', 'attempts']);
  assert.equal(access.schemaVersion, 1);
  assert.equal(access.sourceRevision, revision);
  assert.deepEqual(access.sessionDigests, sessionDigests);
  assert.equal(new Date(Date.parse(access.at)).toISOString(), access.at);
  const expectedDenied = deniedRequests(observations);
  assert.deepEqual(access.attempts.map(({ request }) => request), expectedDenied);
  for (const item of access.attempts) {
    requireShape(item, ['request', 'status', 'bodySha256']);
    assert.equal(item.status, 403);
    assert.match(item.bodySha256, /^[0-9a-f]{64}$/);
  }
  for (const index of [0, 1, 5, 6]) assert.equal(access.attempts[index].bodySha256, access.attempts[index + 2].bodySha256,
    'A different error revealed the other enrolled target');

  for (const id of targetIds) {
    const outside = targetIds.find(target => target !== id);
    const scope = scopes[id];
    const own = observations[id];
    for (const field of fields) {
      const reports = packet.targets[id].queries[field];
      requireShape(reports, ['own', 'outside', 'absent']);
      const values = { own: own[field], outside: observations[outside][field], absent: hash('absent impact reference') };
      assert.equal(new Set(Object.values(values)).size, 3);
      for (const [name, fingerprint] of Object.entries(values)) {
        const envelope = reports[name];
        const verified = verifyTrustExport(envelope, 'trust-target-graph-impact', scope);
        assert.throws(() => verifyTrustExport(envelope, 'trust-target-graph-impact', scopes[outside]));
        const { payload } = openSignedEnvelope(envelope, 'trust-target-graph-impact', [scope.coordinator]);
        assert.deepEqual(payload.input, lookup(field, fingerprint));
        assert.deepEqual(verified.coordinatorBuild, sessions[id].coordinatorBuild);
        assert.ok(own.health.at <= verified.at && verified.at <= access.at);
        assert.equal(verified.subject.ref, fingerprint);
        assert.equal(verified.scanned, 1);
        assert.equal(verified.truncated, false);
        assert.equal(verified.matched, name === 'own' ? 1 : 0);
        assert.equal(verified.affectedWorkflows, verified.matched);
        const [{ graph }] = [...payload.records, ...payload.coverageRecords];
        assert.equal(graph.workflow, workflow);
        assert.equal(graph.version, own.health.version);
        assert.equal(graph.policy, own.health.policy);
        assert.equal(graph.monitoringSince, own.health.since);
        assert.equal(graph.owner.id, id + '-support');
        const reference = hash(own.check.evidence);
        assert.equal(graph.workflowEvidenceReceiptTimes[reference], own.check.probeReceivedAt);
        if (name === 'own') {
          const node = graph.nodes.find(item => item.ref === fingerprint);
          assert.ok(graph.edges.some(edge => edge.to === node?.id && edge.relation === 'authenticates-with' &&
            edge.sources.some(source => source.kind === 'probe' && source.status === 'observed' && source.reference === reference &&
              source.path === own.path && source.vantage === own.check.vantage)));
        }
      }
    }
  }
  return { evidenceClass: 'owned-staging', sourceRevision: revision, targets: targetIds.length, signedQueriesVerified: 12,
    scopedDenialsVerified: access.attempts.length };
}

async function capture(state, revision) {
  const read = name => readFileSync(join(state, name), 'utf8');
  const config = readJSON(join(state, 'impact-scope-config.json'));
  const { workflow: enrolled, path } = readJSON(join(state, 'impact-scope-workflow.json'));
  assert.equal(enrolled, workflow);
  const caFile = join(state, 'ca.pem');
  const trustAnchorSha256 = digest(new X509Certificate(read('ca.pem')).raw);
  const observer = read('observer-signing.key');
  const servers = [];
  async function request(actor, path, body) {
    const response = await fetch('https://localhost:28804/api/v1' + path, {
      headers: { authorization: 'Bearer ' + read('fixture-' + actor + '.token'), ...(body && { 'content-type': 'application/json' }) },
      ...(body && { method: 'POST', body: JSON.stringify(body) }), redirect: 'error', signal: AbortSignal.timeout(10_000),
    });
    return { status: response.status, raw: await response.text() };
  }
  async function api(actor, path, body) {
    const { status, raw } = await request(actor, path, body);
    const result = JSON.parse(raw);
    assert.equal(status, 200, result.error ?? path);
    return result;
  }
  const targets = {};
  const observations = {};
  try {
    for (const { verification } of config.targets) {
      const scope = verificationScope(verification);
      const id = scope.selected.targetId;
      const tlsName = id === primary ? 'coordinator' : 'impact-peer';
      const server = createServer({ key: read(tlsName + '.key'), cert: read(tlsName + '.pem') }, (_req, res) => res.end('Checkout ready'));
      servers.push(server);
      server.listen(0, '127.0.0.1');
      await once(server, 'listening');
      const endpoint = new URL('https://localhost:' + server.address().port + '/checkout');
      const base = '/trust-workflows/' + id + '/' + workflow;
      const session = await api(reviewer(id), '/session/evidence?target=' + id);
      const { snapshotHash } = await api(reviewer(id), '/trust-workflows/' + id);
      const { version } = await api(operator(id), base + '/confirm', {
        snapshot: snapshotHash, requiredPaths: [path], maxAgeSeconds: 120, successCriterion: 'Read checkout response',
        vantages: { [path]: [{ id: 'checkout-observer', signer: evidenceKeyId(observer),
          endpoint: { ...httpsProbeAuthority(endpoint), requestTargetSha256: digest(endpoint.pathname) } }] },
      });
      const policy = hash('Scoped checkout TLS');
      await api(operator(id), base + '/monitor', { version, policy });
      const probe = await runTrustProbe({ targetSha256: scope.selected.targetSha256, workflow, version, path, policy, lane: 'live',
        vantage: 'checkout-observer', signingKeyFile: join(state, 'observer-signing.key'), caFile, trustAnchorSha256,
        bindEndpoint: true, url: endpoint.href, expectedStatus: 200, expectedBodySha256: digest('Checkout ready'), disallowedIdentities: [] });
      const check = await api(operator(id), base + '/check', probe);
      observations[id] = { certificateSha256: check.identitySha256, tlsServerKeySha256: check.transport.publicKeySha256 };
      targets[id] = { verification, session, health: await api(reviewer(id), base + '/health-export'), queries: {} };
    }
    for (const id of targetIds) {
      const outside = targetIds.find(target => target !== id);
      for (const field of fields) {
        const queries = {};
        for (const [name, fingerprint] of Object.entries({ own: observations[id][field], outside: observations[outside][field],
          absent: hash('absent impact reference') })) {
          queries[name] = (await api(reviewer(id), settings(id) + '/graph-impact', lookup(field, fingerprint))).evidence;
        }
        targets[id].queries[field] = queries;
      }
    }
    const attempts = [];
    for (const input of deniedRequests(observations)) {
      const { status, raw } = await request(input.actor, input.path, input.body);
      attempts.push({ request: input, status, bodySha256: digest(raw) });
    }
    const access = seal({ schemaVersion: 1, kind: denialKind, sourceRevision: revision, at: new Date().toISOString(),
      sessionDigests: Object.fromEntries(targetIds.map(id => [id, hash(targets[id].session)])), attempts }, observer);
    return { targets, access };
  } finally {
    for (const server of servers) server.close();
  }
}

const [mode, file, revision] = process.argv.slice(2);
assert.ok(['capture', 'verify'].includes(mode) && file && gitCommit.test(revision),
  'Use capture <install state> <source revision> or verify <packet> <source revision>');
const packet = mode === 'capture' ? await capture(file, revision) : readJSON(file);
const verified = verify(packet, revision);
console.log(JSON.stringify(mode === 'capture' ? packet : verified, null, 2));
