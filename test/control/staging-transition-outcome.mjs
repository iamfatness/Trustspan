import assert from 'node:assert/strict';
import { once } from 'node:events';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:https';
import { join } from 'node:path';
import { openSignedEnvelope } from '../../src/operator-evidence.mjs';
import { accessSessionKind } from '../../src/release-identity.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { gitCommit, requireShape, sha256 } from '../../src/release-state.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';
import { captureBusinessTransition, captureLatestTransition, hybridGroup, transitionResponse, verifyBusinessTransition,
  verifyLatestTransition } from './business-transition.mjs';

const [mode, input, revision, ...extra] = process.argv.slice(2);
const requireLatest = mode === 'verify' && extra.length === 1 && extra[0] === '--require-latest-selection';
assert.ok(['capture', 'verify'].includes(mode) && input && (!extra.length || requireLatest));
assert.match(revision, gitCommit);
const readJSON = file => JSON.parse(readFileSync(file, 'utf8'));

function verify(packet) {
  const hasLatest = Object.hasOwn(packet, 'latestSelection');
  requireShape(packet, ['verification', 'transition', 'session', ...(hasLatest ? ['latestSelection'] : [])]);
  assert.ok(!requireLatest || hasLatest, 'Supply the staged latest selection rehearsal');
  const scope = verificationScope(packet.verification);
  assert.equal(scope.selected.environment, 'staging');
  const session = verifyTrustExport(packet.session, accessSessionKind, scope);
  assert.equal(session.role, 'reviewer');
  assert.equal(session.coordinatorBuild?.sourceRevision, revision);
  const options = { evidenceClass: 'owned-staging', sourceRevision: revision };
  const result = verifyBusinessTransition(packet.transition, scope, options);
  const latestSelection = hasLatest && verifyLatestTransition(packet.latestSelection, scope, options);
  return { ...options, target: scope.selected.targetId, ...result, ...(latestSelection && { latestSelection }) };
}

async function capture(state) {
  const read = name => readFileSync(join(state, name), 'utf8');
  const { verification } = readJSON(join(state, 'config.json')).targets[0];
  const { binding, monitoringSince } = readJSON(join(state, 'transition-workflow.json'));
  const scope = verificationScope(verification);
  const tokens = Object.fromEntries(['operator', 'reviewer'].map(role => [role, read('fixture-' + role + '.token')]));
  const accepted = new Set();
  const checkout = createServer({ cert: read('coordinator.pem'), key: read('coordinator.key'), ecdhCurve: [hybridGroup, 'MLKEM768', 'X25519'].join(':'),
    minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3' }, (req, res) => {
    const operation = req.headers['x-trustspan-operation'];
    if (req.url !== '/checkout' || typeof operation !== 'string' || !sha256.test(operation)) return res.writeHead(400).end();
    accepted.add(operation);
    res.end(transitionResponse);
  });
  checkout.listen(0, '127.0.0.1');
  await once(checkout, 'listening');
  const target = scope.selected.targetId;
  const workflow = '/trust-workflows/' + target + '/' + binding.workflow;
  async function request(role, path, body, status = 200) {
    const response = await fetch('https://localhost:28790/api/v1' + path, {
      headers: { authorization: 'Bearer ' + tokens[role], ...(body && { 'content-type': 'application/json' }) },
      ...(body && { method: 'POST', body: JSON.stringify(body) }), redirect: 'error', signal: AbortSignal.timeout(10_000),
    });
    const data = await response.json();
    assert.equal(response.status, status, data.error ?? path);
    return data;
  }
  try {
    const session = await request('reviewer', '/session/evidence?target=' + target);
    const io = {
      probe: document => request('operator', workflow + '/check', document),
      outcome: document => {
        const { payload } = openSignedEnvelope(document, 'workflow-outcome', scope.trust.evidenceKeys);
        assert.ok(accepted.delete(payload.operationSha256), 'The application must have received the order before it signs a result');
        return request('operator', workflow + '/outcome', document);
      },
      transition: async criteria => (await request('reviewer', '/trust-settings/' + target + '/transitions', criteria)).evidence,
      health: () => request('reviewer', workflow + '/health-export'),
    };
    const context = { scope, binding, monitoringSince, approver: read('transition-approver.key'),
      application: read('application-signing.key'), observerFiles: { storefront: join(state, 'observer-signing.key'),
        settlement: join(state, 'transition-observer.key') }, endpoint: 'https://localhost:' + checkout.address().port + '/checkout',
      caFile: join(state, 'ca.pem'), io, evidenceClass: 'owned-staging', windowMs: 10_000 };
    const transition = await captureBusinessTransition(context);
    const latestSelection = await captureLatestTransition(context);
    const packet = { verification, transition, latestSelection, session };
    verify(packet);
    return packet;
  } finally {
    checkout.closeAllConnections();
    await new Promise(resolve => checkout.close(resolve));
  }
}

console.log(JSON.stringify(mode === 'capture' ? await capture(input) : verify(readJSON(input))));
