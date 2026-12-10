import assert from 'node:assert/strict';
import { createPublicKey } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { digest, evidenceKeyId, openSignedEnvelope, seal } from '../../src/operator-evidence.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { accessSessionKind } from '../../src/release-identity.mjs';
import { hash, requireShape } from '../../src/release-state.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';

const [mode, source, revision, ...extra] = process.argv.slice(2);
assert.ok(['baseline', 'overlap', 'retired', 'verify'].includes(mode) && source && /^[a-f0-9]{40}$/.test(revision) && !extra.length,
  'Usage: node test/control/staging-identity-rotation.mjs baseline|overlap|retired|verify input source-commit');
const readFile = file => JSON.parse(readFileSync(file, 'utf8'));
const observerKind = 'staging-oidc-rotation-observation';

function verify(packet) {
  requireShape(packet, ['schemaVersion', 'verification', 'baseline', 'overlap', 'retired', 'observation']);
  assert.equal(packet.schemaVersion, 1);
  requireShape(packet.overlap, ['previous', 'successor']);
  const scope = verificationScope(packet.verification);
  const { payload: observation } = openSignedEnvelope(packet.observation, observerKind, scope.trust.evidenceKeys);
  requireShape(observation, ['schemaVersion', 'kind', 'sourceRevision', 'targetSha256', 'evidenceClass', 'at',
    'retiredTokenSha256', 'successorTokenSha256', 'initialCheck', 'retirementCheck']);
  assert.equal(observation.schemaVersion, 1);
  assert.equal(observation.sourceRevision, revision);
  assert.equal(observation.targetSha256, scope.selected.targetSha256);
  assert.equal(observation.evidenceClass, 'owned-staging');
  const [initial, previous, successor, retired] = [packet.baseline, packet.overlap.previous, packet.overlap.successor, packet.retired]
    .map(session => verifyTrustExport(session, accessSessionKind, scope));
  for (const session of [initial, previous, successor, retired]) {
    assert.equal(session.coordinatorBuild?.sourceRevision, revision);
    for (const field of ['principal', 'role', 'targetSha256']) assert.equal(session[field], initial[field]);
    for (const field of ['algorithm', 'issuerSha256', 'audienceSha256', 'jwksCacheSeconds']) {
      assert.equal(session.credential[field], initial.credential[field]);
    }
  }
  assert.equal(initial.role, 'reviewer');
  assert.ok(initial.at <= previous.at && previous.at <= successor.at && successor.at <= retired.at && retired.at <= observation.at);
  assert.deepEqual(initial.credential, previous.credential);
  assert.deepEqual(successor.credential, retired.credential);
  assert.notEqual(previous.credential.signer, successor.credential.signer, 'Use a distinct successor key');
  assert.equal(observation.retiredTokenSha256, previous.credential.tokenSha256);
  assert.equal(observation.successorTokenSha256, successor.credential.tokenSha256);
  assert.ok(observation.at < previous.credential.expiresAt, 'The negative control must use an otherwise unexpired token');
  assert.deepEqual(observation.initialCheck, { successor: 401 });
  assert.deepEqual(observation.retirementCheck, { previous: 401, successor: 200, outsideTarget: 403, operatorWrite: 403 });
  return { evidenceClass: 'owned-staging', sourceRevision: revision, target: scope.selected.targetId, principal: retired.principal,
    role: retired.role, previousSigner: previous.credential.signer, successorSigner: retired.credential.signer,
    configuredCacheSeconds: retired.credential.jwksCacheSeconds, previousRejected: true, successorAccepted: true,
    scopePreserved: true, evidenceSha256: hash(packet) };
}

async function capture() {
  const file = name => join(source, name);
  const { verification } = readFile(file('config.json')).targets[0];
  const scope = verificationScope(verification);
  const previous = readFileSync(file('fixture-reviewer.token'), 'utf8');
  const successor = readFileSync(file('fixture-reviewer-successor.token'), 'utf8');
  const observer = readFileSync(file('observer-signing.key'), 'utf8');
  const target = scope.selected.targetId;
  const endpoint = '/api/v1/session/evidence?target=' + target;
  const request = (token, route = endpoint, write = false) => fetch('https://localhost:28788' + route, {
    headers: { authorization: 'Bearer ' + token, ...(write && { 'content-type': 'application/json' }) },
    ...(write && { method: 'POST', body: '{}' }), redirect: 'error', signal: AbortSignal.timeout(5000),
  });
  const signer = filename => evidenceKeyId(createPublicKey({ key: readFile(file(filename)).keys.at(-1), format: 'jwk' }));
  const accept = async (response, expectedSigner) => {
    assert.equal(response.status, 200);
    const document = await response.json();
    const session = verifyTrustExport(document, accessSessionKind, scope);
    assert.equal(session.credential.signer, expectedSigner);
    return document;
  };
  const write = (name, value) => writeFileSync(file(name), JSON.stringify(value) + '\n');
  async function waitForSessions(check) {
    const deadline = Date.now() + 15_000;
    do {
      const result = await check();
      if (result) return result;
      await delay(250);
    } while (Date.now() < deadline);
    assert.fail('The published identity keys did not produce the expected scoped access');
  }
  if (mode === 'baseline') {
    const evidence = await accept(await request(previous), signer('jwks.json'));
    const initialCheck = { successor: (await request(successor)).status };
    assert.deepEqual(initialCheck, { successor: 401 });
    write('identity-baseline.json', { evidence, initialCheck });
    return;
  }
  if (mode === 'overlap') {
    const overlap = await waitForSessions(async () => {
      const earlier = await request(previous);
      const later = await request(successor);
      if (earlier.status !== 200 || later.status !== 200) return null;
      return { previous: await accept(earlier, signer('jwks.json')), successor: await accept(later, signer('jwks-retired.json')) };
    });
    write('identity-overlap.json', overlap);
    return;
  }
  const { evidence: baseline, initialCheck } = readFile(file('identity-baseline.json'));
  const overlap = readFile(file('identity-overlap.json'));
  const { retired, retirementCheck } = await waitForSessions(async () => {
    const earlier = await request(previous);
    const later = await request(successor);
    if (earlier.status !== 401 || later.status !== 200) return null;
    const retired = await accept(later, signer('jwks-retired.json'));
    return { retired, retirementCheck: { previous: earlier.status, successor: later.status,
      outsideTarget: (await request(successor, '/api/v1/session/evidence?target=outside-enrollment')).status,
      operatorWrite: (await request(successor, '/api/v1/trust-workflows/' + target + '/discover', true)).status } };
  });
  const observation = seal({ schemaVersion: 1, kind: observerKind, sourceRevision: revision,
    targetSha256: scope.selected.targetSha256, evidenceClass: 'owned-staging', at: new Date().toISOString(),
    retiredTokenSha256: digest(previous), successorTokenSha256: digest(successor), initialCheck, retirementCheck }, observer);
  const packet = { schemaVersion: 1, verification, baseline, overlap, retired, observation };
  verify(packet);
  console.log(JSON.stringify(packet));
}

if (mode === 'verify') console.log(JSON.stringify(verify(source === '-' ? readFile(0) : readFile(source))));
else await capture();
