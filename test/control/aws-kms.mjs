import assert from 'node:assert/strict';
import { generateKeyPairSync, sign, verify } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { Readable } from 'node:stream';
import { DatabaseSync } from 'node:sqlite';
import { setTimeout as delay } from 'node:timers/promises';
import { KMSClient } from '@aws-sdk/client-kms';
import { digest, evidenceKeyId, openSignedEnvelope, seal, target as enrollment } from '../../src/operator-evidence.mjs';
import { verificationScope } from '../../src/release-journal.mjs';
import { hash } from '../../src/release-state.mjs';
import { AwsKmsInventory } from '../../src/trust-aws-kms.mjs';
import { inventoryCbom } from '../../src/trust-cbom.mjs';
import { signDecision } from '../../src/trust-decisions.mjs';
import { ManagedKeyActions, managedKeyApproval } from '../../src/trust-managed-key-actions.mjs';
import { ManagedKeys } from '../../src/trust-managed-keys.mjs';
import { TrustOperations } from '../../src/trust-operations.mjs';
import { TrustSetup } from '../../src/trust-setup.mjs';
import { verifyTrustExport } from '../../src/trust-verify.mjs';

const account = '123456789012';
const region = 'us-east-1';
const roleArn = 'arn:aws:iam::' + account + ':role/TrustspanInventory';
const writeRole = 'arn:aws:iam::' + account + ':role/TrustspanChanges';
const unrelatedWriter = 'arn:aws:iam::000000000000:role/TrustspanChanges';
const scopePrefix = 'arn:aws:kms:' + region + ':' + account + ':';
const checkoutAlias = 'alias/payments/checkout';
const previousId = '6671408a-378a-4614-a63a-08acf86cb903';
const successorId = 'f0459768-b5b4-4f6e-9e93-b18402d466a8';
const previousArn = scopePrefix + 'key/' + previousId;
const successorArn = scopePrefix + 'key/' + successorId;
const pair = () => generateKeyPairSync('ed25519');
const pem = key => key.export({ format: 'pem', type: 'spki' });
const secret = key => key.export({ format: 'pem', type: 'pkcs8' });
const der = key => key.export({ format: 'der', type: 'spki' });
const [coordinator, observer, westObserver, verifier, reviewer, previousKey, successorKey] = Array.from({ length: 7 }, pair);
const previousFingerprint = digest(der(previousKey.publicKey));
const successorFingerprint = digest(der(successorKey.publicKey));
const manifest = { schemaVersion: 1, targetId: 'kms-stage', environment: 'stage', topology: 'operator-runner', profile: 'gateway-tls',
  policySha256: hash('KMS connector fixture') };
const target = manifest.targetId;
const verification = { manifest, mode: 'report', deploymentBinding: null, coordinatorKey: pem(coordinator.publicKey), trust: {
  schemaVersion: 1, environment: manifest.environment, targetSha256: enrollment(manifest).targetSha256, maxObservationAgeSeconds: 120,
  maxApprovalAgeSeconds: 120, approvalKeys: [pem(reviewer.publicKey)], evidenceKeys: [pem(observer.publicKey), pem(westObserver.publicKey), pem(verifier.publicKey)],
} };
const scope = { ...verificationScope(verification), privateKey: secret(coordinator.privateKey) };
const targets = new Map([[target, scope]]);
const db = new DatabaseSync(':memory:');
const states = new Map([[previousId, 'Enabled'], [successorId, 'Enabled']]);
const materials = new Map([[previousId, previousKey.publicKey], [successorId, successorKey.publicKey]]);
const fromAlias = (name, targetId) => ({ AliasName: name, AliasArn: scopePrefix + name, TargetKeyId: targetId });
const response = (body, statusCode = 200, headers = {}) => ({ response: { statusCode, headers: { 'content-type': 'application/x-amz-json-1.1', ...headers },
  body: Readable.from(body === undefined ? [] : [Buffer.from(JSON.stringify(body))]) } });
let current = previousId;
let drift = false;
let wrongArn = false;
let listForeign = false;
let capped = false;
let oldUnavailable = false;
let otherAlias = false;
let aliasLag = false;
let aliasWrites = 0;
let disableWrites = 0;
const requests = [];
const credentials = { accessKeyId: 'AKIDFIXTURE', secretAccessKey: 'private-fixture-sdk-key', sessionToken: 'private-fixture-session-token' };
const makeClient = options => {
  const writer = options.write === true;
  assert.deepEqual(options, writer ? { roleArn: writeRole, region, externalId: null, write: true } :
    { roleArn, region, externalId: 'private-fixture-external-id' });
  return new KMSClient({ region, maxAttempts: 1, credentials: writer ? { ...credentials, accessKeyId: 'AKIDFIXTUREWRITER' } : credentials,
    requestHandler: { async handle(request) {
      assert.equal(request.hostname, 'kms.us-east-1.amazonaws.com');
      const command = request.headers['x-amz-target'].split('.').at(-1);
      const input = JSON.parse(typeof request.body === 'string' ? request.body : Buffer.from(request.body).toString('utf8'));
      requests.push({ command, input });
      assert.match(request.headers.authorization, /^AWS4-HMAC-SHA256 /);
      if (writer) {
        assert.match(request.headers.authorization, /Credential=AKIDFIXTUREWRITER\//);
        if (command === 'UpdateAlias') {
          assert.deepEqual(input, { AliasName: checkoutAlias, TargetKeyId: successorArn });
          aliasWrites++;
          current = successorId;
          aliasLag = true;
          throw new Error('Fixture drops the UpdateAlias response');
        }
        assert.equal(command, 'DisableKey');
        assert.deepEqual(input, { KeyId: previousArn });
        assert.ok(!otherAlias && current === successorId);
        disableWrites++;
        states.set(previousId, 'Disabled');
        return response(undefined, 200, { 'x-amzn-requestid': '108eb24f-f6aa-4058-a1df-e7a447fe077b' });
      }
      if (command === 'ListAliases') {
        if (input.KeyId) {
          assert.deepEqual(input, { KeyId: previousArn, Limit: 1 });
          return response({ Aliases: otherAlias ? [fromAlias('alias/payments/invoice', previousId)] : [], Truncated: false });
        }
        if (listForeign) return response({ Aliases: [{ ...fromAlias(checkoutAlias, current), AliasArn: 'arn:aws:kms:us-east-1:000000000000:' + checkoutAlias }] });
        if (capped) return response({ Aliases: Array.from({ length: 100 }, (_, i) =>
          fromAlias('alias/payments/' + (Number(input.Marker ?? 0) * 100 + i), current)),
        Truncated: true, NextMarker: String(Number(input.Marker ?? 0) + 1) });
        if (!input.Marker) return response({ Aliases: [fromAlias(checkoutAlias, current), fromAlias('alias/aws/s3'),
          fromAlias('alias/finance/report', previousId)], Truncated: true, NextMarker: 'continuation' });
        assert.equal(input.Marker, 'continuation');
        return response({ Aliases: [fromAlias('alias/payments/archive', successorId)], Truncated: false });
      }
      const aliasCall = input.KeyId === scopePrefix + checkoutAlias;
      const id = aliasCall ? aliasLag ? previousId : current : input.KeyId.slice(scopePrefix.length + 4);
      assert.ok(states.has(id));
      if (oldUnavailable && !aliasCall && id === previousId) return response({ __type: 'AccessDeniedException' }, 400);
      if (command === 'DescribeKey') {
        return response({ KeyMetadata: { KeyId: id, Arn: (wrongArn ? 'arn:aws:kms:us-east-1:000000000000:' : scopePrefix) + 'key/' + id,
          KeyManager: 'CUSTOMER', KeyState: states.get(id), KeySpec: 'ECC_NIST_EDWARDS25519', KeyUsage: 'SIGN_VERIFY', Description: 'private fixture description' } });
      }
      assert.equal(command, 'GetPublicKey');
      assert.ok(!aliasCall);
      if (drift) current = successorId;
      return response({ KeyId: input.KeyId, KeySpec: 'ECC_NIST_EDWARDS25519', KeyUsage: 'SIGN_VERIFY',
        SigningAlgorithms: ['ED25519_SHA_512'], PublicKey: der(materials.get(id)).toString('base64') });
    } },
  });
};
const reads = JSON.stringify({ [target]: [{ roleArn, externalId: 'private-fixture-external-id' }] });
const writers = JSON.stringify({ [target]: [{ roleArn: writeRole }, { roleArn: unrelatedWriter }] });
assert.throws(() => new AwsKmsInventory(reads, makeClient, reads), /distinct AWS KMS/);
const kms = new AwsKmsInventory(reads, makeClient, writers);

try {
  assert.throws(() => kms.validate('other-target', { region, roleArn, reference: checkoutAlias }), /approved for this Trustspan target/);
  assert.throws(() => kms.validate(target, { region: 'us-gov-west-1', roleArn, reference: checkoutAlias }), /partition/);
  assert.throws(() => kms.validate(target, { region, roleArn, reference: 'arn:aws:kms:us-west-2:' + account + ':key/' + previousId }), /exact KMS key ARN/);
  const query = { region, roleArn, prefix: 'alias/payments/' };
  assert.deepEqual(await kms.discover(target, query), { scanned: 4, partial: false, aliases: [
    { name: 'alias/payments/archive', keyArn: successorArn }, { name: checkoutAlias, keyArn: previousArn },
  ] });
  listForeign = true;
  await assert.rejects(kms.discover(target, query), /outside the enrolled account or Region/);
  listForeign = false;
  capped = true;
  const bounded = await kms.discover(target, query);
  assert.deepEqual([bounded.scanned, bounded.aliases.length, bounded.partial], [500, 500, true]);
  capped = false;

  const trust = new TrustOperations(db, targets);
  const setup = new TrustSetup(db, targets, new Map());
  const keys = new ManagedKeys(trust, setup, () => true, fetch, kms);
  const actions = new ManagedKeyActions(trust, setup, keys, () => true);
  const owner = { id: 'payments', name: 'Payments team' };
  const from = { id: 'entry:checkout', name: 'Webhook client' };
  const to = { id: 'checkout-gateway', name: 'Checkout gateway', ci: { id: 'checkout-ci', owner, support: owner } };
  const path = { id: hash({ from: from.id, to: to.id }), from, to, sources: ['configured-entry'] };
  const policy = hash('checkout verifies AWS KMS signatures');
  trust.discover(target, { workflows: [{ id: 'checkout', name: 'Checkout', entry: to, edges: [path] }], unmatched: [] });
  const workflow = trust.confirm(target, 'checkout', 'operator', { snapshot: hash(trust.snapshot(target)), requiredPaths: [path.id],
    successCriterion: 'Accept the signed payment event', maxAgeSeconds: 100,
    vantages: { [path.id]: [{ id: 'east', signer: evidenceKeyId(pem(observer.publicKey)) },
      { id: 'west', signer: evidenceKeyId(pem(westObserver.publicKey)) }] },
    decisions: { [path.id]: { profile: 'signed-webhook', action: 'accept-payment', source: 'payments-verifier', signer: evidenceKeyId(pem(verifier.publicKey)),
      issuerSha256: null, audienceSha256: null, retiredCredentialSha256: previousFingerprint } } });
  trust.monitor(target, 'checkout', 'operator', { version: workflow.version, policy });
  const config = { kind: 'aws-kms', label: 'Checkout KMS', roleArn, region, reference: checkoutAlias, intervalMinutes: 1, bindings: [] };
  const enrollment = { id: 'checkout-signing', revision: null, configuration: config, token: '' };
  assert.throws(() => keys.configure(target, 'admin', { ...enrollment, token: 'superfluous-secret' }), /deployed role/);
  keys.configure(target, 'admin', enrollment);
  assert.equal(keys.sources(target)[0].secret, '');
  const actionBinding = { source: enrollment.id, sourceRevision: keys.sources(target)[0].revision,
    revision: null, token: '', configuration: { roleArn: writeRole, cutover: true, disable: true } };
  assert.deepEqual(actions.access(target, true)[enrollment.id].roles, [writeRole]);
  assert.throws(() => actions.configure(target, 'admin', { ...actionBinding, configuration: { ...actionBinding.configuration, roleArn } }), /separate AWS/);
  assert.throws(() => actions.configure(target, 'admin', { ...actionBinding,
    configuration: { ...actionBinding.configuration, roleArn: unrelatedWriter } }), /separate AWS/);
  actions.configure(target, 'admin', actionBinding);
  assert.equal(actions.access(target)[enrollment.id].roleArn, undefined);
  const snapshot = () => keys.view(target).sources[0];
  assert.equal((await keys.readSource(target, keys.sources(target)[0])).versions[0].fingerprint, previousFingerprint);
  await keys.refresh(target, enrollment.id);
  assert.equal(snapshot().observation.versions[0].fingerprint, previousFingerprint);
  assert.equal(snapshot().matches.length, 0);

  const event = (operation, signingKey, trustedKey, credentialSha256, purpose, now, vantage = 'east') => {
    const input = Buffer.from(operation);
    const signature = sign(null, input, signingKey.privateKey);
    const accepted = verify(null, input, trustedKey.publicKey, signature);
    const base = { targetSha256: scope.selected.targetSha256, workflow: 'checkout', version: workflow.version, path: path.id, policy,
      lane: 'live', vantage, operationSha256: hash(operation), observedAt: new Date(now).toISOString() };
    if (purpose === 'operation') trust.observe(target, 'checkout', seal({ ...base, schemaVersion: 1, kind: 'workflow-check',
      identitySha256: hash('checkout-tls'), trust: 'accepted', operation: 'passed', detail: 'Checkout received the webhook' },
    secret((vantage === 'west' ? westObserver : observer).privateKey)), now);
    trust.observeDecision(target, 'checkout', signDecision({ ...base, eventSha256: hash([operation, purpose, vantage]), profile: 'signed-webhook',
      action: 'accept-payment', source: 'payments-verifier', purpose, result: accepted ? 'accepted' : 'denied',
      reason: accepted ? 'authorized' : 'retired-credential', credentialSha256, issuerSha256: null, audienceSha256: null }, secret(verifier.privateKey)), now);
    return accepted;
  };
  const first = Date.now();
  assert.equal(event('before-key-change', previousKey, previousKey, previousFingerprint, 'operation', first), true);
  assert.equal(event('before-key-change', previousKey, previousKey, previousFingerprint, 'operation', first, 'west'), true);
  assert.equal(snapshot().matches[0].version, previousArn);
  const incidentId = trust.view(target).workflows[0].incident.id;
  drift = true;
  await keys.refresh(target, enrollment.id);
  assert.equal(snapshot().observation.keyArn, previousArn);
  assert.equal(snapshot().coverage, 'stale');
  drift = false;
  current = previousId;
  const operator = { id: 'kms-operator', role: 'operator' };
  const approver = { id: 'kms-reviewer', role: 'approver', approvalKeyId: evidenceKeyId(pem(reviewer.publicKey)) };
  const approved = request => seal(managedKeyApproval(request.proposal, new Date().toISOString()), secret(reviewer.privateKey));
  const cutoverInput = { source: enrollment.id, action: 'cutover', successor: successorArn, reason: 'Move the enrolled checkout signing alias' };
  const disableInput = { source: enrollment.id, action: 'disable', reason: 'Disable the detached checkout signing predecessor' };
  await assert.rejects(actions.propose(target, operator, disableInput), /approved cutover/);
  await assert.rejects(actions.propose(target, operator, { ...cutoverInput,
    successor: 'arn:aws:kms:us-east-1:000000000000:key/' + successorId }), /exact KMS key ARN/);
  const cutover = await actions.propose(target, operator, cutoverInput);
  assert.deepEqual(cutover.proposal.impact.map(item => item.vantage).sort(), ['east', 'west']);
  await assert.rejects(actions.execute(target, cutover.proposal.id, operator), /Independent approval/);
  assert.throws(() => actions.approve(target, cutover.proposal.id, { ...approver, id: operator.id }, approved(cutover)), /independent/);
  actions.approve(target, cutover.proposal.id, approver, approved(cutover));
  states.set(successorId, 'Disabled');
  await assert.rejects(actions.execute(target, cutover.proposal.id, operator), /enabled KMS signing keys/);
  states.set(successorId, 'Enabled');
  assert.equal(aliasWrites, 0);
  assert.equal((await actions.execute(target, cutover.proposal.id, operator)).status, 'uncertain');
  assert.equal((await actions.execute(target, cutover.proposal.id, operator)).status, 'uncertain');
  assert.equal(aliasWrites, 1);
  const unconfirmed = actions.report(target, cutover.proposal.id);
  aliasLag = false;
  assert.equal((await actions.reconcile(target, cutover.proposal.id, operator)).status, 'provider-observed');
  await keys.refresh(target, enrollment.id);
  const providerChanged = snapshot();
  assert.deepEqual(providerChanged.observation.versions.map(item => [item.version, item.providerState]), [
    [successorArn, 'Enabled'], [previousArn, 'Enabled'],
  ]);
  assert.equal(providerChanged.matches[0].version, previousArn);
  assert.equal(providerChanged.matches[0].client, 'policy-violation');
  await assert.rejects(actions.propose(target, operator, disableInput), /fresh successful operation/);
  await delay(5);
  assert.equal(event('verify-successor-before-disable', successorKey, successorKey, successorFingerprint, 'operation', Date.now()), true);
  await assert.rejects(actions.propose(target, operator, disableInput), /Every affected verifier/);
  assert.equal(event('verify-successor-before-disable', successorKey, successorKey, successorFingerprint, 'operation', Date.now(), 'west'), true);
  otherAlias = true;
  await assert.rejects(actions.propose(target, operator, disableInput), /still reports an alias/);
  otherAlias = false;
  const disable = await actions.propose(target, operator, disableInput);
  assert.throws(() => actions.approve(target, disable.proposal.id, approver, approved(cutover)), /another managed key action/);
  actions.approve(target, disable.proposal.id, approver, approved(disable));
  otherAlias = true;
  await assert.rejects(actions.execute(target, disable.proposal.id, operator), /still reports an alias/);
  otherAlias = false;
  assert.equal(disableWrites, 0);
  const disabled = await actions.execute(target, disable.proposal.id, operator);
  assert.equal(disabled.status, 'provider-observed');
  assert.equal(disabled.requestId, '108eb24f-f6aa-4058-a1df-e7a447fe077b');
  assert.equal(disableWrites, 1);
  assert.equal(actions.report(target, disable.proposal.id).client, 'unverified');
  await keys.refresh(target, enrollment.id);
  await delay(5);
  assert.equal(event('external-verifier-still-accepts-old', previousKey, previousKey, previousFingerprint, 'operation', Date.now()), true);
  const providerDisabled = snapshot();
  assert.equal(providerDisabled.observation.versions[1].providerState, 'Disabled');
  assert.equal(providerDisabled.matches[0].version, previousArn);
  assert.equal(verify(null, Buffer.from('counterexample'), previousKey.publicKey,
    sign(null, Buffer.from('counterexample'), previousKey.privateKey)), true, 'A KMS disable must not be confused with verifier rejection');
  await delay(5);
  const second = Date.now();
  assert.equal(event('after-key-change', successorKey, successorKey, successorFingerprint, 'operation', second), true);
  assert.equal(event('after-key-change', previousKey, successorKey, previousFingerprint, 'retirement', second), false);
  assert.equal(event('after-key-change', successorKey, successorKey, successorFingerprint, 'operation', second, 'west'), true);
  assert.equal(actions.report(target, disable.proposal.id, second).client, 'unverified');
  assert.equal(event('after-key-change', previousKey, successorKey, previousFingerprint, 'retirement', second, 'west'), false);
  const recovered = snapshot();
  assert.equal(recovered.matches[0].version, successorArn);
  assert.equal(recovered.matches[0].client, 'accepted');
  const incident = trust.exportIncident(target, 'checkout', incidentId);
  assert.equal(verifyTrustExport(incident, 'trust-incident', scope).recoveryVerified, true);
  const moved = actions.report(target, cutover.proposal.id);
  const retired = actions.report(target, disable.proposal.id);
  assert.equal(verifyTrustExport(unconfirmed.evidence, 'managed-key-action-report', scope).client, 'unverified');
  assert.equal(verifyTrustExport(moved.evidence, 'managed-key-action-report', scope).client, 'verified');
  assert.equal(verifyTrustExport(retired.evidence, 'managed-key-action-report', scope).client, 'verified');
  const altered = openSignedEnvelope(retired.evidence, 'managed-key-action-report', [scope.coordinator]).payload;
  delete altered.related;
  assert.throws(() => verifyTrustExport(seal(altered, scope.privateKey), 'managed-key-action-report', scope), /approved cutover/);
  const cbom = inventoryCbom(trust, { map: () => ({ certificates: [] }) }, target, Date.now(), undefined, [recovered]);
  assert.equal(cbom.bom.components.filter(item => item.properties?.some(property => property.value === 'aws-kms:current')).length, 2);
  assert.doesNotMatch(JSON.stringify(cbom.bom), /123456789012|TrustspanInventory|alias\/payments\/checkout|private-fixture/);

  oldUnavailable = true;
  await keys.refresh(target, enrollment.id);
  assert.equal(snapshot().coverage, 'partial');
  assert.equal(snapshot().observation.versions[1].stateCoverage, 'unverified');
  oldUnavailable = false;
  wrongArn = true;
  await keys.refresh(target, enrollment.id);
  assert.equal(snapshot().coverage, 'stale');
  assert.equal(snapshot().observation.keyArn, successorArn);
  const notices = db.prepare("SELECT document FROM trust_notifications WHERE json_extract(document,'$.kind') LIKE 'managed-key-%'")
    .all().map(row => JSON.parse(row.document));
  assert.ok(notices.some(item => item.kind === 'managed-key-alias-target-changed' && item.recipients.includes(owner.id)));
  assert.ok(notices.some(item => item.kind === 'managed-key-prior-key-state-changed' && item.recipients.includes(owner.id)));
  assert.ok(notices.some(item => item.kind === 'managed-key-history-coverage-lost' && item.recipients.includes(owner.id)));
  assert.doesNotMatch(JSON.stringify([providerChanged, recovered, notices]), /private-fixture|AKIDFIXTURE|PRIVATE KEY/);
  assert.ok(requests.filter(item => item.command === 'GetPublicKey').every(item => item.input.KeyId.startsWith(scopePrefix + 'key/')));
  keys.configure(target, 'admin', { ...enrollment, revision: snapshot().revision, configuration: {
    ...config, bindings: [{ workflow: 'checkout', path: path.id }],
  } });
  assert.deepEqual(snapshot().bindings, [{ workflow: 'checkout', path: path.id }]);
  assert.equal(snapshot().observation.keyArn, successorArn);
  if (process.env.TRUSTSPAN_AWS_KMS_EVIDENCE) writeFileSync(process.env.TRUSTSPAN_AWS_KMS_EVIDENCE, JSON.stringify({
    source: 'Local AWS SDK transport fixture with SigV4 requests and real Ed25519 signatures', verification,
    providerChanged, providerDisabled, recovered, incident, notices, cbom: cbom.bom,
    cutoverUnconfirmed: unconfirmed.evidence, cutover: moved.evidence, retired: retired.evidence,
  }, null, 2) + '\n');
  console.log('Verified AWS KMS discovery, independently approved cutover, ambiguous response reconciliation, guarded retirement, and exact-key recovery at two locations.');
} finally {
  db.close();
}
