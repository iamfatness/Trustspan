import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import { once } from 'node:events';
import { readFileSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:https';
import { join } from 'node:path';
import { approvalFor, measurement, nonce, seal } from '../../src/operator-evidence.mjs';
import { loadConfig } from '../../src/release-config.mjs';
import { approveRestoration, restorationRequest, resumeRestoration } from '../../src/release-restore.mjs';
import { approvalRequest, hash } from '../../src/release-state.mjs';
import { ReleaseStore } from '../../src/release-store.mjs';
import { estateNoticeAttempt } from './verify-estate-failover.mjs';

export function prepareEstateReconciliation(config, database, observer, approver) {
  const { targets } = loadConfig(config);
  const deployed = [...targets].filter(([, scope]) => scope.mode === 'deploy');
  const sourceCommit = 'b'.repeat(40);
  const applications = new Map();
  const revisionFor = id => hash('estate fixture deployment ' + id);
  function proof(scope, phase, revision, time = new Date().toISOString()) {
    const challenge = nonce();
    const raw = { schemaVersion: 1, targetSha256: scope.selected.targetSha256, challenge, revision,
      checks: ['client-tls', 'upstream-tls', 'workload'].map(id => ({ id, verdict: 'pass' })) };
    return seal(measurement(raw, scope.selected, challenge, revision, time, sourceCommit, phase), observer.privateKey);
  }
  const primary = new ReleaseStore(database, targets);
  try {
    for (const [target, scope] of deployed) {
      const revision = revisionFor(target);
      const proposal = { sourceCommit, baselineGit: 'a'.repeat(40), candidateGit: sourceCommit, expectedRevision: revision,
        baseline: proof(scope, 'baseline', hash('estate fixture baseline ' + target)), candidate: proof(scope, 'promotion', revision) };
      const append = (action, data, id = null, actor = 'estate-operator') => primary.append({
        target, actor, action, data, id, idempotency: hash(nonce()),
      });
      const { releaseId } = append('propose', proposal);
      const accepted = Date.now();
      const baselineApproval = seal(approvalFor(proposal.baseline, scope.selected, scope.trust, accepted), approver.privateKey);
      const approval = seal(approvalRequest(primary.read(releaseId).state, new Date(accepted).toISOString()), approver.privateKey);
      append('approve', { baselineApproval, approval }, releaseId, 'estate-approver');
      append('promote', {}, releaseId);
      const { intent } = primary.read(releaseId).state;
      append('receipt', { operationId: intent.operationId, requestedGit: sourceCommit, observedGit: sourceCommit,
        outcome: 'applied' }, releaseId, 'deployment-worker');
      append('observe', { observation: proof(scope, 'deployment', revision) }, releaseId);
      append('complete', {}, releaseId);
      const { argo } = scope;
      applications.set(argo.application, { metadata: { name: argo.application, namespace: argo.namespace,
        annotations: { 'trustspan.iamfatness.us/operation': intent.operationId } },
      spec: { project: argo.project, destination: { namespace: argo.destinationNamespace, server: 'https://kubernetes.default.svc' },
        source: { repoURL: argo.repoURL, path: argo.path, targetRevision: sourceCommit } },
      status: { sync: { status: 'Synced', revision: sourceCommit }, operationState: { phase: 'Succeeded',
        operation: { info: [{ name: 'trustspan-operation', value: intent.operationId }] }, syncResult: { revision: sourceCommit } } } });
    }
  } finally {
    primary.close();
  }
  return async database => {
    const standby = new ReleaseStore(database, targets);
    const read = argo => applications.get(argo.application);
    try {
      const evidence = await Promise.all(deployed.map(async ([target, scope]) => {
        const observation = proof(scope, 'deployment', revisionFor(target));
        const request = await restorationRequest(standby, target, observation, { read });
        return { target, observation, approval: approveRestoration(request, approver.privateKey) };
      }));
      await assert.rejects(resumeRestoration(standby, evidence.slice(1), { read }), /one confirmation per deployed target/);
      assert.equal(standby.restoration().reconciled_at, null);
      const resumed = await resumeRestoration(standby, evidence, { read });
      assert.equal(resumed.status, 'ready');
      assert.deepEqual(resumed.targets, deployed.map(([target]) => target));
      return resumed.targets.length;
    } finally {
      standby.close();
    }
  };
}

export async function startEstateNotificationReceiver(dir, failureIncident, sourceRevision) {
  const ca = join(dir, 'estate-receiver.pem');
  const key = join(dir, 'estate-receiver.key');
  const integrations = join(dir, 'estate-receiver.json');
  execFileSync(process.env.TRUSTSPAN_OPENSSL ?? 'openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
    '-noenc', '-days', '1', '-subj', '/CN=trustspan-estate-restore', '-addext', 'subjectAltName=IP:127.0.0.1',
    '-keyout', key, '-out', ca], { stdio: 'ignore' });
  const receipts = new Map();
  const attempts = [];
  const signedAttempts = [];
  const signer = sourceRevision && generateKeyPairSync('ed25519', {
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' }, publicKeyEncoding: { type: 'spki', format: 'pem' },
  });
  const errors = [];
  const receiver = createServer({ key: readFileSync(key), cert: readFileSync(ca) }, async (req, res) => {
    if (req.url !== '/notifications') {
      res.writeHead(404).end();
      return;
    }
    try {
      assert.equal(req.method, 'POST');
      const chunks = [];
      for await (const chunk of req) chunks.push(chunk);
      const body = Buffer.concat(chunks).toString('utf8');
      const event = JSON.parse(body);
      const { kind, id: incident, target, workflow } = event;
      const id = req.headers['idempotency-key'];
      assert.match(id, /^[a-f0-9]{64}$/);
      attempts.push({ id, kind, incident });
      const prior = receipts.get(id);
      const dropResponse = !prior && incident === failureIncident && kind === 'trust-incident-opened';
      if (signer) {
        const notificationSha256 = hash(event);
        assert.equal(id, hash({ event: notificationSha256, destination: 'webhook:estate-receiver' }));
        signedAttempts.push(seal({ schemaVersion: 1, kind: estateNoticeAttempt, sourceRevision, target, workflow, incident,
          notice: kind, notificationSha256, deliveryId: id, at: new Date().toISOString(),
          result: dropResponse ? 'response-dropped' : 'accepted' }, signer.privateKey));
      }
      if (prior) assert.equal(prior.body, body, 'A notification ID was reused for a different payload');
      else {
        receipts.set(id, { kind, incident, body });
        if (dropResponse) {
          res.destroy();
          return;
        }
      }
      res.writeHead(204).end();
    } catch (error) {
      errors.push(error);
      res.writeHead(500).end();
    }
  });
  receiver.listen(0, '127.0.0.1');
  await once(receiver, 'listening');
  try {
    const origin = 'https://127.0.0.1:' + receiver.address().port;
    writeFileSync(integrations, JSON.stringify({ schemaVersion: 1, targets: { external: {
      dynatrace: { origin }, serviceNow: { origin }, entries: [{ id: 'checkout-01', name: 'Checkout' }],
      notifications: { routes: [{ id: 'estate-receiver', type: 'webhook', group: 'payments', url: origin + '/notifications' }] },
    } } }), { mode: 0o600 });
  } catch (error) {
    receiver.close();
    throw error;
  }
  return { ca, integrations, receipts, attempts, errors, signedAttempts, receiverKey: signer?.publicKey, stop: () => {
    const closed = once(receiver, 'close');
    receiver.close();
    receiver.closeAllConnections();
    return closed;
  } };
}
