import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { setTimeout as delay } from 'node:timers/promises';
import { argoConfig, readArgoApplication, reconcileArgo } from '../src/release-argo.mjs';
import { gitCommit } from '../src/release-state.mjs';

const [context, destinationNamespace, repoURL, direction, currentGit, git] = process.argv.slice(2);
assert.ok(['promotion', 'rollback'].includes(direction));
assert.match(currentGit, gitCommit);
assert.match(git, gitCommit);
assert.notEqual(git, currentGit);
const config = argoConfig({ context, namespace: 'argocd', application: 'trustspan-upload',
  project: 'trustspan-upload', repoURL, path: 'upload', destinationNamespace });
const intent = { direction, operationId: randomBytes(16).toString('hex') + '-1', git, baselineGit: currentGit,
  ...(direction === 'rollback' && { expectedCurrentGit: currentGit }) };

const deadline = performance.now() + 120_000;
for (;;) {
  const receipt = await reconcileArgo(config, intent);
  if (receipt) {
    assert.deepEqual(receipt, { operationId: intent.operationId, requestedGit: git, observedGit: git, outcome: 'applied' });
    const app = await readArgoApplication(config);
    assert.equal(app.spec.source.targetRevision, git);
    console.log('Argo CD completed ' + direction + ' at the requested immutable Git revision ' + git + '.');
    break;
  }
  assert.ok(performance.now() < deadline, 'Argo CD did not return a deployment receipt');
  await delay(1000);
}
