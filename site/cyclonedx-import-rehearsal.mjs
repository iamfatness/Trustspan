import assert from 'node:assert/strict';
import { evidenceKeyId, openSignedEnvelope } from '../src/operator-evidence.mjs';
import { verificationScope } from '../src/release-journal.mjs';
import { requireShape } from '../src/release-state.mjs';
import { verifyWorkflowCbomEvidence } from '../src/trust-cbom-coverage.mjs';
import { importCbomDeclarations } from '../src/trust-cbom-import.mjs';

const sourceRevision = '1ced825fb246a652a3bc4fb3db264b9a3eda94c1';
const stagingKey = '8238164f899188129c2d5c47e2e1005ea54376e6eeb99f70bfb2195c8bc94e90';
const names = ['earlyProbe', 'differentLeaf', 'unknownPublicKey', 'recovered'];

export function cyclonedxImportRehearsal(packet) {
  requireShape(packet, ['verification', 'cbomImport', 'checkpoints']);
  requireShape(packet.checkpoints, names);
  const scope = verificationScope(packet.verification);
  assert.equal(evidenceKeyId(scope.coordinator), stagingKey);
  assert.equal(scope.selected.environment, 'staging');
  assert.equal(scope.selected.targetId, 'fixture');

  const workflow = 'manual-pin-checkout';
  const observer = 'checkout-client';
  const supportGroup = 'checkout-support';
  const { path } = packet.cbomImport;
  const declarations = importCbomDeclarations([packet.cbomImport], new Set([path]));
  const [{ bomSha256, assets }] = declarations;
  assert.deepEqual(assets.map(asset => asset.kind), ['certificate', 'public-key']);
  const [declaredCertificate, declaredKey] = assets;

  let cutoff = '';
  let workflowRevision;
  const checkpoints = Object.fromEntries(names.map(name => {
    const bundle = packet.checkpoints[name];
    const review = verifyWorkflowCbomEvidence(bundle, scope);
    const { payload: health } = openSignedEnvelope(bundle.health, 'workflow-health', [scope.coordinator]);
    const { payload: inventory } = openSignedEnvelope(bundle.inventory, 'trust-cbom', [scope.coordinator]);
    assert.equal(health.coordinatorBuild.sourceRevision, sourceRevision);
    assert.deepEqual(inventory.coordinatorBuild, health.coordinatorBuild);
    assert.equal(review.workflow, workflow);
    workflowRevision ??= review.workflowRevision;
    assert.equal(review.workflowRevision, workflowRevision);
    assert.ok(review.workflowScoped && review.requiredPairs === 1 && review.at > cutoff);
    cutoff = review.at;
    const [pair] = review.pairs;
    assert.equal(pair.path, path);
    assert.equal(pair.observer, observer);
    assert.equal(pair.supportGroup, supportGroup);
    assert.equal(pair.ownerSource, 'path');
    assert.equal(pair.probeReceipt.timing, 'known');
    assert.equal(pair.tlsCoverage, 'observed');
    assert.deepEqual(health.cbomDeclarations, declarations, 'The imported selection differs from signed workflow health');
    assert.equal(pair.cbomDeclarations[0].bomSha256, bomSha256);

    const { tlsServerKeyCoverage, certificateSha256, transport } = pair;
    assert.equal(tlsServerKeyCoverage, name === 'unknownPublicKey' ? 'unknown' : 'observed');
    return [name, { at: review.at, tlsServerKeyCoverage, certificateSha256,
      ...(pair.tlsServerKeyRef && { publicKeySha256: transport.publicKeySha256 }) }];
  }));

  const { earlyProbe, differentLeaf, unknownPublicKey, recovered } = checkpoints;
  assert.equal(differentLeaf.certificateSha256, declaredCertificate.digest);
  assert.notEqual(differentLeaf.publicKeySha256, declaredKey.digest);
  assert.equal(earlyProbe.publicKeySha256, declaredKey.digest);
  assert.equal(recovered.publicKeySha256, declaredKey.digest);
  assert.notEqual(earlyProbe.certificateSha256, recovered.certificateSha256);
  assert.equal(unknownPublicKey.publicKeySha256, undefined);

  return { evidenceClass: 'owned-staging', sourceRevision, workflow, observer, supportGroup, bomSha256, assets, checkpoints };
}
