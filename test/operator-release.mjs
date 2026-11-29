import assert from 'node:assert/strict';
import { join } from 'node:path';
import { readFileSync } from 'node:fs';
import { readJson, target, trustPolicy, verifyBundle, verifyProfileBundle } from '../src/operator-evidence.mjs';

const [root, source] = process.argv.slice(2);
assert.match(source, /^[0-9a-f]{40}$/, 'Expected the release commit');
const now = Date.parse(readFileSync(join(root, 'verified-at.txt'), 'utf8').trim());
assert.ok(Number.isFinite(now), 'Invalid verification time');

for (const [name, profile, topology] of [
  ['standalone-envoy', 'gateway-tls', 'standalone-envoy'],
  ['kubernetes-envoy', 'gateway-tls', 'kubernetes-envoy'],
  ['upload-rotation', 'upload-rotation', 'operator-runner'],
  ['payment-signing', 'payment-signing', 'operator-runner'],
]) {
  const dir = join(root, 'operator-' + name);
  const manifest = target(readJson(join(dir, 'target.json')));
  assert.equal(manifest.environment, 'trustspan-staging');
  assert.equal(manifest.topology, topology);
  assert.equal(manifest.profile, profile);
  const trust = trustPolicy(readJson(join(dir, 'trust.json')), manifest);
  const bundle = readJson(join(dir, 'bundle.json'));
  const verify = profile === 'gateway-tls' ? verifyBundle : verifyProfileBundle;
  const verified = verify(bundle, manifest, trust, now);
  assert.equal(JSON.parse(Buffer.from(bundle.baseline.payload, 'base64url')).sourceCommit, source);
  assert.ok(verified.decisions.every(item => item.sourceCommit === source), 'Evidence refers to another commit');
  console.log(name + ' verified at the release commit');
}
