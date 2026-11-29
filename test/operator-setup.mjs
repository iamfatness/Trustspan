import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { digest, readJson, target } from '../src/operator-evidence.mjs';

const [mode, output, topology, profile, policy] = process.argv.slice(2);
const put = (path, value, mode = 0o644) => writeFileSync(path, JSON.stringify(value, null, 2) + '\n', { mode });

if (mode === 'prepare') {
  mkdirSync(output, { recursive: true });
  const sample = { schemaVersion: 1, environment: 'trustspan-staging', targetId: topology,
    topology, profile, policySha256: digest(readFileSync(policy)) };
  put(join(output, 'target.json'), sample);
  const signer = name => {
    const { publicKey, privateKey } = generateKeyPairSync('ed25519');
    writeFileSync(join(output, name + '.key'), privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
    return publicKey.export({ type: 'spki', format: 'pem' });
  };
  put(join(output, 'trust.json'), { schemaVersion: 1, environment: sample.environment, targetSha256: target(sample).targetSha256,
    maxObservationAgeSeconds: 86400, maxApprovalAgeSeconds: 7 * 86400,
    evidenceKeys: [signer('publisher')], approvalKeys: [signer('reviewer')] });
} else if (mode === 'bundle') {
  const contents = Object.fromEntries(['baseline', 'approval', 'blocked', 'deployment', 'unknown', 'rollback']
    .map(name => [name, readJson(join(output, name + '.json'))]));
  const actual = decode => JSON.parse(Buffer.from(decode.payload, 'base64url'));
  assert.equal(actual(contents.blocked).checks.find(row => row.id === 'upstream-tls').reason, 'untrusted-chain');
  put(join(output, 'bundle.json'), { schemaVersion: 1, ...contents });
} else {
  throw new Error('Unknown fixture setup operation');
}
