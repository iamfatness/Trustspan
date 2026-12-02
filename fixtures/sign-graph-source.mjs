import { createHash, createPrivateKey, createPublicKey, sign } from 'node:crypto';
import { readFileSync } from 'node:fs';

// Reference signer for a validated v1 payload. This example has no Trustspan dependencies.
const [snapshotFile, signingKeyFile] = process.argv.slice(2);
if (process.argv.length !== 4) {
  throw new Error('Usage: node fixtures/sign-graph-source.mjs SNAPSHOT.json ED25519_PKCS8.pem');
}
const snapshot = readFileSync(snapshotFile);
const key = createPrivateKey({ key: readFileSync(signingKeyFile), format: 'pem', type: 'pkcs8' });
if (key.asymmetricKeyType !== 'ed25519') throw new Error('Signing requires an Ed25519 key');

const publicKey = createPublicKey(key).export({ format: 'der', type: 'spki' });
const header = {
  alg: 'EdDSA',
  typ: 'trustspan-trust-graph-source+jws',
  kid: createHash('sha256').update(publicKey).digest('hex'),
};
const protectedPart = Buffer.from(JSON.stringify(header)).toString('base64url');
const payload = snapshot.toString('base64url');
const signature = sign(null, Buffer.from(protectedPart + '.' + payload, 'ascii'), key).toString('base64url');
process.stdout.write(JSON.stringify({ protected: protectedPart, payload, signature }) + '\n');
