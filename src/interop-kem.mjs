import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { command } from './process.mjs';

export function kemEvidence(program, workspace, bouncyCastle) {
  const privateKey = join(workspace, 'kem-private.der');
  const publicKey = join(workspace, 'kem-public.der');
  const ciphertext = join(workspace, 'kem-ciphertext');
  const changed = join(workspace, 'kem-changed-ciphertext');
  const encapsulated = join(workspace, 'kem-encapsulated-secret');
  const decapsulated = join(workspace, 'kem-decapsulated-secret');
  const rejected = join(workspace, 'kem-rejection-secret');
  command(program, ['genpkey', '-algorithm', 'ML-KEM-768', '-outform', 'DER', '-out', privateKey]);
  command(program, ['pkey', '-inform', 'DER', '-in', privateKey, '-pubout', '-outform', 'DER', '-out', publicKey]);

  const openssl = {
    encapsulate: (key, output, secret) =>
      command(program, ['pkeyutl', '-encap', '-pubin', '-keyform', 'DER', '-inkey', key, '-out', output, '-secret', secret]),
    decapsulate: (key, input, secret) =>
      command(program, ['pkeyutl', '-decap', '-keyform', 'DER', '-inkey', key, '-in', input, '-out', secret]),
  };
  const comparisons = [{ direction: 'OpenSSL → OpenSSL', sender: openssl, recipient: openssl }];
  if (bouncyCastle) comparisons.push(
    { direction: 'OpenSSL → Bouncy Castle', sender: openssl, recipient: bouncyCastle },
    { direction: 'Bouncy Castle → OpenSSL', sender: bouncyCastle, recipient: openssl },
  );
  const cases = comparisons.map(({ direction, sender, recipient }) => {
    sender.encapsulate(publicKey, ciphertext, encapsulated);
    recipient.decapsulate(privateKey, ciphertext, decapsulated);
    const original = readFileSync(ciphertext);
    const senderSecret = readFileSync(encapsulated);
    assert.equal(original.length, 1088, `${direction} emitted an unexpected ciphertext length`);
    assert.equal(senderSecret.length, 32, `${direction} emitted an unexpected shared secret length`);
    assert.ok(senderSecret.equals(readFileSync(decapsulated)), `${direction} derived different shared secrets`);

    // A same-length change exercises ML-KEM implicit rejection.
    original[0] ^= 1;
    writeFileSync(changed, original);
    recipient.decapsulate(privateKey, changed, rejected);
    const rejectionSecret = readFileSync(rejected);
    assert.equal(rejectionSecret.length, senderSecret.length, `${direction} changed the implicit rejection output length`);
    assert.ok(!senderSecret.equals(rejectionSecret), `${direction} derived the original secret from changed ciphertext`);
    return { direction, ciphertextBytes: original.length, sharedSecretBytes: senderSecret.length,
      validCiphertext: 'matching-secret', changedCiphertext: 'different-secret' };
  });
  return { algorithm: 'ML-KEM-768', cases };
}
