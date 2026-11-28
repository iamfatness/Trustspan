import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const manifest = JSON.parse(readFileSync(process.env.TRUSTSPAN_ADAPTER_MANIFEST, 'utf8'));
assert.equal(manifest.contract, 'trustspan-payment-adapter-1');
assert.equal(manifest.bindHost, '127.0.0.1');
assert.equal(manifest.serverName, 'localhost');
assert.equal(manifest.tlsGroup, 'X25519MLKEM768');
const { transportCertificate, transportPrivateKey, signingIssuer, ledgerDirectory, signerPolicyFile, requestCount } = manifest;
const { dirname } = await import('node:path');
process.argv.splice(2, Infinity, dirname(transportCertificate), transportCertificate, transportPrivateKey,
  signingIssuer, ledgerDirectory, signerPolicyFile, String(requestCount));
await import('../src/load-receiver.mjs');
