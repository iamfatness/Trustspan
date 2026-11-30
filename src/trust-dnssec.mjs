import assert from 'node:assert/strict';
import { createHash, createPublicKey, verify } from 'node:crypto';
import { requireShape } from './release-state.mjs';

export const dnskeyType = 48;
export const rrsigType = 46;
const curves = { 13: { name: 'P-256', bytes: 32, hash: 'sha256' }, 14: { name: 'P-384', bytes: 48, hash: 'sha384' } };
const digests = { 2: 'sha256', 4: 'sha384' };

export function canonicalDnsName(name) {
  return Buffer.concat([...name.toLowerCase().split('.').map(label => Buffer.concat([
    Buffer.from([label.length]), Buffer.from(label, 'ascii'),
  ])), Buffer.from([0])]);
}

function readProofBytes(value, min, max) {
  assert.ok(typeof value === 'string' && value.length <= Math.ceil(max * 4 / 3) && /^[A-Za-z0-9_-]+$/.test(value));
  const bytes = Buffer.from(value, 'base64url');
  assert.ok(bytes.length >= min && bytes.length <= max && bytes.toString('base64url') === value, 'Invalid DNSSEC proof bytes');
  return bytes;
}

function keyTag(key) {
  let sum = 0;
  for (const [index, byte] of key.entries()) sum += index % 2 ? byte : byte << 8;
  return (sum + (sum >>> 16)) & 0xffff;
}

function signatureTimeValid(signature, time) {
  const observed = (Math.floor(time / 1000)) >>> 0;
  const expires = signature.readUInt32BE(8);
  const starts = signature.readUInt32BE(12);
  const distance = (expires - starts) >>> 0;
  return Number.isFinite(time) && distance < 0x80000000 && ((observed - starts) >>> 0) <= distance;
}

function signedRrset(owner, keys, header) {
  const prefix = Buffer.alloc(8);
  prefix.writeUInt16BE(dnskeyType, 0);
  prefix.writeUInt16BE(1, 2);
  header.copy(prefix, 4, 4, 8);
  const records = keys.map(key => {
    const length = Buffer.alloc(2);
    length.writeUInt16BE(key.length);
    return Buffer.concat([owner, prefix, length, key]);
  });
  return Buffer.concat([header, owner, ...records]);
}

export function dnskeySigners(proof, name, delegation, observedAt) {
  requireShape(proof, ['keys', 'signatures']);
  assert.ok([proof.keys, proof.signatures].every(values => Array.isArray(values) && values.length > 0 && values.length <= 32 &&
    new Set(values).size === values.length), 'Invalid DNSKEY proof record count');
  const owner = canonicalDnsName(name);
  const keys = proof.keys.map(key => readProofBytes(key, 5, 1024)).sort(Buffer.compare);
  // The proof stores the 18-octet RRSIG header followed by the signature. The signer name is the enrolled zone apex.
  const signatures = proof.signatures.map(signature => readProofBytes(signature, 19, 1042));
  const supportedKeys = keys.filter(key => (key.readUInt16BE(0) & 0x180) === 0x100 && key[2] === 3 &&
    curves[key[3]] && key.length === 4 + 2 * curves[key[3]].bytes);
  const valid = new Set();
  for (const signature of signatures) {
    const curve = curves[signature[2]];
    if (!curve || signature.length !== 18 + 2 * curve.bytes || signature.readUInt16BE(0) !== dnskeyType ||
      signature[3] !== name.split('.').length || !signatureTimeValid(signature, Date.parse(observedAt))) continue;
    const signed = signedRrset(owner, keys, signature.subarray(0, 18));
    for (const key of supportedKeys.filter(key => key[3] === signature[2] && keyTag(key) === signature.readUInt16BE(16))) {
      const records = delegation.filter(row => row.algorithm === key[3] && row.keyTag === keyTag(key) && digests[row.digestType] &&
        createHash(digests[row.digestType]).update(owner).update(key).digest('hex') === row.digest);
      if (!records.length) continue;
      try {
        const publicKey = createPublicKey({ format: 'jwk', key: { kty: 'EC', crv: curve.name,
          x: key.subarray(4, 4 + curve.bytes).toString('base64url'), y: key.subarray(4 + curve.bytes).toString('base64url') } });
        if (verify(curve.hash, signed, { key: publicKey, dsaEncoding: 'ieee-p1363' }, signature.subarray(18))) {
          for (const record of records) valid.add(record);
        }
      } catch (error) {
        if (error.code !== 'ERR_CRYPTO_INVALID_JWK') throw error;
      }
    }
  }
  return delegation.filter(record => valid.has(record));
}
