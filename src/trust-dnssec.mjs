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

function signedRrset(owner, type, records, header, signer) {
  const prefix = Buffer.alloc(8);
  prefix.writeUInt16BE(type, 0);
  prefix.writeUInt16BE(1, 2);
  header.copy(prefix, 4, 4, 8);
  const wireRecords = records.map(record => {
    const length = Buffer.alloc(2);
    length.writeUInt16BE(record.length);
    return Buffer.concat([owner, prefix, length, record]);
  });
  return Buffer.concat([header, signer, ...wireRecords]);
}

function proofRecords(values, count, min, max) {
  assert.ok(Array.isArray(values) && values.length > 0 && values.length <= count &&
    new Set(values).size === values.length, 'Invalid DNSSEC proof record count');
  return values.map(value => readProofBytes(value, min, max)).sort(Buffer.compare);
}

function signingKeys(keys, signatures, name, type, records, zone, observedAt) {
  const owner = canonicalDnsName(name);
  const signer = canonicalDnsName(zone);
  const supportedKeys = keys.filter(key => (key.readUInt16BE(0) & 0x180) === 0x100 && key[2] === 3 &&
    curves[key[3]] && key.length === 4 + 2 * curves[key[3]].bytes);
  const valid = new Set();
  for (const signature of signatures) {
    const curve = curves[signature[2]];
    if (!curve || signature.length !== 18 + 2 * curve.bytes || signature.readUInt16BE(0) !== type ||
      signature[3] !== name.split('.').length || !signatureTimeValid(signature, Date.parse(observedAt))) continue;
    const signed = signedRrset(owner, type, records, signature.subarray(0, 18), signer);
    for (const key of supportedKeys.filter(key => key[3] === signature[2] && keyTag(key) === signature.readUInt16BE(16))) {
      try {
        const publicKey = createPublicKey({ format: 'jwk', key: { kty: 'EC', crv: curve.name,
          x: key.subarray(4, 4 + curve.bytes).toString('base64url'), y: key.subarray(4 + curve.bytes).toString('base64url') } });
        if (verify(curve.hash, signed, { key: publicKey, dsaEncoding: 'ieee-p1363' }, signature.subarray(18))) {
          valid.add(key);
        }
      } catch (error) {
        if (error.code !== 'ERR_CRYPTO_INVALID_JWK') throw error;
      }
    }
  }
  return [...valid];
}

export function dnskeySigners(proof, name, delegation, observedAt) {
  requireShape(proof, ['keys', 'signatures']);
  const keys = proofRecords(proof.keys, 32, 5, 1024);
  // The proof stores the 18-octet RRSIG header followed by the signature. The signer name is the enrolled zone apex.
  const signatures = proofRecords(proof.signatures, 32, 19, 1042);
  const owner = canonicalDnsName(name);
  const signers = signingKeys(keys, signatures, name, dnskeyType, keys, name, observedAt);
  return delegation.filter(row => digests[row.digestType] && signers.some(key =>
    row.algorithm === key[3] && row.keyTag === keyTag(key) &&
    createHash(digests[row.digestType]).update(owner).update(key).digest('hex') === row.digest));
}

export function dnsAnswerAlgorithms(proof, dnskeys, name, type, zone, delegation, observedAt) {
  assert.ok(name === zone || name.endsWith('.' + zone), 'DNSSEC answer is outside its signing zone');
  assert.ok(type === 1 || type === 28, 'DNSSEC answer proof requires A or AAAA');
  requireShape(proof, ['records', 'signatures']);
  const bytes = type === 1 ? 4 : 16;
  const records = proofRecords(proof.records, 40, bytes, bytes);
  const signatures = proofRecords(proof.signatures, 32, 19, 1042);
  const authenticated = new Set(dnskeySigners(dnskeys, zone, delegation, observedAt).map(row => row.algorithm));
  const keys = proofRecords(dnskeys.keys, 32, 5, 1024).filter(key => authenticated.has(key[3]));
  return [...new Set(signingKeys(keys, signatures, name, type, records, zone, observedAt).map(key => key[3]))].sort((a, b) => a - b);
}
