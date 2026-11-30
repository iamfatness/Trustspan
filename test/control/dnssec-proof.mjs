import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { canonicalDnsName } from '../../src/trust-dnssec.mjs';

export function dnssecFixture(name, successorAlgorithm = 13) {
  const owner = canonicalDnsName(name);
  const labels = name.replace(/\.$/, '').split('.').length;
  function createKey(algorithm) {
    const key = generateKeyPairSync('ec', { namedCurve: algorithm === 13 ? 'prime256v1' : 'secp384r1' });
    const { x, y } = key.publicKey.export({ format: 'jwk' });
    const rdata = Buffer.concat([Buffer.from([1, 1, 3, algorithm]), Buffer.from(x, 'base64url'), Buffer.from(y, 'base64url')]);
    const sum = rdata.reduce((total, value, i) => total + (i % 2 ? value : value << 8), 0);
    const ds = { keyTag: (sum + (sum >>> 16)) & 0xffff, algorithm, digestType: 2,
      digest: createHash('sha256').update(owner).update(rdata).digest('hex') };
    return { ds, rdata, privateKey: key.privateKey };
  }
  const oldKey = createKey(13);
  const newKey = createKey(successorAlgorithm);
  function signature(type, rows, key, at) {
    const header = Buffer.from([0, type, key.ds.algorithm, labels, 0, 0, 0, 60, 0, 0, 0, 0, 0, 0, 0, 0,
      key.ds.keyTag >> 8, key.ds.keyTag & 255]);
    const seconds = Math.floor(Date.parse(at) / 1000);
    header.writeUInt32BE(seconds + 600, 8);
    header.writeUInt32BE(seconds - 30, 12);
    const records = rows.flatMap(row => [owner, Buffer.from([0, type, 0, 1, 0, 0, 0, 60, 0, row.length]), row]);
    const bytes = sign(key.ds.algorithm === 13 ? 'sha256' : 'sha384', Buffer.concat([header, owner, ...records]),
      { key: key.privateKey, dsaEncoding: 'ieee-p1363' });
    return Buffer.concat([header, bytes]).toString('base64url');
  }
  function proof(key, at, delegation) {
    const signers = [key].flat();
    const keys = [oldKey.rdata, newKey.rdata].sort(Buffer.compare);
    return { collectedAt: at, signers: delegation ? delegation.filter(ds => signers.some(item => item.ds === ds)) : signers.map(item => item.ds),
      proof: { keys: keys.map(row => row.toString('base64url')), signatures: signers.map(item => signature(48, keys, item, at)) } };
  }
  function answerProof(address, signers, at, delegation) {
    const rows = [Buffer.from(address.split('.').map(Number))];
    return { proof: { records: rows.map(row => row.toString('base64url')), signatures: signers.map(item => signature(1, rows, item, at)) },
      algorithms: [...new Set(signers.filter(item => delegation.includes(item.ds)).map(item => item.ds.algorithm))].sort((a, b) => a - b) };
  }
  return { oldKey, newKey, proof, answerProof };
}
