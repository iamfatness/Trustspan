import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { canonicalDnsName } from '../../src/trust-dnssec.mjs';

export function dnssecFixture(name) {
  const owner = canonicalDnsName(name);
  const labels = name.replace(/\.$/, '').split('.').length;
  function createKey() {
    const key = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const { x, y } = key.publicKey.export({ format: 'jwk' });
    const rdata = Buffer.concat([Buffer.from([1, 1, 3, 13]), Buffer.from(x, 'base64url'), Buffer.from(y, 'base64url')]);
    const sum = rdata.reduce((total, value, i) => total + (i % 2 ? value : value << 8), 0);
    const ds = { keyTag: (sum + (sum >>> 16)) & 0xffff, algorithm: 13, digestType: 2,
      digest: createHash('sha256').update(owner).update(rdata).digest('hex') };
    return { ds, rdata, privateKey: key.privateKey };
  }
  const oldKey = createKey();
  const newKey = createKey();
  function proof(key, at) {
    const header = Buffer.from([0, 48, 13, labels, 0, 0, 0, 60, 0, 0, 0, 0, 0, 0, 0, 0,
      key.ds.keyTag >> 8, key.ds.keyTag & 255]);
    const seconds = Math.floor(Date.parse(at) / 1000);
    header.writeUInt32BE(seconds + 600, 8);
    header.writeUInt32BE(seconds - 30, 12);
    const keys = [oldKey.rdata, newKey.rdata].sort(Buffer.compare);
    const records = keys.flatMap(row => [owner, Buffer.from([0, 48, 0, 1, 0, 0, 0, 60, 0, row.length]), row]);
    const signature = sign('sha256', Buffer.concat([header, owner, ...records]), { key: key.privateKey, dsaEncoding: 'ieee-p1363' });
    return { collectedAt: at, signers: [key.ds], proof: { keys: keys.map(row => row.toString('base64url')),
      signatures: [Buffer.concat([header, signature]).toString('base64url')] } };
  }
  return { oldKey, newKey, proof };
}
