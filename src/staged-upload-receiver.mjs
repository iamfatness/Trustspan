import assert from 'node:assert/strict';
import { constants } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:https';
import { DatabaseSync } from 'node:sqlite';
import { contentDigest, sha256, uploadFixture } from './transfer-fixture.mjs';
import { GROUP } from './tls-observation.mjs';

const [configuration, database, credentialPath] = process.argv.slice(2);
const { revision, allowed } = JSON.parse(readFileSync(configuration, 'utf8'));
const hash = /^[0-9a-f]{64}$/;
assert.match(revision, hash);
assert.ok(Array.isArray(allowed) && allowed.length && allowed.every(value => hash.test(value)));
const credential = name => readFileSync(credentialPath + '/' + name);
const db = new DatabaseSync(database);
db.exec(`PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
  CREATE TABLE IF NOT EXISTS objects (id TEXT PRIMARY KEY, digest TEXT NOT NULL, bytes BLOB NOT NULL);
  CREATE TABLE IF NOT EXISTS attempts (id TEXT PRIMARY KEY, bytes INTEGER NOT NULL, outcome TEXT NOT NULL);`);
const saveAttempt = db.prepare('INSERT OR REPLACE INTO attempts(id,bytes,outcome) VALUES(?,?,?)');
const lookup = db.prepare('SELECT digest, bytes FROM objects WHERE id=?');
const commit = db.prepare('INSERT OR IGNORE INTO objects(id,digest,bytes) VALUES(?,?,?)');
const server = createServer({
  cert: credential('server.crt'), key: credential('server.key'), ca: credential('ca.crt'),
  requestCert: true, rejectUnauthorized: true, minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', ecdhCurve: GROUP,
  secureOptions: constants.SSL_OP_NO_TICKET, requestTimeout: 10000,
}, async (req, res) => {
  res.setHeader('x-trustspan-revision', revision);
  const peer = req.socket.getPeerX509Certificate();
  const fingerprint = peer?.fingerprint256.replaceAll(':', '').toLowerCase();
  if (!req.socket.authorized || !peer.checkHost('uploader.trustspan.test', { subject: 'never' }) || !allowed.includes(fingerprint)) {
    res.writeHead(403).end();
    return;
  }
  const attempt = /^\/attempts\/([0-9a-f]{32})$/.exec(req.url)?.[1];
  if (req.method === 'GET' && attempt) {
    const record = db.prepare('SELECT bytes, outcome FROM attempts WHERE id=?').get(attempt);
    res.writeHead(record ? 200 : 404, { 'content-type': 'application/json' }).end(JSON.stringify(record ?? null));
    return;
  }
  const id = /^\/objects\/([0-9a-f]{32})$/.exec(req.url)?.[1];
  if (!id || !['PUT', 'GET'].includes(req.method)) return res.writeHead(404).end();
  if (req.method === 'GET') {
    const existing = lookup.get(id);
    if (!existing) return res.writeHead(404).end();
    return res.writeHead(200, { 'content-digest': existing.digest }).end(Buffer.from(existing.bytes));
  }
  const nonce = req.headers['x-trustspan-attempt'];
  if (!/^[0-9a-f]{32}$/.test(nonce ?? '') || req.headers['content-length'] !== String(uploadFixture.length)) return res.writeHead(422).end();

  let received = 0;
  const chunks = [];
  try {
    for await (const chunk of req) {
      received += chunk.length;
      if (received > uploadFixture.length) return res.writeHead(422).end();
      chunks.push(chunk);
    }
  } catch {
    saveAttempt.run(nonce, received, 'interrupted');
    return;
  }
  const bytes = Buffer.concat(chunks);
  const digest = contentDigest(bytes);
  if (!req.complete || received !== uploadFixture.length || req.headers['content-digest'] !== digest) {
    saveAttempt.run(nonce, received, 'digest-rejected');
    return res.writeHead(422).end();
  }
  db.exec('BEGIN IMMEDIATE');
  let status;
  try {
    const inserted = commit.run(id, digest, bytes).changes;
    const stored = lookup.get(id);
    status = inserted ? 201 : stored.digest === digest ? 200 : 409;
    saveAttempt.run(nonce, received, status === 201 ? 'committed' : status === 200 ? 'existing' : 'conflict');
    db.exec('COMMIT');
  } catch (error) {
    db.exec('ROLLBACK');
    res.writeHead(500).end();
    return;
  }
  res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify({ sha256: sha256(bytes), bytes: received }));
});
server.listen(8443, '0.0.0.0');
