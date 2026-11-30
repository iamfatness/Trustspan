import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { backup, DatabaseSync } from 'node:sqlite';
import { closeSync, createReadStream, fsyncSync, linkSync, mkdtempSync, openSync, rmSync, rmdirSync, statSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { parseArgs } from 'node:util';
import { verificationScope, verifyReleaseExport } from './release-journal.mjs';
import { finished } from './release-state.mjs';

async function fileDigest(path) {
  const hash = createHash('sha256');
  for await (const bytes of createReadStream(path)) hash.update(bytes);
  return hash.digest('hex');
}

export async function verifySnapshot(path, expected) {
  assert.match(expected, /^[a-f0-9]{64}$/, 'Expected the independently recorded backup SHA-256');
  assert.equal(await fileDigest(path), expected, 'Snapshot digest differs from the recorded backup');
  const db = new DatabaseSync(path, { readOnly: true });
  try {
    assert.deepEqual(db.prepare('PRAGMA integrity_check').all().map(row => row.integrity_check), ['ok'], 'Invalid SQLite snapshot');
    assert.deepEqual(db.prepare('PRAGMA foreign_key_check').all(), [], 'Invalid snapshot references');
    const releases = db.prepare('SELECT id, status, active, verification, checkpoint FROM releases ORDER BY id');
    const events = db.prepare('SELECT document FROM events WHERE release_id=? ORDER BY sequence');
    let count = 0;
    let active = 0;
    for (const row of releases.iterate()) {
      const scope = verificationScope(JSON.parse(row.verification));
      const bundle = { schemaVersion: 1, checkpoint: JSON.parse(row.checkpoint),
        events: events.all(row.id).map(event => JSON.parse(event.document)) };
      const result = verifyReleaseExport(bundle, scope);
      assert.equal(result.releaseId, row.id, 'Snapshot release ID differs from the signed history');
      assert.equal(result.status, row.status, 'Snapshot release status differs from the signed history');
      assert.equal(row.active, finished.has(row.status) ? 0 : 1, 'Snapshot release has an invalid active flag');
      count++;
      active += row.active;
    }
    return { schemaVersion: 1, sha256: expected, bytes: statSync(path).size, releases: count, activeReleases: active };
  } finally {
    db.close();
  }
}

export async function snapshotDatabase(database, output) {
  const source = new DatabaseSync(database, { readOnly: true });
  const destination = resolve(output);
  let temporary;
  try {
    temporary = mkdtempSync(join(dirname(destination), '.trustspan-snapshot-'));
    const file = join(temporary, 'release.sqlite');
    const handle = openSync(file, 'wx', 0o600);
    closeSync(handle);
    await backup(source, file);
    const digest = await fileDigest(file);
    const summary = await verifySnapshot(file, digest);
    const verified = openSync(file, 'r+');
    try {
      fsyncSync(verified);
    } finally {
      closeSync(verified);
    }
    linkSync(file, destination);
    return summary;
  } finally {
    source.close();
    if (temporary) {
      for (const file of ['release.sqlite', 'release.sqlite-wal', 'release.sqlite-shm', 'release.sqlite-journal']) {
        rmSync(join(temporary, file), { force: true });
      }
      rmdirSync(temporary);
    }
  }
}

export async function backupCLI(argv) {
  const [command, ...args] = argv;
  const { values } = parseArgs({ args, options: {
    database: { type: 'string' }, output: { type: 'string' }, snapshot: { type: 'string' }, sha256: { type: 'string' },
  } });
  if (command === 'snapshot' && values.database && values.output) return snapshotDatabase(values.database, values.output);
  if (command === 'verify' && values.snapshot && values.sha256) return verifySnapshot(values.snapshot, values.sha256);
  throw new Error('Choose snapshot --database FILE --output FILE or verify --snapshot FILE --sha256 DIGEST');
}
