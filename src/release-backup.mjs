import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { backup, DatabaseSync } from 'node:sqlite';
import { closeSync, copyFileSync, createReadStream, fsyncSync, linkSync, lstatSync, mkdtempSync, openSync, rmSync, rmdirSync, statSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';
import { verificationScope, verifyReleaseExport } from './release-journal.mjs';
import { finished } from './release-state.mjs';
import { restoreSchema } from './restore-guard.mjs';
import { recoverInterruptedNotificationAttempts } from './trust-notification-status.mjs';

export async function fileDigest(path) {
  const hash = createHash('sha256');
  for await (const bytes of createReadStream(path)) hash.update(bytes);
  return hash.digest('hex');
}

export async function verifySnapshot(path, expected, { immutable = false } = {}) {
  assert.match(expected, /^[a-f0-9]{64}$/, 'Expected the independently recorded backup SHA-256');
  assert.equal(await fileDigest(path), expected, 'Snapshot digest differs from the recorded backup');
  const source = immutable ? pathToFileURL(path) : path;
  if (immutable) source.searchParams.set('immutable', '1');
  const db = new DatabaseSync(source, { readOnly: true });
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

async function publishDatabase(output, prepare, verifyExisting) {
  const destination = resolve(output);
  const temporary = mkdtempSync(join(dirname(destination), '.trustspan-snapshot-'));
  try {
    const file = join(temporary, 'release.sqlite');
    const handle = openSync(file, 'wx', 0o600);
    closeSync(handle);
    const summary = await prepare(file);
    const verified = openSync(file, 'r+');
    try {
      fsyncSync(verified);
    } finally {
      closeSync(verified);
    }
    try {
      linkSync(file, destination);
    } catch (error) {
      if (error.code !== 'EEXIST' || !verifyExisting) throw error;
      return await verifyExisting(destination);
    }
    return summary;
  } finally {
    for (const file of ['release.sqlite', 'release.sqlite-wal', 'release.sqlite-shm', 'release.sqlite-journal']) {
      rmSync(join(temporary, file), { force: true });
    }
    rmdirSync(temporary);
  }
}

export async function snapshotDatabase(database, output) {
  const source = new DatabaseSync(database, { readOnly: true });
  try {
    return await publishDatabase(output, async file => {
      await backup(source, file);
      return verifySnapshot(file, await fileDigest(file));
    });
  } finally {
    source.close();
  }
}

export async function archiveSnapshot(snapshot, expected, directory) {
  assert.match(expected, /^[a-f0-9]{64}$/, 'Expected the independently recorded backup SHA-256');
  const path = resolve(directory, 'snapshot-' + expected + '.sqlite');
  const verifyArchive = file => verifySnapshot(file, expected, { immutable: true });
  const verifyExisting = existing => {
    assert.ok(lstatSync(existing).isFile(), 'Expected a regular snapshot file in the archive');
    return verifyArchive(existing);
  };
  if (lstatSync(path, { throwIfNoEntry: false })) return { ...await verifyExisting(path), path };
  const summary = await publishDatabase(path, async temporary => {
    copyFileSync(snapshot, temporary);
    return verifyArchive(temporary);
  }, verifyExisting);
  return { ...summary, path };
}

export async function restoreDatabase(snapshot, expected, output) {
  return publishDatabase(output, async file => {
    copyFileSync(snapshot, file);
    const summary = await verifySnapshot(file, expected);
    const db = new DatabaseSync(file);
    const now = Date.now();
    const restoredAt = new Date(now).toISOString();
    const holdId = randomBytes(16).toString('hex');
    try {
      db.exec('BEGIN IMMEDIATE;\n' + restoreSchema);
      db.prepare(`INSERT INTO restore_guard (singleton, snapshot_sha, hold_id, restored_at) VALUES (1, ?, ?, ?)
        ON CONFLICT(singleton) DO UPDATE SET snapshot_sha=excluded.snapshot_sha, hold_id=excluded.hold_id,
          restored_at=excluded.restored_at, reconciled_at=NULL, evidence=NULL`).run(expected, holdId, restoredAt);
      recoverInterruptedNotificationAttempts(db, now);
      db.exec('COMMIT');
    } finally {
      db.close();
    }
    return { ...summary, restoredAt, holdId, status: 'reconcile-only' };
  });
}

export async function backupCLI(argv) {
  const [command, ...args] = argv;
  const { values } = parseArgs({ args, options: {
    database: { type: 'string' }, output: { type: 'string' }, snapshot: { type: 'string' }, sha256: { type: 'string' },
    directory: { type: 'string' },
  } });
  if (command === 'snapshot' && values.database && values.output) return snapshotDatabase(values.database, values.output);
  if (command === 'verify' && values.snapshot && values.sha256) return verifySnapshot(values.snapshot, values.sha256);
  if (command === 'archive' && values.snapshot && values.sha256 && values.directory) return archiveSnapshot(values.snapshot, values.sha256, values.directory);
  if (command === 'restore' && values.snapshot && values.sha256 && values.output) return restoreDatabase(values.snapshot, values.sha256, values.output);
  throw new Error('Choose snapshot --database FILE --output FILE, verify --snapshot FILE --sha256 DIGEST, archive --snapshot FILE --sha256 DIGEST --directory DIR, or restore --snapshot FILE --sha256 DIGEST --output FILE');
}
