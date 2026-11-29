import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { nonce, seal } from './operator-evidence.mjs';
import { finished, hash, reduceRelease, sha256 } from './release-state.mjs';
import { makeExport, replay, summary } from './release-journal.mjs';

export class ReleaseStore {
  constructor(path, targets) {
    this.targets = targets;
    this.db = new DatabaseSync(path);
    this.db.exec('PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA busy_timeout=5000;');
    this.db.exec(
      'CREATE TABLE IF NOT EXISTS releases (id TEXT PRIMARY KEY, target TEXT NOT NULL, status TEXT NOT NULL, active INTEGER NOT NULL);' +
      'CREATE UNIQUE INDEX IF NOT EXISTS one_active_release ON releases (target) WHERE active = 1;' +
      'CREATE TABLE IF NOT EXISTS events (release_id TEXT NOT NULL REFERENCES releases(id), sequence INTEGER NOT NULL,' +
      ' idempotency TEXT NOT NULL UNIQUE, request_hash TEXT NOT NULL, document TEXT NOT NULL, PRIMARY KEY (release_id, sequence));'
    );
  }

  close() {
    this.db.close();
  }

  read(id) {
    const release = this.db.prepare('SELECT target FROM releases WHERE id=?').get(id);
    if (!release) return null;
    const scope = this.targets.get(release.target);
    assert.ok(scope, 'Target configuration is unavailable');
    const documents = this.db.prepare('SELECT document FROM events WHERE release_id=? ORDER BY sequence').all(id)
      .map(row => JSON.parse(row.document));
    return { ...replay(documents, scope), documents, scope };
  }

  list() {
    return this.db.prepare('SELECT id FROM releases ORDER BY rowid DESC').all().map(({ id }) => summary(this.read(id).state));
  }

  pending() {
    return this.db.prepare("SELECT id FROM releases WHERE status='deploying' ORDER BY rowid").all().map(({ id }) => this.read(id).state);
  }

  append({ id = null, target, actor, action, data, idempotency, now = Date.now() }) {
    assert.match(idempotency, sha256, 'An idempotency key must be a SHA-256 hex value');
    const scope = this.targets.get(target);
    assert.ok(scope, 'Target configuration is unavailable');
    const requestHash = hash({ id, target, actor, action, data });
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const prior = this.db.prepare('SELECT release_id, request_hash FROM events WHERE idempotency=?').get(idempotency);
      if (prior) {
        assert.equal(prior.request_hash, requestHash, 'Idempotency key was reused for a different request');
        const result = summary(this.read(prior.release_id).state);
        this.db.exec('COMMIT');
        return result;
      }
      const creating = action === 'propose';
      assert.equal(creating, id === null, 'Proposal/release ID mismatch');
      const releaseIdentifier = id ?? nonce();
      const before = creating ? null : this.read(id);
      if (!creating) {
        assert.ok(before, 'Unknown release');
        assert.equal(before.state.target, target, 'Wrong release target');
      }
      const at = new Date(now).toISOString();
      assert.ok(!before || at >= before.timeline.at(-1).at, 'Clock moved behind the last event');
      const event = { schemaVersion: 1, kind: 'release-event', releaseId: releaseIdentifier, targetSha256: scope.selected.targetSha256,
        sequence: (before?.documents.length ?? 0) + 1, previous: before?.head ?? null, action, actor, at, data };
      const after = reduceRelease(before?.state ?? null, event, scope);
      const active = finished.has(after.status) ? 0 : 1;
      if (creating) {
        const current = this.db.prepare('SELECT id FROM releases WHERE target=? AND active=1').get(target);
        assert.ok(!active || !current, 'This target already has an active release');
        this.db.prepare('INSERT INTO releases (id,target,status,active) VALUES (?,?,?,?)')
          .run(releaseIdentifier, target, after.status, active);
      } else {
        this.db.prepare('UPDATE releases SET status=?, active=? WHERE id=?').run(after.status, active, id);
      }
      this.db.prepare('INSERT INTO events (release_id,sequence,idempotency,request_hash,document) VALUES (?,?,?,?,?)')
        .run(releaseIdentifier, event.sequence, idempotency, requestHash, JSON.stringify(seal(event, scope.privateKey)));
      this.db.exec('COMMIT');
      return summary(after);
    } catch (error) {
      this.db.exec('ROLLBACK');
      throw error;
    }
  }

  export(id, now = Date.now()) {
    const history = this.read(id);
    assert.ok(history, 'Unknown release');
    return makeExport(history.documents, history.scope, history.scope.privateKey, new Date(now).toISOString());
  }
}
