# Verify a coordinator snapshot

Use Node.js 24 on the coordinator host. The snapshot command uses SQLite's online backup API so the backup includes committed evidence from the write-ahead log. Choose a new output filename in a protected directory.

```sh
node src/backup.mjs snapshot --database release.sqlite --output release-backup.sqlite
node src/backup.mjs verify --snapshot release-backup.sqlite --sha256 "$RECORDED_BACKUP_SHA256"
```

Record the emitted SHA-256 in the operator's recovery inventory. Preserve the trusted deployment enrollment and signer recovery materials through their existing independent channels. The SQLite snapshot contains restricted evidence and current release state.

Verification checks the recorded file digest, SQLite integrity, and the signed journal against the trust snapshots carried by the database. Independent release verification still requires the operator's separately distributed trust configuration. A verified snapshot can be inspected without dispatching operations. The 1.0 restoration procedure also requires reconciliation against current Argo CD and live workload state before a restored coordinator can deploy.

[Node.js SQLite backup API](https://nodejs.org/download/release/latest-v24.x/docs/api/sqlite.html#sqlitebackup-source-db-path-options)
