# Back up and restore the coordinator

Use Node.js 24 on the coordinator host. The snapshot command uses SQLite's online backup API so the backup includes committed evidence from the write-ahead log. Choose a new output filename in a protected directory.

```sh
node src/backup.mjs snapshot --database release.sqlite --output release-backup.sqlite
node src/backup.mjs verify --snapshot release-backup.sqlite --sha256 "$RECORDED_BACKUP_SHA256"
node src/backup.mjs restore --snapshot release-backup.sqlite --sha256 "$RECORDED_BACKUP_SHA256" --output restored.sqlite
node src/restore.mjs status --config config.json --database restored.sqlite
```

Keep the emitted snapshot SHA-256, deployment enrollment and signer recovery materials in their independent operator channels. A restored database has a durable reconciliation hold. The coordinator can show signed histories and serve verification exports while the hold is active. New proposals, approvals, dispatch and retries wait for reconciliation. Stop the previous writer before starting service from a restored database.

The restored copy marks a notification that was in flight without a recorded receipt as unconfirmed. It can retry after independent reconciliation without waiting for the stopped writer's send lease to expire. The retry keeps the original delivery ID and incident link. A destination that deduplicates using the delivery ID can recognize a request it accepted before the interruption.

Collect fresh, signed observations for each deployed target using the last approved source checkout and the appropriate `deployment` or `rollback` phase. Generate a request from the operator network with the enrolled Argo CD read credentials. A separate approver reviews each request and signs it over the enrolled deployment, exact Git revision, journal head, restored snapshot and new observation.

```sh
node src/restore.mjs request --config config.json --database restored.sqlite --target stage-east --observation live.json --out request.json
node src/restore.mjs sign --request request.json --key approver.key --out approval.json
jq -n --slurpfile observation live.json --slurpfile approval approval.json \
  '[{target:"stage-east", observation:$observation[0], approval:$approval[0]}]' > confirmations.json
node src/restore.mjs resume --config config.json --database restored.sqlite --evidence confirmations.json
```

The coordinator reads Argo CD again during resume. Each confirmation must match the restored journal and the current enrollment, Argo CD sync revision, operation ID, and a fresh passing observation. The hold clears in one transaction after every deployed target passes. Trustspan retains the signed confirmations and observations with that database.

Automated resume covers settled snapshots whose release history matches the live system. A snapshot with an active release, a missing journal, an unaccounted operation or observed drift stays in reconcile-only mode. Account for external changes using the operator incident process and restore a newer, settled snapshot when available. Preserve the held copy for review.

Resume also requires at least one enrolled deployment target and a verified journal for every enrolled deployment target. A coordinator configured solely with report-mode targets can serve history from a held restore. It cannot complete the deployment-based resume procedure.

[Node.js SQLite backup API](https://nodejs.org/download/release/latest-v24.x/docs/api/sqlite.html#sqlitebackup-source-db-path-options)
