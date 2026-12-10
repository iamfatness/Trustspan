# Back up and restore the coordinator

Use Node.js 24 on the coordinator host. The snapshot command uses SQLite's online backup API so the backup includes committed evidence from the write-ahead log. Choose a new output filename in a protected directory.

```sh
node src/backup.mjs snapshot --database release.sqlite --output release-backup.sqlite
node src/backup.mjs verify --snapshot release-backup.sqlite --sha256 "$RECORDED_BACKUP_SHA256"
node src/backup.mjs restore --snapshot release-backup.sqlite --sha256 "$RECORDED_BACKUP_SHA256" --output restored.sqlite
node src/restore.mjs status --config config.json --database restored.sqlite
```

Keep the emitted snapshot SHA-256, deployment enrollment and signer recovery materials in their independent operator channels. A restored database has a durable reconciliation hold. The coordinator can show signed histories and serve verification exports while the hold is active. New proposals, approvals, dispatch and retries wait for reconciliation. Stop the previous writer before starting service from a restored database.

### Sign the backup capture window

Add `--config` and `--target` when you need a signed capture window for retention or recovery measurements. The snapshot command includes a `capture` envelope with the enrolled target, snapshot digest and byte count, and the start and completion times of capture and validation.

```sh
node src/backup.mjs snapshot --database release.sqlite --output release-backup.sqlite \
  --config config.json --target checkout > backup-result.json
jq -e '.capture' backup-result.json > capture.json
node src/backup.mjs verify-capture --snapshot release-backup.sqlite --capture capture.json --verification verification.json
```

Keep the capture alongside the archived snapshot. A reviewer verifies the original bytes and both times using the verification configuration obtained through the target enrollment. [M5 acceptance](trust-observability-plan.md#delivery-sequence)

### Archive a snapshot on customer-managed storage

Mount a protected archive directory on a customer-managed filesystem that supports hard links. Publish the verified snapshot under its SHA-256 digest and keep that digest in your independent backup record.

```sh
node src/backup.mjs archive --snapshot release-backup.sqlite --sha256 "$RECORDED_BACKUP_SHA256" --directory /mnt/trustspan-archive
```

The command copies the snapshot into the archive filesystem, verifies its SQLite integrity and signed release history, and publishes it atomically. A retry verifies the existing copy. The command rejects a conflicting file and leaves its bytes intact. The output includes the full archive path to pass to `backup.mjs restore --snapshot`.

The [public restore rehearsal](https://trustspan.app/demo/dashboard/#monitoring-restore) follows an archived snapshot through two signed monitoring reconciliations and recovery of the original checkout incident. Verify its published fixture from this checkout.

```sh
node test/control/verify-monitoring-archive.mjs site/evidence/monitoring-archive-restore.json 8c6e0557901bda40604a17898696a6b0f71b9681
```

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

Deployment reconciliation requires at least one enrolled deployment target and a verified journal for every enrolled deployment target.

The candidate's `trustspan-monitoring-restore` CI artifact contains the synthetic SQLite backup and its signed recovery packet. The installed kit can verify its original incident and signed application recovery offline.

The separate `trustspan-installed-pvc-restore` artifact covers a Helm primary and standby on distinct Kubernetes persistent volume claims in owned staging. The primary archived an open checkout incident and stopped before the standby loaded the backup. The standby rejected a write and an incomplete set of approvals while held. Each enrolled target then passed an independent HTTPS canary with its own approval. The same checkout incident recovered after a fresh signed application outcome. The offline verifier checks the archived bytes, carried incident history, and measured reconciliation and recovery intervals. It compares signed notification health before shutdown and while the standby is held. After reconciliation, the unconfigured staging destination leaves both opening and recovery notices queued. The verifier recounts the notifications from both SQLite snapshots. A separate HTTPS fixture verifies an interrupted send stays queued during reconciliation and drains after the receivers accept the notices. [M4 and M5 acceptance](trust-observability-plan.md#delivery-sequence)

```sh
node test/control/staging-monitoring-restore.mjs verify restore.json "$(cat SOURCE_COMMIT)" snapshot.sqlite
```

The installed drill also profiles the original archived checkout and the recovered standby. Replay the restore and both signed SQLite footprints from the extracted artifact. The recount verifies that the checkout gained a signed application outcome, retained its response actions, and did not share its incident records with the standby canary workflow on the same target.

```sh
node test/control/staging-monitoring-restore.mjs verify-footprint ./installed-pvc-restore "$(cat SOURCE_COMMIT)"
```

```sh
node test/control/verify-monitoring-archive.mjs installed-monitoring-restore.json "$(cat SOURCE_COMMIT)" \
  --require-incident-continuity --snapshot installed-monitoring-backup.sqlite
```

## Measure stored workflow evidence

Run the storage profile on a standalone backup, using its independently recorded SHA-256 and the coordinator configuration on the host. Supply the UTC boundary you want to evaluate for the selected target. The coordinator signs aggregate record and serialized payload byte counts. The report shows which observation records predate that boundary and separately measures retained incident events, checks, and responses. The profile also counts advisory notification decisions, signed rollout promotion and dispatch decisions, dispatch and completion holds, and signed completion records. Versions 9 and 10 add the retained incident notification payloads and destination acceptance bindings, including receiver signatures where recorded. The binding cutoff uses the stored send-attempt time. The binding follows its recorded delivery route to the parent incident notice, target, and workflow. Rollout records are assigned to the target that coordinated and signed the rollout.

Profile version 3 includes workflow graph settings and the latest and last complete adapter snapshots. A source can retain a complete snapshot while its latest observation is partial or unavailable. The profile counts both stored payloads when both columns contain a copy, including when one submission supplied both. The latest snapshot uses its recorded observation time for the cutoff. The last complete snapshot and settings report total counts. Older signed profiles remain verifiable against their original backup. [Graph adapter contract](trust-operations.md#exercise-an-independently-implemented-graph-source)

```sh
node src/trust-retention.mjs profile --config config.json --target checkout \
  --snapshot release-backup.sqlite --sha256 "$RECORDED_BACKUP_SHA256" \
  --before "$REVIEW_CUTOFF_UTC" > evidence-footprint.json
node src/trust-retention.mjs verify --report evidence-footprint.json \
  --verification verification.json --snapshot release-backup.sqlite
```

Add `--workflow partner-order` to `profile` to measure one confirmed workflow within the selected target. Workflow-scoped profiles sign the workflow ID and its confirmed revision from the backup, and include the retained records across that workflow's revisions. It attributes historical incident actions and checkpoints through their saved incident events. The offline verifier checks the revision and recounts the selected workflow from the same backup. Compare two snapshots of the same workflow to see its net evidence growth and the confirmed revision at each checkpoint. [Workflow retention requirement](must-have-features.md#p2--enterprise-qualification-and-scale)

With the snapshot and the trusted public verification configuration, a reviewer can check the signature and digest and recompute every count read-only without the coordinator signing key. `snapshotVerified` confirms the recount, and `snapshotBytes` reports the precise size of the whole backup file. The `verify` command can also validate the signed report on its own. Missing tables are reported as null for older snapshots. The evidence counts cover the named workflow tables and exclude SQLite pages and indexes, released artifacts, and records already removed by the runtime telemetry lifecycle. Use multiple pilot snapshots and restore timings to set capacity and retention objectives. A cutoff in this report is a measurement boundary. [M5 acceptance](trust-observability-plan.md#delivery-sequence)

To measure net change for one target, use the same cutoff when profiling the two backups. Compare the independently captured backups in capture order. The output records the input snapshot and report digests, then subtracts the earlier record and payload byte counts from the later ones.

```sh
node src/trust-retention.mjs compare --earlier earlier-footprint.json \
  --later later-footprint.json --verification verification.json \
  --earlier-snapshot earlier.sqlite --later-snapshot later.sqlite
```

A comparison with both snapshots verifies the two profiles against the underlying backups and reports the whole-file `snapshotBytesDelta` alongside the target-scoped payload change. A missing table or a category absent from an archived profile yields a null comparison for that category. The combined payload byte change is null when the profile versions or table availability differ. Different cutoffs still allow total counts to be compared, with the older-record comparison left null. Use the backup capture times and restore timings from the pilot when sizing capacity. Profile timestamps record when reports were generated. Include `--earlier-capture earlier-capture.json --later-capture later-capture.json` with both snapshots to verify their capture order and see `captureWindow.elapsedMs` between capture completions. The packaged standby fixture compares the workflow before reconciliation and after recovery delivery. It independently recounts the retained opening notice, the added recovery notice, and eight acceptance bindings across both. Repeat measurements on the intended infrastructure before choosing a capacity target. [Enterprise qualification](must-have-features.md#p2--enterprise-qualification-and-scale)

To reproduce the synthetic backup comparison from the candidate, run `test/release-backup.mjs` with `TRUSTSPAN_FOOTPRINT_EVIDENCE` set to an output directory. The fixture saves both backups, the target and checkout profiles, and their public verification configuration.

## Resume a monitoring-only coordinator

Use this procedure when all targets are in report mode and the snapshot contains monitoring history only. A snapshot with deployment journals or provider and Windows change records stays on hold under this procedure. Review the restored target enrollment, confirm the previous writer is stopped, and account for changes since the snapshot before approving the resume.

For each target, choose a confirmed workflow path that can pass a standalone client check. Use its current live policy and enrolled observer. Run the probe after restoring the database. Use a local copy of the probe configuration with its optional `coordinator` setting removed so the probe writes the signed check to standard output.

```sh
node src/trust-probe.mjs restore-canary.json > live.json
node src/restore.mjs request --config config.json --database restored.sqlite --target checkout --observation live.json --out request.json
node src/restore.mjs sign --request request.json --key approver.key --out approval.json
```

The person holding the independent approval key reviews the exact restored snapshot, target enrollment, workflow path, and fresh passing check before signing. Assemble one `{"target":"checkout","observation":{...},"approval":{...}}` entry per target and run `node src/restore.mjs resume --config config.json --database restored.sqlite --evidence confirmations.json`. Replace the example target ID with each real target ID. All entries must pass in the same resume attempt. Any missing, expired, or mismatched entry leaves the hold in place.

Once the hold clears, submit new monitoring evidence through the usual intake to verify any open incidents. Incident actions and queued delivery IDs carry forward from the snapshot. The coordinator retains the canary evidence and approvals in the restore record.

Export the signed reconciliation report for each target after resuming. The reviewer uses a trusted verification file for that target to check the approval, canary, restored snapshot digest, and time spent between the restore hold and reconciliation.

```sh
node src/restore.mjs monitoring-report --config config.json --database restored.sqlite --target checkout --out restore-report.json
node src/restore.mjs verify-monitoring-report --evidence restore-report.json --verification verification.json
```

To verify incident recovery across the restore, retain a signed export of the open incident from before the restore. After resuming monitoring, export the same incident once fresh evidence verifies recovery. Give the reviewer both exports, the signed reconciliation report for the affected target, and its trusted verification configuration.

```sh
node src/restore.mjs verify-monitoring-recovery --evidence restore-report.json \
  --verification verification.json --incident-before open-incident.json \
  --incident-after recovered-incident.json
```

The verifier checks that the same incident history, signed checkpoints and responder actions carried over. The incident must keep the same workflow revision and policy across the two exports. If the canary uses that workflow, its revision and policy must also match. The canary can use a separate standalone workflow on the same target. The final checkpoint must include post-reconciliation observations for each affected path or observer, including any enrolled application outcome and verifier decision. The output records both reconciliation time and time from reconciliation to verified recovery, along with the count of affected paths and observers backed by signed application outcomes. Add `--snapshot release-backup.sqlite` to verify the exact archived file read-only. The reviewer checks that it held the incident open and that its recorded events, checkpoints, and responder actions survived the restore. With the snapshot, add `--capture capture.json` to measure elapsed time from signed backup completion to the restore hold and to verified recovery. [M4 and M5 acceptance](trust-observability-plan.md#delivery-sequence)

For a multi-target restore, export the full report set. The reviewer prepares `expected-targets.json` as a trusted JSON array containing the verification configuration for every expected monitoring target. The offline check requires one valid report per target and verifies that all reports refer to the same snapshot, hold, and reconciliation time.

```sh
node src/restore.mjs monitoring-reports --config config.json --database restored.sqlite --out restore-reports.json
node src/restore.mjs verify-monitoring-reports --evidence restore-reports.json --verification expected-targets.json
```

[Node.js SQLite backup API](https://nodejs.org/download/release/latest-v24.x/docs/api/sqlite.html#sqlitebackup-source-db-path-options)
