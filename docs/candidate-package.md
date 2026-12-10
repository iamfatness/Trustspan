# Verify and install a Trustspan package

The release contains the Linux amd64 coordinator image, Helm chart, CLI archive and SPDX inventory of locked CLI dependencies. The evidence archives contain the signed control-plane rehearsals, signed RSA cutover and rollback histories, and live trust overlap observations from the same source commit. A second runner verifies both signed histories offline and installs the packaged image and chart on a clean Kubernetes cluster.

Download the assets for the intended version from [Trustspan releases](https://github.com/iamfatness/Trustspan/releases) into one directory. Set `release_tag` to the published tag. Use GitHub CLI to resolve that tag, verify the manifest provenance, and check each asset against the manifest.

```sh
release_tag=v2.0.0-rc.25
expected_commit="$(gh api "repos/iamfatness/Trustspan/commits/$release_tag" --jq .sha)"
gh attestation verify SHA256SUMS --bundle SHA256SUMS.sigstore.json \
  --repo iamfatness/Trustspan --signer-workflow iamfatness/Trustspan/.github/workflows/candidate-package.yml \
  --source-ref refs/heads/main --source-digest "$expected_commit" --deny-self-hosted-runners
sha256sum --strict -c SHA256SUMS
test "$(cat SOURCE_COMMIT)" = "$expected_commit"
```

Load the verified image and mirror it to the operator-approved registry. Use the registry digest in the Helm values. See [coordinator installation](coordinator-install.md) for OIDC, TLS, durable storage and Argo CD configuration. Extract the CLI archive and use Node.js 24 with `npm ci --ignore-scripts` to install the locked runtime dependencies before running a command.

The coordinator uses one writer and a Recreate rollout. Plan for a brief interruption during pod replacement and follow the [backup and restore guide](coordinator-backup.md) before upgrading.

## Evidence environments

| Evidence | Classification | Scope |
| --- | --- | --- |
| [Checked-in evidence JSON](../site/evidence/) outside the owned-staging entries below, and both [public demo JSON reports](../site/demo/) | Fixture | Local or CI-controlled workloads, identity providers, simulated provider APIs, and synthetic business outcomes. Real protocol handshakes inside these runs retain the fixture classification. |
| `https-pilot-v1.json` | Owned staging | Requests to the project-controlled HTTPS test hostname. The upstream connection behind Cloudflare remains unknown. [HTTPS pilot report](../site/evidence/https-pilot-v1.json) |
| `staging-manual-pin.json`, `staging-manual-pin-public-key.json` | Owned staging | Synthetic orders and manually reloaded HTTPS certificate and public-key pins in a Trustspan-owned Helm install. [Manual pin refresh](#verify-manual-pin-refresh-on-the-installed-coordinator) |
| `staging-webhook-runtime-recovery.json` | Owned staging | Helm coordinator with scoped OIDC, a disposable webhook inbox, and signed signer impact and order recovery. [Webhook qualification](#verify-signed-webhook-recovery) |
| `staging-artifact-signer.json` | Owned staging | Helm-installed coordinator, two Argo CD deployments, signed mounted bytes, scoped CBOM, and an approved artifact algorithm transition tied to a signed checkout acknowledgment. [Artifact signer impact](#verify-installed-artifact-signer-impact) |
| `staging-vault-renewal.json` | Owned staging | Vault PKI issuance, two TLS observers, synthetic orders, and signed schedule advancement. [Vault renewal](#verify-a-shorter-certificate-lifetime) |
| `trustspan-release-evidence.zip` | Mixed | The numbered release-control histories use owned Kubernetes staging. The partner outage, delegated action, emergency rotation, artifact recovery, Linux process reload, negotiated TLS transition, federated verifier refresh, and graph source refresh reports use fixtures. The packaged SSH, LDAPS, and target-wide CA cases are also fixtures. |
| `trustspan-rsa-evidence.zip` | Owned staging | Gateway workload and client observations from two independently provisioned Kubernetes clusters. |
| Enterprise estate, notification and restore acceptance results | Fixture | Synthetic workloads and local receiver or browser tests. [Release acceptance record](next-major-release-plan.md#enterprise-operator-release-acceptance) |
| Customer and tenant validation | Pending | The controlled pilot uses fixtures. External qualification requires a customer-owned target, scoped connector access and a workflow owner. |

Keep these environment labels with exported results. The word “live” within a signed workflow check describes its execution lane. The environment identifies where that check ran.

See the [validation matrix](trust-observability-support.md) for the tested scope of each integration and the remaining customer qualification.

## Run the Interop Lab from the CLI archive

Candidates that include `java/` in the verified CLI archive can run the two-stack Interop Lab directly from the extracted directory. Install Node.js 24, Java 21, Maven, and OpenSSL 3.5 or later. Resolve the locked Node and Java dependencies before disconnecting the runner.

```sh
npm ci --ignore-scripts
bash test/control/resolve-java-dependencies.sh
export TRUSTSPAN_BC_CLASSPATH="$PWD/java/target/dependency/*"
node src/interop.mjs --output artifacts/interop.json --junit artifacts/interop.xml --summary artifacts/summary.md
TRUSTSPAN_PKCS11_FIXTURE_EVIDENCE=artifacts/pkcs11-fixture bash test/pkcs11-contract.sh
node src/pkcs11-fixture-evidence.mjs verify artifacts/pkcs11-fixture "$SOURCE_COMMIT"
```

Set `SOURCE_COMMIT` to the full source commit from the authenticated release manifest. The independent package job runs the lab, replays the signer fixture, and exercises the reference payment adapter in an isolated network namespace. Look for the `trustspan-installed-interop` artifact. It contains fixture evidence from the exact CLI package. [Lab profiles](profiles.md) · [Software signer replay](pkcs11-signer.md#replay-the-software-fixture) · [Must-have features](must-have-features.md#p1--planned-cryptographic-change)

## Enterprise operator candidate

The 2.0 release candidate includes the branded incident inbox, a resettable local Dynatrace and ServiceNow demo, role-scoped estate search, and the operator guide. After extracting the CLI archive and installing locked dependencies, run these checks.

```sh
node fixtures/enterprise-operator-demo.mjs --verify
node test/control/enterprise-trial.mjs
node fixtures/enterprise-risk-recommendation.mjs
node test/control/estate-search.mjs
node test/control/estate-search.mjs --http --failover
node test/release-backup.mjs
node test/trust-decisions.mjs
node test/trust-operations.mjs
node test/trust-setup.mjs
```

The scripted Chrome check verified that a fresh browser can find the affected workflow, owner, and next safe action. A first-time human operator trial is available as an optional usability benchmark. The mixed-estate fixture covers 320 external DNS zones, 180 matching public certificates, 260 internal certificates, 20,000 signed Windows hostnames, and 12 configured Kubernetes applications. A 60-second local run processed 35,064 signed observations across 24 workflows with a combined estate, Windows, and inbox read p95 of 4 ms in one SQLite process. Every open incident queued one alert. RC 2 includes Windows hosts in the shared inventory search and export. Its loopback run accepted 2,832 signed checks in one minute with three readers polling both inventory views, Windows enrollment search, and incident triage. The combined read p95 was 635 ms over 353 samples. RC 3 adds 60 representative Kubernetes workload rows from 12 synthetic Argo CD applications. The estate test verifies search, workload state, stale and partial coverage, and target isolation. RC 5 exports all applied inventory results within the 25,000-row limit. A one-minute four-client loopback regression exported 20,832 scoped rows in 520 ms while 2,736 signed checks were accepted. The combined read p95 was 664 ms across 340 samples. Production throughput and live customer-tenant validation remain open.

The guarded restore rehearsal preserves incident acknowledgment and mitigation after a confirmed delivery, an explicit failure, and an accepted webhook delivery whose response is lost. The standby retries only the unconfirmed deliveries with their original IDs. The fixture webhook deduplicates those IDs and records one opening alert and one verified recovery per destination. The rehearsal covers guarded restore and reconciliation. RC 6 checks per-destination status across guarded restore and distinguishes a rejected delivery from an unconfirmed response. The rehearsal also verifies that a recovery notice waits behind its pending opening alert.

RC 7 verifies incident reads and signed incident export from a running standby during the reconciliation hold. The standby rejects incident responses, rollback requests, and new passing evidence until the hold clears. After independently approved reconciliation, it accepts the passing evidence, preserves the original incident actions on replay, and serves the verified recovery. The browser fixture verifies that the console explains the hold and makes response actions available after refresh.

The five-minute loopback run at source commit `44ff3841cefbbb89f374c761cfa9769d702f9f1a` accepted 18,252 signed checks from four observation clients while three readers polled the estate and incident inbox. Across 2,280 four-request read cycles, p95 was 560 ms. A full export returned 20,832 scoped rows in 420 ms. All 12 expected recoveries appeared before the run stopped, 12 incidents stayed open, and the test verified two persisted operator actions and one queued alert per opening and recovery. This was a local synthetic run with one coordinator. Reproduce it from the source checkout with `TRUSTSPAN_ESTATE_SOAK_SECONDS=300 node test/control/estate-search.mjs --http`.

A repeat with the RC 7 standby and console code at `9dce91f8da08432a4f07f29fe2e93a84cd0ccdb0` accepted 16,686 signed checks in five minutes and verified the same 12 recoveries, 12 open incidents, and two persisted actions. The full export returned 20,832 rows in 471 ms while the read-cycle p95 was 500 ms across 2,086 cycles.

RC 8 verifies a cross-page export of 1,000 selected assets through the running coordinator while checks are ingested. The coordinator returns current inventory and coverage in the original selection order. A missing asset or an asset outside the caller's targets prevents the entire export. The browser fixture verifies error feedback and a successful retry with updated coverage.

Since RC 9, the package includes and independently runs the guarded restore rehearsal from the extracted CLI. It needs Node.js 24 and OpenSSL on your path and runs on loopback. The rehearsal covers confirmed delivery, HTTP 503, and a receiver that records delivery and closes its connection before responding. A restored standby serves signed incident history and holds retries past their due time until an independent approval clears reconciliation. The retries keep their original delivery IDs, and recovery notifications follow the opening alert. The receiver implements idempotency by delivery ID. Customer destination behavior remains open for validation.

RC 10 verifies that confirmed incident grouping follows current signed verifier evidence. Its packaged test opens two incidents with the same signed revocation, changes one to a different denial while it stays open, and checks that the relationship becomes suspected. The original acknowledgment and timeline remain available. On upgrade, the monitoring loop rebuilds the grouping index from evaluated checks.

RC 11 adds links to exact incident records. The scripted Chrome rehearsal follows a related incident outside the current results, refreshes it, and opens a copied link to the original record after verified recovery. It also checks that an authenticated operator cannot open an incident link for a target outside their access.

RC 12 verifies links from Slack, Teams, and generic webhook alert payloads to the same incident record. The HTTPS failover rehearsal changes the configured console origin between the primary and standby. It verifies that opening retries preserve both the link and delivery ID while the newly dispatched recovery alert uses the new origin. Slack and Teams payloads are tested locally. Live customer destinations remain open for validation.

RC 13 adds the remaining required workflow checks to the incident recovery checklist. The packaged test restores the failed checkout path while the required settlement result is unverified. The incident stays open and the response identifies the blocking path and its support group. A passing settlement check completes recovery. Reopening the recovered record shows the checks recorded at closure.

RC 14 kills the primary while a fourth HTTPS fixture destination has recorded the opening alert and is still holding its response. The restored standby shows the interrupted route as unconfirmed and holds all due retries until independent reconciliation. The interrupted route then retries without waiting for the old lease to expire. The four idempotent fixture destinations each record one opening and one recovery. The incident retains its original acknowledgment and mitigation.

RC 15 packages the facilitator command and the mixed-estate restore rehearsal. The independent installation job runs a facilitator practice session from the extracted archive, verifies its practice record, and replays three signed recoveries. It also takes an online snapshot during signed ingestion, restores the standby, and checks the full authorized asset ID set, signed incident history, and committed operator actions. The five-minute loopback rehearsal accepted 14,202 signed checks at a 607 ms p95 for the four-request read cycle across 1,776 samples. The restored standby served 20,832 authorized assets and 24 incidents while reconciliation was pending. The first-time human operator trial and live customer-tenant validation remain open.

RC 16 verifies incident rollback through the browser against the real coordinator. An operator downloads the approval request, an independently enrolled approver submits the signed approval, and the incident panel shows **Approved** immediately. The fixture exercises the console at phone and desktop widths. It simulates the Windows binding change and verifies recovery using the predecessor certificate over loopback TLS.

RC 17 checks for changes to the applied incident results while the inbox is visible. The scripted browser test runs the fixture through recovery, observes the update notice, and verifies that both the unsaved mitigation and the unapplied filter remain in the workspace.

RC 18 extends the Windows rollback browser rehearsal through queuing. The requesting operator reviews the approved listener and predecessor, queues the rollback in the incident workspace, and sees the handoff to the pinned Windows runner. The coordinator rejects premature requests, other operators, and requests outside the incident. The fixture exercises a simulated Windows binding and verifies the predecessor over loopback TLS.

RC 19 detects when independent Windows rollback approval arrives in an open incident. The browser fixture verifies that the notice leaves focus and an unsaved mitigation in place. The requester can review the updated rollback panel and then queue the approved change using the existing checks.

RC 20 extends the packaged mixed-estate rehearsal through signed reconciliation and delivery. An incomplete set of confirmations leaves the standby on hold. After all 13 simulated Argo CD deployment targets pass reconciliation, the standby accepts fresh checks and verifies all 24 incident recoveries. A local HTTPS receiver drops one response after recording delivery. The coordinator retries with the same ID and delivers recovery after the opening alert. The receiver records one opening and one recovery per incident. Use Node.js 24 and OpenSSL to run the rehearsal.

RC 21 adds signed resume for coordinators whose targets are all in report mode and whose snapshots contain monitoring history only. The restore test uses two report-mode targets, requires a fresh signed live canary and independent approval for each, and replays the original operator actions after resume. A local HTTPS receiver verifies the retained opening delivery ID and the verified recovery notification. [Monitoring-only restore procedure](coordinator-backup.md#resume-a-monitoring-only-coordinator)

RC 22 gives the facilitator tool an automatic one-minute cutoff and an explicit practice mode. The assessment record includes the package version, the reason timing ended, and optional observed difficulties. The scripted practice exercises the facilitator and demo recovery. The first-time human trial remains open. [Facilitator procedure](trust-operations.md#run-the-enterprise-operator-demo)

[Run the operator demo](trust-operations.md#run-the-enterprise-operator-demo) · [Search the enterprise inventory](trust-operations.md#search-enterprise-inventory) · [Coordinator backup and restore](coordinator-backup.md)

RC 23 includes notification isolation and CertCentral-specific setup. Slow delivery does not stop discovery or trust monitoring. The console asks for the CertCentral division ID and read-only inventory key. A separate action key controls supported reissue and leaf revocation. Live customer-tenant validation remains open.

RC 25 adds existing-issuer certificate deployment and rollback on dedicated NGINX and Apache listeners, first-time Vault and CertCentral issuance, custom Cloudflare edge inventory, and scheduled renewal approvals for Vault and CertCentral. The included BIG-IP, Cloudflare Legacy edge, Application Gateway v2, and API Management deployment profiles exercise approval, read-back, signed client observations and rollback using provider-response fixtures. Appliance and tenant qualification remains open. [Certificate deployment plan](certificate-deployment-plan.md)

## Verify coordinator OIDC key rotation

The clean Helm installation exercises an owned issuer with a predecessor and successor signing key. The successor is initially rejected, both keys work during overlap, and the predecessor is rejected after issuer removal while the same token is still unexpired. The successor retains the same reviewer scope. Signed acceptance checkpoints and an enrolled observer's recorded denials replay without the bearer tokens. [Coordinator OIDC configuration](coordinator-install.md) · [Scoped access requirement](trust-observability-spec.md#functional-requirements)

```sh
node test/control/staging-identity-rotation.mjs verify installed-identity-rotation.json "$(cat SOURCE_COMMIT)"
```

## Verify recovery after a failed Helm upgrade

An isolated owned deployment opens a checkout incident, records operator response actions, and exports its signed journal. The next Helm revision fails to become ready because its OIDC key cache setting is invalid. After Helm rollback, a fresh pod uses the same persistent claim and serves the original signed journal and open incident. The incident remains open after transport returns and closes after a signed application acknowledgment. [Installation and upgrade](coordinator-install.md) · [Production administration acceptance](next-major-release-plan.md#enterprise-maturity-work)

```sh
node test/control/coordinator-upgrade.mjs verify-rollback installed-failed-upgrade.json "$(cat SOURCE_COMMIT)"
```

## Verify incident delivery after failover

Download the candidate's `trustspan-estate-failover-fixture` artifact. The mixed-estate rehearsal saves signed incident reports from the held and recovered standby for all 24 synthetic checkouts. The receiver signs each opening, recovery, and interrupted response independently. The verifier checks the preserved operator actions and incident history, matches receipt signatures to the coordinator's accepted route, and requires the opening retry to reuse its delivery ID before recovery is delivered. [Enterprise operator acceptance](next-major-release-plan.md#enterprise-operator-release-acceptance) · [TO-06 and TO-08](trust-observability-spec.md#functional-requirements)

```sh
node test/control/verify-estate-failover.mjs estate-failover.json "$(cat SOURCE_COMMIT)"
```

The packet establishes continuity and delivery in the loopback fixture. The rehearsal log reports the elapsed time and measured ingestion and query activity for that run.

## Verify monitoring restore on deployed storage

The `trustspan-installed-pvc-restore` artifact contains a signed two-target standby recovery and its exact archived SQLite snapshot. The owned staging rehearsal verifies a held write, rejects reconciliation with one missing approval, and verifies the original checkout's recovery after restoring onto a separate persistent volume claim. Signed notification health matches the archived backlog before and during the hold. The verifier checks the added recovery notice against the post-restore snapshot. [Backup and restore procedure](coordinator-backup.md)

```sh
node test/control/staging-monitoring-restore.mjs verify restore.json "$(cat SOURCE_COMMIT)" snapshot.sqlite
```

## Verify discovery freshness

The `discovery-health` fixture in the release evidence shows successful Dynatrace and ServiceNow discovery, a trace outage with partial coverage, a ServiceNow CMDB outage with stale retained topology, the same attributed failure after restarting the coordinator, a separate Dynatrace topology access denial, and a successful refresh. The impact reports follow a trace-only dependency through loss and restoration of discovery coverage. A separate signed report verifies the declared ingress from an enrolled synthetic monitor. [Discovery health in the console](trust-operations.md#verify-discovery-freshness-offline)

```sh
for checkpoint in baseline partial before-failure failed restarted topology-denied restored storage-key-unavailable storage-key-restored credential-rotation; do
  node src/trust-verify.mjs trust-discovery-health "discovery-health/$checkpoint.json" discovery-health/verification.json
done
node test/control/verify-discovery-issues.mjs discovery-health
for checkpoint in current stale topology-denied restored synthetic storage-key; do
  node src/trust-verify.mjs trust-graph-impact "discovery-health/$checkpoint-impact.json" discovery-health/verification.json
done
for checkpoint in queued delivered; do
  node src/trust-verify.mjs trust-incident "discovery-health/storage-key-$checkpoint-incident.json" discovery-health/verification.json
done
node src/trust-verify.mjs trust-integration-history discovery-health/integration-history.json discovery-health/verification.json
```

The storage-key fixture restarts the coordinator with an incorrect integration storage key. The reviewer can still verify the retained topology and incident outcome. The next restart restores the original key and delivers the queued opening and recovery with the same notice IDs.

The integration history includes a scoped Dynatrace credential replacement. The fixture connector accepts the new credential, and the signed discovery health capture records current coverage. The signed change shows the operator, revisions, and the changed slot. [Integration history procedure](trust-operations.md#verify-integration-changes-offline)

## Verify the partner outage in a candidate package

Current fixtures include the coordinator's signed incident window from baseline through recovery. The verifier checks the approved incident and its closure, plus a passing signed control application outcome at each checkpoint.

The [partner outage manifest](../fixtures/partner-outage.v3.json) fixes the order path, healthy control, owner, observer locations, HTTPS request targets and freshness window. The affected partner stays at one endpoint during the trust failure and recovery. Candidate builds include `partner-order-outage.json` in `trustspan-release-evidence.zip`. The install job repeats the scenario inside the exact coordinator image with the test harness and fixtures mounted read-only from the extracted CLI. The container serves the test workflow and its loopback providers with external networking disabled. The fixture runs the Dynatrace and ServiceNow preflight commands against local HTTPS providers. The offline reviewer verifies that both reports identify the enrolled Smartscape ingress and retains sampled trace coverage and the missing partner relationship. A signed record binds the manifest, workflow revision, source commit and evidence set. The [original fixture](../fixtures/partner-outage.v1.json) and [connector fixture](../fixtures/partner-outage.v2.json) remain available for archived packets. After validating the package manifest and installing the locked CLI dependencies, run the following command without network access.

```sh
node test/control/verify-partner-outage.mjs /path/to/partner-order-outage.json "$(cat /path/to/SOURCE_COMMIT)" --require-pilot-incident-window --require-control-outcome --require-preflight-capture --require-connector-origins --require-partner-relationship --require-bound-https-endpoints --require-probe-receipt-timing --require-transport-confirmation --require-cbom-probe-receipts --require-cbom-import --require-discovery-checkpoints
```

The independent approval binds the fixture label and workflow owner to the enrollment before the baseline. The pending dependency graph verifies that trace coverage was Unknown while the order still awaited acknowledgment and that the declared partner dependency retained its owner. The post-recovery graph records the missing internal observer separately. The CBOM review checks every required path and observer against signed workflow health, including the missing internal TLS evidence and the observed partner certificate. Use `--require-workflow-cbom` to require the approved workflow's inventory and `--require-bound-cbom` to verify that it commits to the health export from the same capture. Use `--require-pilot-incident-window` by itself for an archived packet with a signed incident window and no approved control outcome. For an earlier packet with a pending graph, use `--require-pending-graph`. Use `--require-pilot-evidence` for an earlier packet with just a signed CBOM and post-recovery graph.

Current candidate builds use `--require-coordinator-build` when verifying the fixture reproduced in the installed coordinator image. This matches the approved package version and source revision to the signed incident and workflow checkpoints. Use `--require-probe-receipt-timing` with current packets to verify the coordinator receipt times in the signed workflow health and incident checkpoints. Use `--require-transport-confirmation` to verify both transport failures at the incident opening, including when their probes arrived. Use `--require-cbom-probe-receipts` to verify per-observer receipt coverage and the same partner probe in the bound CBOM and reverse impact fixture. Use `--require-discovery-checkpoints` to verify the successful connector refresh and configuration at the baseline, pending, recovery, and reverse impact graphs. The pending graph retains sampled traces as Unknown even when discovery is current enough to qualify.

Current partner rehearsal packets retain the original CycloneDX source and component selection for the internal order-intake path. Use `--require-cbom-import` to match both fingerprints to the signed internal baseline, then verify the same declaration in workflow health, the forward and reverse impact graphs, and the signed scoped CBOM. At the final checkpoint the healthy control still observes the same certificate and public key. The stale internal observer's key coverage remains Unknown. This is fixture evidence. The completed pilot bundle and reassignment bundle both carry the source and selection. Their reviewer receipts require the original files with `--require-cbom-imports`. [Pilot handoff procedure](partner-order-pilot.md#retain-the-cyclonedx-import-sources)

The installed-candidate verifier also uses `--require-pilot-export-builds` to check the release identity on the incident export, incident window, dependency graphs, CBOM, and reverse certificate impact. The source rehearsal uses `--require-authorized-pilot-order` to verify the approved order and window, the reviewed CI owners and support groups, and the approved destination receipts.

The fixture capture directory includes `checkpoints.json`, `baseline.json`, `pending.json`, and `recovery.json` for replay before inspecting the completed bundle. It also holds `baseline-ownership-drift.json`, captured after the fixture connector changed the partner CI owner while retaining its support group. Baseline verification rejects that checkpoint against the signed approval. The `late-path-bundle.json` fixture retains a dependency that appeared during the pending order and disappeared before recovery. Review it with the completed-bundle command to see the Unknown path and the verified order acknowledgment. Add `--require-reviewed-paths` to require reviewed scope at every checkpoint. Run `node src/trust-pilot-capture.mjs verify-baseline /path/to/pilot-capture/checkpoints.json /path/to/pilot-capture/baseline.json`, then use `verify-pending` and `pending.json` to verify the still-open order, signed operator response, and Unknown trace coverage. Run `verify-recovery` with the same config and `recovery.json` to verify the signed closure and the same order’s acknowledgment before the final delivery and inventory review. The same directory contains a replacement baseline and approval with a newly reviewed optional path. Replay both baselines offline with `node src/trust-pilot-capture.mjs verify-reapproval /path/to/pilot-capture/checkpoints.json /path/to/pilot-capture/baseline.json /path/to/pilot-capture/replacement-checkpoints.json /path/to/pilot-capture/replacement-baseline.json`. [Pilot checkpoint review](partner-order-pilot.md#review-a-checkpoint-offline)

The same fixture includes `review-receipt.json`, `handoff-review-receipt.json`, and a separate `reviewer-public.pem`. The routing fixture uses `routing-checkpoints.json` with `routing-baseline.json` and `routing-pending.json` to verify the approved primary, backup, and handoff before the incident. Replaying `routing-review-receipt.json` with `routing-bundle.json` verifies the routing configuration and the later signed delivery evidence. The install check replays the reviewer signatures offline against the original bundles, verification file, and source commit. Both receipts require reviewed workflow paths at every checkpoint. Replay `held-review-receipt.json` with `late-path-bundle.json` to verify the acknowledgment and the open scope hold. With `--require-reviewed-paths`, the verifier rejects that receipt as qualification evidence. [Independent review receipt](partner-order-pilot.md#retain-the-independent-review)

Replay `webhook-bundle.json` with `verify-bundle --require-webhook-runtime --require-cbom-imports` and replay its separate `webhook-review-receipt.json` with the same requirements. The fixture verifies the signed receiver baseline, the accepted webhook while the order is pending, and the recovered application acknowledgment in one packet with the original CycloneDX selections. [Webhook pilot procedure](partner-order-pilot.md#retain-approved-webhook-runtime)

Replay `approved-handoff-bundle.json` from the same fixture capture directory using the completed-bundle command. The signed approval names the new group and receiver. The review matches their acceptance in the pending and recovered incident exports and confirms their separate recovery receipt. [Pilot handoff approval](trust-operations.md#approve-the-partner-order-pilot)

Current builds also verify that both connector captures ended by approval and began at or after the earliest capture time when the approver supplies one. The signed dependency and reverse impact graphs also carry digests of both HTTPS connector origins for comparison with the reviewed reports. Current builds verify the approved directed ServiceNow relationship and the signed manual declaration that covers its missing preflight result. Earlier candidates can use `--require-pilot-ci-ownership`, `--require-approved-destinations`, `--require-pilot-bundle`, or `--require-incident-response` according to their evidence. The `trustspan-connected-scenarios` CI artifact includes a standalone fixture bundle. New candidates also ship the complete capture under `pilot-capture/` in the evidence ZIP. Run this command from the extracted CLI after verifying the release digests. The expected commit comes from the verified release manifest and the verifier checks it against the signed coordinator build.

~~~sh
node src/trust-pilot-review.mjs verify-bundle ../evidence/pilot-capture/bundle.json \
  ../evidence/pilot-capture/verification.json --require-baseline-graph --require-pending-response --require-notice-sequence \
  --source-commit "$(cat SOURCE_COMMIT)"
~~~

The output records `sourceCommitVerified`, the eight verified export builds, and the fixture evidence class. The independent install job also uploads `trustspan-installed-pilot-capture`. Review that packet with the same command and the same expected source commit. Use the [partner pilot runbook](partner-order-pilot.md#hand-off-the-offline-review) to capture and verify customer evidence.

When the packet includes `partnerConsumerImpact`, the same command verifies the signed reverse query against the observed partner certificate and the post-recovery CBOM coverage. The result includes `certificateImpactVerified: true` alongside the fixture classification. The `--require-control-outcome` check also verifies the signed control application result at the CBOM checkpoint and reports `postRecoveryControlVerified: true`. The [pilot operating guide](trust-operations.md#verify-the-partner-order-pilot-offline) shows how to capture and review the corresponding evidence on an enrolled partner workflow.

The same connected fixture generation also records `delegated-agent-action.json`. An independent runner reproduces the authorized action, revocation, unaffected authorized control, and recovery in the packaged coordinator. The fixture uses a local HTTPS verifier and application outcome signer. It also shows the incident staying open when the verifier accepts a grant for a different customer and the application records a passing outcome. Signed reverse queries and bound CBOM packets record the approved principal as Unknown on the affected path and verify the enrolled agent and principal against the recovered path and owner. The mismatched presentation stays in the CBOM as signed evidence without creating a runtime credential dependency on the affected path. [Scoped CBOM review](trust-operations.md#export-the-cryptographic-inventory) · [Delegated action enrollment](trust-operations.md#require-a-signed-verifier-decision) · [TO-15 cohort review](trust-operations.md#measure-cryptographic-transitions)

```sh
node test/control/verify-delegated-action.mjs /path/to/delegated-agent-action.json "$(cat /path/to/SOURCE_COMMIT)" --require-verifier-receipts --require-delegated-scope --require-identity-impact --require-delegated-cbom
```

Use `--require-delegated-cbom` for captures with the bound identity inventory. Earlier packets may support `--require-identity-impact` or `--require-delegated-scope` according to their included evidence.

## Replay the public partner-order review fixture

In the demo's **Trust coverage** view, **Load signed fixture** checks the installed-candidate review against the pinned fixture reviewer key and checks the digests of the bundle, verification configuration, and review. The fixture uses local probes and synthetic connector data. Replaying it offline additionally verifies the individual signatures, the same-order acknowledgment, the recorded scope, the connector refresh used at each graph checkpoint, and the primary, backup, and handoff route configuration captured before the failure. The panel also identifies the observer and support group with Unknown TLS server certificate coverage. Use the evidence class to distinguish this rehearsal from the owned-staging and live-customer phase exits. [Trust coverage demo](https://trustspan.app/demo/dashboard/#coverage) · [Phase exits](trust-observability-plan.md) · [P0 requirements](must-have-features.md#p0--first-partner-order-pilot)

From the repository root, extract the four verification inputs from the downloaded demo fixture or use the checked-in copy. The verifier recomputes the review from those inputs.

```sh
node -e "const fs = require('node:fs'); const p = JSON.parse(fs.readFileSync('site/evidence/partner-order-review.json', 'utf8')); fs.mkdirSync('partner-review', { recursive: true }); for (const field of ['bundle', 'verification', 'receipt']) fs.writeFileSync('partner-review/' + field + '.json', JSON.stringify(p[field])); fs.writeFileSync('partner-review/reviewer-public.pem', p.reviewerPublicKey);"
node src/trust-pilot-review-receipt.mjs verify partner-review/bundle.json partner-review/verification.json partner-review/receipt.json partner-review/reviewer-public.pem --require-notice-sequence --require-reviewed-paths --require-discovery-checkpoints --source-commit 24172e11ae3bbccc0f4d225ea8cc4bcefae01e84
```

The checked-in demo pins reviewer fingerprint `5c28c83fd78e961293964959fd4fb608933f7bc980a55bdb06854a4fa176037f`. Compare the verifier's `signer` to this fingerprint if you replay the downloaded packet. The pending checkpoint retains a missing order acknowledgment despite verified transport and verifier observations. The recovered result verifies acknowledgment and the assigned team's recovery delivery while the stale internal observation remains Unknown.

## Verify coordinator upgrade persistence

The RC 25 install runner verifies the attested RC 24 chart and image before deploying the published coordinator in a disposable Kubernetes cluster. It writes a deliberately blocked release and records an incident, acknowledgment, and mitigation for a synthetic checkout workflow. The Helm upgrade replaces the pod while retaining the same persistent claim. The runner verifies that the original signed release and incident histories survived. It then writes a new release and closes the original incident only after the recovered checkout's signed application acknowledgment. This is **owned staging** evidence for coordinator persistence and recovery.

Download the `trustspan-coordinator-upgrade` workflow artifact and verify it offline with the candidate checkout.

```sh
node test/control/coordinator-upgrade.mjs verify /path/to/coordinator-upgrade.json "$(cat /path/to/SOURCE_COMMIT)" --require-workflow
```

## Verify incident routing on the installed coordinator

The candidate install workflow enrolls checkout on a disposable Kubernetes cluster using an emulated Dynatrace and ServiceNow API. The primary webhook accepts the first incident's opening and recovery notices. For the second incident the primary returns HTTP 503. The backup rejects the first opening attempt, then accepts the retry with the same delivery ID and receives recovery. The fixture then changes the support group on the same CI. Trustspan refreshes discovery and routes the third incident to the new team's webhook with the same workflow revision and policy. An operator then reassigns the open incident to the original response team, which signs acceptance of the handoff. Both teams receive the recovery notice. Each checkout stays open after transport recovers until that incident's order has a signed application acknowledgment. [TO-06 incident routing](trust-observability-spec.md#functional-requirements)

After the install check passes, download the `trustspan-staging-incident-routing` workflow artifact. The offline verifier matches the receiver signatures to the destination receipts in the signed incident. For primary routing, fallback, and the ownership handoff, it checks the signed opening delivery, acknowledgment and mitigation while the order is still pending, then matches those records to the recovery. The verifier compares the sequence recorded by the coordinator with the independently signed receiver records. Opening retries retain their original sequence and destination ID. Signed target notification health identifies the pending retry and verifies that the queue is clear after fallback recovery. The verifier also checks the source commit, the bound CBOM, and signed healthy workflow capture from the installed target after the drills. This exercises owned staging with a test receiver. Customer delivery requires its own evidence. [Partner pilot handoff](partner-order-pilot.md#hand-off-the-offline-review)

```sh
node test/control/staging-incident-routing.mjs verify /path/to/staging-incident-routing.json "$(cat /path/to/SOURCE_COMMIT)" --require-notification-health
```

The current verifier also matches the installed coordinator's signed incident window to all three opening and recovery records. For archived packets, use `--require-pending-response`, `--require-handoff`, `--require-ownership-change`, or `--require-fallback` according to the drills present. Omit the flag for primary-only archives.

## Verify packaged SSH, LDAPS and CA evidence

Newer candidates bundle `ssh-workflow.json`, `ssh-host-ca.json`, `ldaps-workflow.json`, and `target-ca-coverage.json` in `trustspan-release-evidence.zip`. After checking the package digests, use the extracted CLI to verify the fixture labels, source revision, and signed reports. The candidate workflow runs the same verifier with networking disabled during build and after extraction. The X.509 fixture verifies a fingerprint used as a CA and server certificate across workflows, role-specific Unknown coverage for an enrolled LDAPS observer, and zero-match reports with and without Unknown coverage. The HTTPS server key fixture includes fingerprint-only searches with two matching workflows, zero matches with an Unknown observer, and zero matches with current enrolled observations. The algorithm fixtures verify a hybrid TLS match, an unobserved TLS path with zero matches, an RSA family query compared with a specific modulus size, and matching and Unknown SSH key-exchange results. Use `--require-algorithm-lookup` to require these reports. The delegated identity fixture separates the same digest used as an acting agent and a represented principal. It also verifies an unpinned verifier with missing observer coverage and a signed zero-match report after coverage is complete. Use `--require-delegated-identity-lookup` for those reports.

~~~sh
node test/control/verify-trust-impact-fixtures.mjs ../evidence "$(cat SOURCE_COMMIT)"
~~~

Use the directory where you extracted `trustspan-release-evidence.zip` in place of `../evidence`. The verifier checks SSH key exchange and advisory evidence, LDAPS recovery and trust-anchor coverage, and the matching and Unknown workflows in each target-wide impact query. Add `--require-tls-server-key` to require the exact-key reports. The fixture traces one key through different leaf certificates in Checkout and Returns. It verifies owner and observer coverage when the probe or its receipt time is missing, then verifies that current observations of a different key resolve the gaps. [Validation matrix](trust-observability-support.md)

## Verify target-wide CA impact

The target-wide CA evidence is a **fixture**. Use the source revision recorded in `target-ca-coverage.json`. The release-control workflow puts this file in the `trustspan-recovery-scenarios` artifact when the fixture runs. To generate it from a source checkout, record the commit and enable the fixture's evidence output. [Operator guidance](trust-operations.md#trace-directed-trust-across-service-boundaries) · [Feature and fixture revision](https://github.com/iamfatness/Trustspan/pull/417)

~~~sh
GITHUB_SHA=$(git rev-parse HEAD) TRUSTSPAN_GRAPH_EVIDENCE=target-ca-coverage.json node test/trust-graph.mjs
node -p "JSON.stringify(require('./target-ca-coverage.json').verification)" > verification.json
node -p "JSON.stringify(require('./target-ca-coverage.json').unknownCa)" > unknown-ca.json
node src/trust-verify.mjs trust-target-graph-impact unknown-ca.json verification.json
~~~

The review identifies Checkout in `workflowDependencies` and Returns in `coverageWorkflows`. The Returns workflow retains its support group, `west-client` observer, path, and signed probe digest. Review `missingCa` and `missingLdapsCa` to exercise a missing observation on each enrolled protocol. Review `differentCa` to see a fresh different CA clear the coverage gap and `matchingCa` to confirm impact across both workflows. The `missingLeaf`, `missingLdapsLeaf`, and `unknownLeafReceipt` exports retain the affected observer and path owner for a server certificate query. A fresh probe of a different leaf clears that observer's exposure gap. The `workflowLeaf` report keeps the Unknown observer with the path support group even though another observer confirmed use of the leaf. The `crossRole` and `crossRoleFromLeaf` reports start from different workloads and verify the same fingerprint as a trust anchor and as a TLS server certificate. The `unknownBothRoles` workflow report shows both gaps for one observer, with its path support group. Use `--require-tls-certificate-roles` on the [packaged verifier](#verify-packaged-ssh-ldaps-and-ca-evidence) to require these cases and the single-role fixtures. Target-wide queries from an installed coordinator identify their package version and source commit in the signed export and offline summary. When both builds are recorded, embedded signed consumer reports must identify the same build, including reports for workflows present only because of an Unknown coverage gap. Older exports still verify and show build provenance when recorded. For a customer review, use the target's independently supplied verification configuration and its approved workflow scope. [Validation matrix](trust-observability-support.md) · [TO-13 and P0 impact](must-have-features.md#p0--first-partner-order-pilot)

## Verify a graph source refresh

The signed fixture `graph-source-refresh.json` traces checkout through a queue, a workload, a service account, and a federation issuer. It also traces consumers of the issuer key across checkout and returns. Refreshing the deployment inventory removes its old artifact link while retaining the queue relationship from the mesh collector. Partial and stale mesh reports lower confidence in the checkout route. A complete refresh signed by the [standalone adapter example](../fixtures/sign-graph-source.mjs) restores it while independent federation evidence remains current and the external partner remains Unknown. Three ingestion bundles pair each signed submission with its signed receipt. They verify the applied refresh, its exact replay, and an older unavailable snapshot. The older submission leaves the restored graph and its receipt intact.

The verifier checks the checkout alternative signing key, its support group, and the source snapshot digest in both workflow and target scope. The final checkpoint retains the same source receipt at its expiry. The stale source remains visible and its key no longer qualifies as an observed alternative. [Impact review procedure](trust-operations.md#trace-directed-trust-across-service-boundaries)

The recovery checkpoint also matches the adapter's signed submission, the coordinator's applied ingestion receipt, and the restored graph. The same check is available to an external adapter reviewer. [Adapter verification procedure](trust-operations.md#exercise-an-independently-implemented-graph-source)

```sh
node test/control/verify-graph-source-refresh.mjs /path/to/graph-source-refresh.json "$(cat /path/to/SOURCE_COMMIT)" --require-ingestion-receipts --require-alternative-expiry --require-recovery-submission --require-ingestion-bundles
```

The `graph-source-qualification` directory contains a separate fixture in which the reference signer submits to a running coordinator through the public adapter endpoint. Replay it to verify that a duplicate and an older submission leave the applied receipt's snapshot current and that the signed query traces the new queue back to the workflow entry. [Adapter qualification](trust-operations.md#exercise-an-independently-implemented-graph-source)

```sh
node src/trust-graph-source-review.mjs --verify-qualification graph-source-qualification/verification.json graph-source-qualification/qualification.json
```

To check the envelope format without a coordinator or collector credential, pass the unsigned fixture, the adapter-signed envelope and the fixture signer's public key from `graph-source-lifecycle`:

```sh
node src/trust-graph-source-review.mjs --verify-envelope graph-source-lifecycle/adapter-snapshot.json \
  graph-source-lifecycle/adapter-envelope.json graph-source-lifecycle/adapter-public.pem
```

The `graph-source-lifecycle` fixture combines expiry, refresh, and retry verification for one enrollment and one repeated query. The Helm acceptance job publishes `trustspan-installed-adapter-lifecycle` separately as owned-staging evidence. The Python adapter and OpenSSL sign the original snapshot and submit it over HTTPS. Offline review checks the installed build, collector scope, source expiry, refresh, duplicate and older receipts, and accountable owner after restoration. The same artifact also carries `path-scope.json`. It shows a call awaiting review, confirmed as optional, Unknown while its source is unavailable, and absent after a complete refresh. An operator removes the call from scope and the coordinator starts a new monitoring revision. The signed incident stays open after transport succeeds and closes after the application acknowledges the same checkout operation. Verify the packet offline with `node test/control/staging-graph-path-scope.mjs path-scope.json verification.json <source-commit>`. New candidate runs also publish a signed review from a separate staged reviewer, the exact Python adapter, and the findings. The separate review can be replayed offline using the following command alongside the fixture review. Independent team qualification remains open. [Adapter acceptance procedure](trust-operations.md#exercise-an-independently-implemented-graph-source)

```sh
node src/trust-graph-source-review.mjs --verify-lifecycle graph-source-lifecycle/verification.json graph-source-lifecycle/lifecycle.json
node src/trust-graph-source-review.mjs --verify-adapter-review installed-adapter-lifecycle/verification.json \
  installed-adapter-lifecycle/lifecycle.json owned-staging-reviewers installed-adapter-lifecycle/graph-source-adapter.py \
  installed-adapter-lifecycle/findings.txt installed-adapter-lifecycle/adapter-review.json --require-recovery-receipts
```

## Verify the shared CA cutover on a current candidate

The [shared CA retirement manifest](../fixtures/shared-ca-retirement.v1.json) defines the two observer locations, policy, expected checks, and evidence files. This is **owned staging** evidence from two independent disposable Kubernetes clusters. Each cluster has three signed rehearsals that block a stale downstream trust bundle, approve a corrected revision, and exercise a recovery revision under the active retirement policy. Each cluster also has five gateway observations in its `trust-overlap` directory. The enrolled observer signs each overlap observation along with its source commit, phase, collection time and manifest digest. The verifier checks acceptance of both chains during overlap, rejection of the retired upstream chain while ingress TLS still works, and successful workload delivery using the replacement chain.

Run from the extracted CLI after unpacking the RSA evidence archive. Use the authenticated release manifest to establish trust in the archive and its bundled public verification keys. The verification commands require local files only. The independent package job runs both scenario verifiers in a container with networking disabled.

```sh
node test/control/verify-rsa-matrix.mjs /path/to/extracted-rsa-evidence "$(cat /path/to/SOURCE_COMMIT)"
```

For release acceptance, the candidate workflow also extracts the exact coordinator image's application files and installed dependencies onto fresh staging runners and repeats all three cutovers per location. A separate job verifies those new exports with networking disabled. The Helm install job verifies the image and chart on a clean cluster.

For archives through RC 23, use that release's source checkout and verifier. When using this kit to inspect those archives, add `--allow-legacy` to check the older overlap observations alongside the signed release histories.

## Verify a consumer reload and its remaining impact

The package carries `process-reload-drill.json` from a disposable Linux mTLS checkout. The old bundle remains effective after the new file is delivered. Reload changes effective trust. The verifier links the signed use, observer check, and independently signed checkout outcome to the same operation. A signed observation of an unavailable collector clears the resulting readiness. The same packet records the external partner and its owner before and after the local reload. That partner still has unknown runtime coverage.

```sh
node test/control/verify-reload-drill.mjs /path/to/process-reload-drill.json "$(cat /path/to/SOURCE_COMMIT)" --require-ca-impact --require-workflow-outcome --require-reload-receipts --require-cbom-bundles
```

The current candidate checks require the signed reverse CA query before and after reload, the replacement CA query, and its state at expiry. The bound CycloneDX checkpoints replay the old bundle in use, the new bundle loaded before first use, and loss of collector coverage. The declared partner bundle remains visible throughout with Unknown runtime membership. They also verify that a passing checkout with an Unknown probe receipt holds business verification while the signed load and use remain visible. Use `--require-workflow-outcome` for current candidate reports. For archived drills, use the flags for checkpoints recorded in that packet. [Directed consumer queries](trust-operations.md#trace-directed-trust-across-service-boundaries) · [Consumer load and use](must-have-features.md#p1--planned-cryptographic-change)

The verifier reports the workflow revision, observer, freshness window, sample size, and observed intervals for distribution, reload, and first use. The same [offline reload review](trust-operations.md#track-what-each-consumer-loaded) compares the consumer stages and impact reports and verifies that the external partner's coverage gap remains. These intervals describe one fixture reload. The install runner repeats the drill and verifies both exports without network access.

Current candidate builds also carry `pinned-consumer-reload.json`. Two loopback HTTPS clients share a planned replacement. One verifies a successful checkout with the replacement. The second rejects the new certificate and still uses the previous pin. A declared external partner has Unknown runtime. The signed cohort review holds at that checkpoint and shows which client still has the old certificate loaded and exercised.

```sh
node test/control/verify-pinned-consumer.mjs /path/to/pinned-consumer-reload.json "$(cat /path/to/SOURCE_COMMIT)" --require-timing-expiry
```

Current pinned-consumer packets also replay the moment issuance evidence expires. The completed local use remains visible while the stale issuance interval becomes Unknown and readiness holds. The reviewer derives separate timings from each consumer's current signed receipts.

The candidate also carries `pinned-cohort-reload.json`. Readiness holds before load, on a signed settlement failure, while a second order is pending, and when the receipts expire. After both synthetic checkout clients load and exercise the replacement pin, the same-order acknowledgment verifies both consumers. An acknowledgment for a different later order holds the review again. A passing settlement order with an Unknown receipt also holds readiness until a fresh order has its own signed receipts. The packet retains per-consumer receipt digests and support groups.

```sh
node test/control/verify-cohort-reload.mjs pinned-cohort-reload.json "$(cat SOURCE_COMMIT)" --require-reload-receipts --require-consumer-enrollment
node test/control/verify-cohort-reload.mjs unknown-predecessor-reload.json "$(cat SOURCE_COMMIT)" --require-reload-receipts --require-consumer-enrollment
```

The second fixture also enrolls an external consumer without a declared predecessor or current runtime receipts. Both peers verify replacement and signed application recovery. The review keeps the external support group visible and holds on its Unknown exposure and replacement. The signed reverse-impact report also retains the consumer’s coverage gap when its application probe passes and when the queried certificate has zero confirmed consumers. The target-wide graph also keeps the separately enrolled Returns workflow in Unknown trust coverage when its trust-store evidence is missing and the selected certificate is absent from that workflow’s graph. [Consumer reload acceptance](must-have-features.md#p1--planned-cryptographic-change)

### Verify delegated identity on the installed coordinator

The `trustspan-staging-delegated-identity` artifact records a synthetic checkout through the installed coordinator in Trustspan-owned Kubernetes staging. The affected gateway accepts an operation for a principal enrolled on the control path and the application records the order. Trustspan still opens an incident and marks that verifier binding Unknown on the affected path. The signed lookup confirms the principal on the control path. After the affected gateway returns to its enrolled principal, the same order's signed acknowledgment closes the incident. The replay binds the lookup to the exact workflow, observer, receipt time, and downstream verifier decision at each checkpoint.

```sh
node test/control/staging-delegated-identity.mjs verify staging-delegated-identity.json "$(cat SOURCE_COMMIT)"
```

### Verify manual pin refresh on the installed coordinator

The `staging-manual-pin.json` packet comes from an **owned staging** Helm install with a disposable HTTPS checkout and a manually reloaded client. The client rejects the replacement leaf until it loads the new pin. A private runtime socket reports what it actually loaded and exercised. The signed review holds when the workflow probe predates that load or saw a different leaf for the same operation. It verifies recovery when the client and workflow probe see the same replacement leaf and the application acknowledges that operation. The current packet verifies both recorded receipt times and checks that each signed consumer, impact, and workflow health checkpoint identifies the same coordinator package version and source commit as the staging session.

```sh
node test/control/staging-manual-pin.mjs verify staging-manual-pin.json "$(cat SOURCE_COMMIT)" --require-reload-receipts --require-checkpoint-builds --require-current-review --require-first-use --require-target-lookups
node test/control/staging-manual-pin.mjs verify staging-manual-pin-public-key.json "$(cat SOURCE_COMMIT)" --public-key-pin --require-reload-receipts --require-checkpoint-builds --require-current-review --require-first-use --require-key-impact --require-key-inventory --require-cbom-import --require-target-lookups --require-consumer-material-lookup
```

The public-key pin packet verifies that a different key and an older-style probe with no peer key each hold recovery even after a signed checkout acknowledgment. After the leaf is reissued, the same approved replacement key and matching signed checkout acknowledgment clear the hold. Signed graph queries trace the replacement key through both leaves and trace the previous key when the probe sees it. The bound CBOM verifies the same opaque key reference across reissue, the previous key when observed, and Unknown key coverage alongside a current certificate when the probe omits the peer key. Both packets use synthetic checkouts. The target-wide search reports bind the exact CA, leaf, and server key to the signed workflow probe. The public-key scenario verifies that reissue changes the leaf match while preserving the key match. An unknown key returns a signed zero-match report with an observer gap before collection, and a zero-match report with current observer coverage after recovery.

A reload review can span a coordinator upgrade when its workflow revision, monitoring session, and policy still match. The offline verifier reports each checkpoint's signed build independently. Older packets can be replayed without `--require-checkpoint-builds` and show `null` for checkpoints that lack build metadata. Current packets also replay the two signed documents available in **Trust health** and compare their stage timing and application results with the before-and-after review. Use `--require-current-review` for these packets. Use `--require-first-use` to require proof that the first-use receipt stays the same after later orders exercise the pin.

The public-key packet also verifies the target-wide **Consumer trust material** search. The signed results attribute the declared pin to its path and support group, then retain the old exercised digest and the newly loaded digest before the first replacement order. The final search verifies both runtime stages on the replacement, while the signed workflow receipt proves the application acknowledged that same operation. An unused digest returns zero matches with current consumer coverage.

The **Manual certificate pin refresh** demo replays the signed consumer and workflow checkpoints at build time and presents their results. The download is the original owned-staging file. Use the command above with `site/evidence/staging-manual-pin.json` and its recorded source commit `1dc1cb7d25948f26fcfb9c0a391dce32b68a1cc7`. [Trust coverage demo](https://trustspan.app/demo/dashboard/#coverage) · [Consumer load and use acceptance](must-have-features.md#p1--planned-cryptographic-change)

The packaged and installed replays use fixture evidence. Use the [consumer review procedure](trust-operations.md#track-what-each-consumer-loaded) to collect the corresponding evidence from an enrolled customer workflow.

## Verify negotiated TLS transition counts

The package carries `negotiated-transition.json` with 16 loopback TLS probes over two enrolled observer locations. Both observers exercise X25519, ML-KEM-768, and X25519+ML-KEM-768 against an HTTPS checkout. Each observer also records one rejected trust check and one inconclusive probe without a negotiated group. The report includes its signed probe receipts so the [normal transition verifier](trust-operations.md#measure-cryptographic-transitions) can independently recompute every selection and result. The fixture verifier also checks the sample size, revision, observer locations, and freshness window.

Current candidates include the adoption criteria signed by an enrolled approver before the observation window, plus a second signed workflow checkpoint at which the settlement observer ages out. With both ML-KEM groups accepted, the aggregate remains at 50% and exceeds the approved fixture target of 49%. The offline readiness review holds because settlement is stale. These are fixture results.

The probe cutoff drill submits a seventeenth handshake after the approved window closes. The historical report and workflow checkpoint stay the same. The next window includes that handshake with its first receipt time, even after a retry. The fixture also opens a legacy coordinator database with a probe that has no receipt time. That probe appears as a coverage gap, and readiness holds even though the recorded probes meet the adoption target.

```sh
node test/control/negotiated-transition.mjs --verify /path/to/negotiated-transition.json "$(cat /path/to/SOURCE_COMMIT)" \
  --require-cohort-readiness --require-approved-criteria --require-business-outcome --require-probe-receipt-cutoff --require-outcome-provenance
```

The fixture also approves version 2 criteria for a separate checkout workflow. Both cohorts negotiate hybrid TLS and meet the adoption target. Settlement's signed application failure holds readiness, and a later order stays held while its acknowledgment is pending. The late acknowledgment verifies the same order in a fresh review. The original cutoff stays held. A newer acknowledgment for a different operation cannot satisfy the approved window. A second approval requires application provenance. Both cohorts reach the same hybrid adoption target with signed synthetic passes, and the provenance gate holds. The application-signed acknowledgment satisfies that gate in the paired fixture. The public demo shows the original five assessments from the same packaged fixture. [Planned-change requirements](must-have-features.md#p1--planned-cryptographic-change) · [TLS transition demo](https://trustspan.app/demo/dashboard/#transition)

To replay the signed fixture used by the demo, use the candidate's verifier and the fixture's recorded source commit.

```sh
node test/control/negotiated-transition.mjs --verify site/evidence/tls-transition-order-readiness.json 0312b3316f0653b4a48f6f69be7c133bba63a07e \
  --require-cohort-readiness --require-approved-criteria --require-business-outcome --require-probe-receipt-cutoff
```

The `trustspan-staging-transition-outcome` artifact repeats those checks through a separate Helm-installed coordinator in Trustspan-owned staging. The checkout listener negotiates real hybrid TLS for synthetic orders, and its application signer acknowledges only orders received by the listener. The installed drill also negotiates X25519, ML-KEM-768, and hybrid TLS on the same checkout listener. With 75% aggregate adoption against a signed 60% target, a cohort returns to X25519 and holds readiness even though its application outcome passes. The restored hybrid selection stays held until the application signs the same order. The earlier cutoff still shows the regression. The verifier checks the scoped reviewer session, transition reports, and workflow exports against the installed source revision. Before the first probe, a signed hybrid lookup returns zero matches and identifies both unobserved cohorts and their support group. Later lookups bind the negotiated group to the exact signed probe and receipt at each workflow checkpoint. The regression leaves the storefront in the hybrid result and moves settlement to the X25519 result while the application still passes.

The exact monitoring-policy search replays the same checkout. Before monitoring starts, the confirmed workflow has Unknown policy coverage. After activation, the report names both observers awaiting probes. The pending report verifies hybrid TLS and reports the missing settlement acknowledgment. The recovery report verifies acknowledgment of the same order. After the operator changes policy, the previous digest returns zero matches and the successor starts with both observers awaiting evidence.

```sh
node test/control/staging-transition-outcome.mjs verify staging-transition-outcome.json "$(cat SOURCE_COMMIT)" --require-latest-selection --require-algorithm-lookup --require-policy-lookup
```

Use `--require-cohort-readiness` alone for archived packets with the stale cohort checkpoint.

### Verify portfolio incident checkpoints

The current package also carries `workflow-portfolio/portfolio-input.json`, `reviewer-roster.json`, and signed inputs for two fixture targets. The fixture also carries `signed-review.json` and `reviewer-public.pem`. Replay it from the evidence directory with `node /path/to/src/trust-portfolio.mjs portfolio-input.json --roster reviewer-roster.json --verify-review signed-review.json --reviewer-key reviewer-public.pem`. The result verifies the fixture reviewer’s signature, expected workflows, evidence digests, and both incident windows. One incident recovers inside the cutoff. An incident carried in from before the window stays open through the cutoff. Replay `post-cutoff-capture.json` in the same directory to verify that a later passing check leaves an Unknown pair and an unresolved incident at the earlier cutoff. `latest-selection-hold.json` exercises a signed version 3 transition gate. An enrolled cohort’s fresh probe returns to the legacy selection, so that workflow stays held at the portfolio cutoff even though the adoption target was met and a later probe passed. Replay `late-probe-transition.json` with `--roster late-probe-roster.json --verify-review late-probe-signed-review.json --reviewer-key reviewer-public.pem` to verify that a legacy probe received after the cutoff leaves earlier readiness verified. The newer health export retains that probe and its receipt time. [Portfolio review](trust-operations.md#review-workflow-evidence-across-targets)

The candidate install check also exports `trustspan-connected-portfolio` from two separately enrolled loopback coordinator targets. Use the signed-review command in each of `both-open` and `one-recovered` with that directory’s inputs, roster, signed review, and fixture reviewer key. The first review verifies two unresolved incidents, including one carried in before the common window. The second verifies one recovery and one unresolved incident. Both reviews use scoped HTTP exports and synthetic fixture traffic. [Portfolio acceptance](must-have-features.md#p2--enterprise-qualification-and-scale)

The `one-recovered` and `late-probe-transition` fixture rosters pin the digest of each required transition approval. The connected test rejects a missing approval before requesting coordinator evidence. The offline test rejects a missing approval or a different independently signed approval for the same workflow and window. [Review an exact approval](trust-operations.md#review-workflow-evidence-across-targets)

Replay `cross-session-recovered.json` in the workflow portfolio directory with `--roster incident-checkpoint-roster.json --verify-review incident-checkpoint-signed-review.json --reviewer-key reviewer-public.pem`. Both workflows report `checkpointsVerified`. The replay verifies that the workflow carried in an incident from an earlier policy, then recovered with the exact signed opening and recovery checkpoints. The other workflow has a signed empty window. The connected capture fixtures also require checkpoint digests in both rosters. [Portfolio review](trust-operations.md#review-workflow-evidence-across-targets)

## Verify recovery from a stale federated verifier

The signed fixture `federated-verifier-refresh.json` records a checkout blocked when the verifier's key set lacks a valid successor key. Signed observations from the verifier record which public key digests it had cached before the failure and after refresh. An independent checkout stays healthy throughout. Offline review compares the signed CycloneDX inventory with verifier receipts and confirms that only the control reports an observed signature algorithm while the affected verifier is unavailable. The signed transition review measures actual RS256 and ES256 attempts and holds when one cohort misses the approved target. The affected incident closes once the order acknowledgment is signed and the predecessor token is rejected on the same operation.

The target-wide ES256 query also records Unknown coverage for the failed checkout path and an enrolled returns workflow with no verifier receipt. Offline review confirms the returns observer and its support group. After the returns verifier records RS256 for that observer and checkout resumes ES256, the reviewer can verify both resolved gaps and the separate RS256 dependency.

The issuer query traces both configured consumers before any operations run. At failure the checkout issuer stays Unknown while a healthy path with the same verifier source name confirms only its own issuer. After the checkout verifier accepts the expected issuer, its signed impact is confirmed while the business incident stays open. The reviewer checks the isolated control path, the returns owner and observer, and the independently signed order recovery.

The audience query distinguishes configured issuer and audience pairs from verified pairs. Two paths share an audience and use different issuers. The healthy control verifies its own pair during the stale-key failure. Checkout's pair verifies after the matching receipt arrives while the order acknowledgment is pending. A later token rejected for another audience leaves that audience unverified in the signed graph. Direct federation lookups replay the configured issuer and audience, the recovered issuer dependencies, and a zero-match issuer query before and after the unpinned verifier observes a different issuer.

The installed coordinator drill captures target-wide issuer and audience reports while the affected verifier is stale, after it accepts the successor but before the order is acknowledged, and after signed recovery. Offline verification compares the exact verifier and probe digests with each signed checkpoint. It also checks that the healthy path remains verified and that an unknown issuer fingerprint returns a signed zero-match result. Run the installed evidence verifier with `--require-federation-lookup` to require these reports.

The verifier transition drill counts a rejected signature, a missing receipt, and a signed source outage separately. A verifier acceptance signed before the cutoff arrives afterward. The historical report retains the source outage, and the later report verifies the acceptance for that same operation. An invalid signature leaves the key selection Unknown in both windows.

The retired credential query retains the configured checkout and returns paths while their control results are Unknown. Checkout remains Unknown after the successor is accepted and the order is acknowledged. A signed rejection on that same operation verifies the checkout control while the returns observer stays Unknown. A separate fixture operation passes the application assertion and still raises a policy violation after its verifier accepts the retired credential. Offline review binds both control results to their probes.

The signed gateway telemetry also verifies a token lifetime above the enrolled runtime limit while the gateway authorizes the request and the application accepts the order. When the verifier loses the successor key, the later report shows the attempt as Unknown without a verified algorithm or lifetime.

```sh
node test/control/verify-federated-refresh.mjs /path/to/federated-verifier-refresh.json "$(cat /path/to/SOURCE_COMMIT)" --require-cache-evidence --require-signature-impact --require-signature-cbom --require-signature-transition --require-target-signature-coverage --require-federated-issuer-impact --require-retired-credential-impact --require-federated-audience-impact --require-verifier-transition-outcomes --require-gateway-telemetry --require-federation-lookup --require-algorithm-lookup
```

The packaged partner-order fixture delivers the signed order to the native HTTPS webhook receiver. Its pending and recovered runtime reports carry the same signed verifier event and coordinator-recorded batch receipt. The current package requires that receipt to fall inside the approved order window. Offline review matches that event to the exact approved-order probe and verifies that only the recovered report contains the signed application acknowledgment. The old publisher is rejected after TLS has been restored. [Native signed-webhook adapter](trust-operations.md#verify-incoming-signed-webhooks)

### Verify signed webhook recovery

The **fixture** packets `webhook-runtime-recovery.json` and `installed-webhook-runtime-recovery.json` exercise a TLS-verified order webhook. The receiver rejects a duplicate after reopening its durable inbox and emits signed runtime evidence for stale timestamps, invalid signatures, and a retired publisher. The signed algorithm impact queries distinguish an accepted Ed25519 operation from unobserved, denied, and expired decisions. They match the recovered order and retain its separate acknowledgment. A different algorithm has zero dependencies after current evidence resolves the receiver's coverage. The signed webhook transition distinguishes successful signature use, a denied signature, and an unavailable inbox. An approved Ed25519 window reaches full adoption while its order remains pending. Verify readiness after the matching acknowledgment and replay the original cutoff to retain the hold. A separate cutoff captures the same probe before its verifier decision reached the coordinator. Offline review checks that the earlier report remains missing that decision even after signed workflow health records it. The workflow-scoped CycloneDX checkpoints bind the Ed25519 component to the signed probe and verifier decision. Unobserved, denied, and expired operations retain Unknown signature coverage. A pending application outcome leaves the observed algorithm visible. A temporary inbox outage stays Unknown. Offline verification checks the successor decision and retired-key rejection, then verifies incident recovery against the application acknowledgment for the same order. [Webhook adapter](trust-operations.md#verify-incoming-signed-webhooks) · [TO-16 acceptance](trust-observability-spec.md#functional-requirements)

```sh
node test/control/verify-webhook-runtime.mjs /path/to/webhook-runtime-recovery.json "$(cat /path/to/SOURCE_COMMIT)" --require-webhook-signer-lookup --require-webhook-algorithm-lookup --require-webhook-signature-cbom --require-webhook-signature-transition --require-transition-verifier-cutoff
```

The separate `staging-webhook-runtime-recovery.json` packet uses an **owned staging** Helm coordinator and scoped OIDC credentials. It includes the actual coordinator's signed health, runtime and recovery exports, and the reviewer's signed session. The webhook sender and order inbox are disposable test workloads. The exact signer lookups verify the owner, accepted use, a signed denial, an inconclusive retirement challenge, and a verified rejection. The active signer result shows the pending order before acknowledgment and the same order after recovery. A fresh observation of a different key resolves the observer for a zero-match query. The installed coordinator routes a signature advisory from the recovered order's accepted verifier decision to an HTTPS receiver for checkout support. Offline review ties the receiver's independently signed acceptance to the coordinator dispatch and the same signed business outcome.

```sh
node test/control/verify-webhook-runtime.mjs /path/to/staging-webhook-runtime-recovery.json "$(cat /path/to/SOURCE_COMMIT)" --require-owned-staging --require-webhook-signer-lookup --require-webhook-algorithm-lookup --require-webhook-signature-cbom --require-webhook-signature-transition --require-transition-verifier-cutoff --require-webhook-advisory
```

### Verify the installed HTTPS issuer refresh

The `staging-federation-refresh.json` packet comes from an **owned staging** Helm install with a disposable HTTPS issuer and checkout gateway. The gateway first rejects a valid successor token while its cached key set lacks the successor. After the configured cache lifetime, it retrieves the replacement JWKS over HTTPS. The coordinator keeps the incident open after successor acceptance and after the ledger records the order. It closes after the gateway rejects the enrolled predecessor on that same operation. Signed health checkpoints preserve the healthy control path throughout. The collector signs a separate runtime sequence, including the initial lifetime breach during a successful order, Unknown coverage during the cache failure, and a compliant replacement token on the recovered order. The affected verifier uses ES256 and the healthy control uses RS256. Signed algorithm lookups distinguish the unverified ES256 path during the failure from the observed RS256 control. The ES256 lookup confirms the replacement verifier decision while the order is still pending. Recovery requires the signed acknowledgment and predecessor rejection for that operation.

```sh
node test/control/staging-federation-refresh.mjs verify /path/to/staging-federation-refresh.json "$(cat /path/to/SOURCE_COMMIT)" --require-gateway-telemetry --require-token-algorithm-lookup
```

### Verify SSH transitions and certificate authentication

The `staging-ssh-algorithm.json` packet covers a Helm-installed coordinator in **owned staging**. An enrolled probe uses a disposable OpenSSH listener. Before the first check, target-wide algorithm lookup returns zero matches and identifies the unobserved automation path and its support group. After the probe verifies the host and negotiates Curve25519, the algorithm appears in lookup even though the server rejects the user certificate. The replacement listener negotiates ML-KEM-768 with X25519 and accepts the certificate. The incident stays open through the successful HTTPS order check until the checkout ledger signs the acknowledgment for that exact order. Offline replay binds each algorithm lookup to its checkpoint, signed probe receipt, and workflow. [Cohort transition acceptance criteria](must-have-features.md)

```bash
node test/control/staging-ssh-algorithm.mjs verify /path/to/staging-ssh-algorithm.json "$(cat /path/to/SOURCE_COMMIT)" --require-authentication-readiness
```

The same packet compares two signed SSH readiness windows. The first reaches 100% hybrid exchange adoption, then holds because the latest probe's user certificate is rejected. A second window passes after the observer authenticates with the hybrid exchange. A historical review using the later workflow health still reproduces the first hold. [SSH transition criteria](trust-operations.md#measure-cryptographic-transitions)

### Verify target-scoped impact lookup

The `staging-impact-scope.json` packet covers a **Trustspan-owned staging** Helm install with two populated targets. Both use the same checkout workflow ID and path ID, and each HTTPS listener presents a different certificate and key. Each scoped reviewer can find their own certificate and key. A fingerprint from the other target and a fingerprint absent from both targets each return zero matches in the reviewer's scope. Requests to the other target and an unknown target return the same denial. Signed sessions, workflow health, and impact reports verify against their enrolled target. An enrolled observer signs the recorded HTTP denials for independent replay. [TO-10 and TO-13](trust-observability-spec.md#functional-requirements)

```bash
node test/control/staging-impact-scope.mjs verify /path/to/staging-impact-scope.json "$(cat /path/to/SOURCE_COMMIT)"
```

The [support matrix](trust-observability-support.md) records the remaining customer qualification. See the [Phase 3 checkpoint](agenda.md#phase-checkpoints) for its pilot scope.

## Verify installed artifact signer impact

The `staging-artifact-signer.json` packet uses an **owned staging** Helm install. The installed coordinator reconciles a scoped Argo CD Application through two Git revisions. A separate observer reads the mounted bytes and signs them for the exact release, Git revision, and operation. The runtime verifier checks the bytes read from the deployment mount and signs its decision for the same checkout operation. The checkout serves those bytes over a verified HTTPS path and records the test order. The signer search shows installed coverage while runtime use still has Unknown coverage before the first operation. Offline replay checks that an applied revision shows Unknown signing coverage until the mounted-byte observation arrives, that the order remains pending until the ledger acknowledgment arrives, and that the superseded signer returns zero matches. The coordinator also exports a signed artifact signature transition for an independently approved observation window. The Ed25519 selection satisfies the adoption threshold at the cutoff while readiness stays on hold until the ledger acknowledgment. Replaying at the original cutoff preserves the hold.

```sh
node test/control/staging-artifact-signer.mjs verify staging-artifact-signer.json "$(cat SOURCE_COMMIT)" --require-runtime-signature-transition
```

[Artifact signer search](artifact-admission.md#trace-affected-workflows-before-retiring-a-signing-key) · [Must-have impact evidence](must-have-features.md#p0--first-partner-order-pilot)

## Verify emergency rotation and supply-chain recovery

The candidate evidence archive also includes `emergency-rotation.json` and `artifact-recovery.json`. An independent install runner reproduces both scenarios from the extracted CLI and verifies the installed and packaged reports against the source commit. Both are **fixture** evidence. The emergency drill uses two isolated targets, and artifact recovery uses local HTTPS and a file-backed deployment. The signed reports carry the hold, the affected paths and consumer state, the manual response, and the recovery evidence. The emergency drill also records an override expiring while its deployment is queued. The verifier checks the signed withdrawal, the replacement wave's scoped approval at dispatch, and the deployment operation for each destination.

Each target's signed CycloneDX snapshots tie the predecessor and successor certificates to the same workflow path and revision. The offline verifier checks source attribution and freshness against the signed observations before the hold and after retirement. It verifies both the packaged and independently reproduced reports with networking disabled.

The recovery archive also contains a planned two-target rollout fixture. It verifies that the second wave holds until its destination signs passing rehearsal evidence. A passing result for a different order holds that wave after promotion is queued. The hold contains signed runtime, observer, and application receipts for offline review. Completion requires fresh live outcomes for the exercised operations in both destinations. The verifier replays each signed dispatch against its destination enrollment and release operation ID, checks signed withdrawal of an expired wave, and checks that an independently approved replacement uses a new operation. [Controlled rollout](trust-operations.md#rehearse-promote-recover-and-verify)

The [public portfolio walkthrough](https://trustspan.app/demo/dashboard/#coverage) compares two cutoffs from an installed coordinator fixture. The first cutoff has two unresolved checkout incidents. The next verifies one recovery and retains the other open incident with its fallback owner. Download both signed reviews and replay them from the repository root with `node site/portfolio-rehearsal.mjs workflow-portfolio-review.json`. Replay verifies both reviewer attestations, the fixed-scope rosters, and the enrolled coordinator keys and source revision. [Portfolio capture and review](trust-operations.md#review-workflow-evidence-across-targets)

The public rotation walkthrough also includes a separate planned-rollout fixture. A different-order result holds dispatch, then recurs at completion after both waves deploy. The signed completion verifies retirement in both targets and retains the earlier dispatch holds and the two completion attempts. Each attempt records the operator and the evidence cutoff. Current candidate offline verification requires the completed emergency and planned rollouts to retain every distinct outcome, receipt, and latest transition hold from the fixture. Replay the downloaded file from the repository root with `node site/planned-rollout-rehearsal.mjs planned-rollout-review.json`. The verifier checks the pinned fixture target keys and source revision and replays all three signed checkpoints. [Rollout walkthrough](https://trustspan.app/demo/dashboard/#emergency-rotation) · [Controlled rollout requirements](must-have-features.md#p1--planned-cryptographic-change)

The owned-staging run at `8ea61eb` used the built coordinator, OIDC-authenticated API requests, and a TLS 1.3 checkout. A passing result for another order held dispatch. Fresh matching receipts cleared it, and a separate offline replay verified the hold and signed completion. An isolated simulator supplied the Argo responses. The review PR records both packet digests and the remaining customer qualification. [Rollout evidence](https://github.com/iamfatness/Trustspan/pull/376)

The artifact fixture records a candidate deployment while a denied checkout refers to different bytes. A subsequent signed denial refers to the installed artifact on that same workflow path, and the incident export links the deployment to that decision. The final checkpoint independently verifies recovery. The offline review also retains both the original promotion and rollback for the earlier failed release. [Incident deployment timeline](trust-operations.md#review-deployments-on-an-incident)

A separate settlement operation reaches the HTTPS gateway with an approved publisher manifest and mismatched file bytes. Offline replay verifies the signed digest mismatch, the gateway denial, and the independent application failure for that operation. With the approved bytes restored, it verifies the successful settlement and incident recovery. [Workflow artifact verifier](trust-operations.md#verify-artifacts-used-by-a-workflow)

The current artifact drill also checks reverse impact from the rollback and replacement signing keys and the replacement signature algorithm. It verifies the installed digest against the signed deployment, links the consuming service to its owner, and confirms that expiry changes the dependency to Unknown. [Directed trust graph](trust-operations.md#trace-directed-trust-across-service-boundaries)

```sh
node test/control/verify-recovery-scenarios.mjs /path/to/extracted-evidence "$(cat /path/to/SOURCE_COMMIT)" --require-signed-cbom --require-artifact-impact --require-artifact-incident-context --require-artifact-runtime --require-artifact-signer-lookup --require-artifact-runtime-signer-lookup --require-artifact-runtime-retirement --require-artifact-retirement-impact --require-artifact-runtime-cbom --require-artifact-signature-transition --require-artifact-algorithm-lookup --require-scoped-waves --require-dispatch-evidence --require-queued-withdrawal --require-emergency-dispatch --require-ca-retirement-controls --require-rollout-probe-receipts
```

### Verify a workflow rollout against real Argo CD

The dedicated release-control rollout job exports `argo-rollout.json` in the `trustspan-staged-argo-rollout` artifact. A separate job verifies it with networking disabled. The drill uses two disposable checkout destinations and starts each from its baseline Git revision. It checks that the second remains on its baseline while the first still reports the previous manual bundle. The checkout client submits each order over the observed gateway and reads the order back from the staged ledger. A later dispatch attempt holds when the ledger acknowledgment refers to a different order from the recorded consumer use. Both destinations deploy the approved Git revision after their required checks pass. Offline verification binds each live signed application acknowledgment to the recorded order.

```sh
node test/control/argo-rollout.mjs verify argo-rollout.json "$SOURCE_COMMIT"
```

Set `SOURCE_COMMIT` to the full revision recorded by the workflow run. The offline reviewer matches the actual Argo Application revisions, operation IDs, and deployment counts to the signed release journal and the workflow holds. The Kubernetes and Argo operations are real. The manual consumer receipts and checkout ledger use controlled staging inputs. The report preserves the Argo sync state after deployment. A successful rollout receipt and live gateway check establish the applied revision even while resource pruning is pending. [Controlled rollout requirements](must-have-features.md#p1--planned-cryptographic-change) · [Qualification gaps](trust-observability-gap-analysis.md)

## Verify an alternate trust path offline

The graph alternative fixture binds an independent approval to the affected checkout, the graph edge for the replacement key, the enrolled observer, and one order. The signed rehearsal verifies use of the replacement, rejection of the retired key, and acknowledgment of that order. A different passing order, an unrelated key, missing acknowledgment, and an expired graph each hold the review. Missing probe receipt times hold both the selected observer and an independent required control observer. A fresh approved order clears the receipt hold with its own signed probe and application outcome. An external consumer remains Unknown. [Operator procedure](trust-operations.md#verify-a-rehearsal-with-an-alternate-trust-path)

~~~sh
node test/control/verify-graph-alternative.mjs graph-alternative.json "$(cat SOURCE_COMMIT)" --require-receipt-holds
~~~

The HTTPS trust anchor fixture pins an intermediate CA and exercises checkout against a server that sends only the leaf. It verifies the CA fingerprint in the calling service's directed graph, workflow impact and scoped CycloneDX CBOM. It switches certificates on the enrolled endpoint and verifies the request target against the signed health, graph, impact and transition exports. Passing probes for a different hostname, port, path or query are rejected. The signed rotation review holds until the application acknowledges the exact test order. The revocation review verifies when the successor rejects the approved endpoint and leaf and the application acknowledges the approved order. An authenticated rejection stays held if the approval omits the control or identifies a different endpoint or leaf. The current packet also verifies a 2048-bit RSA leaf key, an ECDSA certificate signature, and X25519 key establishment from one signed checkout probe. Omit the RSA requirement when replaying an archived packet without that checkpoint. This packet is fixture evidence. [HTTPS endpoint enrollment](trust-operations.md#enroll-an-https-request-target) · [HTTPS probe setup](trust-operations.md#record-the-https-trust-anchor) · [CA rejection control](trust-operations.md#test-rejection-of-a-retired-https-ca)

~~~sh
node test/control/https-trust-anchor.mjs --verify https-trust-anchor.json "$(cat SOURCE_COMMIT)" --require-rsa-inventory --require-server-key-inventory --require-cbom-import
~~~

The current HTTPS fixture also imports selected certificate and public-key components into checkout. Offline replay recomputes their source digest and verifies potential graph impact and declared inventory references. The fixture rejects a signed CBOM that promotes an import to runtime use. The installed public-key pin rehearsal repeats the import through the authenticated workflow confirmation API. Omit `--require-cbom-import` when replaying earlier packets. [Scoped import procedure](trust-operations.md#import-cyclonedx-trust-declarations-for-a-workflow)

## Verify runtime coverage offline

The installed-package runtime fixture contains signed telemetry before a collector outage and after the first heartbeat resumes. A Grail fixture also waits through two previews, discards all sampled results, and verifies distinct signed reasons for sampling and denied access. The restored query contributes only its final row. A loopback HTTPS OAuth fixture runs the installed collector with a valid secret, a rejected secret, and a replacement secret. It verifies the requested log and bucket scopes, the signed credential failure, and the resumed collection. The offline reviewer recalculates missed intervals from collector-signed receipts, including heartbeats with zero events. The fixture retains partial coverage after a collector resumes and keeps signed source compromise reports distinct from statistical anomalies. It also replays an outage already in progress when the reporting window opened, the exact resumption boundary, and a failure that is withheld from threshold calculations until its signed batch observation reaches the cutoff. The operation replay retains the probe, verifier decision, and application acknowledgment as they reach the coordinator. A separate legacy probe with unknown receipt time remains unverified. The routing fixture changes the path's support group after an initial delivery attempt. Offline replay verifies that the existing shared destination retains its original acceptance and the new owner receives the queued anomaly and compromise report. [Runtime source enrollment and export](trust-operations.md#monitor-runtime-telemetry)

~~~sh
node test/control/verify-runtime-compromise.mjs installed-runtime-compromise.json "$(cat SOURCE_COMMIT)" --require-window-replay --require-operation-correlation --require-heartbeat-replay --require-window-boundaries --require-runtime-batch-receipt-timing --require-operation-receipt-timing --require-operation-session --require-runtime-routing --require-collector-coverage --require-collector-oauth
~~~

## Verify advisory routing offline

The `advisory-routing` directory contains **fixture** evidence for an actionable algorithm recommendation. It records holds after an ownership change, a missing probe receipt time, and expiration of the signed match. Fresh evidence with a recorded receipt clears the evidence holds. The responsible group's route accepts, while a shared receiver rejects its first delivery and accepts a later retry. Offline review verifies each acceptance against the signed workflow evidence captured for that attempt and the destination fingerprint. Artifact, token, and webhook signature notices stay held until a fresh signed decision arrives for the observed operation. The webhook case uses the receiver adapter to verify the signature over the exact delivery bytes. The candidate install runner repeats the fixture and verifies both sets of signed records without networking. [TO-16 acceptance](must-have-features.md#p1--planned-cryptographic-change)

```sh
node fixtures/verify-risk-routing.mjs /path/to/extracted-evidence/advisory-routing "$(cat /path/to/SOURCE_COMMIT)" --require-dispatch-evidence --require-probe-receipts --require-runtime-signatures --require-webhook-signature
```

The separate `trustspan-staging-advisory-dispatch` artifact covers **owned staging**. An enrolled observer inspects the staged receiver's EC certificate over HTTPS. The installed coordinator sends the advisory to the current support group's configured endpoint. The receiver signs an initial rejection and a later acceptance using the same delivery ID. Offline review matches both receipts to the signed workflow revision, route fingerprint and peer certificate, and checks that the retry used a newer probe with a recorded receipt.

```sh
node test/control/staging-advisory-dispatch.mjs verify /path/to/staging-advisory-dispatch.json "$(cat /path/to/SOURCE_COMMIT)" --require-probe-receipts
```

[Risk recommendations](trust-operations.md#review-cryptographic-risk) · [Release acceptance criteria](next-major-release-plan.md#risk-and-recommendation-engine)

## Verify a shorter certificate lifetime

The short-lifetime fixture also replays renewal alert routing. Its coordinator-signed record binds the rejected delivery, a hold after ownership changed, and the current owner's successful delivery to two signed workflow health captures. The notification receiver is a fixture.

Newer packages include `short-certificate-renewal.json`. The release workflow reproduces it from the extracted CLI and verifies both copies with networking disabled. This is **fixture** evidence from a Vault response fixture and a real local HTTPS checkout. It shows that the successor was issued and accepted by TLS, the schedule held while checkout failed, and the shorter-validity leaf completed checkout before the predecessor expired. Current candidates also verify the enrolled lifetime limit using the signed replacement certificate. They capture a signed hold when a passing replacement probe has an Unknown receipt time. The offline verifier checks that advancement follows a fresh probe and includes its recorded receipt time. [Renewal schedule and evidence](trust-operations.md#schedule-a-certificate-renewal) · [Certificate delivery plan](certificate-deployment-plan.md)

```sh
node test/control/verify-recovery-scenarios.mjs /path/to/extracted-evidence "$(cat /path/to/SOURCE_COMMIT)" --require-short-renewal --require-renewal-probe-receipts
```

The `trustspan-staging-vault-renewal` artifact covers the packaged coordinator against an isolated Vault PKI service over HTTPS. A scoped Vault role issues the successor for the enrolled checkout. Two observer keys sign checks of the same pinned checkout endpoint through separate loopback TLS listeners. The drill simulates split DNS to route each observer to its listener. Advancement stays on hold while one listener still serves the predecessor, even though its order was recorded. It stays on hold after both listeners serve the successor until the checkout ledger signer acknowledges the second observer's exact order. The packet records the rejected tighter lifetime and verifies completion before the predecessor expires. An independently signed HTTPS receipt verifies that the scheduled handoff reached the configured support group after both observers passed and before the owner advanced the schedule. The current staging packet also verifies the exact Vault-issued leaf on dedicated NGINX and Apache HTTP Server listeners. It retains each signed application hold, independently approved rollback, and successful deployment after the application check passes. The handoff checks tie each listener report to the observer keys and request target in signed workflow evidence. Nested fixtures exercise separately passing reports that use a different observer key or application path. Require routing, both listeners and the handoff checks with `--require-advance-reminder --require-native-deployment --require-apache-deployment --require-handoff-bindings` when replaying the current packet. [Verify the issuer handoff](nginx-certificate-deployment.md#verify-the-issuer-handoff) This is Trustspan-owned staging with synthetic orders. The public walkthrough replays the same packet at build time. [Renewal walkthrough](https://trustspan.app/demo/dashboard/#scheduled-renewal) · [Certificate delivery plan](certificate-deployment-plan.md#delivery-sequence) · [TO-07 and TO-14](trust-observability-spec.md#functional-requirements) · [Vault PKI API](https://developer.hashicorp.com/vault/api-docs/secret/pki)

```sh
node test/control/verify-staging-vault-renewal.mjs staging-vault-renewal.json "$(cat SOURCE_COMMIT)" --require-advance-reminder --require-native-deployment --require-apache-deployment --require-handoff-bindings
```

The drill also restarts the coordinator while the second acknowledgment is pending, using the same SQLite database and key configuration. The restarted coordinator retains the job, the exact issuer result and the application hold. Retrying the same action leaves the Vault serial inventory unchanged. Offline review compares the retained client checks and verifies that issuance added exactly one serial and the retry added none. [Scheduled renewal exit criteria](certificate-deployment-plan.md#delivery-sequence)

## Measure planned and emergency retirement offline

Use the signed rollout export with per-target workflow bindings and the trusted verification configuration for each target. Pass the coordinator that signed the rollout first.

```sh
node src/trust-retirement-metrics.mjs rollout.json primary-verification.json other-target-verification.json
```

The output identifies the rollout mode and records the independent emergency order receipt and CA control approval times when applicable. It also records dispatch, promotion, candidate monitoring, and release verification times. A planned rollout can show the signed live evidence from a deployed wave while a later wave is still held. It reports elapsed time from candidate monitoring and from the start of the eligible evidence window. That window begins after both candidate monitoring and release verification are in place. The report gives both the latest required observation and receipt times. The evidence intervals end at `evidenceAvailableAt`, the later of those two times and the approved transition window close when that gate applies. Transition-gated retirement includes the recorded approval and the transition probe and verifier receipts. A held transition leaves the wave verification and retirement timing empty while the individual path results remain visible. The observation intervals are also available. Evidence timing is Unknown when any required receipt time is missing, including in older rollout exports. `verifiedAt` records when the coordinator assembled the passing proof. Each consumer row includes the signed distribution, load, and latest exercised state, along with the first use retained at the wave cutoff. The report uses the first-use state time to measure load-to-use latency and shows when its receipt reached the coordinator. Earlier exports without a first-use receipt show that interval as Unknown. The output identifies path and observer pairs and consumers that still lack verified retirement. A held target may have all its path checks verified while a consumer still needs a reload.

A scoped rollout exports signed evidence when path health, probe receipt timing, retirement proof, consumer readiness, or a consumer's application outcome holds promotion or dispatch. The final rollout export retains blocked promotion attempts with the operator, the original cutoff, and the signed approved release checkpoint. The planned two-target fixture verifies that the release journal stayed unchanged at the hold and that the completed export retains its original evidence. The verifier also identifies a receipt timing hold during completion. Use `--require-consumer-receipt-chronology` when verifying the current recovery packet to check that planned and emergency waves held when a passing probe or application receipt preceded the replacement load. Use `--require-retirement-receipt-timing` to verify the delayed application and runtime receipts in the reported evidence intervals. Use `--require-rollout-first-use` to verify that a delayed receipt changes the first-use interval only after it arrives. The separate application result stays tied to the current exercised operation. The fixture also verifies that retrying a runtime observation preserves its first receipt time. Affected observers retain their support groups and the Unknown receipt in the offline report. Offline rollout verification (`node src/trust-verify.mjs trust-rollout rollout.json primary-verification.json other-target-verification.json`) and the retirement metrics report both include a `hold` that identifies the blocked release and the target that supplied the evidence. Those targets can differ when live checks from a previous wave hold the next wave. Each path and observer includes its recorded support group and source when available. Consumer rows include unresolved stage status, such as a different loaded digest, or the reason the application result is unverified. For a hold with only a coordinator-recorded reason, the report gives that reason and leaves `hold` empty. Rehearsal results appear in each wave's `rehearsal` field. Live evidence governs retirement and recovery. [Controlled rollout acceptance](must-have-features.md#p1--planned-cryptographic-change)
