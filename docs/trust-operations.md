# Trustspan Trust Operations

Trustspan helps a platform security team understand what a business workflow trusts, detect when it breaks, and prove service has recovered. A workflow has a business outcome, an owner in the ServiceNow CMDB, and a set of required client-to-service paths. The same workflow drives live monitoring, rehearsal, and rollout decisions.

For the planned live trust graph, cryptographic inventory, impact queries, runtime telemetry, and emergency rotation drills, see the [platform coverage and gaps](trust-observability-gap-analysis.md), [delivery plan](trust-observability-plan.md), and [technical specification](trust-observability-spec.md).

## Start in the operator console

Open the coordinator root and enter your role token. Operators start on **Overview**. Approvers start on **Releases**. Opening an incident link or `/incidents` goes straight to the incident workspace after connection.

- **Set up a target.** On Overview, choose the target's **Integrations** shortcut if your role has access. Otherwise ask your integration administrator to configure discovery. Check the **Service and certificate map** for dependencies and ownership. Use **Checks and rollouts** to review discovered paths and monitoring evidence.
- **Investigate a failure.** Choose **Investigate** for a workflow with an open incident. Check the business impact, support group, next action and recovery checks. **Back to incidents** returns to the list. **Reset filters** restores the open inbox. For a workflow without an open incident, **Review checks** goes to its evidence in Trust health. Check discovery freshness separately from workflow health. The overview refresh time is when the browser loaded the view, and each observation has its own timestamp.
- **Plan a change.** Use **Workflow impact** to assess the affected workflows on the selected target. Use **Issuer lifecycle** to review certificate work or **CA retirement** to check a fingerprint against signed observations. **Releases** contains the approval and evidence controls. **Trust health** contains the rollout controls.

On small screens, **Menu** opens the workspace navigation. Press Escape to close it. From an incident heading, Escape returns focus to the selected row when it is on the current page. Use **Jump to workflow** in Trust health to move directly to the evidence for a workflow.

### Validation before a live pilot

The local coordinator fixture exercises simulated workflows and provider responses. Run the [first-time operator trial](#run-the-enterprise-operator-demo) with a new operator to measure unaided triage. In an authorized pilot, confirm real Dynatrace and ServiceNow discovery and ownership, verify delivery and recovery in the intended Slack or Teams destinations, and qualify the relevant Windows, certificate and DNS changes with independent approval and client evidence. Track these separately from the local browser checks in the [release acceptance plan](next-major-release-plan.md#enterprise-operator-release-acceptance).

## Pilot setup

### Check Dynatrace access before enrollment

The standalone preflight reads one Smartscape service and checks whether it has spans in the last 30 minutes. It can run before ServiceNow is ready. Use the Smartscape service ID of the pilot ingress and a read-only identity scoped to its environment and telemetry. The preflight returns the tenant origin, service reference, and whether coverage was observed or is unknown. It leaves workflow enrollment and incident routing to Trust setup. [Dynatrace Smartscape service queries](https://docs.dynatrace.com/docs/semantic-dictionary/model/smartscape/core#service) · [Grail query API](https://developer.dynatrace.com/develop/sdks/client-query/v1/)

```json
{
  "schemaVersion": 1,
  "origin": "https://your-environment.apps.dynatrace.com",
  "entity": "SERVICE-0123456789ABCDEF",
  "tokenEnv": "TRUSTSPAN_DYNATRACE_READ_TOKEN"
}
```

For client credentials, use `oauth` in place of `tokenEnv`. Set `clientIdEnv` and `clientSecretEnv` to the environment variable names and provide the approved OAuth resource if required. Supply credential values through the local environment or secret manager.

```sh
node src/trust-dynatrace-preflight.mjs dynatrace-preflight.json
```

Once Smartscape verifies the service, the result records the exact UTC boundaries sent to Grail and the complete span count for that window. Unknown trace coverage includes a reason. `empty` means the query completed and returned a count of zero. For `sampled`, `partial`, `access-denied`, or `unavailable`, the count is `null`. Save the preflight result with the pilot setup record. Use an approved test order to collect new telemetry when the partner arrangement is ready. Save signed workflow, ownership, and acknowledgment evidence during the end-to-end pilot. [Grail timeframes](https://docs.dynatrace.com/docs/platform/grail/dynatrace-query-language/dql-guide#specify-timeframe)

During paired discovery, Trustspan can refresh from complete topology and CMDB results when Dynatrace traces are sampled, truncated, empty, denied, or temporarily unavailable. A required collection failure behind a stale snapshot identifies the affected step and a bounded reason in the console and signed export. For example, a denied Dynatrace topology query points to read access, while an unavailable ServiceNow CMDB points to connector availability. The export retains the last successful snapshot and exposes no provider response bodies, credentials, or query text. The signed graph marks trace coverage Unknown and records the cause and time of the gap. Previously discovered routes and trace-only dependencies within the same discovery scope stay visible with their last observation time and current CMDB ownership. Manual dependencies and independently signed probes remain visible. A complete refresh with traces replaces the historical trace relationships and clears the gap. The standalone preflight requires a complete Smartscape result for the ingress service.

### Check ServiceNow ownership before enrollment

Run the ServiceNow preflight independently when the read connection is available. Put the ingress CI first, followed by the explicitly scoped partner and order acknowledgment CIs. Provide the ingress Smartscape service ID to check the configured CMDB correlation. The preflight uses the same Table API reads as workflow discovery and reports which CI, owner, support group, and directed relationship references the read identity can see. [ServiceNow Table API](https://www.servicenow.com/docs/r/api-reference/rest-apis/c_TableAPI.html)

```json
{
  "schemaVersion": 1,
  "origin": "https://your-instance.service-now.com",
  "tokenEnv": "TRUSTSPAN_SERVICENOW_READ_TOKEN",
  "entryEntity": "SERVICE-0123456789ABCDEF",
  "ciIds": [
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    "cccccccccccccccccccccccccccccccc"
  ],
  "expectedLinks": [
    {
      "from": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "to": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      "typeId": "dddddddddddddddddddddddddddddddd"
    }
  ]
}
```

For OAuth, use `oauth` in place of `tokenEnv`, with `clientIdEnv`, `clientSecretEnv`, and the approved `scope` if required. Supply credentials through the local environment or secret manager. Omit `expectedLinks` for an ownership-only diagnostic. Include the directed gateway-to-partner CI relationship for the signed customer pilot. Set `table` or the `fields.owner` and `fields.support` overrides when the pilot uses custom CMDB mappings.

```sh
node src/trust-servicenow-preflight.mjs servicenow-preflight.json
```

An observed link matches the configured direction and relationship type. A missing link is absent from the read results, and an unknown link has a CI endpoint the identity could not see. The preflight and discovery compare Smartscape service correlations without regard to letter case. When multiple visible CIs claim the ingress service, the preflight reports `ambiguous` and discovery waits for an explicit CI binding before assigning ownership. Review missing partner relationships with the workflow owner before adding a manual declaration. Confirm who will respond to alerts before enrolling the workflow. The preflight is a connection diagnostic. The pilot acceptance packet uses signed workflow and recovery evidence.

### Compare the pilot connector results

Save the JSON outputs of the two preflight commands and compare them before confirming the workflow. Use the outputs from the same approved pilot target.

```sh
node src/trust-pilot-review.mjs connectors dynatrace-result.json servicenow-result.json
```

The review reports an ingress match only when ServiceNow checked the exact Smartscape service that Dynatrace confirmed. A report from another ingress returns `mismatch`. Older ServiceNow results that omit the checked service return `unknown`. Review ownership readiness and links needing review separately from ingress correlation and trace availability. Keep the two preflight digests with the pilot setup record.

After reviewing the connector results for the approved target, pass both files to the approval command as `--dynatrace dynatrace-result.json --servicenow servicenow-result.json`. The signed enrollment records the two content digests. Give the reviewer the same result files and use the same flags during offline verification.

### Set up integrations in the console

Enroll a scoped bootstrap principal with role admin in the coordinator identity configuration. The bootstrap administrator can grant or revoke integration management and topology editing for existing identities on that target. Operator, approver, and reviewer release permissions continue to come from their enrolled release roles.

Set TRUSTSPAN_INTEGRATIONS_STORAGE_KEY to a deployment-managed 32-byte key encoded as 64 hexadecimal characters. The coordinator stores secrets encrypted and the console accepts write-only credential values. Preserve the key with the deployment’s secret and recovery process. For Helm, set trustIntegrations.consoleSettingsSecret to the Secret whose storage-key field contains this key. Private or proxy connector origins can be set by the deployment using TRUSTSPAN_ALLOWED_INTEGRATION_ORIGINS or the matching chart value. Console-provided URLs use HTTPS.

Open **Trust setup**, choose the target, and select **Integrations**. Enter the two tenant URLs, OAuth client credentials or bearer tokens, and the in-scope ServiceNow CI IDs. Put the entry CI first. If it has a Dynatrace service correlation ID, leave the Dynatrace entry service field blank. An empty route enables route discovery. Review discovery queries and ownership fields under advanced settings when your environment differs. Add Slack incoming webhook, Microsoft Teams Workflow webhook, or generic webhook destinations and map them to ServiceNow support group IDs. Teams delivery uses an Adaptive Card payload to a Teams Workflow webhook that accepts the configured callback. [Microsoft Teams webhook setup](https://learn.microsoft.com/en-us/microsoftteams/platform/webhooks-and-connectors/how-to/add-incoming-webhook)

Open **Service and certificate map** to review workflow dependencies, service ownership, signed client observations, and certificate inventory. You can add missing services and workflows, add or hide dependencies in discovery review, link a ServiceNow CI, and attach a certificate by fingerprint. Manual corrections survive refreshes, and the console can reset each correction individually. A manual certificate link is an operator declaration. Fresh signed observations still determine workflow health and rollout decisions.

When you add a manual workflow dependency, the coordinator signs a declaration receipt with your enrolled principal ID, the workflow, the endpoints, and the time you saved the relationship. A signed graph impact export carries that receipt for offline verification. Subsequent connector refreshes retain it with the active correction. The receipt records the operator's declaration. Runtime probes and application acknowledgments supply their own evidence.

### Require signed webhook receipts

For a generic webhook you operate, enroll its public key as a target evidence key. Set **Receiver signing key ID** on the destination or set `receiptSigner` to that key's digest in the route configuration. The receiver uses a key distinct from the coordinator's key.

On incident opening, reassignment and recovery notices, the coordinator sends `X-Trustspan-Receipt-Context`, a base64url-encoded JSON object. It carries the `trust-webhook-acceptance` kind, schema version, target digest, notification digest, delivery ID and destination fingerprint. After accepting the notice, the receiver adds `receivedAt` in UTC ISO 8601, signs the object with the enrolled key using the Trustspan signed envelope format, and returns the base64url-encoded envelope in `X-Trustspan-Receipt` with a successful HTTP status. The `Idempotency-Key` header matches the context's delivery ID. Preserve the original receipt when the same delivery is retried.

Each queued incident notice has a `noticeSequence` starting at one for that incident. Webhook JSON includes the sequence, and delivery requests carry `X-Trustspan-Incident` and `X-Trustspan-Incident-Sequence`. Retries and fallback deliveries keep the original sequence. The destination-specific `Idempotency-Key` stays stable on retries to that destination. A destination can see gaps when some notices route to another team or are superseded. Notices created before an upgrade keep their original IDs. If a new notice follows an older unsequenced notice, the offline review reports the count of older notices and the range it verified.

A missing or invalid receipt leaves confirmation missing and follows the configured retry or backup policy. An incident export retains the receiver envelope and its signing key ID so an offline reviewer can verify them using the trusted target verification file. In a [pilot approval](#approve-the-partner-order-pilot), include the same `receiptSigner` for each destination that requires independent acceptance. [Pilot exit evidence](must-have-features.md#p0--first-partner-order-pilot)

### Triage across targets

Open **Incidents** in the console or go straight to `/incidents` on your coordinator. The inbox lists incidents across the targets your role can access. Filter by workflow, support group, target, and open or recovered state. Confirmed failures appear before observation gaps, with the most recently updated issues first within each group. The coordinator returns 25 at a time and loads an incident's full history when you open it.

Use **Copy link** to hand off an exact record. The recipient signs in to the same coordinator with access to its target. The link opens the original history after recovery, even if a newer incident is open for the workflow. Related incidents open in the same workspace even when they are outside the current results. **Refresh** keeps the open incident selected so you can verify the latest response and recovery state.

While **Incidents** is visible, the console checks the current page of applied results about every ten seconds. **Incident list updates available** means those results have changed. Save any response you are writing, then refresh when ready. The check leaves the incident and draft in place, and it pauses while the tab is hidden.

The incident shows the enrolled business operation, who to call, affected client checks, notification delivery, and the next safe action. A queued or retrying notification remains visible. When a delivery attempt finds no matching route, the console directs the operator to contact the team and have an integration administrator check the route. The recovery checklist lists each affected path and location, including enrolled business assertions and retired credential rejection. An affected check is verified only when the same location provides qualifying evidence collected after the break. The checklist also shows the current status and support team for every other required check. A check without passing evidence can still hold recovery open after the affected checks pass. Recovered records show the checks recorded at closure. Operators acknowledge the incident and record mitigation in the same view. Readers can download the signed incident report and [measure it offline](#measure-a-verified-incident-offline).

In **Response and history**, an operator can open **Reassign response**, select a support group from the enrolled target, and record a reason. The new group becomes the response contact and receives the handoff and subsequent incident updates. Pending deliveries to the earlier response groups are marked superseded. A delivery already in progress can still finish. Recovery is announced to the recorded response groups. The path owners and required recovery checks stay on the workflow evidence. The signed incident records the operator, reason, previous groups, new group, and destination receipts for the corresponding notification. The incident console and offline metrics show the assigned team's delivery time when its scoped destination accepts the handoff. Acceptance on a shared or backup route alone leaves the assigned team's delivery Unknown. [Incident routing acceptance](trust-observability-spec.md#functional-requirements)

Open incidents on the same target are grouped when current, independently signed verifier observations show the same credential and issuer rejected for the same revocation, expiry, or retirement reason. If a continuing failure changes, the inbox reevaluates the group and retains the incident history. A shared credential fingerprint without matching current verifier evidence appears as a suspected relationship. A related alert does not change another incident's response history or recovery checks. After an upgrade, grouping is rebuilt on the next monitoring pass when the coordinator can write.

Open **Delivery by destination** under **Notification** to see the opening alert and the most recent incident update or recovery. Each attempted route shows its confirmation state, attempts, and time of delivery when confirmed. If a response was lost, the route remains unconfirmed until a retry succeeds. A queued recovery waits for earlier alerts on the same workflow. Older alerts sent before route details were recorded retain their overall delivery status.

To include an **Open incident** link in Slack and Teams alerts, set **Incident console origin** under **Trust setup → Integrations → Incident destinations**. Use the HTTPS address for the console, such as `https://trustspan.example.com`, and add that origin to `TRUSTSPAN_ALLOWED_INTEGRATION_ORIGINS` or the matching Helm allowlist. Generic webhook incident payloads use the optional `incidentUrl` field. Recipients sign in with access to the incident's target. The link is fixed when delivery first starts, so retries keep the same link and delivery ID after a configuration change or restore.

For coordinator failover, use the guarded snapshot and restore procedure. The local rehearsal covers a confirmed delivery, a known failure, a lost response after acceptance, and an abrupt primary stop while a fourth webhook still holds its response. The restored coordinator retains the acknowledgment and mitigation and shows the interrupted delivery as unconfirmed. After independent reconciliation, unconfirmed attempts keep their original delivery IDs and the interrupted route can retry as soon as the coordinator resumes. The idempotent fixture destinations each record one opening alert and one verified recovery. A destination must honor the delivery ID to deduplicate a retry after an accepted response is lost. [Restore procedure](coordinator-backup.md)

The notification worker evaluates trust health and schedules discovery independently of webhook delivery. It rotates across due targets, with at most four active target batches and two workflow events at a time per target. A workflow's recovery alert still waits for its opening alert. The scheduling fixture verifies that a held receiver response leaves other targets and unrelated workflows able to progress.

### Configure a backup incident destination

Under **Trust setup → Integrations → Incident destinations**, add a receiver and select **Use as incident backup**. One backup per target can use Slack, a Microsoft Teams workflow, or an HTTPS webhook. It receives incidents for any support group on that enrolled target when a primary destination fails or no primary route matches. Select a receiver authorized to handle all of those incidents. In a file-based deployment, set `backup: true` on the destination in `notifications.routes` and leave its group empty.

A confirmed backup delivery advances the notification queue. The primary's failure stays visible under **Delivery by destination**. The same backup receives later updates and recovery for that incident even after the primary starts accepting alerts again. Keep that backup configured through recovery. A failed backup attempt stays queued for retry with the same delivery ID. Signed incident exports and offline metrics include the last status, attempt count, timestamp and delivery ID for each attempted opening and recovery destination. [Incident routing acceptance](trust-observability-spec.md#functional-requirements) · [Installed fallback drill](candidate-package.md#verify-incident-routing-on-the-installed-coordinator)

While the restored coordinator waits for reconciliation, the incident inbox shows the hold under **Next safe action**. Review the affected operation, contact the responsible team, and download the signed incident if needed. Incident responses and rollback approval actions resume after independent reconciliation. Refresh the inbox and reopen the incident to use them.

If the open incident includes the exact monitored path and location of a configured Windows certificate deployment, the inbox offers **Windows rollback approval**. Review the configured and predecessor fingerprints and enter a reason. The saved proposal records the incident ID. The approver can download the request and submit signed approval from the same workspace. The requesting operator sees an approval notice in the open incident. Select **Review rollback update** to refresh the rollback panel while keeping a mitigation draft in place. Then review the listener and certificate fingerprints and select **Queue approved rollback**. The coordinator rechecks the independent approval and signed host preflight before queuing the change. After the pinned Windows runner applies the rollback, use the incident recovery checklist to verify the business operation.

Run `node test/control/adcs-actions.mjs` from the source checkout to replay the incident rollback through the coordinator API. The fixture verifies target-scoped candidates, rejects a deployment outside the affected path, and requires the assigned approver's signature before an operator can queue the rollback. It verifies client recovery with the exact predecessor certificate over loopback TLS after a simulated Windows binding change.

### Run the enterprise operator demo

Use Node.js 24 to run the demo from a verified CLI archive or a source checkout. The current source generates its loopback certificate in Node.js. If you are using RC 25 or an earlier archive, install OpenSSL on your path or set `TRUSTSPAN_OPENSSL` to the executable.

```sh
npm ci --ignore-scripts
node fixtures/enterprise-operator-demo.mjs
```

Open the printed loopback inbox URL and connect with the printed operator token. Dynatrace topology and trace discovery, ServiceNow ownership, and the notification receiver use disposable local fixtures. A shared revoked authorization opens three incidents while the refund control keeps working. In the checkout incident, find the affected operation, support group, and next safe action. Acknowledge the incident and record a mitigation.

Type `recover` in the terminal to restore authorization. Change the inbox state to **Recovered**, open checkout, and review the signed verifier decision, business outcome, and notification. The demo verifies the incident exports independently. Type `reset` to create a fresh run at the same URL with the same operator token, or `quit` to remove the local state.

For an optional first-time operator trial, have a facilitator initialize the inbox and start the timer when the participant sees the incident list. Stop when the participant identifies customer checkout, Payments support, and the approved replacement action. Record the participant's elapsed time and observed difficulties. The usability benchmark is under 60 seconds. The scripted Chrome timing is a separate regression check. To verify two complete runs without a browser, add `--verify` to the demo command.

From the verified CLI archive or a source checkout, run `node fixtures/enterprise-operator-trial.mjs --output operator-trials.ndjson`. Keep the facilitator terminal out of the participant's view. Press Enter when the participant sees the inbox, then again when they finish answering. The attempt ends automatically at one minute. Score only the answers given before the deadline. The command records the package version, elapsed time, how the attempt ended, individual scores, and optional facilitator notes under a trial ID. Add `--practice` for rehearsal sessions. They are recorded as ineligible for acceptance. The facilitator can replay signed business recovery after recording the result.

### Search enterprise inventory

Open **Estate inventory** to search enrolled DNS zones, issuer certificate snapshots, Windows hosts from signed Active Directory scopes, and Kubernetes applications configured for Argo CD deployment targets. Search by domain, certificate subject, SAN or fingerprint, hostname, directory scope, application, namespace, or source. Filter by target, asset type, and evidence coverage. Results are paginated. Select up to 1,000 assets across pages and filters. **Export selected assets** resolves the selection against the coordinator's current inventory and target access when you download it. If any selected asset is unavailable, clear the selection and search again. Use **Export search results** to download all rows matching the applied filters, across pages, with the same target access as the search. The results export includes its filters, row count, and export time. If more than 25,000 rows match, narrow the filters before exporting. Both exports record each row's observed time and coverage. Use the signed evidence reports for independent verification.

The mixed inventory fixture covers 320 public DNS zones, including 180 with matching certificate records, 260 internal certificate records, 12 enrolled Kubernetes applications, and 20,000 Windows hostnames across 40 signed scopes. Run `node test/control/estate-search.mjs` to ingest signed checks across 24 workflows while polling estate inventory, Windows hostname search, and incident triage. The default runs for 10 seconds. Set `TRUSTSPAN_ESTATE_SOAK_SECONDS` to run longer. The fixture reports signed checks processed, combined read latency, and opening notification counts in a single SQLite process. Use `node test/control/estate-search.mjs --http` from the source checkout to repeat the same estate through a real loopback coordinator. A one-minute run accepted 4,056 signed checks from four observation clients while three readers exercised all three views. The combined HTTP read p95 was 358 ms across 507 samples. The run verified scoped access and one opening notice per incident. With Windows assets in the shared inventory, a separate one-minute run accepted 2,832 signed checks and measured a combined p95 of 635 ms over 353 samples. Each reader issued four requests per cycle, including a unified Windows lookup and a lookup through the Windows enrollment view. Live customer-network load and tenant qualification remain open. Use **Trust setup → Windows fleet** to review directory evidence and enroll hosts.

In the five-minute recovery-under-load rehearsal, four observation clients sent 15,906 signed checks while three readers polled inventory, Windows enrollment search, and incident triage. A reader saw all 12 verified recoveries before the load stopped. The other 12 incidents stayed open. An acknowledgment and a mitigation remained visible on a held incident after replaying the acknowledgment. The fixture verified one queued opening notice per incident and one queued recovery notice per verified recovery. The combined p95 for each four-request read cycle was 596 ms across 1,987 samples. Reproduce the run by setting `TRUSTSPAN_ESTATE_SOAK_SECONDS=300` and running `node test/control/estate-search.mjs --http` from the source checkout. The run measured a local loopback coordinator with synthetic data.

Add `--failover` after `--http` in the RC 15 CLI archive or source checkout to take a snapshot with signed checks in flight. After the primary stops, the restored standby serves the authorized estate and signed incident history at the snapshot boundary. The rehearsal compares the full asset ID set, confirms 24 opening alerts are still queued once each, and checks that the standby preserves the committed acknowledgment and mitigation. While reconciliation is pending, the standby rejects new signed checks and incident responses. The packaged abrupt-stop rehearsal verifies receiver deduplication and recovery delivery after signed reconciliation.

An additional five-minute Windows loopback run from the public RC 15 archive accepted 13,722 signed checks from four writers while three readers searched the estate and triaged incidents. The four-request read-cycle p95 was 626 ms across 1,714 samples. The restored standby preserved 20,832 authorized assets, 24 incidents, and both operator actions. These measurements use a synthetic estate. Customer-network capacity and live tenant validation remain open.

The source checkout extends the mixed-estate restore rehearsal to compare every restored incident with the online snapshot. Run `node test/control/estate-search.mjs --http --failover` to verify each incident's signed event history, supporting checks, operator actions, and the original IDs of all queued opening alerts while the standby is held for reconciliation. Run `node test/release-backup.mjs` separately to exercise the signed reconciliation and interrupted HTTPS delivery through recovery. Duplicate delivery prevention at the receiver depends on its support for idempotency by delivery ID.

A five-minute Windows loopback run from the public RC 18 archive accepted 14,118 signed checks while four observation clients ran alongside three readers. Across 1,763 four-request read cycles, p95 was 615 ms. The full authorized export returned 20,832 assets in 428 ms, and a 1,000-asset selection exported in 304 ms. Readers saw all 12 expected recoveries on the primary. The online snapshot, taken before those recoveries, restored 20,832 assets, 24 open incidents, both operator actions, and 24 queued opening alerts. Run the packaged command with `TRUSTSPAN_ESTATE_SOAK_SECONDS=300` to reproduce the synthetic loopback workload.

The source checkout can also exercise Chrome against this same loopback coordinator. Point `TRUSTSPAN_PLAYWRIGHT` to the installed Playwright `index.mjs` and run `node test/control/estate-search.mjs --http` with Chrome installed. The browser selects 31 assets across filters and pages, downloads all 180 certificates matching the applied filter, and checks that a phone-width session with external-target access can find its Windows fleet and cannot see internal certificate assets.

The Kubernetes filter includes enrolled applications and the Deployment, StatefulSet, DaemonSet, Job, and CronJob rows reported by their enrolled Argo CD applications. Search and export individual resources by name, kind, namespace, application, or reported status. The coordinator reads the exact enrolled application with its existing Kubernetes permissions. Rows show the application reconciliation time and the sync and health values Argo CD reports. The cache retains stale results after a failed read, uses a five-minute freshness window, and marks inventories above 500 workloads per application partial. Coverage describes the observation. A workload can have current coverage and still be reported missing or degraded. [Argo CD Application status](https://pkg.go.dev/github.com/argoproj/argo-cd/v3/pkg/apis/application/v1alpha1#ApplicationStatus)

### Review cryptographic risk

Open **Trust setup → Risk recommendations**. An operator with topology editing access can load the CIRG assessment or paste an advisory JSON document with its source, publication date, rationale, exact selectors, recommended action, and verification checks. Review the source and scope before saving. Select a saved advisory to see ranked workflows, the owner, and the per-location evidence and gaps.

Selectors match cryptographic purpose, algorithm family, and exact parameter values. Declared graph dependencies with purpose-qualified algorithm references are labeled separately from fresh signed client observations. The score combines urgency, business criticality, and evidence confidence, in that order. Numerical ServiceNow criticality values 1 through 4 map from critical through low. Unknown criticality is visible as unassigned. The first CIRG assessment retains monitoring guidance and recommends continuing migration and rehearsing replacements. It cannot queue an emergency action.

For an SSH exchange advisory, use the `ssh-key-establishment` selector purpose. Use an exact uppercase exchange name such as `CURVE25519-SHA256` with an empty `parameters` array, or match a known hybrid family such as `ML-KEM` with `["768"]`. `SNTRUP` with `["761"]` matches the corresponding recorded hybrid exchange. The report evaluates enrolled SSH observers. A missing exchange remains a coverage gap, and certificate login remains a separate workflow result. The notification is checked again against the observed exchange before delivery. [SSH transition evidence](#measure-cryptographic-transitions) · [Planned change acceptance](must-have-features.md#p1--planned-cryptographic-change)

For a reviewed actionable advisory, a current matching signed observation with a recorded receipt in the monitoring window and an assigned support group enable **Notify responsible team**. Trustspan saves the recommendation and reuses its delivery record for the same advisory revision, workflow revision, active monitoring session, and recipient set. After any of these change, reload the recommendation and review current evidence before notifying again. Existing decisions remain in the audit record. Production changes require independently signed approval and rollout checks. Run `node fixtures/enterprise-risk-recommendation.mjs` to replay the CIRG and actionable acceptance cases locally. [Release acceptance criteria](next-major-release-plan.md#risk-and-recommendation-engine) · [CIRG initial assessment](https://cirg.org/statements/1/) · [TLS hybrid groups](https://datatracker.ietf.org/doc/html/rfc10024) · [ML-DSA certificate identifiers](https://www.rfc-editor.org/rfc/rfc9881.html)

Choose **Download signed notification evidence** on a recorded recommendation or request `GET /api/v1/trust-settings/{target}/risk-advisories?notification={notificationId}`. Capture the export again after delivery if the first export was pending. Verify it with the enrolled target's trusted verification file.

```sh
node src/trust-risk-evidence.mjs risk-notification.json verification.json
```

Use the `artifact-signature` selector with a runtime artifact signature algorithm such as `ED25519`. Use `token-signature` for a federated token signature algorithm such as `ES256` or `RS256`. Use `webhook-signature` with `ED25519` and an empty `parameters` array to match a verified delivery accepted by an enrolled signed webhook receiver. Trustspan checks the enrolled verifier's accepted decision for the same probe operation. A decision that rejected the operation or omitted its algorithm leaves a coverage gap.

The coordinator checks the active workflow revision, policy, current signed algorithm match, probe receipt, any required verifier receipt, and responsible groups again before each delivery attempt. The signed hold records a missing verifier decision separately from the probe receipt. A match with an Unknown receipt time appears as a coverage gap. The signed hold identifies the affected path, observer, and support group. Changed ownership holds the old notice. Review the current recommendation to queue a notice for the new group. A notice held for missing fresh evidence retries after fresh matching evidence is available. Incident opening and recovery notices continue in order while an advisory is held. The signed export retains the hold and binds each accepted destination fingerprint to the exact attempt and its fresh workflow evidence. A shared destination can confirm acceptance while delivery to a particular responsible group remains Unknown. [Candidate routing fixture](candidate-package.md#verify-advisory-routing-offline)

The verifier checks the saved advisory revision, the matched observations and their recorded receipt times, workflow and policy scope, and the corresponding support groups. Older signed notifications can be replayed with their original receipt policy. The coordinator signs the delivery record and reports pending attempts or recorded destination acceptance. The signed workflow health is reported separately. Open **Earlier notifications** in the advisory to download its signed decision after the workflow falls out of the current recommendations. Older notification records created before signed workflow capture remain available in the audit history.

The release-control workflow publishes the pending and delivered loopback results in the `trustspan-risk-notification-fixture` artifact. Verify `pending.json` or `delivered.json` with the included fixture `verification.json`. These files record simulated delivery responses.

### Connect a certificate issuer

In **Trust setup**, choose **Issuer lifecycle**. Integration managers can add multiple connections with separate credentials, scopes, refresh intervals, and renewal warnings. Readers on the target can review records and workflow impact. Credentials use the same encrypted storage as other console integrations.

- **HashiCorp Vault PKI.** Allowlist the HTTPS Vault origin, then enter the exact PKI mount and optional namespace. Use an existing read-only token authorized to list certificates on that mount and read certificate records. The list covers stored certificates on that mount. [Vault PKI API](https://developer.hashicorp.com/vault/api-docs/secret/pki#list-certificates)
- **DigiCert CertCentral.** Use the CertCentral origin, an API key scoped to the intended division, and its division ID. Trustspan reads orders and issued reissue history for that division and downloads public leaves for fingerprint verification. [CertCentral order inventory](https://dev.digicert.com/certcentral-apis/services-api/orders/list-orders.html) · [Reissue history](https://dev.digicert.com/certcentral-apis/services-api/orders/list-reissues.html) · [Certificate download](https://dev.digicert.com/certcentral-apis/services-api/certificates/download-certificate-by-format.html)
- **Active Directory Certificate Services.** Add the CA using the `machine\CA name` shown by discovery. An enrolled collector sends signed observations from Windows. The coordinator stores the public inventory and does not need Windows credentials. [Microsoft CA database query API](https://learn.microsoft.com/en-us/windows/win32/seccrypto/viewing-the-certificate-services-database)

Trustspan joins issuer records to signed client and inventory observations using the certificate SHA-256 fingerprint. It shows expiration, revocation, reported compromise, and client rejection separately. A last-seen fingerprint can help investigate a rejected connection if that connection could not report its peer. It remains labeled as historical evidence. A DigiCert renewed order can still be serving its prior certificate and remains visible as such. A Vault revocation reason for key or CA compromise is an issuer report.

For a certificate with a current monitored path, issuer findings generate owner-routed notifications through the target’s existing destinations. Incomplete or stale provider inventory is visible. Each Vault or DigiCert collection reads up to 500 certificates per provider. Vault and DigiCert support independently approved replacement and individual leaf revocation. AD CS supports signed inventory and independently approved delegated issuance and renewal.

The **Certificate lifecycle work** list orders expiry and renewal findings across enrolled issuers. Open a finding to review the exact certificate and the actions allowed for that connection. After the issuer supplies a replacement, download the public PEM from **Replacement deployment handoff** and use the corresponding private key at the destination. The signed issuer report carries the approval, affected paths, and client evidence.

#### Approve and verify Vault certificate changes

Under **Issuer lifecycle**, enable issuer actions on the Vault connection. Pin the issuing CA's public certificate, choose a specific signing role and maximum certificate lifetime for replacements, and explicitly enable leaf revocation if needed. Store a separate action token with write access only to the chosen `sign/<role>` path and, if enabled, `revoke` on the enrolled mount. Keep the inventory token read-only. Use a role that stores signed certificates so Trustspan can verify the result by serial. [Vault PKI HTTP API](https://developer.hashicorp.com/vault/api-docs/secret/pki)

For initial issuance, enroll the fixed Vault issuer ID and the exact permitted DNS names. Use a stored, TLS server-only role. Limit the action token to the exact `issuer/<issuer-id>/sign/<role>` path for initial issuance and grant the inventory token read access to `roles/<role>`. Trustspan pins the role policy from proposal to dispatch and checks the issuing CA against the configured fingerprint.

Open **Request a new Vault certificate** on the enrolled connection and submit the CSR from the destination host. The approver reviews the issuer, role, requested names, lifetime and CSR digest. An operator can download the public leaf once Trustspan has verified the returned serial and public key against Vault read-back. If the signing response is lost, obtain the exact serial from the Vault audit record and use **Reconcile issuer result**. The original signing request remains held until it can be reconciled.

Select a certificate and request a replacement or revocation. For replacement, supply a signed PEM CSR with the same subject and DNS SANs and a new key. The requester retains the private key. The proposal pins the issuer revision, fingerprint, serial, approved CSR key and names where applicable, and affected paths. An independent approver downloads the proposal, signs it with the enrolled approval key, and uploads the result for the requesting operator to execute.

~~~powershell
node src/trust-issuer-approve.mjs issuer-approval-request.json approver.pem > signed-issuer-approval.json
~~~

The coordinator rechecks the approved issuer, affected scope and approval freshness before the write. If the response is lost, Trustspan records the outcome as unconfirmed and requires issuer read-back to resume. Reconcile a revocation by reading the original serial. For a replacement, enter the issued serial from Vault so Trustspan can verify the certificate against the approved CSR and issuer.

The issuer result and client result appear separately. Collect fresh live evidence from every affected monitored client after the read-back. A replacement needs the approved new fingerprint on a passing workflow. A revocation also needs the original fingerprint's negative control. For CRL-based testing, use the probe's `crlFile` with the issuing CA trust bundle. When a TLS client rejects the exact old leaf with `CERT_REVOKED`, the signed negative control records that result. [Node.js TLS certificate errors](https://nodejs.org/api/tls.html#x509-certificate-error-codes)

~~~powershell
node src/trust-verify.mjs issuer-action-report issuer-action.json verification.json
~~~

Install the locked Node dependencies with `npm ci --ignore-scripts` for CSR handling and replacement report verification. Replay with `node test/control/issuer-actions.mjs`. Set `TRUSTSPAN_ISSUER_ACTION_EVIDENCE` to retain the Vault fixture's signed provider and client reports.

#### Approve and verify DigiCert certificate changes

An administrator can enroll initial ordering for one exact prevalidated hostname and organization in the existing CertCentral division. Enter the CertCentral domain ID, organization ID, requested certificate validity and authorized purchase reference. The initial path orders one year of Standard SSL using the division balance. The independent Trustspan approval covers those inputs and the exact CSR. CertCentral's own approval stays enabled. [CertCentral Standard SSL order](https://dev.digicert.com/certcentral-apis/services-api/orders/order-ov-ev-ssl.html)

Use **Request a new CertCentral order** to submit the destination-generated CSR. Trustspan checks domain and organization validation before dispatch and records a unique alternative order ID before sending the order. If the response is lost, **Check CertCentral status** looks up the reference. An absent or ambiguous match leaves the order unconfirmed. The coordinator does not send the order again. Once CertCentral issues the certificate, Trustspan reads back the order and verifies the public leaf against its serial, approved CSR and pinned issuer. The local fixture covers this path without placing a billable order. [Alternative order ID lookup](https://dev.digicert.com/certcentral-apis/services-api/orders/get-orders-by-alternative-order-id.html)

Under **Issuer lifecycle**, enable actions on the CertCentral connection. Pin the issuing CA's public certificate and enter a separate action key scoped to the enrolled division. Enable same-order TLS reissue, individual leaf revocation, or both. Before enabling revocation, set **Certificate Revocations (API Only)** to **Revoke individual certificates** in CertCentral and configure the issuing CA's HTTPS CRL URL. The endpoint must use an approved origin and serve a complete, directly signed CRL. [CertCentral certificate revocation](https://dev.digicert.com/certcentral-apis/services-api/certificates/revoke-certificate.html)

Use the same independent Trustspan approval procedure. A reissue keeps the existing order and requires a CSR with a new key and the same subject and DNS SANs. Trustspan preserves the enrolled server platform and checks the resulting certificate against the pinned issuer, expected key usages, approved CSR and existing order validity. Trustspan retains the prior leaf from a tracked reissue so it can be selected for revocation after the replacement is serving. CertCentral's own review remains enabled. [CertCentral reissue](https://dev.digicert.com/certcentral-apis/services-api/orders/reissue-certificate.html) · [CertCentral request status](https://dev.digicert.com/certcentral-apis/services-api/requests/request-info.html)

The console tracks the CertCentral request separately from issuer evidence and live client evidence. Read-back after a lost response uses the exact action marker and continues without a second write. For a predecessor tracked by a Trustspan reissue, request revocation only after fresh signed checks see the exact replacement at every affected location. Dispatch rechecks current scope, observation freshness, and the replacement on the order. The signed report retains the pre-dispatch checks and the issuer CRL entry for the revoked serial. Fresh passing client checks with the replacement and rejection of that predecessor verify recovery.

### Schedule a certificate renewal

Under **Issuer lifecycle**, open a current Vault PKI or CertCentral leaf with renewal actions enabled. Use **Schedule certificate renewal** to enroll its lineage ID, lead time and urgent window. Set **Maximum replacement lifetime in hours** when the workflow has a validity limit. The coordinator queues one job per lineage and certificate expiry. The owner and expiry remain visible if issuer access or inventory needs attention.

In **Scheduled certificate renewals**, the owner attaches the destination's CSR to a due job. This creates the same independently approved issuer action used for a manual replacement. The coordinator saves the issuer request and the job link in one transaction, so a failed write can be retried. Configure the requested lifetime at the issuer. Trustspan checks the issued certificate's actual validity interval and holds schedule advancement if it exceeds the enrolled limit. A replacement within the limit stays in **Issued awaiting client** until fresh signed checks verify the exact replacement and the enrolled workflow. The coordinator must have recorded receipt of each required probe, application result, and verifier decision between issuer confirmation and advancement. To schedule the next cycle, the enrolled owner can select **Advance renewal schedule** on the verified job. The coordinator rechecks the current revision and client evidence and keeps the same lineage, lead time, urgent window, and lifetime limit. A change to the limit must be saved on the current schedule before advancing.

The queue flags urgent or expired jobs while renewal is blocked and sends one alert per mapped workflow and support-group routing at each escalation stage. Before sending or retrying, the coordinator checks the current escalation and the group assigned to each affected path and observer. A changed mapping holds the old notice and the next scheduler pass queues a notice for the current owners. Renewal retries run independently of the ordered incident queue. Alerts include the lineage, expiry, blocking stage and next step. A job with no mapped support group remains visible in the queue. Review [workflow ownership and exit criteria](trust-observability-plan.md) when onboarding a critical workflow.

When client verification passes inside the escalation window and the owner has yet to advance the schedule, the queue shows **Advance due**. It contacts the current workflow support group with the verified replacement and predecessor expiry. Before sending a queued notice, the coordinator checks current client evidence and recipients again. Advancing the schedule supersedes pending notices for that job. Signed renewal progress reconstructs the escalation at its capture time. [Owned Vault rehearsal](candidate-package.md#verify-a-shorter-certificate-lifetime)

After issuance, open the current lineage and select **Review client checks**. The console shows the signed capture time, issued validity, and each observer's blocker, approved support group, replacement observation, probe receipt, and application result. **Download signed renewal progress** saves the reviewed checkpoint when it is open, or captures current progress when no checkpoint is open. Replay the signed record against the trusted target configuration. API clients use `GET /api/v1/trust-settings/{target}/issuer-renewal?operation=progress&id={jobId}` for the signed record. Add `format=review` to receive the record and its verified projection together. [Shorter certificate lifetimes](must-have-features.md#p1--planned-cryptographic-change)

```sh
node src/trust-verify.mjs certificate-renewal-progress renewal-progress.json verification.json
```

Each `clientChecks` row reports the first blocking check for the approved observer and support group. It distinguishes unavailable workflow scope, missing or stale probes, failed trust or probe operations, an older leaf, and outstanding application or verifier evidence. The reported `observedIdentitySha256` is the identity in the signed probe, including on an expired check. When the probe carries an `operationSha256`, use it to find the application receipt for that exact operation. `probeReceivedAt` gives the recorded receipt time. A probe that sees the replacement and passes still blocks advancement while its receipt time is Unknown. A duplicate delivery preserves the original receipt status. Submit a fresh probe to clear the hold. A null `blocker` means the observer passed. The overall `status` still reports a lifetime limit violation even when every observer passes. [Shorter certificate lifetime verification](candidate-package.md#verify-a-shorter-certificate-lifetime)

When the owner advances a schedule, the coordinator retains the completed job's signed issuer and client evidence with both schedule revisions. API clients can post the current schedule `revision` to `/api/v1/trust-settings/{target}/issuer-renewal?operation=advance&id={jobId}`. Open the lineage and select **Download signed completion** for the completed job. API clients can find the job ID and its `completedAt` field in `renewals.jobs` from `GET /api/v1/trust-settings/{target}/issuers`. Verify the record offline with the trusted target configuration.

```sh
curl --fail --silent --show-error -H "Authorization: Bearer $TRUSTSPAN_TOKEN" \
  "$TRUSTSPAN_ORIGIN/api/v1/trust-settings/$TRUSTSPAN_TARGET/issuer-renewal?operation=evidence&id=$TRUSTSPAN_RENEWAL_JOB_ID" \
  -o renewal-completion.json
node src/trust-verify.mjs certificate-renewal-completion renewal-completion.json verification.json
```

The result includes both certificate fingerprints and their validity periods. The verifier checks the two schedule expiries against the signed certificates and recalculates the due and escalation times. `deadlineMet` says whether the schedule advanced before the predecessor certificate's actual expiry. When a lifetime limit is configured, the verifier also checks it against the signed replacement and reports `replacementLifetimeLimitMet`. The nested issuer report proves that the replacement was in use and that the required workflow checks passed at advancement. Jobs completed before signed records were introduced have no completion artifact. [Packaged shorter-lifetime fixture](candidate-package.md#verify-a-shorter-certificate-lifetime)

The completion verifier derives timings from the approval acceptance, observed issuer result, retained probes, application and verifier receipts, and schedule advancement. It reports when the first retained probe was observed, when the first and last required probes were received, when the latest required evidence was available, and when the owner advanced the schedule. Older completion exports may lack the first and last probe receipt fields. It reports the number of required probes and receipts used in that calculation. An interval whose evidence timestamp falls outside the issuance-to-advancement window is Unknown. [Certificate delivery measures](certificate-deployment-plan.md#what-to-measure)

This release queues approval requests with human dispatch. Automatic signing or deployment under preapproval requires staged qualification of the exact issuer and destination pair.

### Inspect Cloudflare edge certificates

In **Trust setup → DNS providers**, edit the Cloudflare connection and enable **Collect Cloudflare edge certificates**. Give its zone-scoped read token **SSL and Certificates Read** in addition to the existing zone and DNS read permissions. Refresh the connection and open **Cloudflare edge certificates** under the enrolled zone to review pack status, in-zone hostnames, issuer, and reported expirations. Alongside it, linked DNS workflow paths show the fingerprint from fresh signed client observations. Edge inventory can be unverified while DNS collection succeeds. [Cloudflare certificate-pack list](https://developers.cloudflare.com/api/resources/ssl/subresources/certificate_packs/methods/list/)

Uploaded custom certificate inventory adds the signature algorithm, reported priority and expiration. Its coverage is tracked independently of managed packs and DNS. Free and Pro zones show that custom certificates require Business or Enterprise. [Cloudflare custom certificate availability](https://developers.cloudflare.com/ssl/edge-certificates/custom-certificates/)

Set `TRUSTSPAN_DIGICERT_ACTION_EVIDENCE` before running `node test/control/issuer-actions.mjs` to retain signed snapshots. The fixture uses simulated CertCentral responses and a disposable CA with actual HTTPS clients and CRL enforcement. Live CertCentral tenant qualification is open.

### Monitor AWS Certificate Manager certificates

Give the coordinator AWS workload credentials that can assume a read role registered for the target. Set `TRUSTSPAN_AWS_ACM_ROLES` to a JSON object keyed by target ID, with entries containing `roleArn` and an optional `externalId`. Helm accepts the same map in `trustIntegrations.awsAcmRoles`. Allow certificate discovery with `acm:ListCertificates` when needed. Scope `acm:DescribeCertificate` and `acm:GetCertificate` to the certificates the role will monitor. The console uses the registered role without collecting access keys. [AWS ACM authorization reference](https://docs.aws.amazon.com/service-authorization/latest/reference/list_acm.html) · [AWS STS AssumeRole](https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html)

In **Trust setup → Issuer lifecycle**, add an AWS Certificate Manager connection. Choose the approved role and Region, then discover certificates or enter their exact ARNs. Each connection polls up to sixteen explicitly enrolled certificates. The view displays issuance and renewal state and distinguishes unavailable leaf evidence from a verified provider record. Trustspan compares the serial and validity of the public ACM leaf with the metadata before matching the fingerprint to signed client observations and workflow owners. [ACM ListCertificates](https://docs.aws.amazon.com/acm/latest/APIReference/API_ListCertificates.html) · [ACM DescribeCertificate](https://docs.aws.amazon.com/acm/latest/APIReference/API_DescribeCertificate.html) · [ACM GetCertificate](https://docs.aws.amazon.com/acm/latest/APIReference/API_GetCertificate.html)

Trustspan retains recent prior leaves to show when ACM changed the certificate while a client still sees the old one. A managed renewal failure, provider-reported compromise, and client rejection retain separate evidence. Relevant alerts route to the owners of matching monitored paths. Live AWS tenant qualification remains open.

### Monitor Azure Key Vault certificates

In **Issuer lifecycle**, add an **Azure Key Vault** connection. Allowlist the exact public-cloud vault HTTPS origin and enter the Microsoft Entra tenant ID, application ID, and client secret. For a vault using Azure RBAC, grant the application `Microsoft.KeyVault/vaults/certificates/read` at the vault scope. For the access-policy model, grant certificate Get and add certificate List for discovery. The connector uses client credentials to request a bearer token for Azure Key Vault and reads the public certificate endpoint. [Azure authorization](https://learn.microsoft.com/en-us/azure/key-vault/certificates/certificate-access-control) · [Public certificate API](https://learn.microsoft.com/en-us/rest/api/keyvault/certificates/get-certificate/get-certificate)

Leave the certificate names blank for discovery, or enroll specific names. The console compares the current public leaf with up to three previously observed fingerprints per name. When the latest version is disabled or a monitored path still serves a prior leaf, the workflow owner can receive a finding. A missing named certificate or a capped discovery lowers coverage. Trustspan reads Key Vault certificate operation status during each refresh. The console shows new requests that have no public certificate yet, along with pending, completed, canceled, failed, and unverified states. A failed request with a provider request ID can alert owners of monitored paths that match the current public certificate. A second failed request can alert again. The connector keeps the last verified leaf visible when operation status is unavailable and marks coverage partial. [Azure certificate operation status](https://learn.microsoft.com/en-us/rest/api/keyvault/certificates/get-certificate-operation/get-certificate-operation)

Issuer-side revocation and compromise require separate evidence. Run `node test/control/azure-key-vault.mjs` to reproduce the local OAuth and vault fixture. Live Azure tenant qualification remains open.

### Approve renewal using an integrated Key Vault issuer

Under **Issuer lifecycle**, open **Enable Key Vault certificate actions** and enroll a separate Entra application with certificate create access to the intended Key Vault certificates. Pin the issuing CA certificate. Open the current certificate and choose **Request Key Vault renewal**. Trustspan binds the request to the current version, the saved issuance policy, current tags, and the monitored workflow locations. The policy must use an integrated certificate authority. [Azure Key Vault renewal](https://learn.microsoft.com/en-us/azure/key-vault/certificates/overview-renew-certificate)

After independent approval, the operator can submit the renewal. If the request is still pending or its response was lost, **Check Key Vault issuance status** reads back the result. Trustspan correlates the new version to the request and checks the issuing CA and certificate identity. The renewal report confirms client recovery when all affected locations pass fresh signed workflow checks with the issued certificate. Live Azure tenant qualification remains open.

### Renew through an external certificate authority

Enroll the same Key Vault certificate action access with certificate create permission. The Key Vault policy must use the external issuer setting (`Unknown`), generate a new key, and declare the maximum validity period. Request and approve renewal of the existing certificate. When the console shows **Awaiting signed certificate**, the requesting operator can download the CSR and submit it to the external CA. The private key stays in Key Vault. [Key Vault renewal with a nonintegrated CA](https://learn.microsoft.com/en-us/azure/key-vault/certificates/overview-renew-certificate)

Upload the CA-signed PEM leaf. Trustspan checks the pinned issuer, subject and DNS names, key usages, and pending CSR key. Request a separate approval for the exact leaf fingerprint, then merge it into Key Vault. If the merge response is lost, **Check Key Vault issuance status** reads back the approved version without repeating the merge. The signed report captures both approvals, the issued version, and the affected clients' checks. If Key Vault's initial CSR response is lost before Trustspan records a request ID, handle that pending operation directly in Azure. Live tenant qualification remains open. [Key Vault certificate merge API](https://learn.microsoft.com/en-us/rest/api/keyvault/certificates/merge-certificate/merge-certificate)

### Approve retirement of a Key Vault certificate version

Under **Issuer lifecycle**, open **Enable Key Vault certificate actions**. Enroll a separate Entra application in the same tenant with certificate update access to the intended Key Vault certificates. Pin the issuing CA certificate. Refresh the source, open the earlier version, and request a disable action against its current replacement. Trustspan includes known enrolled paths that previously used the old leaf or still have a matching topology association. Each affected location must pass a fresh signed workflow check with the exact replacement version's public certificate before dispatch. [Azure Key Vault certificate version updates](https://learn.microsoft.com/en-us/rest/api/keyvault/certificates/update-certificate/update-certificate)

Independent approval covers the old version and fingerprint, the replacement, the affected paths, and the reason for the change. Trustspan updates the approved certificate object's enabled attribute and reads it back with the inventory credential. If the write response is lost, use **Check Key Vault version status** to reconcile it. A fresh signed check at each affected location confirms the replacement still works after read-back. Key and secret versions, copies already deployed to clients, and CA revocation have their own controls. Live tenant qualification remains open.

### Approve an ACM renewal

Register a separate role for the same AWS account with `TRUSTSPAN_AWS_ACM_WRITE_ROLES` or Helm `trustIntegrations.awsAcmWriteRoles`. Scope `acm:RenewCertificate` to the enrolled certificate ARNs. In **Issuer lifecycle**, enable ACM renewal actions, select that role, and pin the issuing CA certificate. ACM requires a previously exported certificate for forced renewal. It charges a fee for forced renewal of exportable public certificates. [ACM authorization reference](https://docs.aws.amazon.com/service-authorization/latest/reference/list_acm.html) · [Force certificate renewal](https://docs.aws.amazon.com/acm/latest/userguide/force-certificate-renewal.html)

An operator requests renewal against the exact ARN and current leaf fingerprint for a monitored, owned workflow. An independent approver signs the request. Before dispatch, Trustspan rechecks the provider record, eligibility, role, pinned issuer, and affected workflows. ACM owns the issuance and key management. The request uses the existing ARN, so coordinate other writers during the change window. [ACM RenewCertificate](https://docs.aws.amazon.com/acm/latest/APIReference/API_RenewCertificate.html)

If the submission response is lost, **Check ACM renewal status** reads the approved ARN without sending another renewal request. Trustspan confirms a replacement when the public leaf changes, extends validity, and preserves the approved names, issuer, and usages. Fresh signed checks must then see that exact fingerprint and complete the workflow at every approved location. Download the signed issuer report and verify it with `node src/trust-verify.mjs issuer-action-report report.json verification.json`. Run `node test/control/aws-acm.mjs` with `TRUSTSPAN_ACM_RENEWAL_EVIDENCE` set to save the fixture report. Live AWS tenant qualification remains open.

### Revoke an ACM predecessor through AWS Private CA

For a private ACM certificate, enable AWS Private CA revocation under the issuer’s action settings. Enter the exact CA ARN and the operator-allowlisted HTTPS URL for the CRL distribution point in the issued leaf. Use the enrolled CA certificate and add `acm-pca:RevokeCertificate` scoped to that CA ARN on the separate action role. AWS partitions require the issuing distribution point on the CRL to match the leaf. [AWS Private CA revocation API](https://docs.aws.amazon.com/privateca/latest/APIReference/API_RevokeCertificate.html) · [AWS Private CA CRL configurations](https://docs.aws.amazon.com/privateca/latest/userguide/crl-planning.html)

From a verified private ACM renewal, propose revocation of the prior fingerprint and serial. An independent approver signs the CA, serial, reason, and affected paths. Trustspan checks the replacement at each approved location before dispatch and confirms the issuer action when the signed CRL lists the exact serial and reason. A fresh signed check must show that the replacement works and the retired certificate is rejected at each approved location. AWS publication delays can leave the action awaiting confirmation. Live AWS tenant qualification remains open.

### Revoke an exported public ACM certificate

Select **Enable revocation for exported public ACM certificates** in the ACM action settings. Enroll both ARNs under the same source and pin their issuing CA. The inventory role needs `acm:SearchCertificates` to verify that AWS reports the old leaf as previously exported. The separate action role needs `acm:RevokeCertificate` scoped to the ARNs eligible for revocation. ACM requires a previously exported certificate and no AWS service associations. ACME-issued certificates have their own revocation endpoint. [ACM revocation](https://docs.aws.amazon.com/acm/latest/APIReference/API_RevokeCertificate.html) · [ACM ACME issuance](https://docs.aws.amazon.com/en_en/acm/latest/userguide/acm-acme-issuance.html)

From the current public certificate, select **Request public ACM revocation** and choose the replacement on a separate ARN. Enter the allowlisted HTTPS CRL URL corresponding to the predecessor’s distribution point. Trustspan verifies the predecessor fingerprint, the replacement key and names, and fresh signed checkout evidence from every affected location. Independent approval authorizes the exact ARN and reason. Trustspan performs a single write and reconciles uncertain responses through ACM status and the signed issuer CRL. Recovery requires a fresh successful check with the exact replacement and rejection of the old leaf. Run `node test/control/aws-acm.mjs` with `TRUSTSPAN_PUBLIC_ACM_REVOCATION_EVIDENCE` set to save the simulated AWS and loopback client report.

### Monitor a Google Cloud CA Service pool

In **Issuer lifecycle**, open **Add Google CA issuer connection**. Enter the project ID, location, pool ID, and service account email, then upload that account's JSON key. The coordinator encrypts the credential and exchanges its signed assertions only at Google's token endpoint. Grant the service account `privateca.certificates.list` on the enrolled pool. Configure the refresh interval and renewal warning for the workflow. [Google CA Service list API](https://docs.cloud.google.com/certificate-authority-service/docs/reference/rest/v1/projects.locations.caPools.certificates/list) · [Google service account authorization](https://developers.google.com/identity/protocols/oauth2/service-account)

Trustspan matches public certificate fingerprints to enrolled workflow paths. It routes provider-reported revocation and key-compromise findings to the path's support group. **Download signed Google CA report** exports the pool, coverage, fingerprints, and known workflow associations. A truncated or unreachable page produces partial coverage. A failed refresh leaves previously collected evidence marked stale. This connection reads certificate inventory. The client checks on the workflow continue to measure acceptance and application outcome.

For an Enterprise CA pool with CRL publication enabled, open **Enable Google CA revocation**. Pin the issuing CA certificate and enroll a separate action service account and JSON key. Grant the inventory account `privateca.certificates.get` for exact read-back, and the action account `privateca.certificates.update` on the intended scope. Choose the exact predecessor and replacement from the same issuing CA and supply the predecessor's allowlisted issuer CRL URL. Independent approval binds both fingerprints, the resource names and revocation reason. Before submission, the replacement must pass from every affected client location. Reconciliation reads Google CA state and the signed issuer CRL. A recovered workflow requires new checks that complete the operation with the replacement and reject the old leaf. [Google CA Service revocation API](https://docs.cloud.google.com/certificate-authority-service/docs/reference/rest/v1/projects.locations.caPools.certificates/revoke) · [Google CA Service CRL publication](https://docs.cloud.google.com/certificate-authority-service/docs/revoking-certificates)

To issue a replacement, enable **Allow Google CA replacement issuance** on the action connection. Grant the inventory service account `privateca.caPools.get` and access to read the existing template when one applies. Grant the write service account certificate creation and template use where required. Upload a signed PEM CSR for a new key with the predecessor's subject and DNS names, choose a lifetime from 24 to 2,160 hours, and request approval. Trustspan pins the issuing CA, pool policy, template, CSR and generated resource name. After dispatch, it verifies the public key, identities, validity, and exact issuer against the approved request. Download the issued PEM and deploy it with the private key generated for the CSR. The prior leaf stays in service until the separately approved retirement workflow is completed. [Google CA Service issuance API](https://docs.cloud.google.com/certificate-authority-service/docs/reference/rest/v1/projects.locations.caPools.certificates/create)

### Inventory and retire ACME certificates

In **Issuer lifecycle**, open **Add ACME issuer connection**. Enter an allowlisted HTTPS directory URL, the account URL, its public key SHA-256 digest, and its PEM private key. Use the SHA-256 digest of the DER-encoded public SubjectPublicKeyInfo. Enroll the exact certificate URLs returned for orders from that account. Trustspan encrypts the account key and uses signed reads to collect those certificates. The inventory records the leaf returned by ACME. A verified revocation comes from issuer revocation evidence. [ACME certificate retrieval](https://www.rfc-editor.org/rfc/rfc8555.html#section-7.4.2)

In **Enable ACME revocation**, pin the issuing CA certificate. Select the predecessor and a separately issued replacement with the same subject and DNS names and a different key. Enter an allowlisted HTTPS CRL URL that matches the predecessor’s distribution point. An independently signed approval covers the exact leaf and reason. Trustspan checks every affected location before dispatch, reconciles uncertain responses by reading the signed CRL, and requires a fresh passing check and rejection of the old certificate from every affected location. Run `node test/control/acme-retirement.mjs` to replay the protocol and loopback TLS fixture. Live ACME issuer qualification remains open. [ACME revocation](https://www.rfc-editor.org/rfc/rfc8555.html#section-7.6)

### Watch public certificate transparency

Enroll the public hostname in the DNS policy of an owned, monitored workflow path. In **Issuer lifecycle**, select **Watch certificate transparency**, choose the hostname, and enter a CT Search API key. Add the expected public-key SHA-256 digests or approved CT TBSCertificate digests. The coordinator queries the exact hostname and matching wildcard names at the fixed CT Search endpoint. The scope excludes subdomain discovery. [CT Search API](https://sslmate.com/help/reference/ct_search_api_v1)

An issuance outside the recorded policy sends an event to the current owners of the linked workflow paths. The console shows whether a fresh passing workflow check saw the exact certificate fingerprint. A log entry can precede deployment, and a precertificate can have a different fingerprint from the final certificate. Unexpected issuance is a policy finding. Client checks determine whether trust or the business operation failed.

Use **Record as expected issuance** after reviewing the digest. This retains the scan cursor and the reviewed evidence. The source shows partial coverage while it reads pages and stale coverage during an outage, preserving the last observations. Download the signed snapshot to verify the recorded policy and findings offline. The coordinator attests to what the feed returned. Run `node test/control/certificate-transparency.mjs` to replay the fixture.

### Monitor Vault Transit keys

In **Trust setup**, choose **Managed keys**. An integration manager enrolls a named key with an allowlisted Vault HTTPS origin, the Transit mount, and its optional namespace. Use a token with `read` access to the named key's metadata at `<mount>/keys/<key-name>`. Set the refresh interval or use **Refresh key inventory**. Trustspan reads versions, supported operations, and the provider's minimum verification or decryption version. [HashiCorp Vault Transit API](https://developer.hashicorp.com/vault/api-docs/secret/transit)

For supported asymmetric signing keys, Trustspan calculates SHA-256 over the DER-encoded public SubjectPublicKeyInfo and the RFC 7638 JWK thumbprint. An enrolled signed-webhook, federation, or artifact verifier can report either identifier as lowercase hexadecimal in `credentialSha256`. The console links current verifier evidence to the observed key version and the current workflow owner. Integration managers can link or remove verifier paths manually. Those links help route provider changes while client evidence remains unverified. [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638)

Changes to the latest version, verification floor, or provider coverage route to the owners of linked workflow paths. When Vault stops returning a previously observed version, Trustspan retains its fingerprint with a historical label. A provider floor change and a rejected customer request are separate observations. The CycloneDX export includes portable public-key references, collection coverage and dependencies tied to accepted signed verifier decisions. Replay the local signing and Teams fixture with `node test/control/managed-keys.mjs`. Set `TRUSTSPAN_MANAGED_KEY_EVIDENCE` to retain the snapshots, portable inventory and independently verifiable recovery report.

#### Approve signing-key rotation and retirement

Enroll a dedicated, non-exportable Ed25519 or ECDSA Vault-managed signing key with automatic rotation disabled. Coordinate its writes through Trustspan. Under **Managed keys**, an integration manager can enable rotation or retirement with a separate write token. Grant `update` on the named key's `/rotate` endpoint only if rotation is enabled. If retirement is enabled, grant `update` on the named key's `/config` endpoint and require and allow only `min_decryption_version` and `min_encryption_version` on that policy path. In Transit these parameters set the verification and signing floors for signing-only keys. [Vault Transit endpoints](https://developer.hashicorp.com/vault/api-docs/secret/transit) · [Vault ACL parameter constraints](https://developer.hashicorp.com/vault/docs/concepts/policies#parameter-constraints)

The operator requests the change. The proposal pins the exact provider connection, key versions, workflow policies, required observer locations and the current owners. An independent approver signs the exported proposal. Before the provider write, the coordinator rechecks the last approved version, current scope and approval freshness.

~~~powershell
node src/trust-key-approve.mjs key-approval-request.json approver.pem > signed-key-approval.json
~~~

Rotation creates the next version and preserves the existing floors. Retirement disables signing and verification for the oldest enabled version inside Vault. Every affected location needs a fresh successful operation authenticated by the exact successor and an enrolled negative control for the old key. A lost or ambiguous response leaves the action in read-back. Vault has no per-request compare-and-swap on these endpoints. Use the dedicated write policy and pause other writers for keys managed through Trustspan.

The console records the provider's observed state separately from external verifier evidence. After retirement read-back, every affected location must show a fresh successful successor operation and rejection of the exact old key. Set `TRUSTSPAN_MANAGED_KEY_ACTION_EVIDENCE` when replaying the managed-key fixture to retain those signed reports.

~~~powershell
node src/trust-verify.mjs managed-key-action-report key-action.json verification.json
~~~

### Discover and monitor AWS KMS keys

Give the coordinator AWS workload credentials that can assume the inventory role for each enrolled target. Set `TRUSTSPAN_AWS_KMS_ROLES` to a JSON object that maps target IDs to lists of `roleArn` entries. A role entry can include an `externalId` required by the role's trust policy. Helm accepts the same map in `trustIntegrations.awsKmsRoles` and can add workload identity annotations through `serviceAccountAnnotations`. The console uses the deployment's role enrollment, so operators do not enter access keys. [AWS SDK credential providers](https://docs.aws.amazon.com/sdk-for-javascript/v3/developer-guide/migrate-credential-providers.html) · [AWS STS AssumeRole](https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html)

Give the inventory role `kms:DescribeKey` for the monitored customer-managed keys and `kms:GetPublicKey` for their asymmetric signing public keys. Grant `kms:ListAliases` through IAM with resource `*` if you want discovery. Include predecessor key ARNs in the read policy when you monitor an alias through a change. Trustspan reads the public key by ARN after resolving the alias, so an alias-only IAM condition can restrict that read. [AWS alias permissions](https://docs.aws.amazon.com/kms/latest/developerguide/alias-access.html) · [AWS DescribeKey](https://docs.aws.amazon.com/kms/latest/APIReference/API_DescribeKey.html) · [AWS GetPublicKey](https://docs.aws.amazon.com/kms/latest/APIReference/API_GetPublicKey.html)

In **Trust setup → Managed keys**, open **Add AWS KMS key**. Select the role and Region, then use **Discover aliases** with a customer alias prefix or enter an exact key ARN. The preview scans up to 500 alias records in the enrolled account and Region and marks partial coverage. An alias connection tracks the resolved ARN and reads the state of up to eight previously observed keys each refresh. You can link a verifier path manually when your signed evidence is unavailable.

Trustspan routes an alias change, provider state change or lost coverage to the workflow owners it can identify. Verify client behavior independently after the provider change. Disabling a key in KMS controls operations at KMS. A client that already trusts the public key can still verify a signature outside KMS. The CycloneDX export records provider coverage and opaque key references. Replay with `node test/control/aws-kms.mjs`. Set `TRUSTSPAN_AWS_KMS_EVIDENCE` to retain the fixture snapshots, action reports and signed checkout incident. Live AWS tenant qualification remains open. [AWS asymmetric keys and public key use](https://docs.aws.amazon.com/kms/latest/developerguide/asymmetric-key-specs.html)

#### Approve a KMS alias cutover or predecessor retirement

Enroll a customer alias and use a separate action role in the enrolled account. Set `TRUSTSPAN_AWS_KMS_WRITE_ROLES` or Helm `trustIntegrations.awsKmsWriteRoles` with the same target-to-role structure as inventory. Grant `kms:UpdateAlias` on the exact alias and both approved physical keys as required by AWS IAM and the key policies. For retirement, grant `kms:DisableKey` on the eligible predecessor ARNs. The inventory role needs `kms:ListAliases` to confirm that the predecessor has no other aliases. Coordinate other writers during the change because AWS applies alias updates with eventual consistency and provides no compare-and-swap parameter. [AWS UpdateAlias](https://docs.aws.amazon.com/kms/latest/APIReference/API_UpdateAlias.html) · [AWS DisableKey](https://docs.aws.amazon.com/kms/latest/APIReference/API_DisableKey.html) · [AWS alias permissions](https://docs.aws.amazon.com/kms/latest/developerguide/alias-access.html)

Under **Managed keys**, enroll the action role on the alias. An operator requests a cutover to the exact successor ARN. The request binds both public-key fingerprints, signing algorithms, workflow paths, owners and verifier locations. Both keys must be distinct enabled customer-managed signing keys in the same account and Region with identical key specifications and signing algorithms. The approver signs the exported request with `trust-key-approve.mjs`. A lost write response leaves the action in reconciliation. The controller reads back the alias target before reporting the KMS state and independently checks the workflow's accepted successor.

Retirement uses a separate approved request referencing the observed cutover. Every affected location must show a fresh successful operation with the successor and have an enrolled negative control for the predecessor. An AWS alias still pointing to the predecessor holds retirement. After the exact predecessor is disabled in KMS, fresh success with the replacement and explicit rejection of the old key are required at every affected verifier location. Download the managed-key action report to verify those states offline.

### Run the Windows certificate collector

On a domain-connected Windows runner with PowerShell 7 and access to the CA query interface, use the runner’s approved Windows identity. Discover enterprise CAs and their published template names. [Microsoft enterprise CA directory configuration](https://learn.microsoft.com/en-us/troubleshoot/windows-server/certificates-and-public-key-infrastructure-pki/no-certificate-templates-be-found)

~~~powershell
pwsh -File src/trust-adcs-collector.ps1 -Discover
~~~

In **Issuer lifecycle**, save the AD CS source and copy the collector enrollment JSON to the runner. Set `signingKeyFile` to an approved evidence key on the runner. If the JSON includes `coordinator`, set `origin` to the coordinator HTTPS origin and supply the enrolled target-scoped operator bearer through the environment variable named by `tokenEnv`. Schedule collection at the interval set on the CA source. Run one collection with the same Windows identity before scheduling it.

~~~powershell
pwsh -File src/trust-adcs-collector.ps1 -CAConfig 'ca.corp.example\Corp CA' |
  node src/trust-adcs.mjs C:\trustspan\adcs-collector.json
~~~

The collector reads public certificates, issued and revoked dispositions, and available database metadata. Its default window is up to 60 records per disposition. A capped result or a collection started above request ID 1 has partial coverage. If the CA can be read while directory templates are unavailable, template coverage appears as unverified. The coordinator joins observed public fingerprints to monitored workflows and routes reported compromises and revocations to their current owners. This inventory covers issuance records. Client-side probes supply evidence of the certificate deployed on a workflow path.

Under **Service and certificate map**, enroll the Windows DNS hostname and its associated service. Copy the **Windows store collector enrollment** JSON onto that host. Schedule the collector with the scoped observer key and operator credential used for that target.

~~~powershell
pwsh -File src/trust-windows-store.ps1 |
  node src/trust-windows-store.mjs C:\trustspan\windows-store-collector.json
~~~

This collector reads public certificates from `LocalMachine\My` and `LocalMachine\Root`. The map tracks freshness for each enrolled host, links fingerprints to the associated service, and uses them to identify potential workflow exposure. Installation, issuer status and a client-observed certificate are distinct evidence sources.

### Discover Windows hosts and find certificates still in use

Open **Trust setup → Windows fleet**. An integration manager enrolls a directory DNS domain, search base and directory signing key. Export the collector configuration to a domain-joined runner and set its target-scoped collector bearer and signing key. The runner reads enabled AD computer accounts with DNS names from the selected subtree, capped at 500 entries per scope. A target can enroll up to 48 scopes. Split large estates across nonoverlapping AD subtrees. Use hostname search across scopes, or open a scope to review and enroll up to 50 selected hosts at a time. Search returns 25 results per page and shows whether directory evidence is current, partial, or stale. It reports unavailable or partial coverage when applicable. [Microsoft DirectorySearcher](https://learn.microsoft.com/en-us/dotnet/api/system.directoryservices.directorysearcher)

~~~powershell
pwsh -File src/trust-windows-directory.ps1 -Domain corp.example -SearchBase 'OU=Web,DC=corp,DC=example' |
  node src/trust-windows-fleet.mjs C:\trustspan\windows-directory.json
~~~

Review discovered hostnames. Exact ServiceNow CI or enrolled workflow DNS name matches suggest a service. The operator can correct the suggested service or choose one for an unmatched host. Select a target-enrolled signing key for each host and enroll up to 50 at once. The console provides per-host collector configuration when the batch completes. In the enrolled host view you can correct an existing association and reissue the collector configuration.

~~~powershell
pwsh -File src/trust-windows-store.ps1 -InspectIis -ProbeIis |
  node src/trust-windows-store.mjs C:\trustspan\windows-host.json
~~~

Run on the host with read access to its machine certificate stores and IIS configuration. **InspectIis** reads HTTPS bindings. **ProbeIis** additionally attempts a local TLS handshake on addresses assigned to that machine or on loopback, with the configured server name when available. The collector defaults to at most 32 bindings and 12 listeners probed per collection. Missing or unprobed certificates remain unverified. The local handshake records the presented public leaf. The workflow's enrolled client probes still decide customer trust and recovery. [Microsoft IIS binding model](https://learn.microsoft.com/en-us/dotnet/api/microsoft.web.administration.binding.protocol?view=iis-dotnet)

Search by the previous certificate's SHA-256 fingerprint to see which stores still contain it, which IIS bindings point to it, and which local TLS listeners still serve it. The fleet report pages include up to 50 host enrollments and keep signed evidence for each host. Verify a downloaded page using `node src/trust-verify.mjs windows-fleet-report report.json verification.json`. The fixture uses directory and IIS configuration data with real loopback TLS. End-to-end domain and IIS service qualification is deferred.

### Inspect WinRM HTTPS certificates

Use the same pinned host signing key and Windows store collector. Pass `-InspectWinRm` to read local HTTPS listener configuration and `-ProbeWinRm` to observe the certificate presented at a reported local listener address. For a host running both services, combine the IIS and WinRM flags in one collection. The collector records the configured certificate fingerprint from the machine's Personal store, whether the listener is enabled, the address and port, and the public fingerprint returned by the optional TLS handshake. [Microsoft WinRM HTTPS configuration](https://learn.microsoft.com/en-us/troubleshoot/windows-client/system-management-components/configure-winrm-for-https)

In **Windows fleet**, look up the certificate fingerprint to see which WinRM HTTPS listeners are configured for it or still present it. The signed report shows the probe address when the handshake succeeds. A disabled listener skips the handshake. Unreadable certificates and unreachable or unsupported listener addresses appear as coverage gaps. The workflow's client probes still verify end-to-end trust. Replay the simulated WinRM configuration and real local TLS fixture with `TRUSTSPAN_TEST_WINDOWS_TLS_HELPER=1` and `node test/control/windows-fleet.mjs`. Live Windows domain validation remains open.

### Inspect AD DS LDAPS and Global Catalog certificates

On an enrolled Windows domain controller, add **ProbeAdDs** to the host collector. It opens the NTDS Personal store read-only and samples the certificates served on local LDAPS and Global Catalog TLS. It records ports 636 and 3269 independently. An unavailable port, including 3269 on a domain controller without a local Global Catalog listener, appears as unverified. [Microsoft AD DS certificate selection](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/configure-ldap-signing-certificates)

~~~powershell
pwsh -File src/trust-windows-store.ps1 -ProbeAdDs |
  node src/trust-windows-store.mjs C:\trustspan\windows-host.json
~~~

In **Windows fleet**, search by SHA-256 fingerprint to see which enrolled controllers still hold or serve the certificate. The signed report includes the NTDS store and the certificate presented on each observed local endpoint. Use separate client evidence to assess client trust. The collector makes no certificate changes. [Signed fixture report](../site/evidence/windows-ldaps-checkout.json)

### Verify LDAPS from enrolled client locations

In **Trust health**, open the workflow and expand **Observer locations** for its required directory path. Enroll at least one location and signing key, and enter the exact domain controller URL in **LDAPS endpoint**. Use port 636 for LDAPS or 3269 for a Global Catalog listener. Use a separate required path for each endpoint you need to verify.

Run the workflow probe from each location with the usual target, workflow revision, path, live policy and pinned observer settings. Set the probe URL to the enrolled endpoint and use the directory operation below. Provide the trust bundle used by the client as needed. Add the expected certificate fingerprint before verifying a planned rotation.

~~~json
{
  "url": "ldaps://dc.corp.example:636",
  "operation": "ldaps-root-dse",
  "vantage": "branch-office",
  "caFile": "directory-roots.pem",
  "disallowedIdentities": []
}
~~~

Set `trustAnchorSha256` to the lowercase SHA-256 fingerprint of a root or intermediate CA and set `caFile` to a PEM containing that CA alone. Trustspan records the CA separately from the presented certificate after a fresh, authorized handshake at the enrolled hostname and port. The fingerprint appears in signed workflow health, CA consumer impact, the directed trust graph, and workflow-scoped CBOM. If the root DSE response fails, the workflow stays broken even though the CA dependency was observed. Exact CA use remains Unknown with a multi-CA bundle. The signed graph preserves that observer's coverage gap even when another observer confirms a dependency on the queried CA. Signed [TLS transition reports](#measure-cryptographic-transitions) verify the hostname and port for each LDAPS observer. If the TLS runtime omits the negotiated group, the report counts the key establishment as Unknown.

The probe verifies TLS and reads the AD DS root DSE without user credentials. It checks the reported hostname and the presence of a default naming context. It submits the health result and public certificate fingerprint without exporting the directory values. The workflow holds recovery until every required location passes the enrolled operation. The fixture covers TLS rejection, a directory response that points to the wrong host, and verified recovery. Live domain validation remains open. [Microsoft RootDSE attributes](https://learn.microsoft.com/en-us/windows/win32/adschema/rootdse) · [Signed client fixture](../site/evidence/windows-ldaps-workflow.json)

### Delegate AD CS issuance and renewal

Under the CA in **Issuer lifecycle**, refresh the signed inventory. In **Delegated AD CS enrollment**, select a published version 2 or later template. Pin its directory OID and the issuing CA certificate. Set the allowed DNS suffix, maximum lifetime and an enrolled action runner signing key. The domain-joined runner uses a Windows identity with enrollment rights for the selected template. Configure the template for server authentication with digital signature and optional key encipherment. Use the CA and template ACLs to enforce where the Windows identity may submit. [Microsoft template extension](https://learn.microsoft.com/en-us/windows/win32/api/certenroll/nn-certenroll-ix509extensiontemplate)

The requesting operator supplies a signed PKCS #10 CSR with DNS SANs and the issuance reason. Generate the key at the destination where it will be held. Each name on a new certificate needs a monitored workflow DNS policy. Renewal also takes the current public leaf, matches an issued predecessor from the same template, preserves the approved subject and DNS names, and requires a new key. The console lists the affected workflow owners and observer locations.

An independent approver downloads the request, signs it with `node src/trust-adcs-approve.mjs adcs-proposal.json approver-key.pem`, and uploads the result. The requesting operator queues the approved request. Copy the Windows runner configuration from the console, provide the target verification JSON and delegated action key, and set the target-scoped **collector** bearer named in the configuration. Restrict the runner state directory to the runner identity. The runner checks the coordinator signature, approval and CA signing certificate before submitting. [Microsoft Certificate Services request interface](https://learn.microsoft.com/en-us/windows/win32/api/certcli/nf-certcli-icertrequest-submit) · [Microsoft CA signing certificate lookup](https://learn.microsoft.com/en-us/windows/win32/api/certcli/nf-certcli-icertrequest-getcacertificate)

~~~powershell
node src/trust-adcs-runner.mjs submit C:\trustspan\adcs-runner.json '<action-id>'
node src/trust-adcs-runner.mjs retrieve C:\trustspan\adcs-runner.json '<action-id>' '<ca-request-id>'
~~~

The submission is claimable once. If AD CS returns pending or the response is lost, use the existing CA request ID from the runner receipt or CA records for read-only retrieval. The runner keeps its signed dispatch and result records locally. A retrieved leaf must match the CSR key, exact subject and SANs, template OID, approved usage and validity, and pinned CA. Deploy the public leaf using the application’s existing installation process. Trustspan verifies the result when every affected location observes that exact leaf and the monitored workflow passes.

Download the signed action report and run `node src/trust-verify.mjs adcs-action-report report.json verification.json`. Run `node test/control/adcs-actions.mjs` to exercise simulated CA dispositions, real X.509 issuance and loopback TLS. Set `TRUSTSPAN_ADCS_ACTION_EVIDENCE` to retain the signed reports. Live deployment against a Windows domain and template permissions remain to be qualified.

### Approve an IIS certificate deployment or rollback

Generate the renewal CSR in the destination machine context and keep its private key on that host. Complete the AD CS renewal, then collect signed Windows store and IIS evidence with `-InspectIis -ProbeIis`. In **Trust setup → IIS deployment**, select the enrolled host, named SNI HTTPS listener and issued renewal. The request ties the exact IIS listener, predecessor and replacement fingerprints, Windows signing key, and affected workflow owners to the approval.

An independent approver signs the downloaded request with `node src/trust-iis-approve.mjs iis-proposal.json approver-key.pem`. Once the operator queues it, run the action on the enrolled Windows host with PowerShell 7, the pinned host evidence key, a scoped collector bearer and the Windows permissions needed to manage that IIS binding. Restrict the runner's state directory to that Windows identity. Schedule changes to the selected listener so it has one writer during the change.

~~~powershell
node src/trust-iis-runner.mjs apply C:\trustspan\iis-runner.json '<deployment-id>'
node src/trust-iis-runner.mjs inspect C:\trustspan\iis-runner.json '<deployment-id>'
~~~

The runner rechecks the exact listener and current leaf before any write. If the replacement is missing from the machine store, Windows associates the issued leaf with its matching pending machine key. The runner verifies the certificate and private key association before updating the existing IIS SNI binding. Both leaves remain installed. [Microsoft certreq](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/certreq_1#certreq--accept) · [IIS HTTPS binding certificate hash](https://learn.microsoft.com/en-us/dotnet/api/microsoft.web.administration.binding.certificatehash?view=iis-dotnet)

The action is claimable once. After an uncertain or lost response, `inspect` collects signed read-back without executing a write. The console distinguishes the installed leaf, configured binding, locally served leaf, and client-observed workflow result. If a rollback is needed, refresh host inventory and request separate approval to bind the still-installed predecessor. Verify a downloaded report with `node src/trust-verify.mjs iis-deployment-report report.json verification.json`. The local fixture simulates AD CS and IIS writes and uses live loopback TLS for client verification. Windows domain and IIS write qualification is deferred.

### Approve a WinRM HTTPS certificate deployment or rollback

In **Trust setup → Windows certificate deployment**, choose a named, enabled WinRM HTTPS listener on port 5986 and an issued AD CS renewal. Run the action from the pinned host using a local console or a runner that can continue if a remote management session drops. The runner checks the configured predecessor and uses a local WSMan certificate thumbprint update. It holds on ambiguous listener configuration or an IIS HTTPS binding on the same port. The previous certificate stays installed for independently approved rollback. [Microsoft Set-WSManInstance](https://learn.microsoft.com/en-us/powershell/module/microsoft.wsman.management/set-wsmaninstance)

Verify the machine store, the configured binding, and the local listener with the signed host read-back. A passing client observation must be fresh and sign the exact WinRM hostname and port. Set `operation` to `wsman-identify` in the HTTPS probe configuration and point its URL at the enrolled WinRM endpoint, typically `https://host.example:5986/wsman`. The probe sends a read-only WS-Management Identify request and checks its SOAP response. [Microsoft WS-Management Identify](https://learn.microsoft.com/en-us/windows/win32/winrm/detecting-whether-a-remote-computer-supports-ws-management-protocol) The existing Windows runner and offline deployment report commands apply. Replay `node test/control/adcs-actions.mjs` to see a wrong-port check held, the approved WinRM endpoint verified, and the rollback verified. Live WinRM write qualification remains open.

### Approve an AD DS certificate deployment or rollback

In **Trust setup → Windows certificate deployment**, select **AD DS NTDS** on the enrolled domain controller and choose its issued AD CS replacement. Enrollment uses the controller’s exact hostname and a pinned host signing key. Confirm the LDAPS path on port 636 and the Global Catalog path on port 3269 where present. Every required path uses separately enrolled client observers and signing keys distinct from the host runner.

Before requesting approval, collect fresh host evidence with **ProbeAdDs**. The NTDS Personal store must hold a single predecessor, and the monitored local endpoints must serve it. Retain the predecessor and its private key in LocalMachine Personal. The independent approval pins the controller, both certificate fingerprints, and the affected workflow locations. Use the Windows deployment approval and runner commands above on the controller, with an identity allowed to manage the personal store for the NTDS service.

The runner compares the approved fingerprints and active TLS ports with the host immediately before updating the NTDS Personal store. It adds the issued certificate with its machine key association and removes the exact predecessor from the NTDS store, leaving both machine keys available. AD DS can detect the store update without a service restart. Use the runner’s read-only **inspect** operation after an uncertain result or while the service still serves the old certificate. A store with more than one candidate requires host reconciliation before another change. [Microsoft AD DS certificate selection](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/configure-ldap-signing-certificates) · [Windows certificate context copy](https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-certaddcertificatecontexttostore)

Recovery requires signed host read-back and fresh client checks for the exact approved certificate at every required endpoint. To restore the retained certificate, request a new independent approval against the installed replacement. The signed fixture verifies a stale Global Catalog listener and a rollback with missing client evidence. Live domain validation remains open. [Signed AD DS change and rollback fixture](../site/evidence/windows-adds-deployment.json)

### Monitor SSH host and user certificate trust

In **Trust health**, confirm a required path for SSH access. Expand **Observer locations**, enter the hostname and port as an SSH URL, and pin the user-signing CA. Choose either a host public key or the host-signing CA. The console accepts OpenSSH SHA-256 fingerprint display format or hexadecimal. The watcher configuration uses 64 hexadecimal characters. Enroll a separate signing key per required client location.

Use the existing workflow probe configuration and add the SSH fields below. Point each observer at the public host key and the locally held private key. Place its public user certificate alongside the key using OpenSSH’s conventional -cert.pub suffix. Use a dedicated restricted probe account. The OpenSSH client checks the pinned host and attempts user certificate authentication. It opens no shell, runs no remote command and sets up no forwarding. The client exports public fingerprints and the two decisions. [OpenSSH client options](https://man.openbsd.org/ssh_config.5)

~~~json
{
  "url": "ssh://gateway.corp.example:22",
  "operation": "ssh-user-certificate",
  "vantage": "automation",
  "user": "trust-observer",
  "hostKeySha256": "<host public key fingerprint in hex>",
  "userCaSha256": "<user-signing CA fingerprint in hex>",
  "hostPublicKeyFile": "host.pub",
  "userCertificateFile": "observer-key-cert.pub",
  "identityFile": "observer-key"
}
~~~

In **Trust setup → Cryptographic inventory**, review host verification and user certificate acceptance separately. A configured pin is visible before the first observation. Only fresh signed evidence creates a runtime dependency in the CycloneDX export. For a CA-backed host, set the host CA fingerprint and public key file with the `hostCaSha256` and `hostCaPublicKeyFile` settings. Use the hostname listed as a principal on the host certificate. The probe expects a valid host certificate signed by that CA. The CBOM tracks observed host certificate serials separately from their subject public keys. [SSH user certificate fixture](../site/evidence/ssh-workflow.json) · [SSH host certificate fixture](../site/evidence/ssh-host-ca.json) · [OpenSSH host trust](https://man.openbsd.org/sshd.8#SSH_KNOWN_HOSTS_FILE_FORMAT)

In the [Directed trust graph](#trace-directed-trust-across-service-boundaries), trace **Consumers** from an SSH host key, host CA, user CA, user certificate, or public-key algorithm. The signed graph shows the service and support group associated with each dependency. Host verification and user certificate acceptance have separate evidence. A configured pin without an accepted current check remains Unknown, including a user CA after user authentication is rejected. Select **All workflows in this target** to find other enrolled workflows that use the same CA. [TO-13 acceptance](trust-observability-spec.md#functional-requirements)

### Monitor DNS on a workflow path

Under **Service and certificate map**, enroll a DNS policy for an existing required path. Choose the endpoint hostname, its zone, and an A or AAAA record. Enter expected IP addresses if the approved answer set is fixed. Copy the displayed `dns` configuration into that path’s probe and run it from the network that uses the workflow. The probe uses the local system resolver by default. For DNSSEC assertions, enter the HTTPS DNS-over-HTTPS endpoint of an approved validating recursive resolver and require authenticated answers. The DNSSEC indicator records that resolver’s Authenticated Data assertion. [DNS over HTTPS](https://www.rfc-editor.org/info/rfc8484/) · [DNSSEC protocol modifications](https://www.rfc-editor.org/info/rfc4035/)

The probe connects to a checked address while keeping the original TLS hostname. Trust Health shows missing resolution, unexpected addresses, unverified resolution, and TLS rejection separately. A changed policy requires a new matching observation. DNS policies are scoped to monitored paths and have no DNS provider write access.

Under **Zone records and policy**, enable collection from the same trusted resolver to add signed SOA, nameserver, CAA and delegation signer records for the enrolled zone apex. An optional exact nameserver or CAA set flags drift. Select **Require authenticated DNSSEC delegation** to require a resolver-authenticated DS record. A configured zone policy mismatch blocks the positive trust check and surfaces as a policy violation. A resolver failure leaves the check unverified. [DNS delegation signer records](https://www.rfc-editor.org/rfc/rfc4034.html)

Select **Verify DNSKEY signatures against published DS records** to capture the child zone's DNSKEY and RRSIG answer from the enrolled validating resolver. The probe matches a published DS digest to its DNSKEY and verifies the signature over the full DNSKEY set. The coordinator and offline verifier repeat this check using the signed observation. The console shows the key tags that verified, so an operator can distinguish a successor that signs from a successor that is only published. This option supports ECDSA P-256 and P-384 with SHA-256 or SHA-384 DS digests. A required check becomes unverified when no published key can be verified. [DNSSEC validation](https://www.rfc-editor.org/rfc/rfc4035.html#section-5.3) · [ECDSA for DNSSEC](https://www.rfc-editor.org/rfc/rfc6605.html#section-4)

The same option reports which algorithms verify the workflow's direct A or AAAA records when the resolver returns their signatures. The probe checks the exact observed address set using zone keys from a DNSKEY set authenticated through a DS record of that algorithm. A resolver that returns only one valid signature supplies evidence for that algorithm. Alias and wildcard answers have no address signature proof in this check. The console reports missing proof separately from resolution and application health. [DNSSEC algorithm rollovers](https://www.rfc-editor.org/rfc/rfc6781.html#section-4.1.4)

Select **Check effective CAA for the workflow hostname** to look for the relevant CAA record set. The observer resolves aliases at each query and, when the answer is empty, climbs the original hostname's parent tree. The first non-empty set is the effective set. Optionally compare it with an exact set and require resolver-reported DNSSEC validation for every lookup. The signed check preserves the queried names, owner of the first matching set, and result. A mismatch blocks the checkout probe before the TLS connection. [CAA processing rules](https://www.rfc-editor.org/rfc/rfc8659.html)

### Discover Cloudflare DNS zones and compare resolver evidence

Open **Trust setup → DNS providers**. An integration manager enters the Cloudflare account ID and a token with Zone Read and DNS Read for the intended zones. Use **Find Cloudflare zones** to select entries or enter exact zone names and IDs manually. Select up to sixteen zones per connection. The coordinator refreshes enrolled zones independently, validates the returned account and zone, and stores the token through the encrypted integration store. [Cloudflare zone discovery](https://developers.cloudflare.com/api/resources/zones/methods/list/) · [Cloudflare DNS records](https://developers.cloudflare.com/api/resources/dns/subresources/records/methods/list/) · [Cloudflare DNSSEC](https://developers.cloudflare.com/api/resources/dns/subresources/dnssec/methods/get/)

The view lists provider A, AAAA, CNAME, NS, CAA and DS records, assigned nameservers, and DNSSEC configuration. The inventory scans up to 500 records per zone and identifies partial coverage. Cloudflare proxy settings and CNAMEs are shown explicitly so public IPs can be interpreted correctly. Proxied origin addresses and TXT contents stay out of the captured inventory.

An enrolled workflow DNS policy links the zone to the required path, observer location, and current support owner. The console puts fresh signed resolver findings next to the provider state. Provider changes and lost coverage can notify the workflow owner even while checkout still passes. Client trust and recovery continue to require fresh signed checks. Replay the inventory and incident with `node test/control/dns-providers.mjs` and the resolver and TLS scenarios with `node test/trust-dns.mjs`. Set `TRUSTSPAN_DNS_PROVIDER_EVIDENCE` to retain provider snapshots and a signed incident report.

### Approve a Cloudflare DNS value replacement

Under the enrolled zone, an integration manager enables **DNS write access** with a separate token scoped to that zone. The requesting operator opens **Provider records** and selects **Request value replacement** on an existing unproxied A, AAAA, or CAA record. The proposal pins the full record set before and after the change, the selected record ID, and each known affected workflow, owner, DNS policy, and observer location. For CAA it includes monitored descendants in the enrolled zone.

The independent approver reviews the scope under **DNS change requests**, downloads the proposal, and signs it with `node src/trust-dns-approve.mjs dns-proposal.json approver-key.pem`. After the approver uploads the signed approval, the requesting operator can execute. Trustspan stops before writing if the provider record set, access, or workflow scope changed. Coordinate the change window with other zone writers. The provider update has no conditional write guard, so a simultaneous external edit may occur between the last read and the write. [Cloudflare DNS record update](https://developers.cloudflare.com/api/resources/dns/subresources/records/methods/edit/)

Cloudflare read-back confirms the expected record set is visible. If the write response is lost, **Check Cloudflare result** only reads and keeps the request open until the expected set is observed. After read-back, the console waits for fresh signed client checks from every approved location. A and AAAA checks must see the exact address set. A CAA check must see the exact effective CAA set at the approved record owner. All required workflow checks must pass.

Download the signed report and run `node src/trust-verify.mjs dns-change-report report.json verification.json`. Set `TRUSTSPAN_DNS_CHANGE_EVIDENCE` when replaying the DNS provider fixture to capture reports before and after signed client verification. Live Cloudflare tenant qualification remains open.

### Discover and manage Route 53 hosted zones

Give the coordinator workload credentials that can assume the approved roles in a standard AWS account. Set `TRUSTSPAN_ROUTE53_READ_ROLES` to a JSON object keyed by Trustspan target, with entries containing `roleArn` and an optional `externalId`. Register separate write roles in `TRUSTSPAN_ROUTE53_WRITE_ROLES`. Each write entry also includes a `zones` array of permitted hosted zone IDs. The two roles must be in the same AWS account. Helm accepts the same maps in `trustIntegrations.route53ReadRoles` and `trustIntegrations.route53WriteRoles`. [AWS STS AssumeRole](https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html)

Allow the read role to discover account zones with `route53:ListHostedZones` when discovery is wanted. Scope the read role's hosted zone permissions to `route53:GetHostedZone`, `route53:ListResourceRecordSets` and, for public zones, `route53:GetDNSSEC`. Scope the action role's `route53:ChangeResourceRecordSets` to the exact enrolled zone resources. Route 53 IAM conditions can restrict that role to the approved record names, A, AAAA and CAA types, optionally DS for enrolled child zones, and the `DELETE` and `CREATE` actions. [Route 53 IAM permissions and condition keys](https://docs.aws.amazon.com/service-authorization/latest/reference/list_route53.html)

In **Trust setup → DNS providers**, select **Add Route 53 DNS connection**, choose the approved inventory role, and discover or manually enter the public or private hosted zones. Under **Workflow DNS zone associations**, select the correct source and hosted zone for each ambiguous or private DNS name. Enroll private resolver checks from the relevant client networks. Aliases and routing policies appear in inventory with their routing semantics and are excluded from direct address-set comparison. Public DNSSEC configuration and active signing-key DS records appear beside the signed delegation observations. Private zones show DNSSEC as inapplicable.

After an integration manager selects a scoped action role for the zone, request value replacement for an existing simple A, AAAA or CAA record. The same independent DNS approval and offline verifier apply. Route 53 receives one transactional batch that deletes the exact approved previous set and creates the replacement while preserving TTL and the other values. A stale predecessor causes the transaction to fail. If the write response is unavailable, **Check Route 53 result** only reads. Provider read-back, any submission receipt, and fresh signed client verification remain separate. [Route 53 transactional change batches](https://docs.aws.amazon.com/Route53/latest/APIReference/API_ChangeResourceRecordSets.html) · [Route 53 record listing and pending state](https://docs.aws.amazon.com/Route53/latest/APIReference/API_ListResourceRecordSets.html)

### Discover and monitor Azure DNS zones

Create a Microsoft Entra application with read access to the required Azure DNS and Private DNS resources. In **Trust setup → DNS providers**, select **Add Azure DNS connection** and enter the tenant ID, application ID, subscription ID, and application secret. Subscription discovery requires permission to list zones in the subscription. To use a narrower resource scope, enter each zone's full Azure resource ID and select its visibility. [Azure public zone discovery](https://learn.microsoft.com/en-us/rest/api/dns/zones/list) · [Azure private zone discovery](https://learn.microsoft.com/en-us/rest/api/dns/privatedns/private-zones/list?view=rest-dns-privatedns-2018-09-01)

Under **Workflow DNS zone associations**, select the exact cloud zone for ambiguous names and private resolver paths. Public zones include DNSSEC metadata when the application can read the zone's DNSSEC configuration. If that read fails, the console shows partial coverage alongside the available records. Azure alias targets appear in inventory without being treated as literal addresses. A provider change to a workflow's associated records can notify the workflow owner, while fresh signed resolver evidence shows what that client sees. Live Azure tenant qualification remains open. [Azure DNSSEC configuration](https://learn.microsoft.com/en-us/azure/dns/dnssec-how-to?tabs=sign-portal)

### Approve Azure DNS record-set changes

In the selected zone, open **DNS write access** and enter the application ID and secret for a separate Entra application in the same tenant. Grant that identity write access only to the intended zone and supported record types. Operators request the complete desired set and TTL under **Request record-set change**. Public and private zones support A and AAAA. Public zones also support CAA. Use independent approval to authorize the zone, prior ETag, existing values, and desired values. [Azure public record updates](https://learn.microsoft.com/en-us/rest/api/dns/record-sets/create-or-update?view=rest-dns-2018-05-01) · [Azure private record updates](https://learn.microsoft.com/en-us/rest/api/dns/privatedns/record-sets/create-or-update?view=rest-dns-privatedns-2018-09-01)

For an existing set Trustspan sends the reviewed ETag with the conditional write. A new set uses a create-only condition. Azure auto-registered records are monitored as provider-managed. The Azure fixture covers a concurrent change rejected by Azure, a lost response recovered through inventory without another write, and signed checkout verification after provider read-back. Additions and removals use the same approval flow. A full address-set removal remains client-unverified. Live Azure tenant qualification remains open.

For DNSSEC, enroll the public parent and its signed child and grant the action application access to write the parent DS set. Open **Publish child DNSSEC records** in the parent zone. Trustspan reads the active DS material from the enrolled child and preserves the existing delegation records and TTL. After publication, follow the retirement flow below. An Azure ETag change during the cache wait requires a new waiting period and review. These actions change the parent DS set. The child provider handles its signing keys. [Azure public DNSSEC delegation](https://learn.microsoft.com/en-us/azure/dns/dnssec-how-to?tabs=sign-portal)

### Monitor Windows DNS zone scopes

In **Trust setup → DNS providers**, select **Add Windows DNS connection**. Assign an enrolled evidence signing key to the domain-joined DNS server and enter its AD DNS domain and hostname. Enable discovery for AD-integrated forward zones and their scopes within the domain, or enter a specific zone and optional zone scope. Manual enrollment can also monitor a primary Windows DNS zone that uses a local zone file. Use **Workflow DNS zone associations** to select the exact server and scope for each monitored workflow. [Windows DNS zone scopes](https://learn.microsoft.com/en-us/powershell/module/dnsserver/get-dnsserverzonescope?view=windowsserver2025-ps)

Download the collector configuration from the connection. On the enrolled Windows DNS server, configure the path to the enrolled signing key and supply the target-scoped collector token through `TRUSTSPAN_WINDOWS_DNS_TOKEN`. Run these commands using an account with permission to read the intended Windows DNS zones. Schedule collection at the interval configured in the console.

```powershell
powershell.exe -NoProfile -File src/trust-windows-dns.ps1 -ConfigPath windows-dns-corp.json |
  node src/trust-windows-dns.mjs windows-dns-corp.json
```

The collector uses the DNS Server PowerShell module and reports A, AAAA, CNAME, NS, and CAA when returned by the provider. It caps each submission at 16 zone scopes and 1,500 supported records. Missing, partial, and expired observations remain visible in the console. If inventory stops arriving, the workflow owner receives a coverage-loss notification after two collection intervals. Use separate workflow paths when different client locations should resolve through different scopes. After editing a connection, download the new configuration before collecting again. Download the signed inventory and verify it with `node src/trust-verify.mjs windows-dns-report report.json verification.json`. Live domain qualification remains open. [Read Windows DNS resource records](https://learn.microsoft.com/en-us/powershell/module/dnsserver/get-dnsserverresourcerecord?view=windowsserver2025-ps)

### Approve a static Windows DNS address change

Open the intended zone scope in **DNS providers** and enable **DNS write access** using a separate enrolled runner signing key. Refresh the signed inventory and associate the scope with owned, monitored workflows. Use **Request record-set change** to edit the value or TTL of a single static A or AAAA record in an AD-integrated primary zone. The independent approver signs the downloaded request with `node src/trust-dns-approve.mjs dns-proposal.json approver-key.pem`.

Download the runner settings from the approved request. Run PowerShell 7 with the DNS Server module on the enrolled server under the Windows identity delegated to change the record. Protect the state directory and runner key. Set `TRUSTSPAN_WINDOWS_DNS_TOKEN` to a target-scoped collector bearer and supply the trusted coordinator verification file. Schedule the change so the record has one writer while the action runs and AD replication settles.

```powershell
node src/trust-windows-dns-runner.mjs apply C:\trustspan\windows-dns-runner.json '<change-id>'
node src/trust-windows-dns-runner.mjs inspect C:\trustspan\windows-dns-runner.json '<change-id>'
```

Before writing, the runner rechecks the exact server, scope, predecessor address and TTL. Drift or a delegation holds the write. If the result is unclear, use read-only inspection to reconcile it. The signed DNS change report records server read-back and the separate fresh resolver checks that verify client recovery. [Windows DNS record updates](https://learn.microsoft.com/en-us/powershell/module/dnsserver/set-dnsserverresourcerecord)

### Record sets and child DNSSEC publication

In either DNS provider, use **Request record-set change** on an enrolled zone with current, complete record inventory and write access. Enter a monitored A, AAAA or CAA name, load the current set, and enter every desired value and its TTL. An empty list requests removal of the set. The approved before and after sets capture membership and TTL. Cloudflare submits a single batch while individual records can propagate at different times. Route 53 uses exact-set deletion and creation in one transaction. Provider read-back verifies configured TTL. Fresh signed resolver and workflow checks verify what clients actually see and can still complete. A complete address-set removal remains client-unverified because it cannot also demonstrate a successful workflow against that address set. [Cloudflare DNS batches](https://developers.cloudflare.com/api/resources/dns/subresources/records/methods/batch/) · [Route 53 change batches](https://docs.aws.amazon.com/Route53/latest/APIReference/API_ChangeResourceRecordSets.html)

Use **Publish child DNSSEC records** on an enrolled public parent zone to add active DS records from an enrolled public child zone. The coordinator checks that the parent delegates to the child's current nameservers, and that the affected workflow paths require authenticated DNSSEC delegation checks. Publication preserves every existing DS record and its TTL. Signed checks must observe the exact expanded delegation and a healthy workflow to confirm client-side publication. [DNSSEC delegation signer records](https://www.rfc-editor.org/rfc/rfc4034.html)

To retire predecessor DS records in a same-algorithm ECDSA rollover, enable DNSKEY signature proof for each affected workflow location. Open the observed publication, select **Retire predecessor DS records**, and choose the exact old records. Enter the prior child DNSKEY TTL or a documented upper bound, plus the combined propagation allowance for the providers. The waiting period starts once every enrolled location shows the complete overlap and proves that each retained DS authenticates the child DNSKEY set. It covers the parent DS TTL, the greater of the prior and observed DNSKEY TTLs, and the propagation allowance. Fresh passing checks after the waiting period unlock a separate approval request. [DNSSEC rollover timing](https://www.rfc-editor.org/rfc/rfc7583.html#section-3.3.2) · [Cloudflare DNS TTL](https://developers.cloudflare.com/dns/manage-dns-records/reference/ttl/)

For an ECDSA algorithm change, the child operator must stage the new signatures across the zone, wait out the prior signed-record TTL and propagation allowance, then publish the new DNSKEY. Record those two times, the prior maximum signed record TTL, DNSKEY TTL, and propagation allowance under **Changing the DNSSEC algorithm**. Trustspan checks the signatures on the directly enrolled address records and uses the operator's timing for the rest of the child zone. An enrolled resolver must return signatures from both algorithms. Trustspan verifies the candidate DS against the observed DNSKEY set before the parent publishes it. The approval window starts after the DNSKEY cache wait. The independent approver and dispatch both require fresh signed checks from all affected locations.

After publication, start retirement from the recorded overlap. Trustspan requires both algorithms on enrolled addresses throughout the approval process. Keep the old child DNSKEY and signatures during the parent DS cache wait after removal. Fresh successor checks after that wait verify recovery and complete the parent handoff. The child operator removes the old DNSKEY and then the old signatures according to the child provider's rollover procedure. The signed report preserves the timing, approval, dispatch checks, and verified recovery. Reproduce the two-location fixture with `node test/control/azure-dnssec.mjs --algorithm-change`. [Conservative DNSSEC algorithm rollover](https://www.rfc-editor.org/rfc/rfc6781.html#section-4.1.4)

The coordinator rechecks the parent set, child nameservers and active keys, workflow scope, and signed successor evidence before dispatch. The provider read-back and a fresh signed check of the reduced delegation must both pass to verify the result. The action changes the parent DS records. Child key operations follow the child provider's rollover process. The downloadable report includes the publication, waiting-period observations, dispatch evidence, approval and client verification. Set `TRUSTSPAN_DNS_RETIREMENT_EVIDENCE` when replaying `node test/control/dns-providers.mjs` to export the signed fixture. [DNSSEC rollover operations](https://www.rfc-editor.org/rfc/rfc6781.html#section-4.1.2)

Run `node test/control/route53.mjs` and set `TRUSTSPAN_ROUTE53_EVIDENCE` to keep the signed fixture reports. It exercises the SDK wire format against a local transport fixture. Live AWS account qualification remains open.

### Assess impact before changing trust

Open **Workflow impact**, choose a certificate, verifier credential, enrolled DNS name, or service, and select **Assess impact**. For each matching workflow, the report shows the dependency route from the entry when known, the support group, and the evidence for the match. A direct current observation supports an observed match. A declared link, historical association, retirement policy or control, or incomplete route appears as potential. Credential reports pair the path check with a signed presentation to the enrolled verifier. Coverage gaps list required paths without fresh evidence and discovered paths outside confirmed monitoring for the target.

Download the signed report to preserve the assessed graph revision and nested client observations. An independent reviewer can verify the export with the enrolled coordinator and observer keys.

~~~powershell
node src/trust-verify.mjs trust-impact impact.json verification.json
~~~

### Trace directed trust across service boundaries

Open **Directed trust graph** for a confirmed workflow. Start at a service, queue, workload, trust store, issuer, credential, artifact or algorithm. Trace forward to its dependencies. Trace in reverse from material you plan to rotate, revoke or change to find the consumers that rely on it. For a consumer query, switch to **All workflows in this target** to follow the same asset across enrolled workflows. The results show the directed path, named sources, support owner, coverage gaps, and currently observed alternatives. A dependency match identifies potential exposure to the proposed change. A rehearsal supplies evidence about how the business operation would respond.

When an enrolled service has unresolved ServiceNow ownership and its incident route falls back to the workflow team, the graph displays the workflow support group and identifies the missing or ambiguous CI in **Coverage gaps**. The signed query carries that gap for offline review. [TO-01 and TO-04](trust-observability-spec.md#functional-requirements)

The graph joins configured paths with recent service calls, signed TLS and SSH checks, verifier decisions, consumer loaded state and installed artifact records. TLS key establishment, certificate signatures, server public keys and cipher suites have separate references. Operators with topology editing access can add or remove a declaration, and enroll signed runtime or configuration sources. Use the existing service reference when a source relationship attaches to a discovered service. A partner branch with missing direct evidence stays unknown. Partial or unavailable sources preserve their prior complete relationships as unverified. A completed source refresh replaces only that source's relationships.

For a pinned delegated action, trace **Consumers** from the **Delegated agent** workload or **Represented principal** service account. Each identity links to the verifier for its specific workflow path and support owner. A shared verifier or agent can serve different principals on different paths. The enrolled identity remains visible as Unknown when a receipt is missing, stale, or outside the approved scope. A current signed acceptance for the enrolled operation confirms the relationship. Open **Find a delegated identity** to start a target-wide query from the acting agent or represented principal digest. Choose the verifier's role before searching. The same digest can appear in either role on different paths. **Agent and principal bindings** shows the verifier and support group for the enrolled pair, and shows it as Verified only once an accepted decision and its workflow probe agree. **Unknown delegated identity coverage** can include unpinned verifier paths even when the digest has no matching workflow. [Delegated enrollment](#require-a-signed-verifier-decision) · [Offline delegated action drill](candidate-package.md#verify-the-partner-outage-in-a-candidate-package)

For an RSA review, trace **Consumers** separately from the server public key and the certificate signature. For example, an observed `rsa:2048` server key can appear on the same path as X25519 key establishment. If an accepted TLS probe supplies only the RSA key type, **Coverage gaps** shows that the modulus size is Unknown. The signed graph also identifies missing key establishment and certificate signature metadata by path and observer. Offline verification checks these gaps against the retained signed probes. [TO-12 and TO-13](trust-observability-spec.md#functional-requirements)

Under **Directed trust graph**, open **Find an HTTPS server key**, enter the full SHA-256 SubjectPublicKeyInfo fingerprint, and choose **Trace key consumers**. The search starts from the fingerprint and scans confirmed workflows in the current target. It can find the same key across workflows serving different certificates. The trace models revocation and makes no provider changes. The signed report links observations to authenticated HTTPS probes and their enrolled request targets. **Unknown HTTPS server key coverage** lists enrolled observers whose key evidence is missing, stale, or untimed, along with their support groups. A fresh observation of a different key resolves that observer's gap. A zero-match report is downloadable and describes the workflows searched and their enrolled observer coverage at capture time. Check the coverage gaps and any search limit before interpreting zero matches. Verify the application outcome separately. [Packaged replay](candidate-package.md#verify-target-wide-ca-impact) · [P0 impact acceptance](must-have-features.md#p0--first-partner-order-pilot)

Open **Find an X.509 certificate** to trace a certificate by its full SHA-256 fingerprint across the target without choosing a workflow. A single fingerprint can appear as a trust anchor on one path and as a server certificate, mTLS client certificate, or verified mTLS issuer on another. The exact lookup filters current signed listener observations by fingerprint before applying the peer limit. Review the relationship, evidence, and owner for each match. **Unknown certificate coverage** lists TLS observer roles, enrolled mTLS listeners with no current signed match, and consumer stores whose effective certificate or bundle membership cannot be verified. An observation of a different mTLS client leaves the searched certificate Unknown on that listener. Check that list even when the search returns zero matches. The signed report can be replayed offline. [Packaged certificate queries](candidate-package.md#verify-target-wide-ca-impact) · [P0 impact acceptance](must-have-features.md#p0--first-partner-order-pilot)

Open **Find a trust-store digest** to trace a CA bundle or public-key pin across the target. A declared digest can match before any runtime receipt arrives. The signed route distinguishes the declared digest from what the consumer loaded and what it exercised. Review **Unknown trust-store coverage** for missing or stale stages, or when the loaded and exercised digests differ. A different, current digest at both stages can resolve a nonmatching store. Use **Find an X.509 certificate** for a leaf pin or for a member of a bundle. [Consumer load and use](#track-what-each-consumer-loaded) · [Impact requirements](trust-observability-spec.md#functional-requirements)

Open **Find a workflow policy** to model a change to an active policy by its SHA-256 digest. The lookup lists workflows enrolled under that digest and counts required observers with a fresh, signed evaluation. The workflow evidence count also requires current enrolled application and verifier receipts. A checkout can show a policy evaluated while its business outcome remains unverified. The signed report retains workflow health at the same cutoff, including current, missing, or expired evidence by path and observer. A configured workflow without an active policy appears under Unknown coverage. A workflow that has switched policies appears as a nonmatch for the earlier digest. Verify the download with `node src/trust-verify.mjs trust-target-graph-impact report.json verification.json`. [Impact requirement](trust-observability-spec.md#functional-requirements)

Open **Find a federated signing key** and paste the SHA-256 JWK thumbprint in hexadecimal. The target-wide trace follows signed cache membership, current signed accepted use, and enrolled retirement controls to the workflow and owner. Each verifier observer shows cache presence, accepted use, retirement decision, and the available business outcome. A key can remain cached after a signed decision rejects it for use. Review Unknown cache or decision coverage even when no workflows match. Download the signed graph report and verify it as `trust-target-graph-impact`. [Verifier cache evidence](#verify-federated-oauth-access-tokens) · [Federation acceptance](must-have-features.md#p2--enterprise-qualification-and-scale)

Open **Find a federated issuer or audience** to trace verifier consumers across the target. Enter the exact HTTPS issuer URL or token audience, or paste its enrolled SHA-256 digest. Case and any trailing slash affect the result. The console hashes a claim locally as a JSON string and sends only its digest. A configured relationship can be visible while its current verifier decision is Unknown. Review the path, observer, and support group in the coverage or binding details, including when no workflows match. Download the signed report for offline review and verify the business outcome in workflow health. [Federation setup](#verify-federated-oauth-access-tokens) · [Packaged replay](candidate-package.md#verify-recovery-from-a-stale-federated-verifier)

Open **Find a cryptographic algorithm** to search the current target without selecting a workflow. Choose its purpose, then enter an observed name or identifier such as `X25519MLKEM768` for TLS key establishment or an OID for a TLS certificate signature. Use `rsa` to include its observed modulus sizes or `rsa:2048` for the specific size. TLS, SSH, token signing, artifact signing, and webhook signing use separate choices. For webhooks, choose **Webhook signing algorithm** and enter `Ed25519`. Trustspan traces accepted verifier decisions for observed operations. A missing, denied, expired, or pre-upgrade decision without a recorded algorithm shows Unknown at the enrolled path and observer. The signed workflow health inside the report retains the application acknowledgment separately. Case variants of an algorithm are traced together. Read the affected workflow paths and the separate Unknown observer coverage, even when no workflows match. A signed report models a change to policy and can be replayed offline. [Packaged replay](candidate-package.md#verify-target-wide-ca-impact) · [Impact and transition requirements](trust-observability-spec.md#functional-requirements)

With **All workflows in this target**, **Unknown TLS coverage** lists enrolled HTTPS observers or previously observed TLS paths that lack current evidence for the selected cryptographic purpose. A workflow can appear there even when the selected algorithm is absent from its graph. The signed report includes those workflows' graphs and reports the scan and evidence limits. Use the affected-consumer list for dependency matches and the Unknown coverage list for paths that need another observation.

For an enrolled artifact release, a reverse query from the publisher key or artifact signature algorithm traces through the installed digest to the consuming service and its owner. An offline impact report replays the signed release journal and checks the publisher admission and independently observed bytes against the workflow revision and required path. A rollback uses the recovery artifact's signer. Stale installation evidence stays Unknown. The artifact links describe installation evidence. Workflow health reports cover the business outcome. [Trust Observability requirements](trust-observability-spec.md#functional-requirements) · [Trust Observability plan](trust-observability-plan.md)

For a custom read-only source, use the [v1 snapshot schema](../src/trust-graph-source.v1.schema.json) and the [example payload](../fixtures/graph-source.v1.json). Each edge points from the consumer to its dependency. Keep references stable and use SHA-256 digests for certificates, bundles, credentials, and artifacts. Use `partial` for incomplete collection, or `unavailable` with an empty edge list when the source cannot report. Send an empty `complete` snapshot only when the source has confirmed that it has no relationships.

Run the keyless check before signing. It validates the payload, including timestamp precision and duplicate logical edges. When enrolling, replace the example binding with the target digest, confirmed workflow ID and revision, source ID and enrollment digest from **Graph sources and declared relationships**. Give the collector a separate enrolled signing key. The collector config wraps the payload as `snapshot` and supplies `signingKeyFile`. To submit automatically, add `coordinator` with its HTTPS `origin`, the target ID in `target`, and the credential variable name in `tokenEnv`. Coordinator ingestion checks the enrolled signer, binding, and receipt freshness.

~~~powershell
node src/trust-graph-collector.mjs --check fixtures/graph-source.v1.json
node src/trust-graph-collector.mjs graph-source.json
node src/trust-verify.mjs trust-graph-impact graph-report.json verification.json
node src/trust-verify.mjs trust-target-graph-impact target-graph-report.json verification.json
~~~

When an enrolled source adds a service-to-service call outside the confirmed workflow paths, the graph reports it as Unknown until reviewed. Open **Discovered paths** for the workflow and select **Review as optional** beside the new relationship. A signed source needs a current complete snapshot for that selection. A partial or stale snapshot keeps the candidate visible for review after refresh. If the call is required for the business outcome, add it to the draft topology and enroll its required checks.

Confirming new optional scope creates a new workflow revision. A scope change holds if other graph calls still need review. Refresh the adapter for the new revision before relying on its live coverage. Until refresh, a signed impact report shows the missing source while retaining the reviewed path in scope. The optional path does not count as a required application check. [Pilot scope reapproval](partner-order-pilot.md#reapprove-changed-workflow-scope) · [Directed graph acceptance](must-have-features.md#p0--first-partner-order-pilot)

A reviewed optional path stays in scope when an adapter reports no observations. A missing, stale, unavailable, or partial source leaves its current coverage Unknown. A fresh complete snapshot from the original adapter signer, together with current coverage from the other enrolled sources, can establish that the path is absent. If discovery or an operator declaration still supplies the path, it stays in scope. A path reviewed before source provenance was recorded needs a reconfirmation while it is visible. When the form shows **Remove from reviewed scope**, select the path and confirm. Keep the signed graph exported while the absent path was still in scope, then capture the new baseline. [Offline reapproval and removal proof](partner-order-pilot.md#reapprove-changed-workflow-scope)

An adapter can submit the same v1 payload using its own signer. The [reference signer](../fixtures/sign-graph-source.mjs) uses Node's standard library and signs the original UTF-8 JSON bytes. After the keyless payload check, run `node fixtures/sign-graph-source.mjs snapshot.json adapter-key.pem` to emit the JSON envelope. In its protected header, set `alg` to `EdDSA`, `typ` to `trustspan-trust-graph-source+jws`, and `kid` to the lowercase SHA-256 hex digest of the signer's DER SubjectPublicKeyInfo. Sign the ASCII string formed by joining the unpadded base64url header and payload with a period, using Ed25519. Submit the resulting `protected`, `payload`, and base64url `signature` fields as JSON to `POST /api/v1/trust-workflows/{target}/{workflow}/graph-source` with the enrolled collector credential.

An adapter team can check its own signed envelope before it has coordinator access. Give the verifier the expected unsigned snapshot, the adapter's signed output, and the separately supplied Ed25519 public key. The command checks the production snapshot validator, signature, expected fields and request size. The reported snapshot digest identifies the envelope that should be retained if it is submitted. Use `--verify-submission` after enrollment to add the coordinator's scope and freshness checks.

```sh
node src/trust-graph-source-review.mjs --verify-envelope snapshot.json submitted.json adapter-public.pem
```

The standalone Python adapter signs the original snapshot bytes with OpenSSL and submits the saved envelope over HTTPS. Set `TRUSTSPAN_ADAPTER_TOKEN` in the collector's environment. Add `--ca coordinator-root.pem` if the coordinator uses a private CA. Save the submission and response for offline review. To retry an uncertain submission, run the same submit command using the saved envelope.

~~~sh
python3 fixtures/graph-source-adapter.py sign snapshot.json adapter-key.pem > submitted.json
python3 fixtures/graph-source-adapter.py submit submitted.json \
  --origin https://trustspan.example --target checkout-stage \
  --token-env TRUSTSPAN_ADAPTER_TOKEN > response.json
~~~

Before posting, use a recent signed graph export to check the signed adapter envelope against the target, workflow revision, source enrollment, signer, and receipt window. The report forecasts the disposition against the snapshot retained at the graph's capture time. Use the coordinator's signed receipt to verify the actual disposition.

~~~sh
node src/trust-graph-source-review.mjs --verify-submission verification.json graph-report.json submitted.json
~~~

A successful submission returns an ingestion result. `applied` records a new snapshot. `duplicate` records an exact replay of the retained snapshot. `older` records an ignored snapshot whose observation predates the retained snapshot. A conflicting submission at the same timestamp is rejected. The result's `receipt` is signed by the coordinator and identifies the enrolled source, submitted digest, and retained digest and observation time.

Use `--include-submission` to keep the exact signed snapshot beside the coordinator receipt. The verifier uses the target's trusted verification file and checks both signatures, their scope, and the recorded disposition. This works for applied, duplicate, and older submissions.

~~~sh
node src/trust-graph-collector.mjs graph-source.json --include-submission > collector-result.json
node src/trust-graph-source-review.mjs --verify-ingestion verification.json collector-result.json
~~~

Use the signed graph export to check freshness, coverage, and the impact of the retained snapshot. [Packaged adapter fixture](candidate-package.md#verify-a-graph-source-refresh)

The signed reports preserve graph revisions, proposed action, traversal and source evidence. Target-wide reports give the number of searched workflows and flag limits. When tracing consumers of a TLS server certificate or CA, **Unknown TLS coverage** shows enrolled or observed TLS paths without current evidence for that certificate role. Each gap identifies the observer and the path support group, or the workflow support group when path ownership is unresolved. If the same fingerprint is recorded as both a TLS server certificate and a trust anchor, the query checks both roles independently. A target-wide query derives the roles from its included matching workflows, regardless of where the query started. The signed export lists those roles and the offline verifier rederives them from the graph. A fresh probe with a recorded receipt can verify a matching certificate or a different certificate for that observer. The workflow query reports its own gaps, and the target-wide query retains workflows with Unknown coverage even when they have no matching dependency node. The signed report preserves the probe digest when the receipt time is Unknown. New reports also include a single coordinator query measurement. Elapsed time covers graph construction and traversal up to evidence assembly, before signing and HTTP delivery. The verifier checks the included graph sizes and age of the oldest recorded graph source observation. Use multiple reports from the enrolled pilot before publishing latency percentiles. Replay with `node test/trust-graph.mjs`. Set `TRUSTSPAN_GRAPH_EVIDENCE` to retain the checkout, returns and partial-source evidence from the fixture.

The offline verifier reports confirmed, potential, and Unknown matches separately. Each reachable workflow entry includes the dependency confidence, support owner, and ordered edge IDs for the verified route. The `observedAlternatives` list includes each alternative's consumer, owner, route, and the source, timestamp, and digest of each observation current at capture. A target-wide report also identifies the workflow and graph revision for each alternative. Declared and expired alternatives are outside this list. Workflow health or rehearsal evidence establishes the business impact. [TO-13 acceptance](trust-observability-spec.md#functional-requirements) · [Trust Observability plan](trust-observability-plan.md)

For a target-wide token signature query, **Unknown token signature coverage** identifies enrolled federated verifier paths without a fresh accepted decision that records the signature algorithm. Each gap includes the observer and accountable support group, including workflows with no matching algorithm node. A verified different signature algorithm clears coverage for the same observer while keeping the original query scoped to the requested algorithm. [Packaged federation evidence](candidate-package.md#verify-recovery-from-a-stale-federated-verifier)

To assess a federated issuer, select its digest in **Directed trust graph** and trace **Consumers**. An issuer pinned in the workflow is searchable as soon as the workflow is confirmed. The query labels each verifier path without a current accepted issuer decision as Unknown and shows its observer and support group. In a target-wide query, a verifier without an issuer pin stays Unknown until a fresh accepted decision identifies its issuer. When declaring a relationship to a federated verifier, copy its reference from the current graph. The reference includes the path ID so paths that share a source name keep independent evidence. Confirm business recovery from the separately signed application outcome. [Issuer impact fixture](candidate-package.md#verify-recovery-from-a-stale-federated-verifier)

Select a **Token audience** digest to trace its verifier consumers. **Issuer and audience bindings** shows each enrolled path and observer, with the configured pair until a current accepted operation identifies both digests in the same verifier receipt. A rejected, missing, or stale decision leaves the pair Unknown. The signed export retains the verifier and probe digests for offline review. [Federation evidence](candidate-package.md#verify-recovery-from-a-stale-federated-verifier) · [Federation release acceptance](trust-observability-plan.md#delivery-sequence)

To review retirement of an enrolled verifier credential, select its digest and trace **Consumers**. The **Retired credential checks** list shows the workflow, observer, support group, and latest control status. **Rejection verified** requires a current signed rejection of the enrolled credential for the same operation as the current probe. **Still accepted** shows a current signed acceptance of the retired credential. Missing or expired proof remains **Unknown**. Use the signed workflow health or incident export for the separate application outcome. [Retirement replay](candidate-package.md#verify-recovery-from-a-stale-federated-verifier)

### Verify a rehearsal with an alternate trust path

Export a **Consumers** query for the affected workflow. Choose an observed alternative on a confirmed consumer. For each required path and observer the alternative will serve, record the edge ID, path ID, enrolled observer ID (or null for a path without named observers), and the opaque operation reference for a dedicated test transaction. The plan also includes the candidate policy and the UTC rehearsal window.

~~~json
{
  "schemaVersion": 1,
  "evidenceClass": "fixture",
  "policy": "<candidate policy SHA-256>",
  "from": "<UTC window start>",
  "to": "<UTC window end>",
  "checks": [{
    "edge": "<observed alternative edge ID>",
    "path": "<required path ID>",
    "observer": "<enrolled observer ID>",
    "operationSha256": "<approved test operation SHA-256>"
  }]
}
~~~

An enrolled approver signs the plan against the exact initial impact report. Exercise the approved operation on the candidate in the rehearsal lane. Export the **workflow rehearsal** using the signed window start. Then repeat the same consumer query before the approved window ends. Assemble `review.json` with four signed envelopes in the properties `approval`, `impact` (initial), `currentImpact`, and `rehearsal`.

~~~sh
node src/trust-graph-alternative-review.mjs approve plan.json impact.json verification.json approver.pem > approval.json
node src/trust-graph-alternative-review.mjs verify review.json verification.json
~~~

The review checks that the alternate relationship and consumer remain observed, the enrolled observer captured the approved operation under the candidate policy, and the application signed a passing outcome for that operation. Each required observer needs a recorded probe receipt in the approved window, along with any application and verifier receipts it supplies. A passing operation with an Unknown receipt still holds the review. The signed rehearsal identifies the required path, observer, and owner for each receipt hold. Use a new approved operation if the original probe has no recorded receipt. Evidence can identify the exact HTTPS peer certificate, a client-pinned HTTPS trust anchor, a negotiated TLS selection, or a credential, issuer, identity, or token signature in the enrolled verifier decision. A revocation review also requires scoped rejection of the retired peer certificate, HTTPS CA, or verifier credential. For HTTPS CA revocation, the baseline graph must show the selected path and observer using the retired CA. The approval must pin the control endpoint and its served leaf. The output retains Unknown consumers, observed coverage gaps, and query truncation. The command returns 0 for verified approved checks, 1 for held, and 2 for invalid evidence. [HTTPS CA rejection](#test-rejection-of-a-retired-https-ca) · [Must-have acceptance](must-have-features.md) · [Packaged alternative fixture](candidate-package.md#verify-an-alternate-trust-path-offline)

### Exercise an independently implemented graph source

Choose one workflow and one read-only source in the approved exercise environment. Confirm the workflow's path and owner. The adapter team implements the v1 snapshot and signing contract, registers its public evidence key, and uses **Enroll or update a graph source** to get the binding for that workflow. Submit a fresh complete snapshot with a relationship the responder expects to trace.

Save the exact signed submission and coordinator response as `applied-submission.json` and `applied-response.json`. Retry the same signed envelope and save `duplicate-response.json`. Submit a separately signed snapshot with an earlier observation time and save the envelope and response as `older-submission.json` and `older-response.json`. Capture `impact.json` after the three receipts by querying from the workflow entry or tracing a dependency back to it through the adapter's relationship. Set the evidence class to `fixture`, `owned-staging`, or `live-customer` according to the environment used.

```sh
jq -n --arg evidenceClass owned-staging \
  --slurpfile current applied-submission.json --slurpfile prior older-submission.json \
  --slurpfile applied applied-response.json --slurpfile duplicate duplicate-response.json \
  --slurpfile older older-response.json --slurpfile impact impact.json \
  '{schemaVersion:1, kind:"graph-source-qualification", evidenceClass:$evidenceClass,
    applied:{receipt:$applied[0].receipt, submission:$current[0]},
    duplicate:{receipt:$duplicate[0].receipt, submission:$current[0]},
    older:{receipt:$older[0].receipt, submission:$prior[0]}, impact:$impact[0]}' > qualification.json
node src/trust-graph-source-review.mjs --verify-qualification verification.json qualification.json
```

The reviewer provides the trusted target's verification file independently. The command checks that all three receipts preserve the same retained snapshot and that a signed query reaches the approved workflow through one of its relationships. It reports the affected node, route, confidence, support owner, and gaps. A verified packet records the evidence class declared by its author. Record the independent team's implementation revision and responder findings separately.

After verifying the handoff and retry behavior, exercise expiry and refresh on the same enrollment.

1. In **Directed trust graph**, trace the selected dependency or consumer and use **Download signed graph report** to save `baseline.json`.
2. Pause the exercise collector until the source exceeds its enrolled freshness window. Repeat the same query and save `expired.json`. The responder identifies the stale source, the affected relationship, and the dependencies still supported by other evidence.
3. Resume collection and submit a new complete snapshot. Retain the adapter's signed submission and the coordinator's applied receipt in `collector-result.json`, or keep separate files when using your own adapter. Repeat the query and save `restored.json`. Keep the same workflow revision, source enrollment, and query across the drill.

Give the three graph exports, signed submission, and applied receipt to the reviewer. Use the trusted verification file for the target, the enrolled source ID, and the release kit.

```sh
node src/trust-graph-source-review.mjs mesh-east verification.json baseline.json expired.json restored.json --ingestion-bundle collector-result.json
```

If your adapter saves separate files, pass `--ingestion receipt.json submitted.json`. The review verifies the source signer and binds the exact signed submission to the applied coordinator receipt and the restored graph. The applied receipt must fall between the expiry and restoration captures. Use a query that traverses the same relationship supplied by the adapter at all three checkpoints. For each matching consumer or dependency, the output preserves the route, support owner, and confidence at all three checkpoints. Independent evidence can keep a match confirmed when the adapter goes stale. Record the adapter revision, environment class, and responder findings with the review. [Adapter acceptance](trust-observability-spec.md#functional-requirements)

To verify the full lifecycle in one packet, repeat the exact replay and older submission after applying the refresh in step 3. Save the refresh submission and responses using the filenames from the qualification step, along with the separately signed older submission used for this retry. Use those three receipts and the final signed query to assemble `qualification.json`. Include the baseline and expiry exports from the same workflow, query, and installed build.

```sh
jq -n --slurpfile baseline baseline.json --slurpfile expired expired.json --slurpfile qualification qualification.json \
  '{schemaVersion:1, kind:"graph-source-lifecycle", baseline:$baseline[0], expired:$expired[0],
    qualification:$qualification[0]}' > lifecycle.json
node src/trust-graph-source-review.mjs --verify-lifecycle verification.json lifecycle.json
```

The reviewer can follow one source relationship through all three checkpoints and check that the final query uses the exact refreshed snapshot retained after the retries. The packet hash identifies the reviewed capture.

For the controlled workflow failure, open the incident after capturing the baseline and keep it open while collecting expiry and refresh evidence. The signed queries at baseline, expiry, and refresh must follow the same adapter relationship to the workflow. During expiry, that route must cross an affected workflow path. After collecting the restored query as `restored.json`, exercise that path and collect a fresh signed application outcome for the observed operation. Export the recovered incident as `incident.json`. Assemble and verify the packet offline from the exact submissions, responses, graph exports, and incident you saved.

```sh
node src/trust-graph-source-review.mjs --assemble-lifecycle verification.json owned-staging \
  baseline.json expired.json restored.json applied-submission.json applied-response.json \
  duplicate-response.json older-submission.json older-response.json incident.json > incident-lifecycle.json
node src/trust-graph-source-review.mjs --verify-lifecycle verification.json incident-lifecycle.json --require-incident --require-recovery-receipts
```

The assembly command writes a packet only after replaying its evidence against the trusted verification file. Set the positional evidence class to match the actual exercise. The review binds the incident, affected paths, support groups, and signed probe and application receipts to the adapter exercise. The coordinator must record both receipts at or after the restored graph checkpoint. The independent review reports the two receipt times and verifies that they belong to the recovered operation. Give the reviewer the exact adapter artifact and their findings file. Use the team identifier agreed for the exercise. A reviewer who holds a separate enrolled approval key signs the packet and the digests of both files after recovery. The reviewer keeps the key on their own machine.

```sh
node src/trust-graph-source-review.mjs --approve-adapter-review verification.json incident-lifecycle.json adapter-team adapter.tar findings.txt approver.pem > adapter-review.json
node src/trust-graph-source-review.mjs --verify-adapter-review verification.json incident-lifecycle.json adapter-team adapter.tar findings.txt adapter-review.json --require-recovery-receipts
```

The verification output identifies the enrolled reviewer, the signed environment class, the adapter and findings digests, and the exact incident lifecycle packet. New reviewer signatures require the recorded receipt times for the matching probe and application acknowledgment. The strict flag requires that verification in the signed review. Older reviews can still be replayed with their recorded scope. Use the scope configuration obtained separately from the adapter team. [Must-have features](must-have-features.md#p2--enterprise-qualification-and-scale) · [Trust Observability plan](trust-observability-plan.md)

### Export the cryptographic inventory

Open **Cryptographic inventory** for an enrolled target. A current TLS probe reports the observed protocol, cipher suite, key establishment group when exposed by the runtime, server public-key algorithm and RSA modulus size or curve, and certificate-signature OID. Scope coverage is shown over required paths. Certificate inventory records retain their collection sources. The CycloneDX 1.6 JSON export uses opaque workflow path references and records the extent of live coverage. [CycloneDX 1.6 reference](https://cyclonedx.org/docs/1.6/json/)

For a signed workflow CBOM packet, offline replay checks that the inventory and its bound workflow health identify the same coordinator build. A packet from an unstamped install can still replay with no recorded build. [Pilot handoff](partner-order-pilot.md#hand-off-the-offline-review)

The coordinator and offline verifier check the inventory against the bundled CycloneDX 1.6 JSON Schema. Verify the signed workflow evidence as well to check that the inventory represents the enrolled paths and observations. [TO-12 acceptance](trust-observability-spec.md#functional-requirements)

For an offline evidence packet, request the signed CycloneDX export with a token for the enrolled target. Use the verification configuration from target enrollment. The verifier checks the coordinator signature, target, export time, and the reported TLS and SSH counts. The envelope contains the exact portable CycloneDX document. Each required path records its workflow revision, opaque observer reference, freshness window and observed or unknown TLS coverage. SSH paths with no TLS requirement report that TLS coverage is inapplicable.

```sh
curl -fsS -H "Authorization: Bearer $TRUSTSPAN_TOKEN" \
  "$TRUSTSPAN_ORIGIN/api/v1/trust-settings/$TRUSTSPAN_TARGET/cbom?format=signed" > cbom-evidence.json
node src/trust-verify.mjs trust-cbom cbom-evidence.json verification.json
```

For a workflow coverage review, open **Trust health** and select **Download workflow CBOM evidence**. This exports the scoped inventory and its signed workflow health in one packet. The coordinator captures both from one database snapshot and includes the health digest in the signed inventory. For a CLI capture, set `TRUSTSPAN_WORKFLOW` to the confirmed workflow ID. The scoped export includes material observed or declared on those paths and artifact records bound to the same workflow revision. The reviewer checks the signed scope, including the active policy and monitoring session, and verifies that the inventory contains exactly the services in the signed workflow health. Current exports match each observer's probe digest, observation time, receipt status, and recorded receipt time to the signed health. The inventory keeps probe-based runtime trust coverage Unknown when the coordinator receipt time is unavailable. A bound export also verifies each path's health status. [TO-12 acceptance](trust-observability-spec.md#functional-requirements)

```sh
curl -fsS -H "Authorization: Bearer $TRUSTSPAN_TOKEN" \
  "$TRUSTSPAN_ORIGIN/api/v1/trust-settings/$TRUSTSPAN_TARGET/cbom?format=evidence&workflow=$TRUSTSPAN_WORKFLOW" > workflow-cbom-evidence.json
node src/trust-cbom-coverage.mjs --bundle workflow-cbom-evidence.json verification.json
```

The review checks the TLS classification, cipher suite, server public key, certificate signature, and key establishment when observed. Each algorithm dependency must match its purpose in the observer's signed TLS receipt. A path with Unknown TLS coverage cannot contribute an observed TLS algorithm. SSH verification checks the configured host and user CA pins, host verification, and user certificate acceptance separately. The bound CBOM review reports exact TLS trust-anchor coverage per observer and totals the observed and Unknown paths. An accepted TLS check with a multi-CA bundle can show an observed certificate and Unknown trust anchor. Only fresh verified use creates runtime dependency links. A rejected user certificate remains visible as tested. The review reports the support group and Unknown coverage for each path. To review older separate captures, use `node src/trust-cbom-coverage.mjs cbom-evidence.json workflow-health.json verification.json`.

For enrolled HTTPS request targets, the CBOM records the exact server public key as an opaque public-key asset linked to the workflow path and observer. The reference derives from the SHA-256 digest of the leaf's DER SubjectPublicKeyInfo and stays the same when the certificate is reissued with that key. The offline review verifies the dependency against the current accepted probe and its recorded receipt. A probe that omits the key digest can show an observed certificate with Unknown key coverage. A missing receipt time leaves both coverage fields Unknown. A path outside endpoint-bound HTTPS uses its own protocol coverage. [Packaged HTTPS evidence](candidate-package.md#verify-an-alternate-trust-path-offline) · [P0 CBOM acceptance](must-have-features.md#p0--first-partner-order-pilot)

### Import CycloneDX trust declarations for a workflow

An operator with topology editing access can assign selected components from a CycloneDX 1.6 JSON file to a required workflow path. Select X.509 certificates whose SHA-256 identifies the DER certificate or public keys whose SHA-256 identifies the DER SubjectPublicKeyInfo. Confirm the target, workflow and path before submitting.

In the console, open **Trust health**, expand the workflow under **Discovered paths**, then open **CycloneDX declarations**. Choose a required path, upload the JSON file, and select its components. **Add declaration** queues the selection for review. **Confirm required paths** saves it with the workflow. To remove a previously confirmed declaration, clear its **Keep** checkbox and confirm. Adding an inventory for the same path and source digest updates that source's selection. Reload the workflow if another operator confirms a new revision while you are reviewing.

For CLI and API use, add `cbomImports` to the normal workflow confirmation JSON. Each entry carries `path` from `requiredPaths`, the original parsed inventory in `bom`, and the selected `bom-ref` values in `componentRefs`. The request accepts up to eight imports with twenty-four selections each, within the coordinator's 512 KiB request limit. The local check prints the canonical source digest and selected fingerprints for review. Send the reviewed request with the operator credential to `POST /api/v1/trust-workflows/{target}/{workflow}/confirm`.

```sh
node src/trust-cbom-import.mjs --check workflow-confirmation.json
```

The signed graph labels the relationships **CycloneDX import** and traces their potential impact to the workflow owner. The scoped CBOM retains the import's source digest and opaque component references as declarations. Offline review matches these to signed workflow health and rejects a declaration linked as runtime use. Fresh runtime observations retain their own evidence and references. Keep the original file and selection for replay against the source digest. Omitting `cbomImports` preserves declarations on retained paths. Supply an empty array to clear them or a fresh list to replace them. A changed declaration creates a new workflow revision. [TO-12 acceptance](trust-observability-spec.md#functional-requirements) · [Packaged rehearsal](candidate-package.md#verify-an-alternate-trust-path-offline)

To replay the SSH review with fixture evidence, download `ssh-workflow.json` or `ssh-host-ca.json` from the `trustspan-ssh-workflow` CI artifact. Export `.recovered.inventory`, `.recovered.report`, and `.verification` into the three input files. Use the `hostRejected`, `userRejected`, or `declared` snapshot where present to compare coverage before recovery.

For enrolled CA bundle consumers, the bound export carries a signed consumer report at the same cutoff. The review checks the declared and observed member fingerprints and the runtime dependency links. A partner declaration stays visible with Unknown runtime membership until its collector reports the bundle in use or loaded. The review lists the affected path and observer when runtime membership is Unknown. Signed membership establishes which CAs a bundle contains. The independent probe and application receipts establish the operation result.

For enrolled Envoy mTLS sources, the coverage command checks both the client and its verified issuer against the same collector-signed event. It verifies the workflow, policy, live lane, observer, signing key, and freshness before accepting dependency links. An enrolled source without an eligible peer reports Unknown. An older export with peer claims and no collector receipts reports unverified coverage. Source status and truncation remain as reported by the coordinator, and the peer checks leave business outcome and active TLS probe coverage independent.

Replay the Envoy fixture with the `.inventory`, `.health`, and `.verification` fields of `envoy-mtls.json` from the `trustspan-envoy-mtls` CI artifact. [TO-12 acceptance](trust-observability-spec.md#functional-requirements) · [Trust Observability plan](trust-observability-plan.md)

The inventory also shows separately signed verifier decisions, including denials, stale evidence, and retired-credential checks. The workflow coverage command verifies each credential reference, its role, and its decision against the signed probe and verifier receipts. Runtime dependencies require a fresh probe and a fresh accepted operation decision. Denied and retired-credential checks remain visible as evidence. Artifact releases show candidate and recovery admission decisions alongside independently observed installed bytes. A current matching installed digest is linked to its enrolled workflow revision and path. The portable BOM uses opaque references for credential and artifact identifiers.

For pinned delegated actions, each observer's inventory records separate opaque references for the enrolled agent and represented principal. It records a current signed presentation separately, including the receipt digest and policy result. A missing, stale, or out-of-scope presentation leaves identity use Unknown. A fresh accepted operation for the enrolled pair records Observed use. Add `--require-delegated-identities` to the bound CBOM review command to require this receipt-backed inventory. [Delegated action drill](candidate-package.md#verify-the-partner-outage-in-a-candidate-package)

To verify a deployed artifact link offline, supply its signed release export as the fourth argument to the coverage command. Use the release for the currently deployed candidate or recovery artifact. The command verifies the admission and deployment receipts, signer and signature algorithm, and the current artifact dependency for each enrolled observer of that path. The release journal also retains historical deployment evidence.

### Measure cryptographic transitions

Open **Cryptographic transitions** and choose a workflow, cryptographic purpose, and lookback of up to seven days. Live monitoring uses the current workflow revision and monitored policy. A rehearsal uses the supplied policy SHA-256. Enter TLS group names, certificate signature OIDs, server public-key algorithms with their parameters (such as `rsa:2048`), federated token signing algorithms such as `RS256` or `ES256`, or verifier credential SHA-256 digests. Assign each value to legacy, successor, or hybrid.

The report counts signed probe attempts by required path and observer location. It shows selection and result separately, including unmatched selections, missing observations, denials, and inconclusive results. For verifier-based reports, a terminal signed decision must match the probe operation before it can contribute evidence. The federated token signature report measures the verified algorithm separately from the credential fingerprint. A decision without a verified algorithm leaves the selection Unknown. The separate retirement control remains in incident and rollout evidence. Latest probe freshness is shown for each location. When the 1,500-attempt export limit applies, the report shows how many attempts it included and how many were available. Use these counts to review monitored path coverage. Production transaction volume requires its own telemetry.

The signed export preserves the workflow revision, observation window, and the digest of each included observation. The verifier checks the coordinator signature and recomputes the counts from the manifest.

For an independent review, select **Include signed receipts** before measuring the transition, then choose **Download signed transition report**. From the API, send the transition query to `POST /api/v1/trust-settings/{target}/transitions` with `includeReceipts: true` and save the returned `evidence` envelope. The export includes up to 250 recent signed probes and reports truncation by cohort. A probe or verifier decision must reach the coordinator by the window close to count. The export records the first probe receipt time, even after a retry. Legacy probes without a recorded receipt time appear as coverage gaps and hold readiness. TLS counts are recomputed from the included receipts. Credential, federated token signature, artifact signature, and webhook signature counts also use the matching signed operation decisions and the enrolled verifier rules. Choose **Artifact signature algorithm** to measure attested algorithms separately from publisher fingerprints. If a signed artifact decision omits the algorithm, its selection remains Unknown even when the verifier accepts it. Choose **Webhook signature algorithm** to measure recorded algorithms such as `Ed25519`. Earlier verifiers without that field, rejected signatures, and inconclusive deliveries leave the selection Unknown. The approved window can require the same order's signed acknowledgment before readiness. **Verifier outcomes** distinguishes a missing receipt from a signed inconclusive reason and a rejected verdict. Invalid signatures keep the credential selection Unknown. Use signed workflow health to review the separate business result.

~~~powershell
node src/trust-verify.mjs trust-transition transition.json verification.json
~~~

For a live cohort coverage review, capture [signed workflow health](#rehearse-promote-recover-and-verify) at or after the transition window ends while the same workflow revision and policy are active. Compare it with the transition report that includes receipts. The review checks the monitoring window, every enrolled path and observer, and each pinned HTTPS request target, LDAPS endpoint, or SSH endpoint against signed workflow health. The endpoint must match even for a cohort with zero attempts. The review checks that a complete report includes the signed health probe when it was observed within the window and reached the coordinator by the cutoff. Signed health with Unknown receipt timing must also be reflected as a coverage gap in the report. A later probe receipt preserves the historical counts. Credential reviews also check the verifier rules against signed workflow health. When both exports refer to the same probe, the review compares a shared verifier decision's recorded receipt time and checks whether the decision was available at the transition cutoff. A later receipt can establish current coverage while the earlier report still shows the decision as missing. Empty, stale, and truncated cohort results are retained alongside the verified counts.

TLS transition reports record enrolled SSH paths in `excludedSshPaths`. The coverage command checks those exclusions against signed workflow health. TLS paths without observations remain visible. An SSH-only workflow returns `not-applicable` for TLS readiness and exits with status 1 when readiness criteria are supplied. Signed workflow health still reports the state of the SSH paths. [TO-15 acceptance](trust-observability-spec.md#functional-requirements) · [Planned cryptographic change](must-have-features.md#p1--planned-cryptographic-change)

Choose **SSH key establishment** for workflows enrolled with the SSH certificate probe. Enter the observed OpenSSH key-exchange names, such as `curve25519-sha256` and `mlkem768x25519-sha256`, in the applicable selection buckets. The signed probe records the initial exchange after the enrolled host has been verified and the client receives the new keys. Probes without a recorded exchange keep the selection Unknown. A verified exchange can coexist with a rejected user certificate, which remains visible in signed workflow health. Offline review compares the SSH cohort, observer key and exact endpoint with the workflow enrollment. The workflow CBOM includes the currently verified exchange, and the trust graph can trace its algorithm to the affected service and support group. For a target-wide SSH key exchange query, **Unknown SSH coverage** lists enrolled workflows and owners whose observer lacks a current verified host or whose probe did not capture the exchange. A different observed exchange resolves that observer's gap even if user authentication is rejected. [OpenSSH post-quantum key agreement](https://www.openssh.org/pq.html)

```sh
node src/trust-transition-coverage.mjs transition.json workflow-health.json verification.json
```

To assess [TO-15 cohort readiness](trust-observability-spec.md) offline, optionally pass a local criteria file. Use a separate file for each cryptographic purpose. Enter exact values from the report's signed successor or hybrid selections, in lowercase. For credential purposes, use the exact credential digests.

```json
{
  "schemaVersion": 1,
  "purpose": "tls-key-establishment",
  "acceptedSelections": ["mlkem768", "x25519mlkem768"],
  "minimumAdoptionPercent": 95,
  "minimumAttemptsPerCohort": 20
}
```

```sh
node src/trust-transition-coverage.mjs transition.json workflow-health.json verification.json criteria.json
```

Adoption divides successful attempts using the configured selections by all included attempts. Rejected, inconclusive, unknown and other attempts remain in the denominator. Each required cohort needs enough samples, the configured adoption rate, and a successful accepted selection fresh at the signed health checkpoint. Credential assessments require freshness for both the probe and its operation decision. Review `readiness.cohorts` for holds even when the aggregate meets its target. Empty or truncated cohorts and windows that start before monitoring was enabled also hold.

For a workflow whose transition also needs verified business outcomes, use version 2 criteria with `"schemaVersion": 2` and `"requireApplicationOutcome": true`. The approved criteria can require every applicable cohort to supply a current signed application result for the same accepted sample. A failed result, missing enrollment, expired receipt, or receipt for a different operation holds that cohort. Set `outcomeProvenance` to `application` to require a result signed by the enrolled application, or to `synthetic` to require the enrolled synthetic source. Version 2 and 3 criteria support this field when `requireApplicationOutcome` is true. A signed receipt with different provenance produces an `application-outcome-provenance-mismatch` hold and identifies the observed provenance. At a fixed portfolio cutoff, a receipt received after the cutoff leaves the application outcome unverified. A later review can verify the acknowledgment while the same accepted sample is current. [Replay the signed transition fixture](candidate-package.md#verify-negotiated-tls-transition-counts)

For a planned rollout that requires the newest cohort observation to use an approved selection, choose criteria version 3. Set `requireLatestAcceptedSelection` to `true` and set `requireApplicationOutcome` to `true` when the application gate also applies, or `false` for a cryptographic gate. The transition still measures adoption over the whole approved window. A fresh earlier success cannot clear a hold when the latest observation fails, returns to a legacy selection, or falls beyond the approved report. A historical portfolio uses the latest signed attempt observed and received by the cutoff. A later pass leaves the earlier hold in place, and a late-arriving regression leaves an earlier verified pass in place. If workflow health and the transition report include the same probe, their recorded receipt times must agree. Use signed health from the cutoff to verify the application outcome when a newer probe has replaced it. [Planned-change acceptance](must-have-features.md#p1--planned-cryptographic-change)

For an SSH key exchange rollout, use criteria version 4 with `"purpose": "ssh-key-establishment"`, `"requireLatestAcceptedSelection": true`, and `"requireSshAuthentication": true`. Adoption still counts successful key exchanges. Every cohort must also have fresh user certificate authentication from the latest signed probe in the approved window. If the latest exchange is approved but the server rejects the certificate, readiness reports `ssh-authentication-rejected`. A later successful login preserves the earlier hold when reviewing that window. Use signed workflow health and application evidence to verify a separate business outcome. [Installed SSH replay](candidate-package.md#verify-ssh-transitions-and-certificate-authentication)

The CLI returns 0 when the criteria pass, 1 for a hold, and 2 for invalid input or evidence. Keep the criteria and both signed exports with the result. The criteria are operator input and the assessment describes the signed checkpoint. The result shows workflow health separately. [Business recovery and retirement](#rehearse-promote-recover-and-verify) use their own signed verification.

For a planned change, have an enrolled approver sign the criteria before the observation window starts. Set `schemaVersion` to 1 and `evidenceClass` to `fixture`, `owned-staging`, or `live-customer` in `transition-plan.json`. Include the workflow ID as `workflow`, its `version`, its monitoring `policy`, and its `monitoringSince` value from signed workflow health. Use the planned UTC `from` and `to` times, the exact `selections` object for the measurement, and the criteria object above as `criteria`. Keep the approval and both signed exports together. The verifier checks the independent approval key, exact window, and signed cohort coverage at the health checkpoint. [Planned cryptographic change](must-have-features.md#p1--planned-cryptographic-change)

```sh
node src/trust-transition-coverage.mjs approve transition-plan.json verification.json approver.pem > approved-transition.json
node src/trust-transition-coverage.mjs verify-approved transition.json workflow-health.json verification.json approved-transition.json
```

### Track what each consumer loaded

In **Trust health**, open a discovered workflow and expand **Trust consumers** on a required path. Add a consumer for each store or instance that should participate in retirement. Choose its observer location when the path has enrolled locations, store type, and refresh method. Pin the key digests for the issuer, distribution source, and runtime collector. Add their public keys to the target evidence enrollment. A consumer may be enrolled before its sources are available. Trustspan shows the missing source and holds replacement verification until it has evidence. The offline reload review retains enrolled consumers whose predecessor exposure could not be determined from their declarations and runtime receipts. `previousImpact: "unknown"` identifies those rows. Current, comparable load and use receipts can establish that a consumer uses different material. [Planned-change acceptance](must-have-features.md#p1--planned-cryptographic-change)

For an embedded client or an external partner, enter the known dependency under **Declared dependency SHA-256**. Use the canonical digest of the exact bundle or pinned material. In **Workflow impact**, select **Certificate** for a certificate pin or **Consumer trust material** for another trust store. The report shows the enrolled path, location, support group, refresh method, and matching signed stages. A declaration remains a potential dependency until current load or use evidence is available. Update the declaration when the owner confirms that the configured pin changed.

For a bundle-backed consumer, upload the exact CA-only file under **CA bundle PEM** when the application or partner can supply it. Trustspan records SHA-256 of the file bytes and the DER fingerprint of each CA. PEM files can contain up to 32 CA certificates and can be up to 32 KiB. If a declared digest is present, it must match the file byte for byte. Select **Certificate** in Workflow impact to trace a CA fingerprint through the bundle to its consumers. Cryptographic inventory and the CycloneDX export show the bundle and member certificates with their sources. A declared bundle stays visible when runtime use is unverified.

In the [Directed trust graph](#trace-directed-trust-across-service-boundaries), select the CA fingerprint and trace **Consumers** to see the bundle, enrolled store, service and owning support group. The signed export carries the load receipt for current runtime membership. Declared-only and stale loads show Unknown for the consumer. Membership establishes that the loaded bundle contains the CA. Use the separately enrolled operation checks to verify which trust material was used and whether the workflow succeeded. [TO-13 acceptance](trust-observability-spec.md#functional-requirements) · [P0 impact queries](must-have-features.md#p0--first-partner-order-pilot)

Collectors submit one signed observation per stage. Use a canonical SHA-256 digest for the same certificate, public key, artifact, or bundle across every source for a consumer. Record that digest at each stage from the actual source. The process collector must get effective state from the process or verifier. A manifest, file on disk, or sync receipt can establish distribution.

| Stage | Source and required observation |
| --- | --- |
| `issued` | Issuer or publisher record for the digest, when that object was issued, and its validity deadline when available. |
| `distributed` | Delivery or installation record for the configured digest and its distribution time. |
| `loaded` | Process or verifier evidence of the effective digest and when it was loaded. |
| `exercised` | A successful operation with the effective digest and when the operation occurred. |

The signing CLI reads a JSON file with `signingKeyFile` and `event`. Set `targetSha256`, `workflow`, `version`, `path`, `policy`, `lane`, `vantage` (or null), `consumer`, `stage`, `digest`, `stateAt`, `observedAt`, and `validUntil` (null unless reported for issuance). Use UTC ISO 8601 with milliseconds. To attest that a version cannot be determined, set both `digest` and `stateAt` to null. Sign with the enrolled key for that stage. Post the resulting envelope to the workflow's consumer endpoint using the target's operator credentials.

~~~powershell
node src/trust-consumers.mjs consumer-observation.json
# POST envelope to /api/v1/trust-workflows/{target}/{workflow}/consumer
~~~

On Linux, the process collector can read load and use state directly from an application or verifier. Use `processConsumerResponder(binding, readState)` on a Unix-domain socket in a private directory. Restrict access to the workload user and its collector group. Supply the same enrolled binding to the responder and collector, including the current workflow version and policy. Return `loaded` and `exercised` as `{ digest, stateAt }` records or null. Publish load state after the application installs the effective in-memory configuration, and use state after an operation succeeds with that configuration. The operation should preserve the digest it actually used even if it finishes after a refresh.

In **Trust health**, expand the enrolled consumer to see elapsed distribution, reload, and first observed use. The first-use interval starts when the runtime loads the current material. It ends at the earliest signed operation time for that material among the retained receipts available at the capture cutoff. If a receipt arrives late and attests to an earlier qualifying operation, a new report can show a shorter interval. Earlier reports retain their original cutoff. The latest observed use still supplies the operation reference for matching the application result. Intervals with missing, mismatched, stale, or unordered stages show Unknown. When the path has an enrolled application assertion, the consumer also shows whether the signed result matches the operation that exercised its current material. Select **Download current consumer evidence** to capture the signed consumer report and workflow health at one cutoff. Replay them with the target's independently supplied verification configuration.

```sh
node src/trust-reload-review.mjs verify-current checkout-consumer-review.json verification.json
```

The current review shows the consumer's stages and application proof at the capture cutoff. Both review modes compare the full consumer enrollment with the digest in signed workflow health when available. `consumerEnrollment` is `verified` when the records agree and `unknown` for older exports or a review without workflow health. A missing or changed enrolled consumer fails verification when the digest is present. A cohort reload review with unknown enrollment stays held even if every presented consumer passed. Use the before-and-after reload review for predecessor exposure and retirement decisions. [Planned-change acceptance](must-have-features.md#p1--planned-cryptographic-change) · [Installed manual pin rehearsal](candidate-package.md#verify-manual-pin-refresh-on-the-installed-coordinator)

To verify the business result alongside runtime use, add the opaque `operationSha256` reference to the `exercised` record. Use the same reference in the workflow probe and the separately signed application outcome. Pass the matching signed workflow health to the review command with `--workflow-health health.json`. Set `requireWorkflowOutcome` to `true` in the reload plan to require that proof. The workflow probe must run after the replacement load. For a certificate-pin consumer on an enrolled HTTPS endpoint, that signed probe must record the same leaf the runtime exercised. The review verifies the selected path and observer and returns the probe, runtime-use, and application receipt digests. Current signed health requires the probe and application receipts to arrive after the replacement loads and within the capture window. If receipt timing is Unknown or outside that window, the review holds the business outcome while retaining the runtime stages. The CLI returns 1 for that receipt hold. [Installed manual pin rehearsal](candidate-package.md#verify-manual-pin-refresh-on-the-installed-coordinator)

For a public-key pin on an enrolled HTTPS endpoint, use the lowercase SHA-256 digest of the leaf's DER-encoded SubjectPublicKeyInfo as the consumer digest. Select **Consumer trust material** to query its workflow impact. The signed HTTPS probe records the peer key from the fresh authenticated handshake. The business outcome review requires that key to match the one the runtime exercised for the same operation. A reissued certificate can pass with the same public key. A different or missing key holds readiness even when the signed application acknowledgment passes. [TO-13 and TO-14 acceptance](trust-observability-spec.md#functional-requirements)

To discover CA membership automatically, include `bundlePem` in the load or use record with the exact PEM bytes used by the process. The collector checks that those bytes match the digest and signs only the certificate fingerprints, stage and scope. Preserve the bytes associated with the effective in-memory configuration when the backing file changes.

The collector config contains `binding`, `signingKeyFile`, and absolute `socketPath`. The binding uses the same fields as a signed consumer observation through `consumer`. Optionally add `coordinator` with its `origin`, `target`, and `tokenEnv` and give it a target-scoped collector token. The collector submits both signed stages together to `/api/v1/trust-workflows/{target}/{workflow}/consumer-runtime`. When the socket is unavailable it records unknown load and use state. Each request is read-only and uses a fresh challenge to reject cached responses.

~~~sh
node src/trust-consumer-collector.mjs process-consumer.json
~~~

For an offline reload review, capture signed consumer state after delivery while the previous digest is still loaded. Export workflow impact for that digest at the same checkpoint. After the replacement is loaded and successfully exercised, capture the consumer state and impact again. Offline review compares each impact export with the signed consumer checkpoint at its cutoff. An unresolved consumer must appear in `remainingGaps` with its path, observer, and recorded support group. When workflow health and impact share a cutoff, the verifier checks the recorded group against the signed path owner. Use **Certificate** for a certificate pin and **Consumer digest** for other stores.

Create `reload-plan.json` with the pinned workflow revision, policy, consumer ID and the two digests.

```json
{
  "schemaVersion": 1,
  "workflow": "partner-orders",
  "version": "<workflow revision digest>",
  "policy": "<policy digest>",
  "consumer": "order-verifier",
  "previousDigest": "<previous SHA-256 digest>",
  "replacementDigest": "<replacement SHA-256 digest>"
}
```

```sh
node src/trust-reload-review.mjs reload-plan.json verification.json before.json after.json before-impact.json after-impact.json
```

The review verifies the same delivery through load and first use. It compares every enrolled consumer linked to the previous material in either signed checkpoint. Each consumer has separate elapsed times from issuance to distribution, distribution to load, and load to the first observed use. Current signed consumer reports retain the earlier use receipt alongside the latest exercised operation. For older reports, only the observed use time from the signed checkpoint is available. The summary and consumer details use the same `assessedAt` cutoff, taken from the later of the signed after-impact query and signed workflow health when supplied. An interval is Unknown when either stage lacks current evidence for the exact replacement or the stage times are out of order. A consumer with fresh evidence of the previous material lists the load and use stages that still observed it. Missing or stale runtime evidence remains Unknown. A consumer that loaded the replacement still needs evidence of use before its status becomes verified. The cohort stays held until each associated consumer verifies the replacement. The report includes the available support group and observer for each consumer. Use the rollout retirement gate to check rejection of the retired trust object. [Consumer load and use acceptance](trust-observability-spec.md#functional-requirements)

To require business recovery for the entire affected cohort, use a version 2 reload plan with `"schemaVersion": 2` and `"requireCohortOutcomes": true`, and supply `--workflow-health health.json`. Each associated consumer needs fresh replacement load and use, plus the signed application result for its own operation and observer. A failed result, pending acknowledgment, another order's acknowledgment, or an Unknown probe receipt holds readiness. Review receipts from a fresh signed operation to clear a receipt hold. Review `consumerProgress[].after.applicationOutcome` for the result, recorded receipt times, and the three receipt digests when available. A report with `requireReceiptTiming: false` used an archived capture that predates signed probe receipt coverage. With version 2, the CLI returns 0 for verified readiness, 1 for a hold, and 2 for invalid evidence. [Packaged cohort outcome rehearsal](candidate-package.md#verify-a-consumer-reload-and-its-remaining-impact)

For a retirement rollout with enrolled consumers, set a replacement digest for each consumer. Each destination checks its rehearsal evidence before promotion. Previously deployed destinations and completion use live evidence under the rollout policy. To advance, the same digest must be observed at all four stages in order, with fresh observations and fresh use after the applicable wave cutoff. The retired identity must also fail the required client checks for the rollout to record retirement. The signed rollout includes the stage receipts and the earliest retained use for each replacement in the assessed wave. The offline report shows distribution, reload, and first-use intervals separately from the application result for the latest exercised operation. In Trust health, choose **Review signed rollout evidence** and expand a wave under **Live consumer timing** to see those intervals, the first-use receipt time, and the recorded support group. [Retirement metrics](candidate-package.md#measure-planned-and-emergency-retirement-offline)

### Monitor runtime telemetry

In **Trust health**, review a discovered workflow and expand **Runtime sources** on a required path. Enroll a source ID, profile, signing key digest, and observer location when the path uses them. Set heartbeat freshness, the decision window, minimum known results and the maximum percentage of failed results. TLS profiles can restrict reported protocol versions. Token and federation profiles can set a maximum lifetime. Use a registered public key dedicated to runtime telemetry.

The collector reads an array of records from a JSON file or queries an approved Dynatrace Grail projection. Start with a single listener or upstream connection and one target, workflow, path, and location per source. Configure the same identity and policy bindings as the saved workflow. Use a `collector` principal scoped to the target with `approvalKeyId: null`. That role grants signed telemetry and graph snapshot submission.

| Collector configuration | Required fields |
| --- | --- |
| `binding` | `targetSha256`, `workflow`, `version`, `path`, `vantage` (or null), `policy`, `lane`, `source`, `profile`. |
| `source` | For Grail, `type: "grail"`, HTTPS `origin`, DQL `query`, `format`, and either `tokenEnv` or the `oauth` settings below. For an array in a JSON file, use `type: "file"`, `filename`, `format`, and `coverage` (`complete`, `partial`, or `unavailable`). |
| `signingKeyFile` | Path to the collector's Ed25519 private key. |
| `coordinator` (optional) | HTTPS `origin`, target ID in `target`, and token environment variable in `tokenEnv`. Without this block the CLI writes the signed envelope to stdout. |

For the `envoy` format, project only `id`, `at`, `tlsVersion`, `transportFailure` and optional `operationSha256`. Use a durable event ID. Use downstream transport failure metadata from a TLS listener's access logs. For an upstream TLS path use the upstream transport failure and version fields together. The adapter discards the raw failure text and ignores fields outside the projection. Missing transport metadata counts as unknown. [Envoy log formatters](https://www.envoyproxy.io/docs/envoy/v1.40.0/configuration/advanced/substitution_formatter)

Use `envoy-mtls` for a downstream listener that requires and verifies client certificates. Add `peerFingerprint` from `%DOWNSTREAM_PEER_FINGERPRINT_256%` and `verifiedIssuerFingerprint` from `%DOWNSTREAM_PEER_ISSUER_FINGERPRINT_256%` to the listener projection. Use `%DOWNSTREAM_TLS_VERSION%` and `%DOWNSTREAM_TRANSPORT_FAILURE_REASON%` from that same connection. The collector treats a reported transport rejection as failed and a record without both verified fingerprints as unknown. Sign and submit through the enrolled runtime source for that exact workflow path and location. The console and CycloneDX inventory show certificate and verified issuer pairs seen within the source heartbeat window and label the source coverage. This passive observation supplies cryptographic inventory evidence. Workflow health and retirement gates require their independently enrolled checks. [Envoy log formatters](https://www.envoyproxy.io/docs/envoy/v1.40.0/configuration/advanced/substitution_formatter)

Use the durable log record ID for `id`. If the input uses Envoy's connection counter, namespace it with the listener and process instance and include the connection start time. In **Trust setup → Workflow impact**, select **Certificate** and choose the client or issuer fingerprint. The result shows the affected workflow path, its location and support group, and when the listener observed the certificate. The signed impact export includes the enrolled source receipt for independent verification. The same certificate and issuer pair appears in **Cryptographic inventory**.

In the [Directed trust graph](#trace-directed-trust-across-service-boundaries), trace **Consumers** from that issuer to the observed client certificate, service and support group. The signed export verifies both edges against the same accepted mTLS event. Partial or stale source coverage appears on the enrolled path. Use the independently enrolled checks for server trust and business recovery. [TO-13 acceptance](trust-observability-spec.md#functional-requirements)

For Grail log projections, set `source.oauth` to an object with `clientIdEnv` and `clientSecretEnv`. Give the environment variables to the collector process through its deployment secret store. Supply the approved account `resource` if required. The collector requests a fresh token with `storage:logs:read` and `storage:buckets:read` on each run. Configure the OAuth client with access to the approved bucket and log rows. Failed token acquisition produces a signed **Grail credential unavailable** heartbeat. A query rejected by Grail records a separate access-denied reason. [Dynatrace OAuth client credentials](https://developer.dynatrace.com/develop/guides/access-platform-apis-from-outside/) · [Grail permissions](https://developer.dynatrace.com/develop/platform-services/services/grail-service/)

For Grail, filter the scoped log bucket, listener or service and timeframe before projecting fields. Grant the collector credential access to the relevant bucket and data table. Use a collection window and cadence that stay under 250 records per batch. The collector waits for the final Grail query state before accepting rows. A full-size final result is treated as potentially incomplete. Sampled or incomplete query results, denied access, failed reads, and invalid projections each produce an unavailable heartbeat with no runtime events. The collector signs a reason code with the heartbeat. Under **View recent runtime events**, the console shows the reason, observation time, and coordinator receipt time. A missing receipt time appears as Unknown. The offline report reconstructs those reasons from the signed receipts and includes each receipt's digest. A file source explicitly marked unavailable also reports an empty heartbeat even if the file contains older events. Overlapping windows are safe with stable event IDs. [Dynatrace Grail permissions](https://docs.dynatrace.com/docs/platform/grail/organize-data/assign-permissions-in-grail) · [Dynatrace query API](https://developer.dynatrace.com/develop/sdks/client-query/v1/)

Use the `normalized` format for verifier, artifact, federation and webhook adapters. Each event provides a hashed `id`, UTC `at`, `outcome`, profile-specific `reason`, nullable `algorithm`, nullable `lifetimeSeconds`, and nullable `operationSha256`. Keep event IDs stable across retries and scoped to the workflow revision, source and lane. Use only opaque digests and normalized fields. Applications can use the existing operation reference to join the event to the probe, verifier and application evidence.

An unreadable local telemetry file, a file larger than 8 MiB, or input that cannot be decoded as a JSON array produces a signed unavailable heartbeat. A readable empty array can report complete coverage when configured as complete. The next valid batch resumes collection, and the signed runtime report retains the affected window as incomplete while the outage is still within scope. [Runtime telemetry acceptance](trust-observability-spec.md#functional-requirements)

~~~powershell
node src/trust-telemetry-collector.mjs telemetry-config.json
node src/trust-verify.mjs trust-runtime-report checkout-runtime.json verification.json
~~~

Run collection on a schedule faster than the configured heartbeat deadline. Trust Health shows counts, threshold breaches, incomplete input, and collector outages per source. Slack, Teams and webhook notifications resolve the current support group for the affected path at each attempt. Use the workflow support group when path ownership is unresolved. A queued notice from a superseded monitoring scope is held. Shared destinations retain their original acceptance when a retry reaches the new support group. The signed runtime export records the queued support group and accepted routes under `notificationRouting`, including the dispatch support group and timestamps. The reported rate uses known results, with unknowns counted separately. The signed snapshot preserves current source summaries and up to twenty recent events per source.

To accept compromise reports, enable **Accept signed compromise reports from this source** on the enrolled runtime source or set `allowCompromiseReports` to `true` in the workflow rule. The normalized collector accepts the report as its own event with `outcome` set to `compromise-reported`, `reason` set to `source-report`, and `algorithm` and `lifetimeSeconds` set to `null`. Include `compromise` with `subjectKind` (`key`, `certificate`, `issuer`, or `identity`), `subjectSha256` and an `assessment` of `suspected` or `confirmed`. Use a stable opaque event digest. The signed runtime report verifies the source and its assessment. Trustspan routes a distinct notice to the current workflow support group and keeps the assessment out of anomaly counts and workflow recovery decisions.

The offline verifier checks the coordinator signature and report arithmetic. For current exports, it also checks the latest collector-signed heartbeat and the most recent separately retained incomplete batch in the reporting window. These receipts include the normalized events in their original signed batches. The console downloads signed decision-window receipts. For API exports, pass `includeWindowReceipts=true` to the runtime report endpoint. The verifier deduplicates the included events, reclassifies each against the enrolled thresholds, and checks the counts for each source. `windowCoverage` reports which counts replayed from receipts and which had missing or truncated evidence. Coverage remains partial when a source reports incomplete collection. For recent events with operation references and complete window receipts, the export also carries the enrolled observer's signed probe and available signed verifier and application receipts. Offline review checks the same operation, workflow revision, policy, observer and source keys across the records. It reports the probe result, verifier verdict, and application result separately. The signed report records when the coordinator received each piece of evidence. The coordinator must receive each receipt during the current monitoring session and by the report cutoff. When a monitoring policy is reactivated, earlier receipts with overlapping observer timestamps cannot verify an operation in the new session. A probe with an unknown receipt time stays unverified and appears in `operationReceiptTimingGaps`. [Packaged runtime fixture](candidate-package.md#verify-runtime-coverage-offline) Older exports can still verify their signed observations. Current window exports include signed heartbeats with no events and the last receipt before the reporting window. The verifier reconstructs gaps and checks the latest incomplete receipt against that sequence. An unavailable or partial heartbeat before the window also keeps coverage partial if collection was still incomplete when the window opened. Current exports identify that earlier receipt under `sourceCoverage`. A complete heartbeat at the window opening clears that condition. Events enter the report and threshold calculation only when both the signed batch observation and its coordinator receipt are at or before the cutoff. Review `heartbeatCoverage` separately from `windowCoverage`. The heartbeat sequence can be truncated at the export limit, in which case the latest signed heartbeat and reported coverage remain visible. It reports how many sources supplied signed receipts. Passive telemetry surfaces degradation and missing coverage separately from signed workflow recovery.

In current decision-window exports, the coordinator signs the recorded receipt time for every included event batch. Offline replay links each recent event to its retained batch and returns `runtimeEventReceipts` with the collector's observation time, coordinator receipt time, and the time the event became available for decisions. An event received after the cutoff stays outside the counts until the later report. A duplicate uses the earliest available receipt. Archived reports still replay their event counts and can leave exact batch receipt timing Unknown. Use `windowCoverage` to identify incomplete or truncated event windows.

Each source shows its latest queued anomaly when the coordinator has a record for the current workflow and policy. When the anomaly can be linked to a newly accepted failure, the report measures elapsed time from the latest eligible failed event in that batch to the queue timestamp. The offline verifier checks the signed event, recomputes the interval, and counts anomalies without a measurement, including those queued while reevaluating existing data. The measurement ends at the coordinator queue, and destination delivery is recorded separately.

### File-based installation

Run the existing coordinator with an optional integration file:

~~~powershell
$env:TRUSTSPAN_INTEGRATIONS_CONFIG = 'C:\trustspan\trust-integrations.json'
node src/release-server.mjs C:\trustspan\config.json C:\trustspan\release.sqlite
~~~

For the Helm chart, include the integration file as trust-integrations.json in the existing coordinator configuration Secret. Set trustIntegrations.enabled to true and trustIntegrations.credentialsSecret to the name of the Secret containing connector credentials. Restart the deployment to pick up configuration changes. Keep connectors scoped to a single business service and environment per enrolled target. Use a read-only ServiceNow identity and a Dynatrace identity restricted to the corresponding business service telemetry.

This example uses OAuth client credentials for Grail and ServiceNow. Each connector can also use tokenEnv in place of oauth for a deployment-supplied bearer token.

~~~json
{
  "schemaVersion": 1,
  "targets": {
    "stage-east": {
      "refreshSeconds": 300,
      "serviceNow": {
        "origin": "https://your-instance.service-now.com",
        "oauth": {
          "clientIdEnv": "TRUSTSPAN_SN_CLIENT_ID",
          "clientSecretEnv": "TRUSTSPAN_SN_CLIENT_SECRET"
        },
        "ciIds": ["11111111111111111111111111111111", "22222222222222222222222222222222"],
        "fields": {
          "owner": "owned_by",
          "support": "support_group",
          "change": "change_control",
          "criticality": "business_criticality"
        }
      },
      "dynatrace": {
        "origin": "https://your-environment.apps.dynatrace.com",
        "oauth": {
          "clientIdEnv": "TRUSTSPAN_DT_CLIENT_ID",
          "clientSecretEnv": "TRUSTSPAN_DT_CLIENT_SECRET",
          "resource": "urn:dtaccount:your-account-uuid"
        },
        "topologyQuery": "smartscapeEdges \"*\" | filter type == \"calls\" and source_type == \"SERVICE\" and target_type == \"SERVICE\" | fields from = toString(source_id), to = toString(target_id)",
        "traceQuery": "fetch spans, from: -30m | fields trace = toString(trace.id), span = toString(span.id), parent = toString(span.parent_id), entity = toString(dt.smartscape.service), name = dt.service.name, route = http.route, at = toString(start_time) | limit 10000"
      },
      "bindings": {
        "SERVICE-0011223344556677": "11111111111111111111111111111111"
      },
      "entries": [
        {
          "id": "checkout",
          "name": "Checkout",
          "entity": "SERVICE-0011223344556677",
          "route": "/checkout"
        }
      ],
      "notifications": {
        "incidentOrigin": "https://trustspan.example.com",
        "webhook": { "url": "https://incident-router.example/events", "tokenEnv": "TRUSTSPAN_WEBHOOK_TOKEN" },
        "slackByGroup": { "33333333333333333333333333333333": "TRUSTSPAN_PAYMENTS_SLACK_WEBHOOK" },
        "slackDefaultEnv": "TRUSTSPAN_FALLBACK_SLACK_WEBHOOK"
      }
    }
  }
}
~~~

Replace every example ID. Confirm the queries in your tenant and scope their records before installing the configuration. Keep intermediary trace spans in the projection so chains through proxies and client spans remain reconstructable. Use normalized route templates that do not contain request values. Explicitly bind a Dynatrace service ID to the intended CI sys_id when the ServiceNow Service Graph Connector already provides a mapping. Trustspan also resolves exact, unique matches against CMDB correlation_id. Review ambiguous and unmatched records in the console. Ensure required business, application, and partner or batch CIs are included. Confirm the configured field and table names in ServiceNow for your CSDM implementation.

To discover CMDB dependencies from seed CIs, set relationshipDepth and provide the approved dependency type sys_ids in relationshipTypeIds. Trustspan follows parent-to-child relationships within that scope, including dependencies with no Dynatrace traffic. Choose a table that covers those CIs. For example, use cmdb_ci when the scope includes more than service subclasses. Confirm the relationship direction in your CMDB.

A configured application-service entry can propose routes automatically by setting discoverRoutes to true and omitting route. In console setup, select **Discover Dynatrace HTTP monitors** to propose named workflow drafts for enabled, undeleted HTTP monitors whose Smartscape `monitors` edge targets the entry service. This uses the existing Smartscape read grant. The draft stores the monitor ID, entry service and its ServiceNow ownership. Operators confirm required paths and enroll client evidence separately. A custom `syntheticQuery` takes precedence and can project enabled monitors as `id`, `entity`, `name`, `route`, and `enabled` for enrolled entities. [Dynatrace Smartscape relationships](https://docs.dynatrace.com/docs/observe/digital-experience/synthetic/synthetic-smartscape#relationships) Keep trace-observed calls, topology candidates, and CMDB relationships distinct during owner review. Discovered paths without verified evidence stay visible alongside observed paths.

ServiceNow ownership uses the service instance's owned-by, support group, and change group fields. The destination support group receives incidents, with the workflow's support group as the fallback for unresolved links. Offline incident metrics check the opening recipients against the support group on each signed affected path and observer, including workflow fallback where used. The generic webhook includes ServiceNow group IDs and preserves an idempotency key across retries. Slack routing maps the support group sys_id to an incoming webhook stored in an environment variable. Trustspan keeps incident state locally and sends open, update, and recovery events. [Installed ownership replay](candidate-package.md#verify-incident-routing-on-the-installed-coordinator)

## Verify the workflow from the client side

In **Trust Health**, open a discovered workflow and select its required paths. For each path that needs observations from several client networks, open its observer locations and enter one `location=signing-key-digest` line per required location. Register the corresponding public keys in the target evidence key list first, and use a distinct key for each location. For example, derive the digest from an enrolled public PEM file with Node.js.

~~~powershell
node -e "const c=require('node:crypto'); const f=require('node:fs'); console.log(c.createHash('sha256').update(c.createPublicKey(f.readFileSync(process.argv[1])).export({type:'spki',format:'der'})).digest('hex'))" .\observer-public.pem
~~~

Set `vantage` in each observer's probe JSON to its enrolled location ID and keep the matching signing key on that runner. Confirming a location change creates a new workflow revision and requires fresh checks. Paths with an empty observer-location list continue using their single existing check stream. Trust Health and signed exports show each required location, its last check, and its freshness deadline. A missing location holds promotion and retirement. Another location's passing result cannot clear an affected location's incident.

1. Open **Trust health** and review discovered paths. Confirm the required paths, describe the successful business outcome, and set a maximum age for evidence.
2. Enroll the observer's public key in the release target's existing evidence trust configuration. Run the observer from the client network with the same trust bundle and client identity where applicable. Store its private key on the observer.
3. Give each check a workflow ID and version, path ID, target digest, policy digest, and lane. Use live for the actual deployed client and rehearsal for the isolated candidate. Trustspan keeps the two sets of evidence separate.
4. Configure the approved HTTPS operation, expected HTTP status, and optional SHA-256 digest of the exact expected body. Use a dedicated safe synthetic endpoint for a workflow that requires a business transaction. The probe uses GET and verifies server authorization and optional mTLS. An adapter can submit the same signed workflow-check statement for other clients or operations.
5. For CA retirement, configure a distinct negative-control endpoint that presents the retired identity and specify its fingerprint. The probe performs a handshake without sending an HTTP request to that endpoint. A timeout or an unexpected certificate is Unverified.
6. Save the live policy digest in the console. Schedule probes from each relevant network. Two consecutive fresh observations of a broken path open an incident. A policy violation alerts immediately. An overdue check becomes Unverified. A fresh successful observation on all required paths closes an open incident.

Run a probe once or continuously:

~~~powershell
node src/trust-probe.mjs C:\trustspan\checkout-gateway.json
node src/trust-probe.mjs C:\trustspan\checkout-gateway.json --interval 30
~~~

A probe config has these fields:

~~~json
{
  "targetSha256": "<enrolled target digest>",
  "workflow": "checkout",
  "version": "<confirmed workflow version>",
  "path": "<required path ID>",
  "policy": "<reviewed trust policy digest>",
  "lane": "live",
  "url": "https://checkout.stage.example/workflow-check",
  "expectedStatus": 200,
  "expectedBodySha256": "<optional digest of the expected response bytes>",
  "expectedIdentity": "<optional certificate fingerprint>",
  "disallowedIdentities": [],
  "caFile": "/etc/trustspan/client-ca.pem",
  "signingKeyFile": "/etc/trustspan/observer.pem",
  "coordinator": {
    "origin": "https://coordinator.stage.example",
    "target": "stage-east",
    "tokenEnv": "TRUSTSPAN_COORDINATOR_TOKEN"
  }
}
~~~

Omit optional fields when unused. Add clientCertFile and clientKeyFile together for mTLS. Add retiredChallenge with url and identitySha256 for the negative control. Use the approved policy artifact's SHA-256 as policy. The probe credential must be an operator scoped to its enrolled target. Keep review credentials separate. Refresh short-lived coordinator and ServiceNow credentials through the deployment's approved credential mechanism.

### Enroll an HTTPS request target

In **Trust health**, open the discovered workflow and the observer locations for a required path. Enter its HTTPS probe URL and the location and signing key digest for each observer. Confirm required paths and start monitoring the new workflow revision. The console records the hostname, port, and a SHA-256 digest of the request path and query. The URL path and query stay in the console and probe configuration. When editing the enrollment, enter a new URL to replace it or clear **Keep enrolled HTTPS endpoint** to remove it.

Set `bindEndpoint` to `true` in each enrolled observer's probe JSON and keep its `url` identical to the approved request target. The coordinator rejects receipts for a different hostname, port, path, query, operation, or signer. For API enrollment, the endpoint has `hostname`, `port`, and `requestTargetSha256`. Compute the digest over the UTF-8 URL pathname followed by its search string, including the leading `?` when present. Include `operation: "wsman-identify"` when enrolling a WS-Management probe through the API. All observers on the required path use the same endpoint.

The signed workflow health, impact, graph, and transition exports retain the endpoint proof for enrolled HTTPS observations. Application acknowledgment is still collected and verified separately for the same operation. [P0 acceptance](must-have-features.md) · [Offline CA and endpoint fixture](candidate-package.md#verify-an-alternate-trust-path-offline)

### Record the HTTPS trust anchor

For a single-CA HTTPS observer, enter the public CA certificate's lowercase SHA-256 fingerprint as `trustAnchorSha256` and point `caFile` to a PEM containing just that CA. The probe allows the pinned CA to be a root or intermediate, uses it as its sole trust anchor, and records its fingerprint after a fresh, authorized handshake and a complete response. The served peer certificate fingerprint is recorded separately. Use a separate observer when testing another CA. A general-purpose bundle can still be used for HTTPS checks. Exact CA use remains Unknown for that bundle. [Node TLS secure context options](https://nodejs.org/api/tls.html#tlscreatesecurecontextoptions)

The signed observation adds a `trusts` edge from the calling service to the CA. Query that CA under **Workflow impact** or **Directed trust graph → Consumers**. The workflow-scoped CBOM links the required path and observer to the CA. For a replacement rehearsal, use a signed application outcome for the same operation and the approved alternate graph edge. Evidence is scoped to the enrolled observer. [Alternate trust path review](#verify-a-rehearsal-with-an-alternate-trust-path) · [TO-13 and TO-14](trust-observability-spec.md#functional-requirements)

### Test rejection of a retired HTTPS CA

With the successor CA pinned in the workflow probe, set `retiredChallenge.url` to an approved control endpoint serving a valid leaf directly issued by the retired CA. Add the retired CA's fingerprint as `retiredChallenge.identitySha256` and its single-CA PEM as `retiredChallenge.caFile`. Use a stable hostname and certificate for both control handshakes.

For a signed revocation rehearsal, save a JSON object with the control endpoint's HTTPS URL in `retired-control-endpoint.json` under the `url` property. Use the public leaf certificate expected at that endpoint. Run the command below and copy the returned object into `retiredCaControl` for each applicable check in the rehearsal plan before approval. The endpoint digest covers the hostname and port.

~~~sh
node src/trust-graph-alternative-review.mjs retired-ca-control retired-control-endpoint.json retired-leaf.pem
~~~

The observer authenticates the control endpoint with only the retired CA, then checks the same leaf with the successor CA. Both control connections are TLS handshakes. They send no HTTP requests or client certificates. The signed result binds the retired CA and leaf, the control endpoint digest, and the exact successor observed on the workflow. An unreachable endpoint, hostname mismatch, changed leaf between handshakes, or inconclusive rejection leaves the control unverified. If the successor still accepts the control leaf, the probe reports a policy violation in workflow health. The revocation review holds when the observer rejects a control whose endpoint or leaf differs from the approval, or when the approval lacks the control pins. Recovery also requires the application's passing result for the same workflow operation. [Offline candidate fixture](candidate-package.md#verify-an-alternate-trust-path-offline)

### Require a signed application outcome

In the workflow's path editor, open **Application outcome** and specify an assertion ID, a source ID, an enrolled outcome signing key digest, and Application or Synthetic provenance. The source uses a key distinct from the workflow probes. Saving the requirement creates a workflow revision. It applies to each required location on that path, including rehearsal and live rollout evidence.

Set `correlateOutcome` to `true` in the probe JSON to generate an opaque attempt reference and include it in the HTTPS request's `X-Trustspan-Operation` header. An orchestrated one-shot check can supply a unique `operationSha256` for the attempt. Propagate that reference to the application adapter and submit an outcome after the assertion runs. A probe and an outcome can arrive in either order. The record must match the target, workflow revision, path, location, policy, lane, source, assertion, and operation reference. Use a new reference for each attempt, including retries of an HTTPS operation.

An application adapter can sign or submit one normalized event with `node src/trust-outcomes.mjs outcome-config.json`. Set `signingKeyFile` and optional `coordinator` (with `origin`, `target`, and `tokenEnv`) in that configuration. Its `event` object uses the following fields.

| Field | Meaning |
| --- | --- |
| `targetSha256`, `workflow`, `version`, `path`, `policy`, `lane` | The target enrollment, workflow and policy revisions, required path, and live or rehearsal lane from the probe configuration. |
| `vantage` | The enrolled location ID. Omit for a single unscoped path. |
| `source`, `assertion`, `provenance` | The enrolled source and assertion IDs, and `application` or `synthetic` provenance. |
| `operationSha256` | The same opaque reference carried by the probe and application. |
| `eventSha256`, `observedAt`, `result` | A stable source-event digest, the event's UTC ISO timestamp, and `passed`, `failed` or `unverified`. |

Submit the same signed event again for a delivery retry. Each attempt accepts one terminal assertion. Supply opaque digests and normalized results to keep customer payloads and credentials out of the record. Trust Health shows the outcome source and evidence state. A valid application failure opens an incident even when HTTPS succeeds. Recovery requires a passing probe and application result observed after the failure. Signed incident, rehearsal, and rollout exports carry the independently signed result so an offline reviewer can check the correlation.

### Require a signed verifier decision

In the path editor, open **Verifier decision** and select Delegated action, Signed webhook, Federated session, or Artifact signature. Enroll the verifier's source ID, normalized action, and signing key digest. Use a target evidence key distinct from client probes and business-outcome publishers. Optional issuer and audience digests specify what the verifier should accept. A verifier can report accepted, denied, or unverified. Trustspan marks acceptance outside the enrolled issuer, audience, or retirement policy as a policy violation.

For a delegated action with a fixed agent and principal, set **Expected acting agent digest** and **Expected represented principal digest** together. Use the same digest references the downstream verifier puts in `actorSha256` and `principalSha256`. These pins become part of the confirmed workflow revision. A signed acceptance for a different agent or principal is a policy violation even if the application records a successful operation. A rejection confirms retirement only for the enrolled grant and identity pair. Leave both fields empty for an enrollment that delegates identity checks entirely to its verifier. [Offline delegated action drill](candidate-package.md#verify-the-partner-outage-in-a-candidate-package)

Use the same `X-Trustspan-Operation` reference as the probe and, when enrolled, the application outcome. Send the actual verifier observation with `node src/trust-decisions.mjs verifier-config.json`. The JSON contains `signingKeyFile`, an `event` object, and optional `coordinator` settings with `origin`, `target`, and `tokenEnv`. With no coordinator settings, the command writes the signed decision to stdout.

| Event fields | Content |
| --- | --- |
| `targetSha256`, `workflow`, `version`, `path`, `policy`, `lane`, `vantage` | The probe scope. Omit `vantage` on an unscoped path. |
| `source`, `profile`, `action`, `purpose` | Source and selected profile and action. Set purpose to `operation` for the requested action and `retirement` for the negative control. |
| `credentialSha256`, `issuerSha256`, `audienceSha256` | Opaque credential, issuer, and audience references. The issuer or audience may be `null` if the verifier did not observe it. |
| `actorSha256`, `principalSha256`, `artifactSha256` | Delegated action reports separate acting agent and represented customer digests. Artifact signature reports the artifact digest. Include only the fields relevant to the selected profile. |
| `operationSha256`, `eventSha256`, `observedAt`, `result`, `reason` | Correlated attempt, stable source event digest, UTC ISO observation time, and typed verifier result. For example, send `accepted` with `authorized`, `denied` with `revoked`, or `unverified` with `challenge-inconclusive`. |

Use opaque digests and the normalized reason codes. The signed contract is for an adapter running alongside the actual verifier. A saved retired credential digest requires a separate negative control presenting that credential under the same operation reference. A verified rejection for revocation, expiry, or retirement completes that control. A signature error leaves it unverified. Live recovery requires fresh proof of the current action, the retired-credential check when enrolled, and the business outcome when enrolled. Qualification against a live identity provider remains pending.

### Verify incoming signed webhooks

Use `createSignedWebhookVerifier(config, options)` from `src/trust-webhook-verifier.mjs` for a Node.js receiver enrolled on a required workflow path. Set `config.binding` to the target digest, workflow, revision, path, policy, lane, verifier source, action, and observer location when used. Use the endpoint ID assigned by the publisher, its enrolled issuer digest, and active and retired Ed25519 public keys. The receiver accepts Standard Webhooks `v2a` signatures over the configured endpoint ID, message ID, timestamp, and exact request body. It checks multiple signatures during key overlap and applies the configured timestamp tolerance. Set the enrolled audience digest to `hash(endpointId)` using the repository's evidence hash function. [Standard Webhooks specification](https://github.com/standard-webhooks/standard-webhooks/blob/main/spec/standard-webhooks.md#asymmetric-signatures)

Set `config.telemetrySource` to the enrolled `webhook` runtime source. Provide separate Ed25519 private PEM keys as `options.decisionKey` and `options.telemetryKey`. Pass lower-case header names and the original request body as a Buffer. Use the receiver's workflow attempt digest for `operationSha256` so the observer, verifier, and ledger can join the same attempt. The idempotency reference is stable across retries and workflow revisions for the same target, endpoint, and publisher.

Provide `options.acceptDelivery({ deliverySha256, operationSha256, body, observedAt })`. Use a durable inbox with a unique delivery digest and commit the order handoff atomically with the insert. Return `accepted` after committing the new handoff and `duplicate` if the delivery is already recorded. Keep inbox records over the publisher's retry window. If the callback cannot confirm either result, the verifier signs an Unknown result. The receiver chooses the HTTP response for a duplicate. The verifier records it separately from an authorized handoff. A downstream application receipt supplies the business result.

Submit the signed decision and telemetry to the same workflow paths used by the other adapters. Use `telemetryHeartbeat()` when the receiver is idle. To check planned retirement, present the predecessor's valid webhook on the recovery operation with `purpose: 'retirement'`. A fresh signed predecessor request can prove rejection. An expired control leaves retirement Unknown. The control never calls the inbox. [Offline webhook drill](candidate-package.md#verify-signed-webhook-recovery)

In **Directed trust graph**, use **Find a webhook signing key** with the SHA-256 fingerprint of the publisher's DER SubjectPublicKeyInfo. The signed report attributes accepted use and retirement checks to the enrolled path, observer, and support group. An accepted webhook can show a pending acknowledgment. An unavailable verifier or an inconclusive retirement check leaves the corresponding coverage Unknown. Download the graph report for offline replay. [Webhook qualification](candidate-package.md#verify-signed-webhook-recovery)

### Verify artifacts used by a workflow

A Node.js workflow can use `createArtifactWorkflowVerifier` from `src/trust-artifact-runtime.mjs` with the target's verified artifact policy. Enroll an `artifact-signature` decision and an `artifact` runtime source on the same required path with separate Ed25519 keys. Bind the verifier to the exact workflow revision, path, policy, lane, action, and observer location when used. Provide the actual file that the workflow will use, its publisher manifest, the expected Git commit, and the workflow operation digest. The verifier checks the file digest, publisher signature, expected commit, and retired signer list before authorizing the operation. Keep the verified file under the workload's control between verification and use.

Ship the returned verifier evidence to the workflow's verifier endpoint and send the telemetry envelope through the collector role to its telemetry endpoint. The runtime signal distinguishes a digest mismatch, rejected publisher, unverified signature, and missing provenance. Use `telemetryHeartbeat()` during idle periods. A separate application receipt records whether the same operation completed. [Runtime reports](#monitor-runtime-telemetry) · [Candidate recovery drill](candidate-package.md#verify-emergency-rotation-and-supply-chain-recovery)

### Verify federated OAuth access tokens

For a Node.js resource server, import `createFederatedAccessVerifier` from `src/trust-federated-access.mjs`. Enroll a **Federated session** decision for the workflow path. Give the adapter a separate signing key and a binding for the exact target digest, workflow, revision, path, policy, lane, source, action, and observer location when used. Pin the HTTPS issuer and same-origin JWKS URL, the exact audience, and RS256 or ES256. Set the required OAuth scopes, maximum lifetime, and optional retired signing-key digest. The verifier accepts RFC 9068 access tokens with the `at+jwt` type. [OAuth JWT access-token validation](https://www.rfc-editor.org/rfc/rfc9068.html#section-4)

Set `oidc.jwksCacheSeconds` to control how long the business verifier reuses the issuer's HTTPS key set. It defaults to 60 seconds and accepts 5–600 seconds. When the cache expires, a request needs a successful JWKS read before verification. To verify planned retirement, publish the successor and retain the predecessor's public key during the negative control so the verifier can prove which enrolled credential it rejected. [Offline replay of the installed federation drill](candidate-package.md#verify-recovery-from-a-stale-federated-verifier)

Pass the bearer header and the workflow operation reference to the returned verifier. Use the authorization result for the protected request and send its signed evidence through the existing verifier endpoint. The export includes the verified key's RFC 7638 SHA-256 digest, the verified token signature algorithm, and opaque issuer and audience references. A reverse graph query from the token signature algorithm uses signed verifier decisions to trace the affected workflow and its owner. A missing key or older decision without algorithm evidence leaves that verifier's algorithm coverage Unknown. Tokens, subjects, and scope values stay in the resource server. A resolver failure or unavailable signing key remains unverified. For a negative retirement control, retain the public key in the pinned key set long enough to prove that the gateway rejects it under the current policy. Run the check with the same operation reference and the retirement purpose.

For runtime telemetry, enroll a `federation` source for the same path and observer. Set the adapter's top-level `telemetrySource` to that source ID and supply its independent Ed25519 private key as `telemetrySigningKey` in the third argument to `createFederatedAccessVerifier`. Submit the returned `telemetry` envelope to `POST /api/v1/trust-workflows/{target}/{workflow}/telemetry` with a scoped collector credential. Send `verifier.telemetryHeartbeat()` on the configured cadence while the verifier is idle. If a process stops sending receipts, monitoring marks the source stale. The actual verifier result and the signed business outcome stay visible separately from runtime policy drift. Unverified tokens contribute Unknown without a reported algorithm or lifetime. The synthetic retirement control has its own signed verifier evidence. [Runtime source enrollment](#monitor-runtime-telemetry) · [TO-16 acceptance](trust-observability-spec.md#functional-requirements)

For a key-refresh drill, call `await verifier.cacheObservation()` in the resource server before and after the refresh. It reads the verifier's loaded resolver cache without fetching the issuer and signs eligible public-key thumbprints. A custom key resolver can supply a `jwks()` method that returns its current cache. Save each signed cache observation with the signed workflow health export from the same checkpoint. Verify the cache against the checkpoint's enrolled issuer, audience, observer location, and verifier signing key.

To collect cache evidence centrally, send the signed observation as JSON to `POST /api/v1/trust-workflows/{target}/{workflow}/federated-cache` using a target-scoped collector. The coordinator checks the active workflow revision, policy, verifier key, and observer. It retains the first receipt time across retries and keeps recent cache observations for two days. In **Trust health**, open **Federated verifier caches** to review the last observation and coordinator receipt, cached key count, retired-key presence, and separate workflow outcome and verifier decisions. Missing or expired snapshots leave the current cache Unknown. A cached retired key can coexist with a signed rejection of its use. Download the report and replay it offline with `node src/trust-verify.mjs trust-federated-cache-report report.json verification.json`. [Consumer load and use](must-have-features.md#p1--planned-cryptographic-change)

```sh
node src/trust-federated-cache.mjs cache.json workflow-health.json verification.json
```

Replay the local gateway with `node test/trust-federated-access.mjs`. One verifier's stale key set blocks checkout with a valid successor token while an independent checkout stays healthy. After the key set refreshes, the incident waits for the signed order acknowledgment and the correlated rejection of the predecessor token. The [candidate package guide](candidate-package.md#verify-recovery-from-a-stale-federated-verifier) shows how to verify the signed sequence offline.

## Rehearse, promote, recover, and verify

Open the incident in **Trust Health** to see checks, affected paths, support ownership and notification delivery. An enrolled operator can acknowledge the open incident and add mitigation notes. A note records what the operator did. Fresh successful live checks close the incident automatically. Download the signed incident to review detection, response and recovery offline. An export flags older events where a check snapshot was unavailable.

Choose **Download live workflow evidence** to export the current policy, enrolled locations, signed checks, and any open incident reference. The snapshot can show an accepted TLS connection while its application acknowledgment is still missing. Verify it with the target's verification file.

```sh
node src/trust-verify.mjs workflow-health checkout-live-health.json verification.json
```

~~~powershell
node src/trust-verify.mjs trust-incident checkout-incident.json verification.json
~~~

- Exercise the required paths in an isolated rehearsal under the proposed policy. Download the rehearsal evidence in the console. A passing rehearsal requires a fresh positive result for every required path.
- Prepare and independently approve one exact release revision per rollout wave. In Trust Health, open **Planned rollout** in the coordinating workflow and add the approved destinations in order. Enter the candidate policy, the rehearsal start, and any replacement digests shown for each enrolled destination. The coordinator rechecks the gate before it requests deployment. New multi-target plans export a signed dispatch decision tied to the operation ID in the release receipt. If evidence regresses while a wave is queued, the wave stays held. New discovery paths require review before advancing.
- Start with the release for the coordinating target. On a multi-target rollout, each wave pins its own workflow enrollment and checks fresh candidate rehearsal in that destination. Previously deployed targets each need fresh candidate live checks after their own release verification. If the destination monitors a different live policy, its required paths must remain healthy during promotion.
- If a planned wave's approval or candidate evidence expires before dispatch is admitted, choose **Withdraw queued wave**. The coordinator signs the withdrawal against the exact pending operation. Once dispatch has been admitted, use the release's reconciliation and recovery flow. After withdrawal, expiration, or rollback, independently approve a replacement for the same target, replace the wave, and run fresh checks. The original release remains in the rollout evidence.
- After the final wave, enable the candidate as the live policy on each destination. Collect fresh candidate live checks after its release verified and after its current monitoring session began. Switching away from the candidate holds completion. Switching back requires fresh probes and consumer runtime evidence for the new session. When the rollout names a retired identity, collect a passing replacement and a negative control rejecting the retired identity on every required client path. Multi-target rehearsal requires this negative control as well. Complete the rollout to record the signed final evidence. If two consumers block completion, the review can surface a receipt timing problem on one consumer and a different-order result on the other. The final export retains those signed completion attempts after recovery. Use the existing independently approved policy hold process during an emergency.

Select **Require approved latest cryptographic selections** to require transition readiness after each deployed planned wave. In the API, set `requireLatestTransition: true` when creating the rollout. After deployment verification and activation of the candidate monitoring policy, approve a post-deployment observation window using [version 3 transition criteria](#measure-cryptographic-transitions). An approver enrolls the signed file for that target in the console or sends `{ "target": "<target-id>", "approval": <signed-document> }` to `POST /api/v1/trust-rollouts/<id>/transition-approval`.

The coordinator rechecks preceding targets at promotion and dispatch. Completion rechecks every target. The gate waits for the approved window to close and verifies fresh accepted selections at the current checks. When the approved criteria require application outcomes, the same operation must also have a signed passing result. If the monitoring revision or the observed selection changes, review the hold and enroll an approved window for the current evidence. The signed rollout export retains a promotion attempt when an approved wave is blocked by scoped workflow evidence. Its record binds the operator, cutoff, affected target, and signed release checkpoint. The export also includes the first failed worker dispatch recheck for each criterion and affected target in a deployment operation. The recorded hold and its signed reports remain available after dispatch, withdrawal, or completion. Opening the console for review does not record a promotion or dispatch attempt. [Planned change acceptance](must-have-features.md#p1--planned-cryptographic-change)

The rollout API takes `consumerTargets` for shared replacement digests. When destinations enroll different consumers or need different digests, supply `waveConsumerTargets` instead, with one property per target ID and its consumer-to-digest map as the value. Use an empty map for a target with zero enrolled consumers.

Select **Require signed application outcomes for consumer use** when rehearsal and live operation checks must prove the enrolled consumers used the replacement on the same business operation. For API callers, set `requireConsumerOutcomes: true` with the per-consumer replacement digests. Every wave needs at least one enrolled replacement consumer and a signed application outcome rule on each consumer path. The gate checks the signed runtime exercise receipt, required observer check, and passing application receipt for the same operation in that target and observer location. The coordinator must have received that evidence at or after the replacement load and by the wave capture. A receipt from before the load holds the rollout even when the operation passed. The same rule applies during promotion, dispatch, live checks of a preceding wave, and completion. Single-target plans using this gate also record a signed dispatch recheck. A hold caused by a different operation or an early receipt exports the signed runtime, observer, and application evidence. The reviewer can verify the reason and see the affected consumer, path, observer, and support group offline. In an emergency, an approved time-limited exception can still cover missing or lagging runtime evidence at rehearsal. Post-cutover verification requires current same-operation receipts from every enrolled replacement consumer. [Reload review](#track-what-each-consumer-loaded) · [Must-have acceptance criteria](must-have-features.md)

#### Approve HTTPS CA controls for each rollout wave

In **Trust health**, open **Planned rollout** or **Emergency rotation** and select **Require approved HTTPS CA controls**. Set the retired identity to the CA fingerprint. For every required path and observer in each destination, enter the endpoint and served leaf digests returned by the [CA rejection control command](#test-rejection-of-a-retired-https-ca). The rollout shows the pinned values under each wave's **HTTPS CA controls**.

Select **Download HTTPS CA control request** for the next wave. An independent approver signs it with `src/trust-emergency.mjs`, then connects with their approver token and selects **Submit rotation authorization** with the signed JSON. The signature binds the release, proposal, target, workflow revision, policy and every control. An emergency rollout also requires its independent order and any applicable exceptions.

API clients set `waveRetiredCaControls` at creation, keyed by target ID. Each check carries `path`, `observer`, `endpointSha256`, and `leafSha256`. Use `null` for the default observer on a path without named locations. Request approval with `GET /api/v1/trust-rollouts/<rollout-id>/rotation-authorization?type=ca-control` and POST the signed envelope to `/api/v1/trust-rollouts/<rollout-id>/rotation-authorization`. A plan with these controls records signed wave promotion and dispatch decisions, including single-destination plans.

Promotion and dispatch require a current CA control approval and fresh rehearsal evidence. Advancing a wave requires fresh live rejection of the approved controls in preceding destinations. Completion requires the same live proof in every destination. If the approved leaf or endpoint differs from the signed probe, the wave stays held. The approval must be current at promotion and dispatch. Request a fresh one if it expires while the wave is queued or the release is replaced. The offline rollout verifier checks the approvals in both decisions and the final live evidence. [Candidate recovery evidence](candidate-package.md#verify-emergency-rotation-and-supply-chain-recovery)

Replan unfinished multi-target rollouts created before destination enrollment was recorded. Use fresh independently approved releases. Earlier completed signed exports can still be verified in their original format. [TO-07](trust-observability-spec.md) · [Must-have acceptance criteria](must-have-features.md)

Verify a downloaded record with previously trusted verification files. A rollout requires verification for each enrolled wave target.

~~~powershell
node src/trust-verify.mjs workflow-rehearsal rehearsal.json east-verification.json
node src/trust-verify.mjs trust-rollout rollout.json east-verification.json west-verification.json
~~~

### Approve the partner-order pilot

Prepare the plan before collecting the baseline. Use the confirmed workflow, policy, required path and observer IDs, partner support group, and order acknowledgment assertion. Record the exact directed ServiceNow relationship you reviewed, the accountable workflow owner, the SHA-256 digest of the exact reviewed authorization file, and the approved test order's opaque operation reference and UTC window. Keep the authorization record with its owner for audit. The verifier uses the approver public key pinned in the trusted target verification file.

New live-customer approvals require a signed baseline routing check and a complete notice sequence. For a fixture or owned-staging plan, set `requireRoutingPreflight` and `requireNoticeSequence` to `true` to rehearse those gates. Notice sequencing requires the signed pending response and completed incident to preserve the opening, updates, any reassignment, and recovery in sequence. Include the coordinator principal IDs authorized to acknowledge the incident and record the mitigation in `responseOperators`. The approver signs the list before baseline capture. Offline review matches the signed actors for both actions to this list. [Pilot handoff](partner-order-pilot.md#hand-off-the-offline-review)

```json
{
  "evidenceClass": "live-customer",
  "workflowOwner": "<workflow owner reference>",
  "responseOperators": ["partner-duty-operator", "partner-backup-operator"],
  "authorizationSha256": "<reviewed pilot authorization digest>",
  "partnerRelationship": {
    "from": "<gateway CI sys_id>",
    "to": "<partner CI sys_id>",
    "typeId": "<dependency relationship type sys_id>"
  },
  "approvedOrder": {
    "failureOperationSha256": "<64 lowercase hexadecimal digits for the controlled failure>",
    "operationSha256": "<64 lowercase hexadecimal digits>",
    "from": "<earliest approved UTC time in ISO 8601>",
    "to": "<latest approved UTC time in ISO 8601>"
  },
  "destinations": {
    "primary": {
      "route": "partner-on-call",
      "type": "teams",
      "endpointSha256": "<approved HTTPS endpoint fingerprint>"
    }
  },
  "enrollment": {
    "schemaVersion": 2,
    "targetSha256": "<target digest>",
    "workflow": "partner-orders",
    "version": "<workflow revision digest>",
    "policy": "<policy digest>",
    "supportGroup": "<partner support group ID>",
    "outcome": "order-acknowledged",
    "controlOutcome": {
      "assertion": "order-acknowledged",
      "source": "control-order-intake",
      "signer": "<enrolled control application signing key digest>",
      "provenance": "application"
    },
    "manualDependency": true,
    "paths": {
      "ingress": {
        "path": "<ingress path digest>", "observer": "pilot-https-observer",
        "httpsObserver": { "signer": "<observer key digest>", "endpoint": {
          "hostname": "gateway.stage.example", "port": 443, "requestTargetSha256": "<ingress request target digest>"
        } }
      },
      "partner": {
        "path": "<partner path digest>", "observer": "pilot-https-observer",
        "httpsObserver": { "signer": "<observer key digest>", "endpoint": {
          "hostname": "partner.stage.example", "port": 443, "requestTargetSha256": "<partner request target digest>"
        } }
      },
      "control": {
        "path": "<control path digest>", "observer": "pilot-https-observer",
        "httpsObserver": { "signer": "<observer key digest>", "endpoint": {
          "hostname": "control.stage.example", "port": 443, "requestTargetSha256": "<control request target digest>"
        } }
      },
      "internal": {
        "path": "<internal path digest>", "observer": "internal-order-observer",
        "httpsObserver": { "signer": "<internal observer key digest>", "endpoint": {
          "hostname": "intake.stage.example", "port": 443, "requestTargetSha256": "<internal request target digest>"
        } }
      }
    }
  }
}
```

Use `fixture` for a synthetic run, `owned-staging` for an owned staging run, or `live-customer` for an approved customer or partner environment. An approver signs the reviewed plan using their enrolled key.

Use lowercase sys IDs matching the ServiceNow preflight. If the relationship was missing or unknown, set `enrollment.manualDependency` to `true` and record the declaration before the signed baseline. Review verifies the same declaration in the pending, recovery and reverse impact graphs. When the relationship was observed and the plan uses ServiceNow provenance, the signed graphs must contain the exact directed relationship and type reviewed at preflight.

For a packaged coordinator, add `coordinatorBuild` with `version` from the approved package and `sourceRevision` from its verified `SOURCE_COMMIT` manifest. The signed health and incident checkpoints record the build read at coordinator startup. The offline review compares the approved build with each recorded checkpoint and returns `coordinatorBuildVerified` after the match. For a packaged live-customer review, it also requires the same build on each included incident, incident window, dependency graph, CBOM, and reverse certificate impact export. `verifiedExportBuilds` lists the artifacts whose build matched. Verify the package signature and digests before trusting the build identity. [Package verification](candidate-package.md)

Generate two opaque references before approval, for example with `openssl rand -hex 32`. Put `approvedOrder.failureOperationSha256` in the opening failure probe's `operationSha256` field. Put `approvedOrder.operationSha256` in the probe that submits the authorized test order. The probe sends the reference in `X-Trustspan-Operation`, and the verifier and application signer use that reference for the same attempt. Configure the control path's required application outcome with the same assertion, source, signer, and provenance as `enrollment.controlOutcome`. Collect fresh passing signed application receipts for the control throughout the review. Use a distinct control operation reference from the approved failure and test order. A new test-order attempt needs its own approved reference.

Set `destinations.primary` to the named route configured for the enrolled support group. If the pilot has an authorized backup, add `destinations.backup` with its own route name, type, and endpoint fingerprint. Obtain each fingerprint locally by passing a protected JSON file with a single `url` field containing the approved HTTPS endpoint.

```sh
node src/trust-pilot-review.mjs destination-fingerprint destination.json
```

Copy only the resulting `endpointSha256` into the plan. The fingerprint covers the exact endpoint, including its path and query. Keep endpoint credentials in the integration configuration and obtain a new approval and baseline if the approved endpoint changes. Signed incident exports record the named routes that accepted opening and recovery notices, their response group, and their endpoint fingerprints.

For a pilot that exercises reassignment, add `destinations.handoff` before signing the plan. Set its `group` to the new enrolled support group ID and `destination` to that group's named webhook with its own `endpointSha256` and a distinct enrolled `receiptSigner`. List the operator in `responseOperators`. Capture the pending incident after that receiver signs its acceptance and before the test order is acknowledged. Completion verifies the original opening and recovery routes, the unchanged handoff receipt, and the assigned team's separately signed recovery acceptance. [Partner-order operator steps](partner-order-pilot.md#capture-the-incident-in-order)

```sh
node src/trust-pilot-review.mjs approve pilot-plan.json verification.json approver.pem \
  --authorization pilot-authorization.pdf --dynatrace dynatrace-result.json \
  --servicenow servicenow-result.json > approved-pilot.json
```

### Verify enrollment before collecting the baseline

After the approver binds both connector reports, check the signed enrollment offline with the trusted target verification file and the reviewer's copy of the exact authorization record.

```sh
node src/trust-pilot-review.mjs enrollment approved-pilot.json verification.json \
  --require-live-evidence --authorization pilot-authorization.pdf \
  --dynatrace dynatrace-result.json --servicenow servicenow-result.json > enrollment-review.json
```

The command verifies the approver signature, target scope, authorization digest, and both preflight digests. It checks that the preflights correlate to the same ingress and that ownership is available for the scoped CIs. The output identifies the approved destinations, workflow revision, and policy, and preserves Unknown trace coverage for review. For a fixture or owned-staging rehearsal, omit `--require-live-evidence`. The completed review also matches both delivery receipts to a destination approved for the pilot.

### Capture the partner-order pilot

Use the approved customer-owned staging target and dedicated test order. The workflow owner confirms the partner link and support group. Set `manualDependency` in the approved plan when the link requires a signed operator declaration. Confirm the declaration before the pending capture and keep the same declaration through recovery.

| Checkpoint | Operator check | Export |
| --- | --- | --- |
| Baseline | After approval and before the controlled failure, confirm fresh coverage of the enrolled route and a healthy control. | Save the **Download live workflow evidence** export as `baseline.json`. Trace **Dependencies** from the workflow entry and save **Download signed graph report** as `baseline-graph.json` before the failure. |
| Pending order | Confirm that the incident remains open after the partner verifier accepts the test order. The application acknowledgment must still be missing and the control healthy. Refresh discovery to capture the incomplete trace coverage. | Save the live workflow evidence as `pending.json`. In **Directed trust graph**, select the pilot workflow and its entry service, trace **Dependencies**, and use **Download signed graph report** to save `pending-graph.json`. After the opening notice is confirmed and the operator records acknowledgment and mitigation, save **Download signed incident** as `pending-incident.json`. Capture all three while the order is still awaiting application acknowledgment. |
| Recovered order | Confirm that the signed application acknowledgment for the same order closed the incident. Keep the agreed internal observer gap visible in the graph. | Use **Download signed incident** to save `incident.json`. Repeat the dependency trace from the same entry and save the signed graph as `graph.json`. |

### Verify the partner-order pilot offline

For live qualification, include the signed incident window from baseline to verified recovery. The window binds the same target, workflow revision, policy and monitoring session to the recorded incident. [Capture the incident window](partner-order-pilot.md#hand-off-the-offline-review)

Give the reviewer the five captured exports, the signed `approved-pilot.json`, and the release kit. The reviewer uses their trusted `verification.json` for the target. Share the reviewed authorization file through the agreed channel so the reviewer can verify its exact bytes against the signed digest.

```sh
node src/trust-pilot-review.mjs approved-pilot.json verification.json baseline.json pending.json incident.json graph.json pending-graph.json --authorization pilot-authorization.pdf
```

The verifier checks that approval preceded the signed baseline and that the target, workflow revision and policy match across exports. The enrolled paths must lead from the workflow entry to the gateway, from the gateway to both the partner and the healthy control, and from the partner to order intake. Each dependency graph must start at that workflow entry and include all four paths. The verifier checks the affected partner observer, responsible support group, and application acknowledgment for the approved pending order. The failure, transport and verifier observations, and application acknowledgment must fall within the approved window for a live review. New live-customer approvals also require the coordinator to receive each of those signed records within the window. The review reports both timestamps and the receipt digests in `orderReceiptWindow`. An archived approval retains the receipt policy that was signed. The `pendingOrder` result identifies the receipts that were current at the pending checkpoint and `orderAcknowledgmentSha256` identifies the receipt at recovery. Live review also requires a passing, correlated receipt from the approved control application at baseline, while the partner order is pending, and for every incident checkpoint. Read `controlCoverage.applicationOutcomeVerified` and the corresponding `outcomeSha256` values. The output records the signed evidence class and approval, baseline coverage, recovery time, observer gaps and export digests. Historical unsigned v1 and v2 enrollments still verify their corresponding exports and return a null evidence class.

Use `baselineCoverage` and `pendingCoverage` to compare required path and observer pairs at the two captures. The `incidentMetrics` section includes detection, confirmed routing and verified recovery times, along with coverage at incident opening and closure. It records the coordinator principals and times for the acknowledgment and mitigation before recovery. Missing values appear as `null`. Check `openingNotice` for the delivery status and `observedBasis` to distinguish a failed check from an expired observation.

When the approval includes preflight digests, supplying both result files verifies their contents against the approval and checks the ServiceNow entry CI against the signed baseline. A live-customer review with those files also requires the exact Smartscape ingress in the baseline. The resulting `connectorReview` records which identifiers verified alongside the reported ownership and trace coverage. Approval digests alone leave `connectorPreflightsVerified` false.

With `--authorization`, a changed file stops approval or verification. A matching file adds `authorizationRecordVerified: true` to the verified review. The review output includes the digest and verification result. Leave the flag out when the review only has the signed authorization digest.

For the customer pilot, use `--require-live-evidence` with the signed baseline dependency graph, routing preflight, and open incident response. The reviewer also verifies the signed customer enrollment, exact authorization, both connector preflight reports, the signed incident window from baseline through recovery, and the confirmed notices and operator response. [Capture the incident window](partner-order-pilot.md#hand-off-the-offline-review) Use `--require-incident-response` on a completed fixture or owned-staging packet to verify the same response requirements under its enrolled evidence class.

```sh
node src/trust-pilot-review.mjs approved-pilot.json verification.json baseline.json pending.json incident.json graph.json pending-graph.json \
  --require-live-evidence --baseline-graph baseline-graph.json --pending-incident pending-incident.json \
  --baseline-routing baseline-routing.json \
  --incident-window pilot-incident-window.json --authorization pilot-authorization.pdf \
  --dynatrace dynatrace-result.json --servicenow servicenow-result.json
```

The incident metrics show when the operator acknowledged the incident and recorded mitigation, when the business outcome recovered, and whether the recovery notice was confirmed. Keep the signed incident with the review. To include the Phase 2 inventory baseline, append `--cbom cbom.json --cbom-health cbom-health.json`. After verified recovery, download the signed workflow health as `cbom-health.json`, then export the signed CBOM within that health snapshot’s freshness window. The review checks that the target, workflow revision, and policy match the incident and reports observed and unknown TLS coverage by path and observer. It includes both input digests.

To include reverse impact, open the same workflow’s [Directed trust graph](#trace-directed-trust-across-service-boundaries). Within the same freshness window, trace **Consumers** for the TLS certificate observed on the affected partner path and export the signed query. Add `--consumer-impact consumer-impact.json` alongside the two CBOM files. The reviewer checks the approved route and ownership, the monitoring session, and the post-recovery partner probe or a newer check from the same observer. The report includes the probe digest, matched consumers, owners, evidence confidence and coverage gaps. [P0 pilot qualification](must-have-features.md#run-the-qualification-in-order)

### Verify discovery freshness offline

In **Trust health**, check the discovery status above the target's workflows. The console shows the latest successful topology snapshot and the most recent failed refresh. It retains both across coordinator restarts. When Dynatrace and ServiceNow reads succeed but trace coverage is unavailable, the topology reports partial coverage.

An explicit refresh requested during a collection starts a follow-up collection using the latest saved connection settings. Multiple requests while the same collection is active share that follow-up. A failed refresh leaves the last accepted topology visible with stale coverage. A snapshot from a prior connection configuration is also stale. The coordinator expires a snapshot after twice the configured refresh interval. A snapshot saved before discovery status was recorded shows Unknown freshness until a successful refresh supplies the evidence.

Directed impact reports keep retained connector relationships visible with Unknown evidence and the discovery coverage gap. A relationship can still be confirmed by independent current evidence. A synthetic monitor's configured ingress is a declaration, with the enrolled monitor ID in the signed report. Request traces and qualifying workflow checks provide their own evidence.

If the coordinator cannot read the stored integration credentials, the report marks retained topology stale with `credentials-unavailable`. Enrolled reviewers can still export signed discovery, workflow, impact, and incident evidence. The coordinator continues accepting signed observations and queues incident notices until it can read the configured destinations. Restore the original integration storage key to resume delivery. [Coordinator backup and restore](coordinator-backup.md)

Select **Download signed discovery health** as an enrolled target reviewer or operator. Use the target's independently supplied verification configuration.

On the same target, **Notification delivery** shows outstanding notices. Queued notices include first attempts in flight. Retrying notices have a recorded delivery failure. Notices without a matching route need a destination for the intended recipients, and held notices are waiting on workflow evidence or scope. The target separately reports unavailable credentials and a restore reconciliation hold. The oldest pending time is Unknown when the queue contains a legacy notice without a valid timestamp.

Select **Download signed notification health** to retain the counts, cutoff, routing state, and target digest for offline review. The report carries no endpoint or recipient details. Verify a specific delivery with the signed incident and destination receipt.

```sh
node src/trust-verify.mjs trust-notification-health notification-health.json verification.json
```

[Installed routing evidence](candidate-package.md#verify-incident-routing-on-the-installed-coordinator)

```sh
node src/trust-verify.mjs trust-discovery-health discovery-health.json verification.json
```

The report includes the target digest, capture time, refresh interval, accepted snapshot digest, last failed attempt, and coverage reason. It records what the coordinator accepted and gives the reviewer the retained snapshot's identity. The report contains no provider credentials or raw responses. [Deployment health requirement](next-major-release-plan.md#enterprise-maturity-work) · [TO-01 and TO-05 acceptance](trust-observability-spec.md#functional-requirements)

### Verify integration changes offline

In **Trust setup**, administrators and operators with integration access can download the target's signed integration history. It records the operator, time, previous and new configuration revisions, and the configuration fields and credential slots that changed. The export contains slot names only and includes no credential values, endpoints, or provider responses.

```sh
node src/trust-verify.mjs trust-integration-history integration-history.json verification.json
```

The report contains up to 50 linked changes through the active revision. It identifies unavailable earlier history, including records that predate signed change tracking. For a credential rotation, keep the signed history with the subsequent [discovery health report](#verify-discovery-freshness-offline). Confirm that `configurationRevision` matches the history's `currentRevision` and that the successful discovery occurred on or after the recorded change. [Enterprise administration acceptance](next-major-release-plan.md#enterprise-maturity-work)

### Measure workflow coverage offline

Open **Trust health** to see an expired probe, application outcome, or verifier decision with its freshness deadline beside the affected path and observer. The console uses the same coverage calculation as offline review of the signed workflow health export.

When the application acknowledgement is missing past its deadline, Trust health shows **Application coverage overdue** alongside the current probe. A current signed workflow-health export includes the earlier terminal application receipt and its matching probe when they set that deadline. Offline review verifies their operation, path, signer, and cutoff, and reports `applicationCoverageBasisVerified`. If the workflow has no prior qualifying outcome in the monitoring session, the deadline starts at enrollment into that session.

An overdue verifier uses the same signed proof. The latest terminal operation decision and retired-credential check set independent deadlines for their respective purposes. The health export carries each relevant decision and its matching probe, and offline review reports `verifierCoverageBasisVerified`. Trust health shows the overdue decision or retired-credential check beside the affected observer.

Download the signed workflow-health export and the trusted verification configuration for its target. Use the same command before a pilot fault and after its recovery.

```sh
node src/trust-workflow-coverage.mjs checkout-live-health.json verification.json
```

The report records the workflow revision, freshness window, and coverage denominator. A required path and observer pair counts as covered when it has a recorded support owner and fresh, conclusive evidence for its required checks. A fresh, verified failure can supply coverage. Each pair includes the recorded support group, any workflow fallback, and separate freshness for its probe, application outcome, and required verifier decisions. When discovery reports an unresolved destination, `ownershipIssue` preserves that reason in signed coverage and incident checkpoints. A conflicting CI mapping routes through the workflow's support group until an operator resolves it. The receipt expires at its signed observation time plus the enrolled freshness interval. `staleAt` identifies the earliest expired receipt in the pair. `coverageDeadline` records the coordinator's deadline for coverage, including when a new probe arrives without its required business acknowledgment. Current exports record the first coordinator receipt times for probes, application outcomes, and verifier decisions. The offline verifier checks both the signed observation and the recorded receipt against the checkpoint cutoff. Trust health shows a separate receipt time when it differs from the observation. An earlier reporting cutoff excludes receipts that arrived after it, even if their signed observations predate it. A stored probe with an unavailable receipt time is Unknown in the coverage review. Historical incident summaries use the latest recorded event at or before the cutoff. Unknown and stale evidence can overlap when a pair needs several receipts. [Coverage measure](trust-observability-plan.md#pilot-and-measurement) · [TO-01 acceptance](trust-observability-spec.md#functional-requirements)

### Review deployments on an incident

The incident timeline includes applied promotions and rollbacks for artifact releases bound to the affected workflow revision and path. The window starts one workflow freshness interval before the incident opened and ends at its last retained checkpoint. An applied release starts as a **Candidate deployment**. The timeline links it to a decision when a fresh signed deployment observation proves the installed digest and the affected observer's signed artifact decision reports that digest for the observed operation. When the verifier attests the signature algorithm, the publisher fingerprint must also match the admitted release or rollback. The offline link records that fingerprint and algorithm. Identical bytes verified under a different publisher and decisions with an Unknown publisher leave the deployment a candidate. A later deployment before that decision or an incomplete journal search leaves the release a candidate. The link identifies what the verifier examined. Workflow health and incident recovery still use the required trust and business checks.

Use **Download signed incident** and verify it with the target's enrollment. The verifier replays the signed release journals and derives `deploymentContext` from the signed incident checkpoints. The report shows an incomplete history if older enrollment, journal limits, or packet limits kept releases out of the review. [Artifact fixture](candidate-package.md#verify-emergency-rotation-and-supply-chain-recovery) · [TO-04](trust-observability-spec.md#functional-requirements)

### Measure a verified incident offline

Current incident checkpoints retain the signed receipts behind coverage-gap deadlines. Offline review lists `openingCoverageDeadlines` by path and observer, including each probe, application outcome, or verifier purpose that set the cutoff. The verifier checks the original operation and its receipts before using the deadline to calculate detection time. Each source identifies its timing basis. Signed sources report the observation time, the recorded coordinator receipt time, and the SHA-256 hash of the evidence. Application and verifier sources include the matching probe hash. A `monitoring-start` source identifies an elapsed coverage period with no applicable receipt. Earlier incident exports retain the coverage evidence recorded in their original checkpoints. Signed pilot review receipts that used the earlier source summary can still be reproduced offline.

Download the signed incident and use the target's verification file to calculate pilot measurements locally.

```sh
node src/trust-incident-metrics.mjs checkout-incident.json verification.json
```

Detection and recovery durations start at the earliest affected cutoff in the opening evidence. The verifier recomputes each cutoff from its signed path and observer checkpoint and checks the retained scope at later open checkpoints. The cutoff can be a qualifying probe, application, or verifier failure, or an expired coverage deadline. A partial export without the opening evidence reports `openingCutoffVerified` as false and leaves those durations unknown. For routing, the coordinator records when the configured primary routes confirm the opening notice or a configured backup satisfies the delivery policy. Older delivery records retain their delivery status and report an unknown routing duration when that confirmation timestamp is unavailable.

Add `--as-of <UTC timestamp>` to calculate `measurements` at a specific cutoff. The report lists accepted support-group destinations, shared destinations and backup routes separately, and preserves unknown recipient acceptance. The existing top-level metrics describe the full signed incident export. A route's last failed or pending state can describe the requested cutoff when the export was captured at that time. Later exports still verify timestamped acceptances. `measurements.handoffs` lists signed reassignments and the assigned team's acceptance at that cutoff. It records shared and backup acceptance separately. `measurements.assignedGroup` is the latest verified reassignment at or before the cutoff, or null when none is recorded. Use the opening notice recipients for the initial route. A partial export with `coveredThroughCutoff: false` leaves later routing Unknown. [Incident semantics](trust-observability-spec.md#health-incident-and-change-semantics)

The result includes the incident digest, workflow revision, freshness window and counts of required path and observer pairs at opening and verified recovery. Current failure receipts can contribute to coverage. Missing owners, missing evidence, stale evidence, and inconclusive checks appear separately. Keep the original signed incident with the measurements and record whether it came from a fixture, owned staging, or a customer environment.

### Review workflow evidence across targets

Choose a reporting window and at least two critical workflows with comparable signed health captures. Export each health snapshot at or shortly after the window ends, within that workflow's configured freshness period. Assemble the verification files from trusted target enrollment. Use one declared evidence class per review and keep fixture, owned staging, and live customer reviews distinct. The verifier checks the signed target and environment of each export. The reviewer's evidence class is recorded as a declaration.

The monitoring session in each capture must be active at the reporting cutoff. Coverage and approved transition readiness use that cutoff. If a later probe, business outcome, or verifier decision replaced the receipt needed for the earlier window, the corresponding pair has Unknown coverage. Export health at the cutoff to retain those receipts. The output records the signed capture time and status alongside the coverage measured at the cutoff.

Use an independently supplied reviewer roster to capture a portable packet directly from the enrolled coordinators. For each workflow, supply its coordinator origin, a reviewer credential environment variable, and the verification file from trusted enrollment. Keep credentials in the environment. File paths are relative to the source file. For example, save the following as `portfolio-sources.json`.

```json
{
  "schemaVersion": 1,
  "workflows": [
    {
      "origin": "https://coordinator.example.com",
      "tokenEnv": "TRUSTSPAN_EAST_REVIEWER_TOKEN",
      "workflow": "checkout",
      "verification": "east/verification.json"
    },
    {
      "origin": "https://coordinator.example.com",
      "tokenEnv": "TRUSTSPAN_WEST_REVIEWER_TOKEN",
      "workflow": "returns",
      "verification": "west/verification.json"
    }
  ]
}
```

```sh
node src/trust-portfolio.mjs --capture portfolio-sources.json --roster reviewer-roster.json > portfolio-input.json
node src/trust-portfolio.mjs portfolio-input.json --roster reviewer-roster.json --require-earlier-sessions > portfolio-review.json
```

Capture uses the roster’s evidence class and observation window. It fetches the signed health, complete incident window with carry-in across sessions, and every incident named in the window. It verifies the complete packet before writing it. Run capture shortly after the roster cutoff while current health still covers the reporting session. To measure approved transition readiness with the capture, supply the signed `transitionApproval` file for each applicable workflow. The command requests a live report with signed receipts for that exact approval, including its policy, selections and cutoff. You can also supply an existing signed `transition` file for the same window. A transition report without approval contributes measurements and leaves readiness Unknown. Keep the independent roster with the packet for offline review.

For manual collection, save a manifest with paths relative to that file. Include signed incidents that opened within the window and signed transition reports with probe receipts when available. Use the same window, cryptographic purpose, and legacy, successor, and hybrid selections for every transition report. Include the corresponding `transitionApproval` to verify readiness against that workflow's pre-approved criteria. The approval must use the portfolio's evidence class.

To prove that the incident exports cover the recorded window, use the scoped reviewer credential with `GET /api/v1/trust-workflows/{target}/{workflow}/incident-window`. URL-encode the UTC `from` and `to` query parameters from the portfolio. Save the response as `incidentWindow` in that workflow's manifest entry. The coordinator signs the incidents that opened during the selected window and their recorded closure times at its cutoff. For a portfolio that measures unresolved incidents at the cutoff, include `includeCarryIn=true` in the query. A current coordinator also includes incidents that were already open at the start, including incidents from earlier workflow revisions or policies. Export the individual incidents at or after the cutoff. If an incident recovers in the reporting session, the closing checkpoint must match that session's workflow revision and policy. An incident closed exactly at the start is excluded. An empty signed window verifies zero matching incidents for the selected coverage.

```json
{
  "schemaVersion": 1,
  "evidenceClass": "owned-staging",
  "from": "2026-12-08T13:00:00.000Z",
  "to": "2026-12-08T14:00:00.000Z",
  "workflows": [
    {
      "verification": "east/verification.json",
      "health": "east/health.json",
      "incidents": ["east/incident.json"],
      "incidentWindow": "east/incident-window.json",
      "transition": "east/transition.json",
      "transitionApproval": "east/approved-transition.json"
    },
    {
      "verification": "west/verification.json",
      "health": "west/health.json",
      "transition": "west/transition.json"
    }
  ]
}
```

```sh
node src/trust-portfolio.mjs portfolio-input.json > portfolio-review.json
```

For a portfolio with a fixed scope, keep a reviewer roster with the same `schemaVersion`, `evidenceClass`, `from`, and `to`. List the expected workflows using `targetSha256`, `workflow`, and `verificationSha256` in each `workflows` entry. Take the target digest and verification file from trusted enrollment. The first command computes the canonical JSON hash of the verification file from the repository root. The second runs the scoped review.

```sh
node --input-type=module -e 'import { readFileSync } from "node:fs"; import { hash } from "./src/release-state.mjs"; console.log(hash(JSON.parse(readFileSync(process.argv[1], "utf8"))));' east/verification.json
node src/trust-portfolio.mjs portfolio-input.json --roster reviewer-roster.json --require-earlier-sessions > portfolio-review.json
```

Provide the roster independently of the evidence manifest. The verifier rejects missing or unexpected workflows and changed verification files. The report records the roster digest under `scope`. Without a roster, `scope.source` is `submitted-workflows` and the totals describe the entries supplied in the packet. Retain the roster with the signed exports for offline replay.

For each workflow whose transition readiness is part of a fixed-scope review, include `transitionApprovalSha256` in that workflow's roster entry. Compute it from the exact signed transition approval using the same canonical JSON hash command as for the verification file. Connected capture and offline review require the matching approval when the roster pins its digest. This also applies when an operator supplies a previously captured transition report. Older rosters with no approval digest can still be replayed.

Set `"requireIncidentCheckpoints": true` at the top level of the reviewer roster to verify each incident's opening and recovery events and their workflow checks. Connected capture requests `includeCheckpoints=true` for every workflow. When collecting exports manually, add that parameter alongside `includeCarryIn=true`. Strict review requires a signed window with checkpoint digests and carry-in from earlier sessions for every workflow, including workflows with an empty incident window. Each qualifying window reports `checkpointsVerified`. [Packaged fixture](candidate-package.md#verify-portfolio-incident-checkpoints)

To hand off a fixed-scope review, sign it with a reviewer-held Ed25519 key separate from the target coordinator, evidence publishers, and target approvers. Signing requires the roster and signed incident coverage across monitoring sessions for every workflow. Share the manifest, referenced exports, roster, and signed review. Obtain the reviewer public key from the reviewer through a trusted channel before verification. The verifier checks that the submitted evidence and roster match the signed digests and recomputes the report at the signing time using the recorded reporting cutoff.

```sh
node src/trust-portfolio.mjs portfolio-input.json --roster reviewer-roster.json \
  --sign-review reviewer-private.pem > signed-review.json
node src/trust-portfolio.mjs portfolio-input.json --roster reviewer-roster.json \
  --verify-review signed-review.json --reviewer-key reviewer-public.pem
```

Record the evidence class in the roster. A reviewer’s signature binds that declaration to the exact inputs and results. Use the recorded evidence origin when deciding what the report qualifies. [Portfolio acceptance](must-have-features.md#p2--enterprise-qualification-and-scale)

The output includes covered and required path/observer counts, unresolved coverage gaps, supplied incident outcomes, and sampled transition counts. The gaps show the recorded support group or missing ownership. Paths with workflow fallback remain visible for ownership review even when their checks count as covered. Each approved transition retains its per-cohort decision and hold reasons. The portfolio counts workflows that meet criteria, are held, are outside the chosen purpose, or have Unknown readiness. A transition with counts and no signed approval has Unknown readiness. Recovery after the window remains unresolved at its cutoff. The median includes only recoveries with a verified opening cutoff and reports the number of measured incidents. `verifiedWindows` counts workflows whose incident exports match the signed opening and closure records. `unresolvedAtWindowEnd` is unknown (`null`) until every workflow's signed window covers incidents from earlier monitoring sessions. `unresolvedInSubmittedEvidence` counts unresolved records in the packet. Keep the manifest and original signed exports so a second reviewer can reproduce the measurements offline. [Portfolio acceptance](must-have-features.md#p2--enterprise-qualification-and-scale)

Add `--require-earlier-sessions` to require carry-in coverage across monitoring sessions for every workflow. Archived windows still verify with `--require-incident-windows` or `--require-carry-in` according to the scope they signed. Recovery durations use the original verified failure time.

Portfolio `incidents.measurements` reports detection samples for qualifying failures and coverage deadlines separately, as well as opening and recovery notice counts and timing samples. Opening measures cover incidents opened in the window. Recovery notice measures include verified recoveries in the window, including incidents carried in. Each support-group notice is counted separately. Backup and shared-route acceptances have their own counts. A delivery confirmed after the cutoff remains unconfirmed at that cutoff, even when recovery itself was verified in time. Add `"includeResponseHandoffs": true` to the manifest to measure reassignments at the same cutoff. `incidents.measurements.handoffNotice` counts reassignments made within the reporting window and measures time to acceptance by the newly assigned group. Each incident retains its last verified assignment at the cutoff and the shared and backup acceptance timestamps. Archived manifests retain their original signed review output. [Incident measurements](#measure-a-verified-incident-offline) · [Pilot measurement definitions](trust-observability-plan.md#pilot-and-measurement)

### Run an emergency rotation

Confirm the workflow and its required consumers separately in each environment. Approve a release for every environment. Under **Trust health**, open **Emergency rotation** on the first target and add the other waves in order. Set each target's candidate policy, retired identity and consumer replacement digests. Start the shadow window before collecting candidate rehearsal evidence on the actual wave targets. Rehearsals require successful operations and rejection of the specific retired identity.

An approver with access to all wave targets downloads the order, signs it with the coordinating target's enrolled approval key, and uploads the signed authorization. Approve for up to 24 hours. For an eligible shadow consumer gap, download the separate exception request. It names the exact release, affected consumers, stage, expected digest and observed exposure. Sign for up to 15 minutes and include why the change needs to proceed while that gap is open.

~~~powershell
$expires = [DateTime]::UtcNow.AddMinutes(10).ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
node src/trust-emergency.mjs trustspan-rotation-exception.json approver.pem $expires 'Deploy the corrective wave while the partner bundle is refreshed'
~~~

The exception applies only to the named shadow consumer gaps. The coordinator rechecks scope and expiry at promotion and dispatch. The promotion and dispatch decisions record the active order and any exception used, including the approver, reason, expiry, and exposure. The dispatch decision is bound to the operation ID in its release journal. If the override expires before dispatch is admitted, withdraw the queued wave, independently approve a replacement release, and request a new exception for its current exposure. Failed shadow checks, failed negative controls, baseline health failures and missing recovery evidence from a preceding wave still hold the rollout. After each deployment, enable the candidate policy for live monitoring in that target. Collect fresh evidence of replacement use and retired-identity rejection before proceeding to the next environment. Complete only after every environment proves that same result. In **Trust health**, select **Review signed rollout evidence** to see the current held gate and earlier recorded promotion and dispatch holds. Each verified hold identifies the destination and the target that supplied the blocking evidence, plus the observer, support group and consumer checks available at that cutoff. At completion, a consumer that exercised the replacement still holds the rollout if its signed application result is missing, failed, or belongs to another operation. When an operator attempts completion and hits a verified outcome, receipt, or latest transition hold, Trustspan records the signed blocking evidence. The completed rollout retains the first attempt for each distinct hold and wave set, with the operator and the evidence cutoff. **Download rollout evidence** saves the reviewed signed checkpoint when it is open. Verify the download using the coordinating target's verification file followed by the other wave targets' verification files. [Controlled rollout acceptance](must-have-features.md#p1--planned-cryptographic-change)

Replay with `node test/control/emergency-rotation.mjs`. The fixture uses two isolated coordinator targets, distinct signers, synthetic client observations, and signed release journals. To retain the impact reports, CycloneDX inventories, transition counts, held decisions and verified retirement, set `TRUSTSPAN_ROTATION_EVIDENCE` to an output file.

## Major release acceptance

See the [next major release plan](next-major-release-plan.md) for the release objective, execution sequence, and launch decision.

Run the connected checkout rehearsal with Node 24 and OpenSSL. It starts a disposable coordinator, HTTPS connector fixtures, and webhook receivers. It exercises discovery, updated CMDB ownership, TLS and DNS failure classification, signed AD CS inventory and a reported compromise, Teams incident and recovery delivery, and a signed candidate rehearsal.

~~~powershell
$env:TRUSTSPAN_CONNECTED_EVIDENCE = 'checkout-rehearsal.json'
node test/control/trust-connected.mjs
~~~

The optional output includes the signed rehearsal and its public verification scope. It uses fixture data. The signed rehearsal supports offline review of candidate checks. The scenario’s incident delivery is asserted by the test against its local webhook receiver.

Set `TRUSTSPAN_PARTNER_OUTAGE_EVIDENCE=partner-order-outage.json` to capture the partner order scenario as well. The fixture rejects one partner's TLS connection and revoked credential while an enrolled control partner continues. The support group receives the incident. A fresh signed acknowledgment for the restored attempt closes it. The test stops refreshing the internal observer and shows its evidence expiring while partner orders continue. Verify the full sequence with `node test/control/verify-partner-outage.mjs partner-order-outage.json`.

Set `TRUSTSPAN_CBOM_EVIDENCE` to write the synthetic CycloneDX export. If Chrome and Playwright are installed, set `TRUSTSPAN_PLAYWRIGHT` to Playwright’s `index.mjs` and `TRUSTSPAN_DEMO_SCREENSHOTS` to an output directory to capture the recovered incident, dependency assessment, and inventory from the fixture console. The connected evidence file also includes the signed impact and incident records.

Use owned staging for the change scenario. Resolve ownership, confirm business success criteria, and exercise ingress and internal identity from separate networks. Break trust on one required path, deliver the incident to the configured test receiver, hold the next wave, verify recovery, then resume. Prove the retired identity is rejected and verify the final signed evidence offline. Rehearse an emergency hold through the same operational flow. Run with real Dynatrace and ServiceNow credentials and customer routing when a team opts in, then record the results and gaps through GitHub.

Windows infrastructure qualification is deferred. A future evaluation in an isolated AD CS domain can verify discovery, collection, delegated enrollment and renewal, fingerprint matching for a deployed leaf, and recovery from the domain client network. The self-serve fixtures demonstrate these coordinator and client workflows with simulated AD CS requests and real loopback TLS.

Use the same scenario as the public launch story. Explain that AI agents, automated integrations, and partners increasingly act on customers’ behalf. Show the customer-visible failure, who responded, and how the team verified recovery. Keep the illustrative homepage scenario distinct from published, reproducible evidence. Ship the public site alongside the verified major release.
