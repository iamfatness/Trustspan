# Run the partner-order pilot

Use one customer-owned staging workflow and one dedicated test order. The reviewer should be able to trace the failed operation to its owner, see which evidence is Unknown, and independently verify that the same order was acknowledged after recovery. The unaffected control partner must stay healthy. The [must-have features](must-have-features.md#p0--first-partner-order-pilot) define the Phase 1 exit and the Phase 2 baseline.

## Prepare the staging run

| Owner | What to have ready |
| --- | --- |
| Workflow owner and partner contact | The staging target, accountable workflow owner, assigned support group, exact read-only order-acknowledgment check, approved test order and failure window, and the authorization record for the exercise. |
| Connector owners | A scoped Dynatrace read identity and the exact Smartscape ingress service ID. A scoped ServiceNow read identity, the ingress CI first, the in-scope downstream CIs, and the expected relationship directions. |
| Coordinator operator | The enrolled workflow revision and policy, the ingress, affected partner, control and internal paths and their observer IDs, the approved support-group route and endpoint fingerprint, and the coordinator principal IDs approved to acknowledge and record mitigation. |
| Approver and independent reviewer | The approver signs enrollment before the baseline. The reviewer obtains the trusted target verification file independently of the incident exports and has access to the exact, reviewed authorization record. |

Keep connector credentials in the deployment secret store and signing keys with their assigned holders. Transfer connector results, identifiers, and signed evidence through the approved partner channel. A rehearsal with the packaged local scenario remains [fixture evidence](candidate-package.md#verify-the-partner-outage-in-a-candidate-package). Use source or an approved package that includes the current offline review command for customer qualification. For a packaged install, record the verified version and source commit in the signed approval and check `coordinatorBuildVerified` and `verifiedExportBuilds` in the completed review.

## Check discovery and enroll

Create the two input files from the [Dynatrace preflight](trust-operations.md#check-dynatrace-access-before-enrollment) and [ServiceNow preflight](trust-operations.md#check-servicenow-ownership-before-enrollment) examples. An operator can run either read-only check as soon as its inputs arrive.

```sh
node src/trust-dynatrace-preflight.mjs dynatrace-preflight.json > dynatrace-result.json
node src/trust-servicenow-preflight.mjs servicenow-preflight.json > servicenow-result.json
node src/trust-pilot-review.mjs connectors dynatrace-result.json servicenow-result.json > connector-review.json
```

Check that `ingressCorrelation` is `matched` and `ownershipReady` is true. Include the destination CI for each enrolled ingress, partner, control, and internal path in the ServiceNow preflight. The capture and offline review compare the approved records with both the enrolled paths and the CI mapping from current discovery. The signed workflow health, incident checkpoints, and dependency graphs carry the current CI, owner, and support group. A changed or unresolved owner holds the pilot checkpoint even if the route's support group stays the same. New live-customer approvals require a current connector refresh in each signed dependency and reverse impact graph. The review retains the snapshot time, digest, and connector configuration digest. A pending trace gap can pass as partial coverage when both connectors completed the refresh. A failed refresh or a configuration change at a later checkpoint holds the review. Refresh discovery and review the enrollment before continuing. At baseline, review newly found dependencies and any hidden required path before starting the exercise. A signed graph retains paths that appear during the exercise with Unknown coverage until they are reviewed. The completed packet can still prove the observed order acknowledgment. Its `pathReview` retains the hold even if the dependency disappears from a later graph. A strict `--require-live-evidence` replay requires reviewed scope for new live approvals. The approval command requires this evidence for a new live-customer enrollment. Use the signed authorization to identify the accountable owner of the whole workflow. Review relationship gaps and trace coverage separately. If the partner relationship needs a manual declaration, confirm it with the workflow owner and retain the same declaration from the pending checkpoint through recovery.

Include the directed gateway-to-partner CI relationship and its type in ServiceNow `expectedLinks`. Review the result with the workflow owner. Complete `pilot-plan.json` using the [enrollment example](trust-operations.md#approve-the-partner-order-pilot). Include the confirmed target, workflow revision, observer IDs, authorization digest, and approved route fingerprints. Record separate opaque references for the incident-opening probe and the subsequent test order, plus the approved UTC window, in `approvedOrder`. Set `enrollment.controlOutcome` to the independently signed application assertion configured for the control path. The approver runs the following command before capturing workflow baseline evidence. Include the same preflight results in the reviewer handoff. Record the exact checked relationship as `partnerRelationship`. If the preflight could not observe it, set `enrollment.manualDependency` and record the signed manual declaration before collecting the workflow baseline. A live-customer review requires the two captured intervals to finish before the approver signs. If the exercise has an earliest acceptable collection time, set `preflightNotBefore` in the plan before signing. The verifier uses the timestamps recorded by the preflight tools and bound by the approver's signature. For a customer review, use the same Dynatrace and ServiceNow HTTPS origins for preflight and coordinator discovery. The reviewer compares origin digests in the signed dependency and reverse impact graphs with the reviewed preflights.

```sh
node src/trust-pilot-review.mjs approve pilot-plan.json verification.json approver.pem \
  --authorization pilot-authorization.pdf --dynatrace dynatrace-result.json \
  --servicenow servicenow-result.json > approved-pilot.json
```

## Capture the incident in order

| When | What the operator checks and exports |
| --- | --- |
| Before the controlled failure | Confirm fresh signed coverage and a passing signed control application outcome. Capture workflow health and the signed dependency query from the workflow entry. Verify the approved connector origins, paths, support groups, and partner relationship before starting the failure. |
| When the failure opens an incident | Use the approved failure reference in the signed partner-path probe. Confirm the opening notice reached the assigned support group. Record acknowledgment and mitigation in the incident. |
| When the verifier accepts the order and the acknowledgment is still missing | Confirm the control application still reports a fresh signed pass. While the incident is open, capture workflow health, the dependency graph with Unknown trace coverage, and the signed incident response with the opening receipt, operator acknowledgment, and mitigation. |
| After the same order is acknowledged | Verify recovery with fresh passing evidence from every required path. Confirm the recovery notice and export `incident.json`. Capture `graph.json` from the same workflow entry with the agreed internal observer gap shown in the post-recovery dependency trace. |

For manual export, you can collect the post-recovery dependency graph before or after the reverse certificate impact graph. Capture the reverse query after post-recovery workflow health and within its freshness window. The completed review retains each Unknown TLS observer and its support group alongside confirmed consumers of the partner certificate. The reviewer follows the signed graph capture times and checks that connector snapshots stay current without moving backward. [P0 dependency and impact queries](must-have-features.md#p0--first-partner-order-pilot)

Capture the scoped CBOM and its signed workflow health in the monitoring session that recorded the recovery. Reusing a previous policy digest still starts a separate session after a policy switch. Offline replay checks the session and coordinator build on the signed workflow health as well as the inventory's commitment to it.

Enroll the four HTTPS request targets before approving the order. Copy each enrolled observer key digest and endpoint fingerprint into the matching `enrollment.paths` entry under `httpsObserver`. Keep the partner hostname, port, and request target fixed through both the controlled trust failure and recovery. The reviewer confirms the approved pins across baseline, pending order, incident checkpoints, and the signed dependency and impact graphs. A complete review reports `httpsEndpointsVerified` when the approval and evidence include all four bindings. [Enroll an HTTPS request target](trust-operations.md#enroll-an-https-request-target)

New live-customer approvals include `requireRoutingPreflight` automatically. A fixture or owned-staging plan can opt in with `"requireRoutingPreflight": true`. With a scoped reviewer token, baseline capture compares each approved destination with the effective configuration, including its type, endpoint fingerprint, support group, backup role and any approved receiver key. A mismatch holds the checkpoint and identifies the route to fix. The signed receipt carries only the route metadata and endpoint digests. The opening and recovery notices provide the separate proof of delivery. [P0 incident routing](must-have-features.md#p0--first-partner-order-pilot)

For a planned response handoff, sign the alternate support group and receiver under `destinations.handoff`. Record one reassignment from the enrolled incident, then wait for the new group's signed acceptance before saving the pending checkpoint. Collect a signed recovery acceptance from the same group after the order is acknowledged. [Approve the handoff destination](trust-operations.md#approve-the-partner-order-pilot)

The capture CLI uses the scoped reviewer token and the signed pilot approval. Create `capture-config.json` with paths relative to the config file.

~~~json
{
  "schemaVersion": 1,
  "origin": "https://trustspan.example",
  "tokenEnv": "TRUSTSPAN_REVIEWER_TOKEN",
  "verification": "verification.json",
  "enrollment": "approved-pilot.json",
  "authorization": "pilot-authorization.pdf",
  "dynatrace": "dynatrace-result.json",
  "serviceNow": "servicenow-result.json"
}
~~~

Inspect readiness before scheduling the controlled failure. The inspection runs the approved discovery, workflow health, dependency graph, routing, webhook, and baseline incident-window checks that apply. When the approval requires incident-window checkpoints, the inspection asks the coordinator for signed carry-in coverage at the health cutoff. A coordinator without checkpoint support or an incident still open at that cutoff holds readiness. Each check keeps its own result, including signed connector issues and route mismatches. The reviewer can replay the same inspection offline using the signed inputs it retains.

~~~sh
node src/trust-pilot-capture.mjs inspect-baseline capture-config.json --require-live-evidence --output pilot-inspection.json
node src/trust-pilot-capture.mjs verify-inspection review-config.json pilot-inspection.json --require-live-evidence
~~~

Exit status `0` means the applicable checks were ready. Status `1` means at least one check was held or its signed evidence was unavailable, and the command still returns the inspection. Status `2` reports an input or verification error. Capture a fresh signed baseline immediately before starting the controlled failure.

Run each command at its corresponding checkpoint. After verified recovery, capture the final bundle when the agreed internal observer gap is visible and the other required evidence is still current.

~~~sh
node src/trust-pilot-capture.mjs baseline capture-config.json --require-live-evidence --output pilot-baseline.json
node src/trust-pilot-capture.mjs pending capture-config.json pilot-baseline.json --require-live-evidence --output pilot-pending.json
node src/trust-pilot-capture.mjs recovery capture-config.json pilot-pending.json --require-live-evidence --output pilot-recovery.json
node src/trust-pilot-capture.mjs complete capture-config.json pilot-recovery.json --require-live-evidence --output pilot-bundle.json
~~~

Use a new output filename in an existing directory on a filesystem with hard-link support. The command creates the checkpoint file after its signed evidence verifies. If the command fails before publication, the destination remains available for a retry. Existing checkpoints are protected when the same filename is supplied again. The file is created with owner-only permissions on Unix. Omit `--output` when a pipeline consumes the JSON directly. [Pilot exit evidence](must-have-features.md#p0--first-partner-order-pilot)

The command reads coordinator evidence. Baseline capture fails if the signed graph is incomplete or differs from the enrolled scope and checked connector origins. Pending capture checks the approved connector origins, paths, support groups, and partner declaration before saving the open-order checkpoint. It also requires the approved opening destination to accept delivery and the operator to record acknowledgment and mitigation. Resolve any mismatch and rerun pending capture while the order is still open. Save recovery as soon as the coordinator records the approved order acknowledgment. Completion rechecks the saved graph and recovery checkpoint against the final incident export. Confirmed recovery delivery and the fresh inventory and impact exports are required for the completed bundle. You can also run completion directly from the pending checkpoint. The operator controls when to perform the test order and publish its application acknowledgment. The independent reviewer runs `verify-bundle` with the separately trusted verification file.

### Review a checkpoint offline

Before proceeding to the next pilot step, the operator or a second reviewer can verify the saved baseline, pending, or recovery checkpoint. Supply the approved enrollment, authorization, connector reports, and a verification file obtained through trusted enrollment. Reuse the capture config or make a reviewer copy with `origin` and `tokenEnv` omitted. The review commands run locally without a coordinator credential.

~~~sh
node src/trust-pilot-capture.mjs verify-baseline review-config.json pilot-baseline.json --require-live-evidence
node src/trust-pilot-capture.mjs verify-pending review-config.json pilot-pending.json --require-live-evidence
node src/trust-pilot-capture.mjs verify-recovery review-config.json pilot-recovery.json --require-live-evidence
~~~

The report includes the evidence class, exact checkpoint digest, workflow revision, and graph timing. For an approval that requires discovery checkpoints, it also verifies the connector refresh and compares the pending configuration and snapshot time with the baseline. When the approval requires a routing preflight, the baseline review reports the matched routes and the signed receipt digest. Pending and completed reviews check that the routing receipt preceded the opening failure. The pending review additionally verifies that the baseline graph preceded the signed opening failure and that the open incident had approved delivery, acknowledgment, and mitigation. It preserves incomplete trace coverage as Unknown at the pending checkpoint. Recovery review verifies the signed closure, the application receipt for the exact pending order, and the retained incident history. It compares earlier confirmed delivery times, attempt counts, routes, and destination acceptances with the recovered record. Later retries can advance an unconfirmed notice. For sequenced notices, a newly recorded destination acceptance must be at or after the signed pending checkpoint. If the backup accepted the opening notice, the recovered record must still include the primary attempt recorded at the pending checkpoint. Use the completed bundle to verify recovery routing, coverage changes, and the signed certificate impact. [Pilot measurements](trust-observability-plan.md#pilot-and-measurement)

For console locations and individual exports, use the [capture steps](trust-operations.md#capture-the-partner-order-pilot). The internal observer gap belongs in the post-recovery graph. Keep the required internal observation fresh until the incident actually closes.

For a transport rejection, the coordinator waits for a second consecutive failed check before it opens the incident. Use a fresh reference for the first check and the approved failure reference for the confirming check. The signed incident retains both failures. Offline review checks the earlier probe against the same policy, path, observer, and approved window and reports whether both coordinator receipt times were verified.

### Reapprove changed workflow scope

Keep the previous baseline and its review inputs. If discovery finds a new dependency, review the directed path with the accountable owner. Reconfirm the workflow with the required paths selected. Changing reviewed paths, required paths, or the approved sources of an adapter-reported path produces a new workflow revision. Use **Review changed sources** when an enrolled adapter reports the same optional path under a new source identity. A newly observed adapter source holds scope qualification until it is reviewed. The pending and post-recovery checkpoints must retain the source definitions approved at baseline. Review any required observer or application checks that changed, and collect fresh signed checks for the new revision before taking its baseline.

Use the previous `verify-baseline` report's `checkpointSha256` as `replacesBaselineSha256` in the replacement pilot plan. Update the plan to the new revision, review its authorization and connector results, sign it, and save a new baseline. Use the same independently trusted verification file in both review configs. The reviewer runs the following command offline.

~~~sh
node src/trust-pilot-capture.mjs verify-reapproval previous-review-config.json previous-baseline.json replacement-review-config.json replacement-baseline.json --require-live-evidence
~~~

The report verifies both approvals, their signed baseline scopes, and the replacement approval's reference to the exact prior checkpoint. It lists newly reviewed paths, paths removed from review, changes between required and optional, and changes to the approved source definitions for a retained path. It includes both revisions, monitoring start times, and accountable owner references. When retiring an adapter-reported optional call, capture the prior baseline after a complete source refresh confirms its absence and before removing it from scope. The verifier reports `previousCoverage: "absent"` on the removed path when the prior baseline verifies that state. Run the remaining pilot checkpoints against the replacement approval. [P0 acceptance](must-have-features.md#p0--first-partner-order-pilot) · [Workflow evidence specification](trust-observability-spec.md#functional-requirements)

## Hand off the offline review

From the same enrolled workflow, export the signed incident window from the baseline capture through the verified recovery timestamp. Use the target-scoped read token and trusted verification file.

```sh
from=$(node src/trust-verify.mjs workflow-health baseline.json verification.json | jq -r .at)
to=$(node src/trust-incident-metrics.mjs incident.json verification.json | jq -r .verifiedRecoveryAt)
curl -fsS --get -H "Authorization: Bearer $TRUSTSPAN_TOKEN" \
  --data-urlencode "from=$from" --data-urlencode "to=$to" \
  "$TRUSTSPAN_ORIGIN/api/v1/trust-workflows/$TRUSTSPAN_TARGET/$TRUSTSPAN_WORKFLOW/incident-window" > pilot-incident-window.json
```

Verify the Phase 1 incident with the signed enrollment, workflow captures, incident window, both connector preflights, and reviewed authorization record. Save the signed `baselineRouting` envelope from the baseline capture as `baseline-routing.json`. The reviewer uses the independently obtained `verification.json` and saves the command output with its inputs.

```sh
node src/trust-pilot-review.mjs approved-pilot.json verification.json baseline.json pending.json incident.json graph.json pending-graph.json \
  --require-live-evidence --baseline-graph baseline-graph.json --pending-incident pending-incident.json \
  --baseline-routing baseline-routing.json \
  --incident-window pilot-incident-window.json --authorization pilot-authorization.pdf \
  --dynatrace dynatrace-result.json --servicenow servicenow-result.json > pilot-review.json
```

The review checks the exact target, workflow revision, policy, monitoring session, confirmed opening and recovery deliveries, the operator acknowledgment and mitigation, and the signed acknowledgment for the authorized order. Check `openingFailure` for the signed probe and observer that opened the incident. Check `approvedOrderVerified` for the authorized order and acknowledgment. New live-customer approvals require `orderReceiptWindow` in the offline result. It shows when the opening probes, pending and recovery probes, verifier decisions, and order acknowledgment were observed and received. Both times must fall in the approved order window. A fixture can request the same check with `requireOrderReceiptWindow: true`. Check `controlCoverage.applicationOutcomeVerified` and the probe and outcome digests at baseline, while the order was pending, and at every recorded incident event. The outcome receipt must match the approved application assertion and signer and be bound to the control probe's operation. Record detection, routing and verified recovery times alongside Unknown coverage. The `incidentWindow` result verifies that the coordinator recorded exactly the approved incident between baseline and recovery. Retain the signed artifacts for any reported finding. [Review field reference](trust-operations.md#verify-the-partner-order-pilot-offline)

Check `destinationDeliveries.opening` and `destinationDeliveries.recovery` for the approved route, endpoint fingerprint, and acceptance receipt. Use `approvedRouting` for the time from each signed notice to acceptance by the enrolled support group and the separately approved backup. If only the backup accepts, the primary time stays Unknown. Check `responseOperatorsVerified` for the result of matching `acknowledgedBy` and `mitigationRecordedBy` against the responder list in the signed approval. For an archived approval without that list, the result is false and the recorded principals are available for manual review. [TO-06 acceptance](trust-observability-spec.md#functional-requirements) · [Backup incident destinations](trust-operations.md#configure-a-backup-incident-destination)

For a webhook that supplies independent acceptance, the signed pilot approval includes the route's `receiptSigner`. The opening and recovery review checks the receiver signature against that key and the exact delivery. The retained `receiverReceipt` is inside each verified destination record. [Signed webhook receipts](trust-operations.md#require-signed-webhook-receipts)

Check `pendingOrder` for the test order, checkpoint time, and the signed transport and verifier receipt digests. Those observations must fall between the incident opening and the pending checkpoint. `orderAcknowledgmentSha256` identifies the later signed application receipt for the same order. The verifier and application acknowledgment requirements must match across both checkpoints.

Check `dependencyQueries` for the graph revision, observation time, and traversal confidence for each approved service at both checkpoints. A traversal that reaches a graph or query limit fails the pilot review. Source coverage gaps still appear as Unknown in the signed evidence.

For the full handoff, download the post-recovery **Workflow CBOM evidence** packet for the approved workflow. The live reviewer verifies its workflow revision, policy, monitoring session, and required observers against the signed health from the same capture. Use the same internal observer evidence in that snapshot and the forward graph. The reviewer checks that the internal probe was current at incident closure and reports when its later coverage became stale, missing, or inconclusive. At the post-recovery snapshot, collect a passing signed receipt for the approved control application. The verifier checks the control probe and outcome together and records their digests under `controlCoverage.postRecovery`. Within that snapshot's freshness window, export the signed reverse impact query for the certificate on the affected partner path and observer. New live approvals bind that certificate to the signed recovery probe for the acknowledged order. `recoveryCertificate` gives the fingerprint, probe reference, and operation. When the signed CBOM and reverse query match it, `certificateImpact.recoveryCertificateVerified` is true. If the observer presents a different certificate before the inventory capture, the recovery checkpoint still proves the acknowledged order and the impact handoff holds. Current graph exports retain the coordinator receipt times for signed probes and verifier decisions. New live approvals reconcile every approved observer’s selected probe with signed post-recovery health. When both reports use the same probe or operation verifier decision, the receipt times must agree. A different probe must be newer. When receipt timing is known, it must agree with the probe becoming eligible after the health cutoff. The review shows which observer and support group have stale or missing evidence under `certificateImpact.observers`. [Cryptographic inventory](trust-operations.md#export-the-cryptographic-inventory) · [Consumer queries](trust-operations.md#trace-directed-trust-across-service-boundaries)

```sh
node src/trust-pilot-review.mjs create-bundle approved-pilot.json verification.json baseline.json pending.json incident.json graph.json pending-graph.json \
  --require-live-evidence --baseline-graph baseline-graph.json --pending-incident pending-incident.json \
  --baseline-routing baseline-routing.json \
  --incident-window pilot-incident-window.json \
  --authorization pilot-authorization.pdf \
  --dynatrace dynatrace-result.json --servicenow servicenow-result.json \
  --cbom-evidence workflow-cbom-evidence.json --consumer-impact consumer-impact.json > pilot-bundle.json

node src/trust-pilot-review.mjs verify-bundle pilot-bundle.json verification.json \
  --require-live-evidence --require-routing-preflight --require-notice-sequence > pilot-review.json
```

New live-customer approvals include `requireNoticeSequence` automatically. A fixture or owned-staging plan can opt in with `"requireNoticeSequence": true`. The completed review reports `noticeSequenceVerified` when the recovery preserves the signed pending notices and records the later recovery notice. The recovered incident must also retain each destination acceptance recorded in the pending export, including an acceptance outside the approved pilot routes. New live-customer approvals also compare the coordinator build in signed workflow evidence with the baseline build. An upgrade or a missing build stamp after a stamped baseline holds the exercise. If a source install supplies no stamp throughout, the review reports coordinator build continuity as Unknown. Archived approvals replay with the requirements recorded in their signatures, subject to any additional verification flags the reviewer supplies. For an approved packaged install, add `--source-commit` with the full commit from the independently verified release manifest. Review requires the signed coordinator build to match that commit.

### Retain the CycloneDX import sources

If the workflow has imported declarations, keep the original CycloneDX inventories and the approved component selections. Save them as a JSON array of entries with `path`, `bom`, and `componentRefs`, in the same format as the `cbomImports` field used for workflow confirmation. Include every declaration on the approved workflow revision. [Workflow import format](trust-operations.md#import-cyclonedx-trust-declarations-for-a-workflow)

Pass `--cbom-imports cbom-imports.json` to `complete` or to `create-bundle` with the individual signed CBOM and graph exports. The offline reviewer matches the original source digests and selected components to signed baseline, pending and post-recovery health, the signed graphs, and the bound workflow CBOM. The result lists the verified selection in `cbomImportSources` and the retained attachment digest in `evidenceSha256.cbomImports`. The signed observer evidence still determines runtime coverage.

When the original files are part of the approved handoff, add `--require-cbom-imports` to `verify-bundle` and to the reviewer receipt sign and verify commands. This requires both the files and a matching signed review requirement. Earlier bundles remain replayable with their original requirements. [Packaged fixture](candidate-package.md#verify-the-partner-outage-in-a-candidate-package)

### Retain approved webhook runtime

When the partner path uses the native signed-webhook receiver, set `webhookRuntimeSource` to the enrolled runtime source ID in the signed pilot plan. The plan requires the order receipt window. Before opening the incident, capture the baseline and verify that the coordinator's signed report lists the approved source on the exact partner path and observer. Keep the signed source baseline with the checkpoint. The capture CLI requires it before proceeding. The pending capture saves a report linking the same approved order and verifier event to the coordinator's receipt, while the application acknowledgment is still missing.

As soon as the workflow reports verified recovery, save the recovered runtime report while the order is still within the source's decision window. Then use that saved checkpoint for completion after the required internal observer gap and recovery delivery are visible.

```sh
node src/trust-pilot-capture.mjs recovery capture-config.json pilot-pending.json --require-live-evidence --output pilot-recovery.json
node src/trust-pilot-capture.mjs verify-recovery review-config.json pilot-recovery.json --require-live-evidence
node src/trust-pilot-capture.mjs complete capture-config.json pilot-recovery.json --require-live-evidence --output pilot-bundle.json
```

The offline recovery check uses the pending and recovered incident exports to verify the application acknowledgment and the shared webhook batch receipt. Run it with the credential-free review config as soon as the recovery file is available. Completion later checks the incident again and verifies delivery and post-recovery coverage.

For manual collection, retain the signed source report with `--baseline-webhook-runtime`. Supply both signed operation reports with `--pending-webhook-runtime` and `--recovered-webhook-runtime` when building the bundle. Use `--require-webhook-runtime` with `verify-bundle` and when signing or replaying the review receipt to require the signed source baseline, pending order report, and recovered order report. If the handoff includes CycloneDX declarations, also pass `--require-cbom-imports` to verify the retained source documents and selections in the same packet. Offline replay checks the same retained batch, scope, observer receipts, and signed application result. [Receiver setup](trust-operations.md#verify-incoming-signed-webhooks) · [Packaged scenario](candidate-package.md#verify-the-partner-outage-in-a-candidate-package)

### Retain the independent review

A reviewer can sign a receipt after verifying the complete bundle offline. The receipt binds the bundle, trusted verification configuration, review requirements, outcome, and review time by digest. The reviewer uses a separate Ed25519 signing key. A second reviewer obtains its public key independently and recomputes the review from the original bundle and verification file.

```sh
node src/trust-pilot-review-receipt.mjs sign pilot-bundle.json verification.json reviewer-private.pem \
  --require-live-evidence --require-routing-preflight --require-notice-sequence --require-reviewed-paths --require-discovery-checkpoints --require-incident-window-checkpoints --require-recovery-certificate --source-commit "$SOURCE_COMMIT" > pilot-review-receipt.json

node src/trust-pilot-review-receipt.mjs verify pilot-bundle.json verification.json pilot-review-receipt.json reviewer-public.pem \
  --require-live-evidence --require-completed-evidence --require-routing-preflight --require-notice-sequence --require-reviewed-paths --require-discovery-checkpoints --require-incident-window-checkpoints --require-recovery-certificate --source-commit "$SOURCE_COMMIT" > verified-pilot-review.json
```

Use `--require-routing-preflight` to require a verified, matched baseline routing check. When replaying a reviewer receipt with this flag, the verifier also checks that the signed receipt explicitly required the routing check. Use `--require-recovery-certificate` with `verify-bundle` or when signing or replaying a review receipt to verify that the signed recovery probe, scoped CBOM, and reverse impact identify the same certificate. A replay with the flag requires the reviewer to have signed that requirement.

New review receipts record `completedEvidenceAt`, the final capture time across the incident export, incident window, dependency graph, scoped CBOM and workflow health, reverse impact query, and any approved webhook report. The review signature must follow that cutoff. Use `--require-completed-evidence` to require the signed time during replay. Replay enforces the requirements in the signed receipt, including the webhook source baseline when the reviewer required it.

Set `SOURCE_COMMIT` to the full commit from the independently verified package manifest. The verify command enforces the supplied requirements against the signed receipt. With `--require-reviewed-paths`, both signing and replay require reviewed workflow scope at the baseline, pending order, recovery, and certificate impact checkpoints. With `--require-discovery-checkpoints`, the receipt also attests to connector discovery at every graph checkpoint. A historical receipt can still be replayed with its original requirements. For a fixture handoff that retains an open scope hold, omit `--require-reviewed-paths` when signing and replaying the receipt. The recomputed review always preserves the evidence class and Unknown coverage. [TO-08](trust-observability-spec.md#functional-requirements) · [P0 requirements](must-have-features.md#p0--first-partner-order-pilot) · [Candidate fixture](candidate-package.md#verify-the-partner-outage-in-a-candidate-package)

For individual exports, save the signed dependency query from before the failure as `baseline-graph.json`. Export the still-open incident as `pending-incident.json` after the operator records both responses and before the application acknowledges the order. The automated capture includes both. The reviewer checks `baselineGraphVerified`, `pendingResponseVerified`, and `completeBundleVerified` with the separately trusted verification file. The bundle contains the original signed exports, the reviewed authorization bytes, and both connector results. Share it through the approved partner channel. Both bundle commands require confirmed incident routing, scoped inventory, and a complete reverse impact query. Use `--require-live-evidence` to reject fixture or owned-staging enrollment when reviewing the customer pilot. A customer bundle requires the signed baseline dependency graph and the signed pending incident response, even when the reviewer omits `--require-live-evidence`. For new live approvals, the signed incident window covers carry-in across monitoring sessions and binds the exact opening and recovery workflow checks. Automated capture requests this coverage. For a manual export, use `includeCarryIn=true` and `includeCheckpoints=true` on the workflow incident window endpoint. In the completed review, check `incidentWindow.checkpointsVerified` and `incidentWindow.includesEarlierSessions`. Use `--require-incident-window-checkpoints` with `verify-bundle` and when signing and replaying the independent review receipt to enforce both. Current automated baseline capture also retains a signed incident window at the baseline health cutoff. Keep it with the completed review, or supply it with `--baseline-incident-window` when assembling the exports manually. Offline review checks that the window was captured before the first failing probe. It also requires the reviewed authorization, both connector preflights, the signed incident window and confirmed response at the approved destinations. For fixture or owned-staging bundle reviews, use `--require-baseline-graph` and `--require-pending-response` to require both signed checkpoints.
