# Trustspan must-have features

Updated December 7, 2026. Use the [technical specification](trust-observability-spec.md#functional-requirements) for acceptance criteria, the [delivery plan](trust-observability-plan.md#delivery-sequence) for sequencing, and the [agenda](agenda.md#phase-checkpoints) for verified exits. The [coverage and gap analysis](trust-observability-gap-analysis.md) and [validation matrix](trust-observability-support.md) describe the tested scope by integration.

## North Star

If we distrust this key, CA, issuer, algorithm, or identity today, which customer workflows are affected, who owns the response, what must change, and how do we prove the business outcome recovered?

A critical workflow has an accountable owner, required paths, and a verifiable operation. Unexpected incidents and planned changes use the same workflow, policy, and evidence model.

## Competitive baseline

Business-context prioritization, cryptographic inventory and classification, and remediation tracking are already available in the category. Q.security describes a business-first migration program that connects risk and inventory to phased remediation. AppViewX Quantum Trust Hub describes cryptographic discovery, CBOM and SBOM import, readiness assessment, and ITSM remediation. These are vendor-stated capabilities as of December 7, 2026. [Q.security](https://www.q.security/) · [AppViewX](https://www.appviewx.com/news/appviewx-expands-quantum-trust-hub-with-cryptographic-discovery-posture-management-and-remediation/)

Trustspan should demonstrate directed impact down to a named workflow and owner, explicit Unknowns with provenance, and separate checks for transport, verifier decisions, and the business result. Signed records let an independent reviewer verify recovery using the enrolled trust configuration. For planned changes, per-cohort transition and reload evidence shows what was served, loaded, and exercised. The self-hosted [Interop Lab](profiles.md) supports reproducible checks of hybrid TLS, signing, and application behavior.

## P0 · First partner-order pilot

Keep the first pilot to one approved workflow on the self-hosted coordinator, one affected partner and a healthy control, and the signed acknowledgment of one dedicated test order. The candidate and synthetic test paths can be used before customer access is available. Close Phase 1 when a customer run shows the end-to-end path and owner, the Unknown observer, and an incident that stays open until the same order is acknowledged. Scope the first CBOM and impact review to the same workflow to establish a baseline for Phase 2.

| Capability | Requirement and milestone | Evidence to collect in the first pilot |
| --- | --- | --- |
| Discover the workflow and assign ownership | TO-01, M1 | Compare read-only Dynatrace and ServiceNow preflights. Verify they describe the enrolled ingress and entry CI. Have the owner confirm the partner dependency, support group, and acknowledgment assertion. Preserve an approved manual link across refresh if the source cannot observe it. |
| Explain impact with a directed graph | TO-04, TO-11, M1 | Trace ingress to gateway, partner and healthy control, then to order intake. Retain observed and declared provenance. Show the trace gap while the order is pending. Verify the internal observer at recovery and reconcile the later coverage gap against its signed probe and post-recovery workflow health. |
| Distinguish trust acceptance from the business result | TO-02, TO-05, M1 | Record the affected path and observer at failure. Show the verifier accepting the pending order while its acknowledgment is missing and the incident stays open. Collect a fresh signed application acknowledgment for that same order. |
| Route and work the incident | TO-06, M1 | Verify that the approved support-group destination accepted the opening and recovery notices, and separately record acknowledgment and mitigation. Keep the signed incident with route fingerprints, delivery status, and measured times. Replay the configured backup and retry from the [owned-staging install drill](candidate-package.md#verify-incident-routing-on-the-installed-coordinator). Qualify source-of-record reassignment and fallback on the approved customer target. |
| Export and independently verify pilot evidence | TO-08, M0–M1 | Bind the exact authorization, opening failure and test-order references, approved window, and both preflight digests before the baseline. Verify the signed opening, a passing signed application outcome at each control checkpoint, the pending order, verified recovery, and both graph exports in the same monitoring session. Confirm the signed window records the approved incident from baseline through recovery. Record revision, policy, and missing or stale coverage. |
| Export scoped CycloneDX inventory | TO-12, M2 baseline | Start with observed server TLS and enrolled Envoy mTLS where applicable. Keep key establishment, certificate signature, and server public key distinct. Check the signed CBOM against signed workflow health and retain observer-level gaps. |
| Query dependencies and reverse consumer impact | TO-04, TO-13, M2 baseline | Start at the workflow for dependencies, then trace consumers of one observed certificate or CA bundle on the enrolled path. Keep a declared external consumer visible with unknown runtime coverage. Hold execution of provider changes for the planned-change rehearsal. |
| Set up scoped access and deploy a repeatable package | TO-05, TO-10, M0–M1 | Verify the release manifest and use the self-hosted coordinator. Exercise one enrolled operator and a scoped reader. Capture the coordinator version, target, observer freshness, and an explicit coverage gap. Cross-target isolation remains part of the full TO-10 acceptance. |

### Run the qualification in order

1. Use the verified candidate to rehearse the incident and signed recovery with the [packaged partner fixture](candidate-package.md#verify-the-partner-outage-in-a-candidate-package). Record the candidate tag and source commit.
2. With a customer-owned staging target, confirm the workflow owner, responder, connector access, test-order permission, and approved notification destination. Compare the [connector preflights](trust-operations.md#compare-the-pilot-connector-results), sign the [pilot enrollment](trust-operations.md#approve-the-partner-order-pilot), and [verify it offline](trust-operations.md#verify-enrollment-before-collecting-the-baseline).
3. Collect the [baseline, pending order, and recovered order](trust-operations.md#capture-the-partner-order-pilot). Verify the [incident packet offline](trust-operations.md#verify-the-partner-order-pilot-offline) with `--require-live-evidence`, the authorization file, and both preflight reports. Record confirmed routing, time to recovery, and unresolved coverage.
4. Capture signed workflow health after recovery and immediately export the signed CycloneDX inventory and the reverse impact query for the affected certificate. Include them in the [complete offline handoff](partner-order-pilot.md#hand-off-the-offline-review) to bind the Phase 2 baseline to the incident's workflow revision and policy. Retain owners, evidence confidence, and Unknown coverage in the review.

The packaged fixture already verifies the approved path, pending acknowledgment, trace gap, healthy control, signed recovery, and CBOM coverage. Owned staging covers clean coordinator installation, the shared CA cutover, and independently signed opening and recovery receipts from a test webhook on Kubernetes. The first customer pilot still needs approved connector access, an assigned owner and responder, and the authorized test order. [Candidate evidence](candidate-package.md#evidence-environments) · [Staged incident routing](https://github.com/iamfatness/Trustspan/actions/runs/48081643281) · [Phase checkpoints](agenda.md#phase-checkpoints)

## P1 · Planned cryptographic change

| Capability | Requirement and milestone | Exit evidence |
| --- | --- | --- |
| Policy and controlled rollout | TO-03, TO-07, TO-17, M2 | Rehearse an approved CA or credential change in each of two enrolled destinations. Require fresh live results from previously deployed destinations before promoting the next wave. Hold on stale, unknown, or still-accepted retired trust. Verify the signed recheck at dispatch against each release operation, then verify replacement and retirement against each destination's live outcomes. For an emergency exception, verify its scope and expiry at dispatch. Withdraw and replace an unstarted wave if its exception expires. [Controlled rollout](trust-operations.md#rehearse-promote-recover-and-verify) |
| Shorter certificate lifetimes | TO-07, TO-14, M2 · [Certificate delivery plan](certificate-deployment-plan.md) | Rehearse a renewal against the workflow’s configured expiry window. Verify the deployed replacement from enrolled client paths and advance the renewal record only after the required operation succeeds. |
| Consumer load and use | TO-14, M2 | Track issued, distributed, loaded, and exercised state for one stale process and a pinned or manual consumer. Record the time between checkpoints and retain unobserved effective state as Unknown. |
| Cohort transition measures | TO-15, M2 | Sign the planned observation window, selections, and per-cohort criteria before collection. Report legacy, successor, hybrid, other, and unknown selections and failures by cohort and purpose. [Verify offline](trust-operations.md#measure-cryptographic-transitions) that a stale cohort holds even when aggregate adoption exceeds the approved target. |
| Trust telemetry and recommendation | TO-16, M2–M4, [release strategy](next-major-release-plan.md#risk-and-recommendation-engine) | Correlate verifier and business outcomes and show collector outage as reduced coverage. Match a cited advisory to observed algorithms, rank by impact, urgency, and confidence, and exercise approval and owner routing on an actionable case. Verify that queued delivery holds after ownership or evidence changes. [Offline advisory routing](candidate-package.md#verify-advisory-routing-offline) |
| Next source selected by workflow | TO-09, TO-12, TO-16, M3–M4 | Prioritize the issuer, verifier, or runtime source used by the enrolled workflow. Validate its specific operation and source evidence before expanding coverage. |

Trustspan-owned staging also exercised an externally managed certificate rollout. Both clients established TLS with the replacement, but West could not look up its order, so the next wave stayed held. Both locations verified the order lookup after an independently approved rollback. Use this as owned-staging evidence for the rollout gate and keep the customer renewal rehearsal open. [External certificate verification and signed evidence](external-certificate-verification.md#rehearse-in-trustspan-owned-staging)

## P2 · Enterprise qualification and scale

| Capability | Requirement and milestone | Exit evidence |
| --- | --- | --- |
| Federation and delegated agents | TO-09, TO-11, TO-16, M3 | Qualify one issuer and downstream verifier. Link a stale signing key or retired grant to a failed operation, show the healthy control, and verify recovery offline. |
| Independent adapter and broader mechanism coverage | TO-09, TO-12, TO-16, M4 | An external team implements the signed source contract and verifies the ingestion receipt and the effect on an enrolled workflow. Extend to additional Windows, DNS, SSH, or signing surfaces when a required customer workflow uses them. |
| Customer infrastructure, retention and recovery | TO-05, TO-08, TO-10, M4–M5 | Verify scope isolation, upgrade, and signed standby recovery on the intended infrastructure. Compare signed backup footprints for workflow and decision evidence. Establish retention, capacity, and service objectives from pilot measurements. [Backup evidence profiling](coordinator-backup.md#measure-stored-workflow-evidence) |
| Portfolio reporting | TO-04, TO-05, TO-08, TO-15, M5 | Compare coverage, verified incident windows with carry-in and recovery times, approved transition readiness, and unresolved gaps over one window across signed workflow baselines. [Offline portfolio review](trust-operations.md#review-workflow-evidence-across-targets) |

Keep every public claim tied to the tested version, scenario, and environment. Use the first pilot to measure coverage, delivery and verified recovery before setting numerical targets. [Pilot measurement definitions](trust-observability-plan.md#pilot-and-measurement)
