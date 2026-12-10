# Trustspan Enterprise Transition — Agenda

**Status:** Active  
**Last updated:** 2026-12-02\
**Audience:** Agents and contributors closing the lab-to-enterprise gap  
**Companion:** [project-planning.md](project-planning.md)

## Immediate Priorities (Next 30–90 Days)

Complete the roadmap capabilities and expose their working behavior in the [public demo](https://trustspan.app/demo/dashboard/). Use fixture and owned-staging evidence to demonstrate what is implemented. Keep customer and independent-team qualification in the phase checkpoints so it can proceed when test groups are available.

1. **Preserve the Phase 0 baseline**
   - Keep the fixed partner outage and shared CA retirement scenarios in the coordinator and operator kit.
   - Repeat the clean install, scenario execution and offline verification for each candidate.
   - Carry the evidence environment labels forward in the [package guide](candidate-package.md#evidence-environments).

2. **Gap closure focus areas** (from gap analysis)  
   - Qualify partner order acknowledgment with incomplete telemetry, a reviewed partner link, and signed order recovery.
   - Use the enrolled workflow to validate the CBOM, consumer impact, and trust distribution and reload evidence. Keep Unknown coverage attached to the relevant path and owner.
   - Measure dual-trust transition on representative traffic after the workflow and required observers are enrolled.

3. **Evidence discipline**  
   - Every new artifact must be signed and offline-verifiable.  
   - Document workflow revision, observer locations, and freshness with results.

4. **Pilot readiness**  
   - Use the [partner-order pilot runbook](partner-order-pilot.md) for the staging inputs, capture sequence, and independent reviewer handoff.
   - Partner order acknowledgment is the selected controlled workflow. Confirm the customer-owned staging target, accountable workflow owner, and partner approval for the pilot.
   - Run the [Dynatrace preflight](trust-operations.md#check-dynatrace-access-before-enrollment) when the read connection and ingress service ID are available. Record confirmed Smartscape visibility and the span coverage result separately. Run the [ServiceNow preflight](trust-operations.md#check-servicenow-ownership-before-enrollment) when the read connection and in-scope CIs are available. Either preflight can run as soon as its inputs arrive.
   - Compare the two preflights on the approved ingress and bind the reviewed reports to the signed enrollment. Have an enrolled approver confirm the evidence class, workflow owner, and authorization reference before collecting [signed baseline coverage](trust-operations.md#measure-workflow-coverage-offline). Use the [pilot capture checkpoints](trust-operations.md#capture-the-partner-order-pilot) for the baseline, pending order, and recovered order. Hand the packet to a reviewer for [offline verification](trust-operations.md#verify-the-partner-order-pilot-offline).

## Standing Agent Instructions

- Start every task by reading [project-planning.md](project-planning.md) and the relevant section of the gap analysis.
- Prefer work that advances the current phase exit criteria and produces signed, offline-verifiable evidence.
- Do not expand scope into general-purpose inventory or unrelated platforms unless it directly supports a critical workflow outcome.
- Keep cryptographic change (PQC, dual-trust, key rollover, cert lifetime) as the forcing function; keep the product focused on workflow impact and recovery proof.
- When adding connectors or adapters, follow the versioned contract pattern and start with read-only.

## Phase Checkpoints

The [must-have features](must-have-features.md#p0--first-partner-order-pilot) map the first pilot to its evidence and later phase exits.

| Phase | Target window | Verified evidence | Open qualification |
|-------|---------------|-------------------|--------------------|
| 0 — Baseline | 0–3 months | The release from `main` passed the clean install and verified the partner fixture and two owned staging CA cutovers offline. [Verified release](https://github.com/iamfatness/Trustspan/actions/runs/46838582618) | Repeat the baseline for each candidate. |
| 1 — Trust Graph | 3–6 months | The signed fixture verifies the approved order route, healthy control, Unknown traces while the order is pending, and acknowledgment of the same order. It verifies that the connector preflights match the approved digests and enrolled entry CI. The signed review checks the connector refresh at all four graph checkpoints and retains sampled traces as Unknown while the order is pending. Owned staging separately verified primary delivery, retry and backup, and the owner handoff with a signed HTTPS receiver. [Packaged partner scenario](https://github.com/iamfatness/Trustspan/actions/runs/46828007875) · [Connector checkpoint replay](candidate-package.md#replay-the-public-partner-order-review-fixture) · [Installed routing](https://github.com/iamfatness/Trustspan/actions/runs/48247043869) | Confirm scoped connectors, the customer-owned target, the accountable workflow owner, and partner approval. Repeat the sequence on the approved ingress and order. |
| 2 — Impact & Dual-Trust | 6–9 months | Two owned staging clusters demonstrate the shared CA hold and approval. The fixtures verify inventory and reload coverage and bind 16 signed TLS attempts from two observers to the workflow's enrollment. [Inventory and reload](https://github.com/iamfatness/Trustspan/actions/runs/46799980096) · [TLS coverage and console export](https://github.com/iamfatness/Trustspan/actions/runs/46838582618) · [Target-wide CA fixture](candidate-package.md#verify-target-wide-ca-impact) | Qualify the enrolled customer consumers and their runtime gaps. Measure a representative customer cohort with its sample window and coverage. |
| 3 — Identity & Agents | 9–12 months | The federation fixture verifies a stale signing-key cache, a failed checkout, an unaffected control, and recovery after acknowledgment and predecessor rejection. [Packaged federation drill](https://github.com/iamfatness/Trustspan/actions/runs/46755989069) | Qualify the pilot issuer and downstream verifier under the approved business workflow. |
| 4 — Platform & Maturity | 12–18 months | The packaged adapter reviewer verifies a source before expiry, at expiry, and after a fresh signed snapshot. An owned staging Helm upgrade preserved the original signed release and incident history and verified recovery of the same checkout. [Adapter fixture](https://github.com/iamfatness/Trustspan/actions/runs/46830061527) · [Upgrade evidence](https://github.com/iamfatness/Trustspan/actions/runs/46815939309) · [Support matrix](trust-observability-support.md) | An independent team must implement an adapter, enroll a workflow, investigate a controlled failure, and verify its export. [Adapter exercise and reviewer command](trust-operations.md#exercise-an-independently-implemented-graph-source) |
| 5 — Scale | 18+ months | Packaged fixtures verify net changes across two signed backup profiles and measure the restore hold through independently approved reconciliation on two monitoring targets. [Backup comparison](https://github.com/iamfatness/Trustspan/actions/runs/46832808052) · [Restore rehearsal](https://github.com/iamfatness/Trustspan/actions/runs/46839007439) | Collect comparable snapshots and reconciliation and workflow recovery times on the intended infrastructure. Use customer pilot measurements to establish capacity, retention, and service objectives. |

## Decision Points (Make Explicitly)

- Assign the owner and responder for the first external partner-order workflow.
- Select the first issuer and delegated-identity integration from the enrolled workflow.
- Use server TLS and verified Envoy mTLS where the enrolled workflow exposes those observations. [Initial CBOM profile](trust-observability-plan.md#pilot-and-measurement)
- Set capacity, retention, and service objectives after the pilot baseline.
- Use the labeled evidence in the [support matrix](trust-observability-support.md) for public claims.

## Acceptance and replay

Use the [packaged operator kit](candidate-package.md) with the [partner outage](../fixtures/partner-outage.v1.json) and [shared CA retirement](../fixtures/shared-ca-retirement.v1.json) manifests. The partner outage uses local fixtures. The CA cutover uses two independently provisioned owned staging clusters. The [pilot plan](trust-observability-plan.md#pilot-and-measurement) selects partner order acknowledgment for the first controlled run and records the read-only enrollment path. Live tenant evidence is pending an external workflow owner and scoped access.

The candidate at `0adc8c9` passed a clean Helm install, an independent partner outage run and offline verification of both scenarios. Fresh staging runners repeated the CA cutover using the coordinator files and locked dependencies extracted from the verified image. The signed records show the stale gateway bundle blocking promotion, approval of the corrected revision, and recovery under the same retirement policy in each environment. [Candidate run and artifact downloads](https://github.com/iamfatness/Trustspan/actions/runs/46735292533)

The current partner order fixture adds a signed enrollment to the earlier controlled run. The packet verifies Unknown trace coverage while the order was pending, preserves the signed partner declaration and support group, and separately records the missing internal observer after acknowledgment. [Offline partner fixture](candidate-package.md#verify-the-partner-outage-in-a-candidate-package)

Visitors can work the partner acknowledgment, federated signing-key retirement, and delegated agent grant recovery cases on the public site. Each case links to its signed fixture. [Partner recovery](https://trustspan.app/demo/dashboard/#partner) · [Signing-key recovery](https://trustspan.app/demo/dashboard/#federation) · [Agent grant recovery](https://trustspan.app/demo/dashboard/#delegated-agent)

The trust coverage view traces the checkout graph in both directions and shows how partial, expired, and refreshed source snapshots change path confidence. Its reload case compares issuance, distribution, effective load, use, and loss of collector coverage. The signed partner-order panel verifies the installed fixture review and shows the primary, backup, and handoff checks before the failure, the same-order acknowledgment, and the observer and support group with Unknown TLS server certificate coverage. [Explore trust coverage](https://trustspan.app/demo/dashboard/#coverage) · [Replay the fixture offline](candidate-package.md#replay-the-public-partner-order-review-fixture)

The directed-graph fixture verifies forward and reverse impact through a queue and federation boundary. It also verifies the confidence changes after a source refresh, partial report, and expiry while the external partner remains Unknown. [Offline graph source refresh](candidate-package.md#verify-a-graph-source-refresh)

The CycloneDX walkthrough in the demo source replays four signed observations from synthetic checkout in Trustspan-owned Kubernetes staging. It shows the declared certificate and public key, the previously observed key, Unknown key coverage when the probe omits the fingerprint, and reuse of the replacement key under a different leaf certificate. [Offline staging replay](../site/README.md#replay-the-cyclonedx-staging-walkthrough)

## Phase 2 fixture evidence

The Linux checkout drill captures delivery, effective reload, first verified use, and loss of collector readiness. The operator review verifies remaining impact against the signed consumer state and keeps the external partner and its owner visible. The owned-staging manual pin demo also shows how an early probe or a different certificate keeps the application result Unknown after reload. The signed first-use interval stays stable when a later order verifies recovery. [Manual pin replay](candidate-package.md#verify-manual-pin-refresh-on-the-installed-coordinator) The negotiated transition drill verifies 16 signed TLS attempts across two observers, including legacy, successor, hybrid, rejected and inconclusive attempts. [Reload review](candidate-package.md#verify-a-consumer-reload-and-its-remaining-impact) · [Transition drill](candidate-package.md#verify-negotiated-tls-transition-counts)

The public TLS transition view filters negotiated group counts by observer. A separate signed checkout fixture shows why reaching the hybrid adoption target still holds the rollout when a required order fails or awaits acknowledgment. A later review verifies the exact order and preserves the hold at the original cutoff. [Compare adoption and readiness](https://trustspan.app/demo/dashboard/#transition) · [Replay the fixture offline](candidate-package.md#verify-negotiated-tls-transition-counts)

The emergency-rotation fixture connects each target's signed before-and-after cryptographic inventory to the checkout certificate observations used to verify retirement. [Offline rotation evidence](candidate-package.md#verify-emergency-rotation-and-supply-chain-recovery)

The public work queue includes a Vault renewal recorded in Trustspan-owned staging. It shows the split TLS rollout, West's pending checkout acknowledgment, the lifetime limit hold, and the signed schedule advancement after both observers passed. [Vault renewal walkthrough](https://trustspan.app/demo/dashboard/#scheduled-renewal) · [Offline replay](candidate-package.md#verify-a-shorter-certificate-lifetime)

The public work queue includes the two-environment retirement hold, artifact rollback, and restore from a customer-managed snapshot archive. [Emergency rotation](https://trustspan.app/demo/dashboard/#emergency-rotation) · [Artifact rollback](https://trustspan.app/demo/dashboard/#artifact-recovery) · [Monitoring restore](https://trustspan.app/demo/dashboard/#monitoring-restore)

## How to Update This Agenda

When a phase exit is met or priorities shift, update the Immediate Priorities section and the checkpoint table. Link the evidence that justified the change.

Agents: treat this file and project-planning.md as the standing direction for closing the enterprise gap.
