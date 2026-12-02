# Trustspan Enterprise Transition — Agenda

**Status:** Active  
**Last updated:** 2026-12-01  
**Audience:** Agents and contributors closing the lab-to-enterprise gap  
**Companion:** [project-planning.md](project-planning.md)

## Immediate Priorities (Next 30–90 Days)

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
   - Partner order acknowledgment is the selected controlled workflow. Confirm the customer-owned staging target, accountable workflow owner, and partner approval for the pilot.
   - Run the [Dynatrace preflight](trust-operations.md#check-dynatrace-access-before-enrollment) when the read connection and ingress service ID are available. Run the [ServiceNow preflight](trust-operations.md#check-servicenow-ownership-before-enrollment) when the read connection and in-scope CIs are available. Either preflight can run as soon as its inputs arrive.
   - Record the [signed baseline coverage](trust-operations.md#measure-workflow-coverage-offline) before the approved test order. Retain the declared partner link, the healthy control, and the signed incident and acknowledgment for offline review. [Pilot procedure and measures](trust-observability-plan.md#pilot-and-measurement)

## Standing Agent Instructions

- Start every task by reading [project-planning.md](project-planning.md) and the relevant section of the gap analysis.
- Prefer work that advances the current phase exit criteria and produces signed, offline-verifiable evidence.
- Do not expand scope into general-purpose inventory or unrelated platforms unless it directly supports a critical workflow outcome.
- Keep cryptographic change (PQC, dual-trust, key rollover, cert lifetime) as the forcing function; keep the product focused on workflow impact and recovery proof.
- When adding connectors or adapters, follow the versioned contract pattern and start with read-only.

## Phase Checkpoints

| Phase | Target window | Verified evidence | Open qualification |
|-------|---------------|-------------------|--------------------|
| 0 — Baseline | 0–3 months | Baseline passed on `0adc8c9`. A second runner installed the kit and verified the partner outage fixture and two owned staging CA rehearsals offline. [Baseline candidate](https://github.com/iamfatness/Trustspan/actions/runs/46735292533) | Repeat the baseline for each candidate. |
| 1 — Trust Graph | 3–6 months | The partner fixture verifies sampled trace coverage as Unknown, the manual dependency receipt, a healthy control, and recovery after the signed order acknowledgment. [Packaged partner scenario](https://github.com/iamfatness/Trustspan/actions/runs/46774860267) | Run the same workflow on an approved customer-owned staging target with read-only connector access and an accountable owner. |
| 2 — Impact & Dual-Trust | 6–9 months | Two owned staging clusters demonstrate the shared CA hold and approved recovery. The emergency rotation, signed inventory, process reload, and transition metrics also have offline fixture evidence. [Staging CA cutover](https://github.com/iamfatness/Trustspan/actions/runs/46735292533) · [Packaged rotation and reload evidence](https://github.com/iamfatness/Trustspan/actions/runs/46767798267) | Qualify the enrolled customer consumers, external runtime gaps, and transition measurements using representative traffic. |
| 3 — Identity & Agents | 9–12 months | The federation fixture verifies a stale signing-key cache, a failed checkout, an unaffected control, and recovery after acknowledgment and predecessor rejection. [Packaged federation drill](https://github.com/iamfatness/Trustspan/actions/runs/46755989069) | Qualify the pilot issuer and downstream verifier under the approved business workflow. |
| 4 — Platform & Maturity | 12–18 months | The packaged v1 read-only graph adapter contract, keyless example check, and labeled support matrix are available. [Adapter contract candidate](https://github.com/iamfatness/Trustspan/actions/runs/46764373614) · [Support matrix](trust-observability-support.md) | An independent team must implement an adapter, enroll a workflow, investigate a controlled failure, and verify its export. |
| 5 — Scale | 18+ months | Pilot measures have operational definitions. [Measures](trust-observability-plan.md#pilot-and-measurement) | Establish capacity, retention, and service objectives from customer pilot data. |

## Decision Points (Make Explicitly)

- Assign the owner and responder for the first external partner-order workflow.
- Select the first issuer and delegated-identity integration from the enrolled workflow.
- Use server TLS and verified Envoy mTLS where the enrolled workflow exposes those observations. [Initial CBOM profile](trust-observability-plan.md#pilot-and-measurement)
- Set capacity, retention, and service objectives after the pilot baseline.
- Use the labeled evidence in the [support matrix](trust-observability-support.md) for public claims.

## Acceptance and replay

Use the [packaged operator kit](candidate-package.md) with the [partner outage](../fixtures/partner-outage.v1.json) and [shared CA retirement](../fixtures/shared-ca-retirement.v1.json) manifests. The partner outage uses local fixtures. The CA cutover uses two independently provisioned owned staging clusters. The [pilot plan](trust-observability-plan.md#pilot-and-measurement) selects partner order acknowledgment for the first controlled run and records the read-only enrollment path. Live tenant evidence is pending an external workflow owner and scoped access.

The candidate at `0adc8c9` passed a clean Helm install, an independent partner outage run and offline verification of both scenarios. Fresh staging runners repeated the CA cutover using the coordinator files and locked dependencies extracted from the verified image. The signed records show the stale gateway bundle blocking promotion, approval of the corrected revision, and recovery under the same retirement policy in each environment. [Candidate run and artifact downloads](https://github.com/iamfatness/Trustspan/actions/runs/46735292533)

The controlled partner order run at `b822d6c` exercised incomplete telemetry, the manually confirmed partner dependency, owner routing and verified recovery. The signed graph preserves the missing internal observer. [Controlled pilot run](https://github.com/iamfatness/Trustspan/actions/runs/46736097454)

The directed-graph fixture verifies forward and reverse impact through a queue and federation boundary. It also verifies the confidence changes after a source refresh, partial report, and expiry while the external partner remains Unknown. [Offline graph source refresh](candidate-package.md#verify-a-graph-source-refresh)

## Phase 2 fixture evidence

The Linux checkout drill captures delivery, effective reload, first verified use and loss of collector readiness. It retains the external partner and its owner as a runtime coverage gap. The negotiated transition drill verifies 16 signed TLS attempts across two observers, including legacy, successor, hybrid, rejected and inconclusive attempts. [Candidate artifacts](https://github.com/iamfatness/Trustspan/actions/runs/46740299019)

The emergency-rotation fixture connects each target's signed before-and-after cryptographic inventory to the checkout certificate observations used to verify retirement. [Offline rotation evidence](candidate-package.md#verify-emergency-rotation-and-supply-chain-recovery)

## How to Update This Agenda

When a phase exit is met or priorities shift, update the Immediate Priorities section and the checkpoint table. Link the evidence that justified the change.

Agents: treat this file and project-planning.md as the standing direction for closing the enterprise gap.
