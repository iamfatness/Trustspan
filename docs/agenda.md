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
   - Live dependency graph with incomplete telemetry and manually verified partner dependency.  
   - Continuous CBOM extension with source attribution and Unknown handling.  
   - Consumer-first impact with ownership and missing runtime evidence.  
   - Trust distribution/reload state for real processes.  
   - Dual-trust transition metrics on representative traffic.

3. **Evidence discipline**  
   - Every new artifact must be signed and offline-verifiable.  
   - Document workflow revision, observer locations, and freshness with results.

4. **Pilot readiness**  
   - Identify one critical workflow (public ingress + internal dependency + business acknowledgment) for first external or controlled pilot.  
   - Run the [Dynatrace preflight](trust-operations.md#check-dynatrace-access-before-enrollment) when the read connection and Smartscape ingress service ID are available. Run the [ServiceNow preflight](trust-operations.md#check-servicenow-ownership-before-enrollment) when the scoped CI list and read connection are available. Confirm the workflow owner and partner approval before end-to-end qualification.

## Standing Agent Instructions

- Start every task by reading [project-planning.md](project-planning.md) and the relevant section of the gap analysis.
- Prefer work that advances the current phase exit criteria and produces signed, offline-verifiable evidence.
- Do not expand scope into general-purpose inventory or unrelated platforms unless it directly supports a critical workflow outcome.
- Keep cryptographic change (PQC, dual-trust, key rollover, cert lifetime) as the forcing function; keep the product focused on workflow impact and recovery proof.
- When adding connectors or adapters, follow the versioned contract pattern and start with read-only.

## Phase Checkpoints

| Phase | Target Window | Primary Exit Signal |
|-------|---------------|---------------------|
| 0 — Baseline | 0–3 months | Passed on `0adc8c9`. Second-runner clean install, both scenarios and offline verification. [Candidate run](https://github.com/iamfatness/Trustspan/actions/runs/46735292533) |
| 1 — Trust Graph | 3–6 months | End-to-end partner outage with Unknown and partial recovery handled |
| 2 — Impact & Dual-Trust | 6–9 months | Impact queries + two-environment drill with hold/resume + offline exports |
| 3 — Identity & Agents | 9–12 months | Token/federation transition with stale verifier + recovery proof |
| 4 — Platform & Maturity | 12–18 months | Independent adapter + published support matrix with labeled evidence |

## Decision Points (Make Explicitly)

- First external pilot workflow and owner (before Phase 1 enrollment).
- First issuer and delegated-identity integrations (before Phase 2/3).
- Initial proxy/mesh/CBOM profile metadata (before Phase 2).
- Capacity, retention, and service objectives (before claiming production scale).
- Public claims and supported scope (only against releasable evidence).

## Phase 0 acceptance evidence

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
