# Trustspan Enterprise Transition — Agenda

**Status:** Active  
**Last updated:** 2026-12-01  
**Audience:** Agents and contributors closing the lab-to-enterprise gap  
**Companion:** [project-planning.md](project-planning.md)

## Immediate Priorities (Next 30–90 Days)

1. **Phase 0 baseline hardening**  
   - Package the current coordinator + operator kit with fixed scenario manifests (partner outage + shared CA retirement).  
   - Ensure a second runner can install, execute, and verify offline exports.  
   - Explicitly label all existing evidence as fixture, staging, or live.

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
   - Confirm scoped read-only connector access path.

## Standing Agent Instructions

- Start every task by reading [project-planning.md](project-planning.md) and the relevant section of the gap analysis.
- Prefer work that advances the current phase exit criteria and produces signed, offline-verifiable evidence.
- Do not expand scope into general-purpose inventory or unrelated platforms unless it directly supports a critical workflow outcome.
- Keep cryptographic change (PQC, dual-trust, key rollover, cert lifetime) as the forcing function; keep the product focused on workflow impact and recovery proof.
- When adding connectors or adapters, follow the versioned contract pattern and start with read-only.

## Phase Checkpoints

| Phase | Target Window | Primary Exit Signal |
|-------|---------------|---------------------|
| 0 — Baseline | 0–3 months | Second-runner clean install + offline verification of acceptance scenarios |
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

Record the exact candidate's clean-install job and offline verification results before moving Phase 0 to complete. The shared CA rehearsal holds a gateway with a stale bundle, requires approval of a corrected revision, and verifies a recovery revision under the same policy in each staging environment. The candidate workflow repeats the cutover using the coordinator files and locked dependencies extracted from the verified image on fresh staging runners.

## How to Update This Agenda

When a phase exit is met or priorities shift, update the Immediate Priorities section and the checkpoint table. Link the evidence that justified the change.

Agents: treat this file and project-planning.md as the standing direction for closing the enterprise gap.
