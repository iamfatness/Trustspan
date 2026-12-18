# Trustspan Enterprise Transition — Project Planning

**Status:** Active  
**Last updated:** 2026-12-02\
**Audience:** Engineering agents, product, platform, and security teams  
**Related:** [trust-observability-plan.md](trust-observability-plan.md) · [trust-observability-gap-analysis.md](trust-observability-gap-analysis.md) · [next-major-release-plan.md](next-major-release-plan.md)

## Purpose

This document is the single source of truth for agents and contributors closing the gap from the current lab/staging foundation to an enterprise-grade Trust Observability platform. All work should reference the North Star, phase exit criteria, and evidence rules defined here.

## North Star

A production Trust Observability platform that lets platform, security, and service owners continuously answer:

> If we distrust this key, CA, issuer, algorithm, or identity today, which customer workflows are affected, who owns the response, what must change, and how do we prove the business outcome recovered?

The same workflow must support both planned cryptographic change (post-quantum migration, certificate lifetime reduction, dual-trust transitions) and unexpected failures. All major artifacts must be signed and independently verifiable offline.

## Core Product Strategy

- **Unit of value:** A critical business workflow with an accountable owner, required paths, and a verifiable business outcome.
- **Category:** Trust Observability for critical business workflows.
- **Differentiation:** Continuous mapping of observed trust decisions to business outcomes + signed recovery evidence, rather than static inventory or point-in-time scanning.
- **Evidence discipline:** Strictly separate and label fixture, owned staging, and live customer/tenant evidence. Never claim live validation from synthetic results.
- **Crypto-agility first:** Treat frequent cryptographic change as normal operations. Quantum is the forcing function; repeated change is the durable requirement.
- **Self-hosted by default:** Kubernetes + Helm, OIDC, persistent release history. SaaS is optional later.

## Current Foundation (as of v2.0 RC)

- Self-hosted coordinator, console, Helm chart, CLI.
- Signed staging evidence and offline verifier.
- Workflow discovery and ownership via Dynatrace + ServiceNow.
- Incident routing, rehearsals, rollout gates.
- RSA Readiness Kit.
- Interop Lab: ML-DSA-65, ML-KEM, CMS, TLS 1.3 hybrid, ISO 20022, PKCS#11.
- Directed impact queries and CycloneDX CBOM foundations (synthetic/staging).

## Phased Roadmap

Use the [agenda checkpoints](agenda.md#phase-checkpoints) for the current evidence and remaining qualification for each phase. The first customer delivery milestone is an approved partner-order pilot with scoped access, an accountable owner, and independently verified order recovery. The [must-have features](must-have-features.md) map pilot evidence and planned cryptographic changes to the technical requirements.

The [certificate deployment and issuance plan](certificate-deployment-plan.md) defines the delivery order for new issuer actions and deployment integrations. The [adapter specification](certificate-deployment-spec.md) defines approval, execution, verification and rollback.

### Phase 0 — Harden the Baseline (0–3 months)
Package the coordinator and operator kit. Deliver fixed scenario manifests for partner outage and shared CA retirement. Require a second runner to install, run scenarios, and verify exports offline.

**Exit:** Clean Kubernetes install + all acceptance scenarios + offline verifier pass on a second runner. Fixture vs. staging vs. live evidence clearly labeled.

### Phase 1 — Live Workflow & Trust Graph (3–6 months)
Add business outcome checks and versioned directed graph edges (paths, credentials, consumers, trust stores, owners, evidence). Populate from existing connectors. Explicit Unknown for missing observers. Incident remains open if business outcome fails even when handshake succeeds.

**Exit:** Partner outage traces end-to-end. Missing observer yields Unknown. Partial recovery leaves incident open.

The packaged fixture verifies the signed enrollment, incomplete trace coverage while the order is pending, the reviewed dependency, and the acknowledgment that closes the incident. The first customer milestone repeats that sequence with approved connector access and the customer workflow's owner. [Pilot qualification](agenda.md#phase-checkpoints)

### Phase 2 — Impact, Dual-Trust & Rotation (6–9 months)
Scoped TLS/mesh CBOM with coverage. Forward and reverse impact queries. Cohort transition metrics (legacy/successor/hybrid/failed/unknown). Issued → distributed → loaded → exercised state. Expiring exceptions, shadow checks, emergency drill.

**Exit:** Demonstrate pinned consumer that failed to reload, unknown dependency, two-environment drill with hold/resume, offline-verifiable exports.

Use the approved Phase 1 workflow as the first Phase 2 measurement target. Compare signed workflow health with inventory coverage, then collect before-and-after impact and signed consumer stage evidence for an approved change. Use representative customer traffic for the transition baseline. [Pilot measures](trust-observability-plan.md#pilot-and-measurement)

### Phase 3 — Identity, Federation & Agents (9–12 months)
One IdP/gateway + one downstream verifier. Model service accounts, delegated agents, issuer-to-audience, SAML/OIDC. Token and federation telemetry including partner webhook verification.

**Exit:** Signing-key or grant transition identifies stale verifier, failed business operation, and healthy control. Recovery under valid trust. Offline sequence verification.

The candidate now rehearses the signing-key transition in a local checkout fixture and ships a signed sequence an operator can verify offline. The fixture covers a stale verifier, an independent healthy control, and closure after the signed order acknowledgment and correlated predecessor rejection. [Verify the fixture](candidate-package.md#verify-recovery-from-a-stale-federated-verifier)

### Phase 4 — Platform Coverage & Enterprise Maturity (12–18 months)
Versioned adapter and evidence contracts. Qualify AD CS, DNS, then SSH, code/artifact signing, additional partners. Signed artifact policy in CI/CD. Scope isolation, collector health, retention, backup/restore, upgrades, HA. Capacity and retention objectives set from pilot data.

**Exit:** Independent team adds an adapter, enrolls a workflow, investigates a controlled failure, and verifies the export. Published support matrix with fixture/staging/customer validation labeled.

The first public adapter contract covers read-only graph source snapshots. The release kit includes the v1 schema, a keyless payload check, standalone Node.js and Python examples, and a signed refresh fixture with an offline verifier. The owned-staging exercise submits from Python through the enrolled collector route, then verifies expiry, refresh, retries, and the signed graph export. Independent team qualification remains open. [Graph source setup](trust-operations.md#trace-directed-trust-across-service-boundaries)

The owned staging upgrade preserves the original workflow incident and operator actions across the Helm upgrade, then verifies recovery after the application acknowledges the same checkout. The packaged backup rehearsal verifies the signed evidence footprint for one target. Use those measurements with restore timings from the pilot to set retention and capacity objectives. [Upgrade demo](https://trustspan.app/demo/dashboard/#coordinator-upgrade) · [Upgrade verification](candidate-package.md#verify-coordinator-upgrade-persistence) · [Evidence footprint](coordinator-backup.md#measure-stored-workflow-evidence)

### Phase 5 — Scale & Continuous Operations (18+ months)
Multi-environment orchestration, advanced policy, broader telemetry, AI-agent specific models, customer-managed evidence stores, measured production SLOs.

Operators can archive a digest-verified coordinator snapshot on a customer-managed mounted filesystem. The signed restore fixture links the archived snapshot to approvals and passing canaries for both monitoring targets and to recovery of the original checkout incident. [Snapshot archive](coordinator-backup.md#archive-a-snapshot-on-customer-managed-storage) · [Restore demo](https://trustspan.app/demo/dashboard/#monitoring-restore)

Use signed backup profiles to measure net stored evidence across pilot snapshots. Measure the restore hold through reconciliation and measure business workflow recovery from its signed incident. Establish capacity, retention, and recovery objectives after exercising the intended infrastructure. [Backup comparison](coordinator-backup.md#measure-stored-workflow-evidence) · [Restore reconciliation](coordinator-backup.md#resume-a-monitoring-only-coordinator)

## Key Specifications

1. **Workflow & Trust Graph** — Versioned directed graph. Explicit Unknown. Business outcome assertions separate from transport checks. Impact query support.
2. **Continuous CBOM** — CycloneDX (or equivalent) with observed TLS, certificates, issuers, keys, verifiers, artifact admission, installed bytes. Coverage and source attribution. Configured vs. observed distinction.
3. **Dual-Trust Metrics** — Counts by path, location, and cryptographic purpose. Retirement gates require fresh verification of replacement acceptance and retired-trust rejection.
4. **Incident & Ownership** — ServiceNow CMDB linkage. Slack/Teams/webhook routing. Incident open until required paths + business outcome verified.
5. **Signed Evidence** — All major artifacts signed. Independent offline verifier required.
6. **Connectors** — Versioned contracts. Priority: Dynatrace, ServiceNow, issuers, DNS, AD CS, then IdP, SSH, signing, partners. Read-only first.
7. **Operations** — Kubernetes + Helm, HTTPS + OIDC, persistent history, backup/restore, upgrades, collector health, retention.
8. **Lab & Staging** — Continue Interop Lab and staging gates that can hold on failed required paths.

## Evidence Rules (Non-Negotiable)

- Label every result: fixture, owned staging, or live customer/tenant.
- Never claim live validation from synthetic evidence.
- Signed exports + offline verifier for recovery, impact, transition, and drill artifacts.
- Record workflow revision, sample size, observer locations, and freshness windows with every metric.

## Success Metrics

Establish baselines in the first pilot before setting targets.

- Verified coverage (required path + vantage pairs with owner and fresh evidence).
- Known consumer readiness.
- Dual-trust adoption (legacy/successor/hybrid/failed/unknown).
- Distribution and reload lag.
- Time to detect, time to route, time to verified recovery, time to verified retirement.
- Operator success and independent reviewer success.

## How Agents Should Use This Document

1. Read the North Star and phase exit criteria before starting work.
2. Check [trust-observability-gap-analysis.md](trust-observability-gap-analysis.md) for the specific gap being closed.
3. Prefer work that produces offline-verifiable evidence for the current phase exit.
4. Keep fixture, staging, and live evidence strictly separated.
5. Update this document or the related plans when exit criteria change.

## Related Documents

- [trust-observability-plan.md](trust-observability-plan.md)
- [trust-observability-gap-analysis.md](trust-observability-gap-analysis.md)
- [trust-observability-support.md](trust-observability-support.md)
- [next-major-release-plan.md](next-major-release-plan.md)
- [agenda.md](agenda.md)
