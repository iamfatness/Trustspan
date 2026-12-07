# Trustspan Must-Have Features

**Status:** Draft  
**Last updated:** 2026-12-07  
**Audience:** Product, engineering, and pilot teams  
**Related:** [project-planning.md](project-planning.md) · [trust-observability-plan.md](trust-observability-plan.md) · [trust-observability-gap-analysis.md](trust-observability-gap-analysis.md) · [trust-observability-spec.md](trust-observability-spec.md) · [agenda.md](agenda.md)

This list prioritizes features required for enterprise Trust Observability. It is grounded in the North Star and technical specification, refined against the 2026 cryptographic posture management competitive landscape.

## North Star (reminder)

If we distrust this key, CA, issuer, algorithm, or identity today, which customer workflows are affected, who owns the response, what must change, and how do we prove the business outcome recovered?

The unit of value is a critical business workflow with an accountable owner, required paths, and a verifiable outcome. The same system must support unexpected trust breaks and planned cryptographic change.

## Competitive Context

Primary category overlap is Cryptographic Posture Management (CPM) / PQC readiness platforms (Q.security, AppViewX Quantum Trust Hub, Fortanix Key Insight, Keyfactor AgileSec, SandboxAQ, IBM Guardium Cryptography Manager, Sectigo Quantum Ready, and others). Table-stakes capabilities in late 2026 include continuous CBOM, quantum-vulnerable classification, business-context prioritization, ITSM routing, and some form of remediation tracking.

Trustspan differentiates on workflow-centric impact, explicit Unknowns, business outcome checks separate from transport success, signed offline-verifiable recovery evidence, dual-trust/reload metrics, and a self-hosted Interop Lab. Pure inventory platforms do not close the loop to proven workflow recovery.

## Prioritized Must-Haves

### P0 — Table stakes for pilot and first customer workflows

These are required before claiming a production-ready Trust Observability pilot (partner-order acknowledgment or equivalent).

| Feature | Why must-have | Spec / plan link | Competitive note |
|---------|---------------|------------------|------------------|
| Continuous workflow discovery + ownership | Start from a business service; surface observed paths, declared dependencies, and gaps; preserve manual corrections; bind ServiceNow owners. | TO-01 | Table stakes; competitors use CMDB or equivalent for ownership. |
| Live directed trust graph with explicit Unknowns and business outcome assertions | Map trust decisions to workflows. Distinguish observed, declared, and inferred. Keep incidents open when the business outcome fails even if the handshake succeeds. | TO-11, TO-02 | Core differentiation vs. pure inventory. |
| Incident routing tied to owners (Slack / Teams / webhook) | Route with context; support acknowledgment and recovery updates. Incident remains open until required paths + outcome are verified. | TO-06 | Matches ServiceNow-centric competitors. |
| Signed incident, rehearsal, and change evidence + offline verifier | Independent reviewer can confirm what recovered and what remains unverified without trusting the coordinator. | TO-08 | Strong differentiator; rare in SaaS posture tools. |
| Scoped continuous CBOM (CycloneDX) with coverage and source attribution | Inventory observed TLS, certificates, keys, verifiers, and related uses. Distinguish configured vs. observed. | TO-12 | Table stakes across CPM platforms. |
| Forward and reverse impact queries | From a key, CA, algorithm, or policy to affected workflows and consumers (Confirmed / Potential / Unknown). | TO-13 | Enables prioritization and change planning. |
| Console setup, target-scoped access, and coverage health | Operators can enroll a target, configure connectors, and see freshness gaps without editing raw files. | TO-10, TO-05 | Required for self-serve pilot. |

### P1 — Competitive parity plus differentiation for cryptographic change

Required for credible dual-trust, certificate lifetime, and PQC migration stories.

| Feature | Why must-have | Spec / plan link | Competitive note |
|---------|---------------|------------------|------------------|
| Dual-trust / cohort transition metrics | Count legacy / successor / hybrid / failed / unknown by path, location, and cryptographic purpose. | TO-15 | Directly addresses PQC and dual-trust readiness. |
| Consumer trust state and reload lag | Track issued → distributed → loaded → exercised. Detect processes that failed to reload and pinned consumers. | TO-14 | Closes the gap between issuance and actual runtime use. |
| Rehearsals and gated rollout waves | Independent approval; hold on stale or unverified required paths; positive and negative controls for retirement. | TO-07, TO-17 | Enables safe planned change; stronger than pure advisory. |
| Advisory / recommendation engine | Match cited advisories to observed use and workflow impact; rank by business impact, urgency, and evidence confidence; route to owners. | Next-major-release plan | Closes narrative gap vs. Q.security prioritization. |
| Policy evaluation with exception expiry | Detect unexpected acceptance of retired trust even when the transaction succeeds. Enforce exception expiry. | TO-03 | Supports retirement gates. |
| At least one additional discovery surface or connector | Beyond Dynatrace + ServiceNow (examples: broader mesh/TLS telemetry, AD CS, DNS, or an agentless option). | TO-09, gap analysis | Reduces single-vendor dependency and improves coverage. |

### P2 — Enterprise maturity and competitive edge

Needed for multi-environment, multi-mechanism, and longer-term scale.

| Feature | Why must-have | Spec / plan link | Competitive note |
|---------|---------------|------------------|------------------|
| Token, federation, and agent modeling | Service accounts, delegated agents, SAML/OIDC, partner webhook verification. Signing-key or grant transitions identify stale verifiers and failed operations. | TO-09, Phase 3 | Supports AI-agent and partner-system use cases. |
| Broader adapters (SSH, code/artifact signing, additional IdPs and cloud) | Versioned contracts; independent team can add an adapter. | TO-09, Phase 4 | Matches broader discovery surfaces of CPM platforms. |
| Business-risk prioritization engine | Rank work by workflow impact, urgency, evidence confidence, and HNDL-style exposure. | Competitive response | Direct response to Q.security’s strongest narrative. |
| Executive / board views | Coverage trends, dual-trust progress, time-to-verified-recovery, remaining unknowns. | Success metrics | Required for CISO / board reporting. |
| Capacity, retention, backup/restore, and upgrade qualification | Measured SLOs from pilot data; customer-managed evidence stores. | Phases 4–5 | Enterprise operational requirements. |
| Live tenant validation evidence | Repeat key scenarios on customer-owned targets with scoped access. | Gap analysis, agenda | Currently open; needed before broad claims. |

## Non-Negotiables (already established)

- Evidence discipline: every result is labeled fixture, owned staging, or live customer/tenant. Never claim live validation from synthetic evidence.
- Signed exports + offline verifier for recovery, impact, transition, and drill artifacts.
- Crypto-agility first: frequent cryptographic change is normal operations; quantum is the forcing function.
- Self-hosted by default (Kubernetes + Helm, HTTPS, OIDC, persistent signed release history).
- Workflow recovery is distinct from administrative closure. An incident stays open until required paths and the business outcome are verified with fresh evidence.

## How to Use This List

1. Near-term pilot (partner-order acknowledgment): lock P0 + the dual-trust / reload items from P1.
2. Map each item to existing TO- IDs or phase exit criteria before scheduling work.
3. Update this document when priorities shift or a phase exit is met. Link the supporting evidence.
4. Use the competitive notes when writing positioning or pilot briefs. Avoid superlatives that require a dated competitive review.

## Open Decisions

- Depth of the business-risk prioritization engine versus relying on the existing workflow graph + advisory recommendations.
- First additional discovery surface or connector beyond Dynatrace and ServiceNow.
- Exact success-metric targets (establish baselines in the first pilot before setting numbers).
- Scope of executive reporting for the initial pilot versus later enterprise maturity.

---

*Draft generated from project planning documents and a competitive scan of cryptographic posture management platforms as of 2026-12-07. Treat as living guidance, not a fixed contract.*
