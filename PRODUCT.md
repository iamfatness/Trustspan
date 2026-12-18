# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

**Primary: operators.** On-call platform, SRE, payments and PKI/security teams who respond when a trust relationship breaks a customer workflow (revoked credential, retired signing key, expiring certificate, DNS drift), or who plan a certificate, key or algorithm change and need to know what it affects. Their job: find where trust broke, reach the owning team, apply an approved fix, and prove the customer operation works again.

**Judging audience: Dynatrace.** Dynatrace is the primary acquisition target. Its product, design and engineering evaluators judge whether Trustspan fits their platform and family of apps. Design for the operator's task; expect it to be inspected by people who build observability products for a living.

## Product Purpose

Trustspan is Trust Observability for critical workflows: see what broke, who should respond, how to fix it, and whether the repair worked. It maps the trust relationships behind a customer workflow (TLS, tokens, federation, webhooks, artifact signing, SSH), assigns each dependency an owner, gates changes behind independent approval, and closes incidents only when signed client checks from the required locations show recovery.

Success: an operator answers "what broke, who owns it, is it safe to change, and is it fixed?" from evidence rather than inference.

## Positioning

**Signed proof of recovery.** Observability tools see the failed call. Trustspan ties each trust relationship to the customer workflow and its owner, then proves with signed, offline-verifiable client checks that trust is restored. It never reports healthy from partial data: sampled, partial or empty telemetry stays "unknown".

## Operating Context

- Self-hosted coordinator (Node 24) with an operator console. Helm chart, Argo CD staging, GitHub release attestation.
- Discovery reads Dynatrace Grail (Smartscape topology, spans, synthetic monitors, Envoy mTLS logs) through a read-only OAuth client, and ServiceNow CMDB for ownership.
- Notifications go to Slack, Microsoft Teams and webhooks. Certificate and provider connectors cover DigiCert CertCentral, Vault PKI, Azure Key Vault and Application Gateway/APIM, Cloudflare, BIG-IP, NGINX, Apache and Windows DNS.
- Crypto agility: rotation impact lookup ("what breaks if I rotate this key?"), algorithm migration tracking, CycloneDX CBOM comparison, and a post-quantum interop lab (hybrid ML-KEM, ML-DSA).
- Public surfaces: trustspan.app (marketing site, interactive demo workspace at /demo/dashboard/, console replay at /demo/console/), served by a Cloudflare Worker.

## Capabilities and Constraints

- 2.0 is a release candidate (latest v2.0.0-rc.26). It has not run in a customer production deployment.
- Provider connectors, including Dynatrace and ServiceNow, are tested against simulated provider APIs and fixtures. Live tenant qualification has not started.
- Coordinator signing uses a single Ed25519 key with no rotation or KMS yet.
- Licensed BSL 1.1 (Licensor John Wallace). One public repository until a sale.
- Terminology: Trustspan (one word, capital T), Trust Observability (category), Trustspan Interop Lab (CLI/CI suite), workflow, trust relationship, owner, signed client check, recovery verified.
- Site CSP: no inline scripts or styles; per-response nonce only for Cloudflare-injected scripts.

## Brand Commitments

- Keep the Trustspan identity: name, bridge mark, wordmark lockups (site/trustspan-logo-dark.svg, -light.svg, mark.svg), the colors in docs/brand.md (Ink #0A1220, Slate #101B2B, Mint #62EBC4, Pale mint #B5FAE7, Cloud #F1F6FB, Steel #B9C9DA), Space Grotesk for headlines and DM Sans for body and controls.
- Fit the Dynatrace family: follow Dynatrace's public design-system conventions for layout, density, tables, chips, status and app shell so Trustspan reads as at home beside their apps. Never use Dynatrace's logo, proprietary fonts or trade dress, and never imply a partnership or endorsement.
- Voice (docs/brand.md): lead with an observable behavior; say what was tested, where it ran, and what the result establishes; name what still needs a pilot; reserve operational-readiness claims for evidence from the intended environment.

## Evidence on Hand

- Signed release evidence and verification guide: site/evidence/, trustspan.app/evidence/, archived evidence at /evidence/archive/<tag>/.
- Interactive demo with a synthetic estate (fictional retailer Harbor & Pine): site/demo/. Impact lookups replay signed rc.26 reports.
- Console replay recorded from a real local coordinator: site/demo/console-replay/.
- Product screenshot: site/product-dashboard.png.
- Absent, do not fabricate: customers, customer logos, testimonials, case studies, production metrics, pricing, live Dynatrace or ServiceNow tenant results. "Partner pilot" material is fixture data, not a customer.

## Product Principles

1. Evidence over inference: a workflow is recovered only when signed client checks say so.
2. Unknown is a first-class state: incomplete data is shown as unknown, never as healthy.
3. Every dependency has an owner, and every gap is visible: unmatched owners and unchecked calls are flagged, not hidden.
4. Changes are gated: independent approval before a change, verification after.
5. At home in the operator's existing platform: Trustspan extends the observability stack teams already run.

## Accessibility & Inclusion

WCAG 2.2 AA is the floor for the site, the demo workspace and the operator console. Motion is brief and optional, and reduced-motion preferences are honored.
