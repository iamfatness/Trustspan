# Trustspan pilot brief

## Question for operators and vendors

Can two independently operated payment endpoints keep accepting valid synthetic credit transfers through a planned signing-key change, while rejecting retired or revoked credentials and enforcing a shared minimum transport policy?

Trustspan Interop Lab provides a reproducible two-stack software baseline over hybrid TLS. The pilot extends it with independently managed counterparties, a live policy transition in a test environment, and HSM-backed signing. Its evidence will be mapped to ASC X9F TR 57 and relevant operator requirements.

## Proposed participants and scope

- A bank or payment operator supplies the acceptance rules, counterparty behavior, and performance budget for one selected ISO 20022 credit-transfer flow.
- A gateway or HSM vendor implements an adapter from the profile, identifies the exact model, firmware, API, and key-management capabilities, and provisions lab-only signing keys.
- An independent cryptographer and a payment security specialist review the threat model, the encoding and trust decisions, and what the observed results establish.

## Measurement plan

| Scenario | Pilot observation |
|---|---|
| Scheduled transition and overlap | Continuous valid synthetic traffic through the activated policy transition. Record successful payments, observable interruptions, wrong-key decisions, and both counterparties' policy timelines. |
| Unexpected compromise and recovery | Exercise certificate status or the agreed revocation channel. Confirm rejection after the agreed propagation window and continued acceptance with the replacement key. |
| Duplicate delivery through restart and failover | Verify one simulated acceptance per authenticated message identifier. Repeat during issuance overlap and receiver failover. |
| Classical-only counterpart | Verify explicit policy failure with no automatic downgrade. Record the reason as seen by the sender and receiver. |
| Hardware signing under load | Record handshake and full-message transaction timing separately, plus HSM throughput, queueing, failover and message overhead. Agree on thresholds and load conditions before testing. |

Use isolated infrastructure, synthetic payment contents, and non-production credentials. Collect environment versions and reproducible, secret-free evidence. The pilot may qualify a requirement for a standards contribution. Rail certification, cross-vendor HSM claims, and production suitability require their own evidence.

## Standards discussion

Ask ASC X9F which TR 57 clauses or other financial messaging work already address these tests. Identify the target profile, a relevant clause or missing requirement, and a reproducible case before proposing new scope. Start by offering conformance evidence where there is overlap. [X9F project status](https://x9.org/standards/x9-project-status/x9f-data-information-security-subcommittee-project-status/)
