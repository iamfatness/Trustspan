# What Trustspan adds to payment standards

Trustspan’s strongest claim is practical. It gives two teams a shared way to prove what happens to a signed payment during a post-quantum migration, including whether valid payments continue during rollover, a revoked credential is rejected, and a restarted receiver still recognizes a duplicate. The adapter kit makes those behaviors repeatable against a receiver another team writes.

| Baseline | What Trustspan adds |
|---|---|
| [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html) specifies hybrid TLS key establishment, and [RFC 9882](https://www.rfc-editor.org/rfc/rfc9882.html) specifies ML-DSA in CMS. | A joined application test observes the TLS group and checks whether the receiving application accepts the signed payment under its active trust policy. The report identifies TLS authentication separately. |
| [ISO 20022](https://www.iso20022.org/business-application-header-bah) defines the business header and message models. [Swift MyStandards](https://www.swift.com/products/mystandards) supports testing against shared message specifications. | The lab uses pinned ISO message editions and tests signed header and payload behavior under planned signing-key transitions. It complements operator-specific validation. |
| [BIS Project Leap Phase 2](https://www.bis.org/publications/project-leap-phase-2-quantum-proofing-payment-systems) tested post-quantum signatures in an operational payment system context. | Trustspan packages a reusable synthetic credit-transfer scenario and a local adapter contract that teams can run in CI. The lab and BIS experiment cover different settings. |
| [ASC X9F TR 57](https://x9.org/standards/x9-project-status/x9f-data-information-security-subcommittee-project-status/) covers hybrid cryptography work for financial services. | Offer a reproducible test and requirement traceability. Validate overlap against the applicable work before proposing new normative text. |

The lab demonstrates two reference stacks and a reference check of the adapter contract. The next evidence is one implementation from a separate team and a partner-run HSM pilot under an agreed workload. Claims about production performance, standards coverage, or rail approval require that evidence and the relevant operator’s review.
