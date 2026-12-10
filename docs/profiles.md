# Trustspan conformance profiles

Trustspan uses one lab and one evidence approach across websites, data transport, and financial messaging. Each profile selects existing protocol mechanisms and tests the behavior implementers must agree on.

| Profile | Current lab cases | Pilot evidence |
|---|---|---|
| Website HTTPS | A direct origin and an HTTPS edge each enforce TLS 1.3 and X25519MLKEM768. Tests observe the negotiated group independently across client-to-edge and edge-to-origin, verify certificate identity, and exercise classical-only peers and an untrusted origin. | Browser and CDN interoperability, mixed-client policy, certificate transitions, and handshake or request failures under realistic traffic. |
| Authenticated data transport | Mutually authenticated HTTPS streams a four-MiB upload and download. Both directions validate bytes and SHA-256 content digest. Negative cases exercise a mismatched digest and a missing client certificate. | Cross-vendor service authentication, connection loss and retries, large-object throughput and memory, identity and certificate rollover, and verification after a TLS termination boundary if required. |
| Financial messaging | Two implementations verify signed payments and exercise rollover, revocation, and duplicate handling. The traffic run measures payment latency through cutover and repeats a payment after a receiver process restart. | Rail-specific usage rules, partner-defined latency and capacity budgets, independent profile review, and hardware-backed signing. |

The payment harness also runs standalone ML-KEM-768 agreement between OpenSSL and Bouncy Castle. It records successful agreement and a different derived secret after a same-length ciphertext change. The JSON and JUnit reports include these fixture results alongside the separately observed TLS group. [Run the harness](../README.md#run-the-payment-harness) · [Conformance requirements](profile.md#security-objectives)

The [PKCS #11 fixture replay](pkcs11-signer.md#replay-the-software-fixture) verifies the detached ISO 20022 payment and tests the same signature against a changed amount and another certificate.

## Who can use it

| Team | Workflow |
|---|---|
| SaaS and web platform teams | Gate a staged rollout on observed hybrid TLS and continued classical compatibility at public endpoints. |
| Internal platform and API teams | Check whether private service endpoints meet a hybrid-required policy using the configured trust root and client identity. |
| Data infrastructure teams | Exercise authenticated upload and download, verify content integrity, and reproduce failure cases in the transfer lab. |
| Payments teams | Test signed credit transfers through key rollover, revocation, and receiver restart against a reference or partner adapter. |

The [HTTPS assessment](https-assessment.md) produces comparable JSON across public and private endpoints and returns a failing exit status when a configured policy is unmet.

## Shared baseline

Record which TLS group was negotiated on each hop and check the peer identity for that hop. Record TLS authentication separately from key agreement. Publish application-level verdicts and any payload integrity evidence with the test configuration. The current website and data profiles use Node HTTPS with RSA lab certificates. The data digest is an integrity check over authenticated transport. Independently verifiable content through a TLS-terminating intermediary requires a separately authenticated digest or signature.

[Hybrid groups for TLS 1.3, RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html) · [HTTP digest fields, RFC 9530](https://www.rfc-editor.org/rfc/rfc9530.html) · [Financial messaging profile](profile.md)
