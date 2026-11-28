# Trustspan conformance profiles

Trustspan uses one lab and one evidence approach across websites, data transport, and financial messaging. Each profile selects existing protocol mechanisms and tests the behavior implementers must agree on.

| Profile | Current lab cases | Pilot evidence |
|---|---|---|
| Website HTTPS | A direct origin and an HTTPS edge each enforce TLS 1.3 and X25519MLKEM768. Tests observe the negotiated group independently across client-to-edge and edge-to-origin, verify certificate identity, and exercise classical-only peers and an untrusted origin. | Browser and CDN interoperability, mixed-client policy, certificate transitions, and handshake or request failures under realistic traffic. |
| Authenticated data transport | Mutually authenticated HTTPS streams a four-MiB upload and download. Both directions validate bytes and SHA-256 content digest. Negative cases exercise a mismatched digest and a missing client certificate. | Cross-vendor service authentication, connection loss and retries, large-object throughput and memory, identity and certificate rollover, and verification after a TLS termination boundary if required. |
| Financial messaging | Two implementations verify signed payments and exercise rollover, revocation, and duplicate handling. The traffic run measures payment latency through cutover and repeats a payment after a receiver process restart. | Rail-specific usage rules, partner-defined latency and capacity budgets, independent profile review, and hardware-backed signing. |

## Shared baseline

Record which TLS group was negotiated on each hop and check the peer identity for that hop. Record TLS authentication separately from key agreement. Publish application-level verdicts and any payload integrity evidence with the test configuration. The current website and data profiles use Node HTTPS with RSA lab certificates. The data digest is an integrity check over authenticated transport. Independently verifiable content through a TLS-terminating intermediary requires a separately authenticated digest or signature.

[Hybrid groups for TLS 1.3, RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html) · [HTTP digest fields, RFC 9530](https://www.rfc-editor.org/rfc/rfc9530.html) · [Financial messaging profile](profile.md)
