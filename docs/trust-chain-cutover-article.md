# The certificate changed. Which TLS connection broke?

A gateway can accept the client connection and still fail to connect to its origin. The downstream certificate and key exchange belong to one connection. The upstream verifier makes a separate decision about the origin certificate. If the gateway cannot establish that connection, an HTTP 502 tells the client there was a gateway failure. The certificate cause needs evidence from the verifier.

Cloudflare described a related operational failure when an authentication rollout tightened certificate key usage checks on its origin path. The Trustspan preview stages a different certificate change in a controlled lab. It switches the origin from root A to B and leaves the proxy on A-only trust to verify that the release check can locate the failed connection. [Cloudflare engineering report](https://blog.cloudflare.com/post-quantum-authentication-to-origins/)

1. The baseline verifies both TLS connections and the synthetic response.
2. The seeded candidate reports a verified client connection, a typed upstream chain rejection, and an undelivered workload. The release check exits 1.
3. Recovery applies the approved A+B bundle on the same proxy while the origin keeps the same certificate. A fresh request passes and verifies the receipt, bytes, and digest.
4. The hidden-hop control returns the expected response while withholding the proxy observation. The release check exits 2 because required evidence is missing.

The check records TLS 1.3 key exchange separately from certificate authentication. Verify each workload and hop that matters to your change review. Start with the reproducible runs, then bring the same decision to an authorized staging route where both sides can supply evidence.

[Reports and demo](https://trustspan.iamfatness.us/evidence/#cutover) · [Reproduction guide](release-v0.3.md) · [Staging intake](https://github.com/iamfatness/Trustspan/issues/new?template=trustspan-staging.yml)
