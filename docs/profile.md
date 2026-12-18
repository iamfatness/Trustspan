# Trustspan financial messaging profile · feasibility draft

## Scope

The lab starts with a fictional FI-to-FI customer credit transfer. The message editions are `pacs.008.001.08` and `head.001.001.02`. The custom lab XML wrapper places the two documents in one byte sequence. The header and body can be checked separately against the two pinned ISO schemas using the local validator. The fixture passed both official schemas. [Schema hashes and reproduction command](payment-schema-evidence.md) The lab wrapper and market-specific rules require their own profile decisions.

## Security objectives

The sender identity and protected message bytes must be verifiable by an independent recipient. The strict lab transport selects X25519MLKEM768 and verifies the endpoint by a pinned localhost test certificate. TLS endpoint authentication and message signing use separate credentials. The current TLS server certificate uses RSA. The transport result establishes hybrid key agreement and an authenticated lab connection under the test trust model.

Adversary assumptions cover modified messages, replay, unsupported suites, and use of staged or retired keys. The lab’s test trust roots, clocks, and endpoints are locally controlled. Endpoint compromise, production settlement, and historical proof of signing time require separate analysis.

| ID | Requirement | Status |
|---|---|---|
| TS-MSG-01 | Pin fixture editions. Bind the entire lab XML byte sequence to the detached signature. Any change to protected bytes fails verification. | Feasibility probe |
| TS-KEM-01 | Compare ML-KEM-768 encapsulation and decapsulation on a dedicated fixture key. Derive matching shared secrets for valid ciphertext and a different secret after a same-length change. | OpenSSL baseline and both directions between OpenSSL and Bouncy Castle. JSON and JUnit record outcomes and sizes. |
| TS-CMS-01 | Use one detached RFC 9882 CMS ML-DSA-65 signature over these bytes. Verify using the lab’s expected participant certificate and issuing key. Derive identity from configured test trust, with explicit participant/header binding required at integration. | Feasibility probe |
| TS-TLS-01 | Use TLS 1.3 and observe group 4588 in the final ServerHello for both directions. Authenticate the server with its lab certificate. | Integrated lab scenario and an OpenSSL-only classical fallback rejection test |
| TS-ID-01 | Verify the intended recipient and the expected sender against signed data and counterparty policy. Reject an unauthorised or expired signer. | Both stacks reject a signed wrong sender or recipient, a pinned signer with an expired certificate, and a pinned signer whose certificate was issued with a different root key. Network-specific schema and certificate lifecycle policy require pilot evidence. |
| TS-FRESH-01 | Require the signed header creation time to fall within the receiver’s versioned freshness window before recording acceptance. | OpenSSL and Bouncy Castle compare inclusive boundaries, stale and future times, missing and invalid timestamps, and acceptance after a rejection using the same message ID. |
| TS-REPLAY-01 | Make simulated acceptance idempotent by sender, receiver, flow, and authenticated message ID. Record the decision before acknowledgment. | Atomic file marker across lab receiver instances. Power loss, distributed failover and retention are separate. |
| TS-KEY-01 | Test old, overlapping, and new signing-key windows, revocation, and strict-policy mismatch with explicit audit outcomes. | Lab key-policy snapshots, staged rollover on running receivers, and a locally supplied issuer CRL. |
| TS-EVID-01 | Emit fixture digest, library versions, policy and profile versions, wire group, case outcomes, and separately measured transport and signature metrics. | Fixture, CMS, wire verdict and policy evidence, plus an isolated primitive and handshake benchmark |

## Encoding and trust decisions

The provisional lab frame starts with two unsigned 32-bit big-endian lengths, then the XML and detached CMS DER. Each field is limited to 65,536 bytes. The receiver verifies the received byte sequence against the received CMS and returns a one-byte lab result. Values 0 through 4 mean accepted, signature or signing key rejected, business envelope rejected, duplicate, and freshness rejected, respectively. The same signature is sent with the original payment and the altered payment. This framing exists for the lab and remains subject to the network profile decision.

Sign the exact UTF-8 fixture bytes including header and payment body. The suite alters the amount or the protected recipient header while retaining the original signature. OpenSSL provisions both fixture signing certificates for the same fictional participant. Both stacks sign with the current and replacement keys and verify against receiver-configured pins. The harness runs each policy snapshot with a new connection. The live and sustained-traffic cutover scenarios keep each receiver listening while its policy changes between requests. The traffic run measures payment latency and tests ledger reuse across actual receiver-process restarts. The two receivers also test a locally supplied issuer-signed CRL while retaining both signer pins. They reject the revoked certificate and continue accepting the replacement. CRL distribution and refresh, concurrent rail-like load, and independent participant provisioning remain follow-on validation.

Keep RFC 10024 key exchange and RFC 9882 CMS distinct. Evaluate RFC 10082 composite CMS and the active ML-DSA TLS authentication work for pilot choices. Preserve explicit policy for any compatibility route. Plan a future traceability exercise against network operator guidance before choosing a production wire envelope.

[Standards register](standards-register.md)

The receiver evaluates the signed Business Application Header `CreDt` after verifying the signature and participant fields. The lab accepts a canonical UTC timestamp at whole-second precision in `YYYY-MM-DDTHH:mm:ssZ` format. It reads its own clock after the full frame arrives and evaluates the timestamp at whole-second resolution. [Versioned freshness policy](../fixtures/freshness.properties) permits an age of up to 300 seconds and future skew of up to 30 seconds, inclusive. These are synthetic lab settings. The conformance, traffic and benchmark commands use the declared fixture clock for stable results. Calendar errors and missing or ambiguous timestamps are business-envelope rejections. Out-of-window values return the freshness verdict before any ledger write. Operator-approved timestamp formats, time synchronization and rail windows require pilot validation.

The receiver checks the signed ISO header for the configured sender, recipient, flow, and business message identifier, and checks that the body group header uses the same identifier. The lab ledger atomically creates a file before acknowledgment, keyed by a hash of the authenticated sender, recipient, flow and identifier. Duplicate scenarios reuse the same ledger directory across independently created receivers. This is scoped to simulated acceptance and process lifetimes. A production transaction store would need to couple the idempotency record with the payment side effect and define recovery, retention and failover.
