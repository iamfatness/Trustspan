# External payment receiver adapter

Implement the receiver as a local test process. The runner generates fictional ISO 20022 payments, ephemeral lab credentials, and detached CMS signatures. It checks the actual TLS group and application receipt for each connection. The GitHub Actions contract test runs the adapter interface against Trustspan’s reference receiver.

```sh
npm ci --ignore-scripts
node src/load.mjs --adapter /absolute/path/to/receiver --adapter-id vendor-receiver-0.1 \
  --payments-per-stage 10 --output artifacts/adapter.json
```

Use Node.js 24 and OpenSSL 3.5 or later. The adapter executable can be relative to the repository or absolute. Use repeatable `--adapter-arg` options for interpreter arguments. Run only adapter code you trust on isolated test infrastructure. For a reference smoke test, pass `--adapter "$(command -v node)" --adapter-arg test/adapter-reference.mjs --adapter-id reference-node`.

## Process contract

The runner sets `TRUSTSPAN_ADAPTER_MANIFEST` to a local JSON file with the following fields. Paths are absolute. The manifest and private keys are temporary. Reports contain public implementation labels and fixture evidence.

| Fields | Required behavior |
|---|---|
| `contract`, `requestCount` | Require `trustspan-payment-adapter-1`. Exit successfully once the specified number of application receipts has been sent. |
| `bindHost`, `serverName`, `tlsGroup` | Listen on an ephemeral port on `127.0.0.1`, serve `localhost`, and require TLS 1.3 with X25519MLKEM768. Print `READY <port> <pid>` and flush stdout once ready. The PID must be that of the launched process. |
| `transportCertificate`, `transportPrivateKey`, `transportPkcs12` | Use the lab RSA server certificate and PEM key, or the equivalent PKCS #12 bundle (password `trustspan-fixture`). The runner verifies the certificate and hostname. |
| `signingIssuer`, `signerPolicyFile` | Trust the lab signing issuer. Reopen the atomically replaced policy file for each payment. Line one is an absolute issuer CRL path or an empty line. Remaining lines contain allowed signer certificate paths. Check the pinned signer, issuer, expiry and any configured CRL independently. |
| `freshnessPolicyVersion`, `receivedAt`, `maxAgeSeconds`, `maxFutureSkewSeconds` | Use the fixed synthetic receipt clock and inclusive policy bounds from the manifest. |
| `ledgerDirectory` | Place durable lab state here and reopen the same state on restart. Choose your own storage format. Submit a receipt only after committing acceptance for a fresh business ID. |

The [payment profile](profile.md) defines the protected bytes and identity checks. Each connection carries two 32-bit unsigned big-endian lengths followed by UTF-8 XML and detached CMS DER, in that order. Each field is 1–65,536 bytes. Verify CMS and business policy before updating the ledger. Return one byte per payment.

| Byte | Result |
|---|---|
| 0 | Accepted |
| 1 | Signature or signing key rejected |
| 2 | Business envelope rejected |
| 3 | Duplicate |
| 4 | Freshness rejected |

The run exercises current-key acceptance and early replacement rejection, acceptance by either key during overlap, retired-key rejection, issuer CRL rejection with both pins present, and duplicate rejection after process restart followed by successful delivery of a new payment. It emits the fixture hash, implementation label, policy version, observed TLS group, stage results, and timings. The runner exits nonzero on a mismatch and writes a failed report when an output path was supplied. Run the full [review suite](financial-v0.1-review.md) for signature, identity, freshness, and concurrency coverage. Independent implementation and hardware-backed signing require partner evidence.
