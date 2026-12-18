# Trustspan interop lab

The interop lab exercises post-quantum transport and signing behaviour with reproducible CLI and CI checks. It uses synthetic fixtures. A passing result is a lab outcome, not a certification, a production security review, or standards adoption.

## Assess websites and service APIs

From your network or CI runner, check endpoints you operate for hybrid TLS support, classical compatibility, and HTTP readiness. Private services can use a custom trust root and client certificates. The assessor can inventory RSA server authentication on each observed certificate path or enforce its removal in CI. [HTTPS assessment guide](https-assessment.md) · [RSA incident runbook](rsa-response.md)

## Website and data transport profiles

[Reproduce the public HTTPS and upload-retry reports](https-pilot.md) or [run the HTTPS migration gate in CI](https-gate.md).

```sh
npm ci --ignore-scripts
node src/transport-profiles.mjs --output artifacts/transport-profiles.json
```

The website suite verifies direct HTTPS, each leg of an edge-to-origin request, certificate identity, and rejection of classical-only peers under strict policy. The data transport suite streams an upload and download over mutually authenticated HTTPS and checks content integrity, client authentication, and rejection of a mismatched digest. All endpoints bind to loopback.

## Run the payment harness

Use Node.js 24, OpenSSL 3.5 or later, Java 21, and Maven. The Bouncy Castle dependency version is pinned in [the Maven configuration](../java/pom.xml).

```sh
npm ci --ignore-scripts
mvn -B -ntp -f java/pom.xml org.apache.maven.plugins:maven-dependency-plugin:3.9.0:copy-dependencies
export TRUSTSPAN_BC_CLASSPATH="$PWD/java/target/dependency/*"
node src/interop.mjs --output artifacts/interop.json --junit artifacts/interop.xml --summary artifacts/summary.md
```

The command exercises detached CMS ML-DSA-65 over the same synthetic payment bytes and checks rejection after a changed amount. It sends the original and modified payments with detached CMS signatures over TLS 1.3 in both directions. A [versioned scenario suite](../fixtures/migration.json) exercises key policy before, during, and after rollover, as well as simulated revocation and recovery. The two-stack run also applies staged key policy updates while each receiver stays up and checks revocation with a lab-issued certificate revocation list. The receiver verifies the bytes it receives, checks the signed parties and message identity, and returns an explicit verdict. Duplicate tests cover a fresh receiver, re-signing altered bytes under the same business identifier, and concurrent delivery. The harness records the selected group from the ServerHello. The transport uses a pinned RSA server credential, while message signing uses a separate lab signing chain. See the [draft profile](profile.md) for framing and pending payment policy decisions.

For an OpenSSL-only diagnostic, run `node src/interop.mjs --openssl-only`. JSON records the scope and runtime versions. The optional Markdown summary is suitable for review, and the optional JUnit report maps test outcomes to profile requirements. Executables can be selected with `TRUSTSPAN_OPENSSL`, `TRUSTSPAN_JAVA`, and `TRUSTSPAN_JAVAC`. Generated credentials are ephemeral and are excluded from reports.

## ISO 20022 fixture validation

To check the fixture header and body against the pinned ISO message editions, download the schemas from the ISO 20022 archive and provide their local paths. Pinned mode checks the payment and both schema digests before validation. Its JSON output records the three digests for offline review.

```sh
java java/SchemaCheck.java --pinned fixtures/payment.xml head.001.001.02.xsd pacs.008.001.08.xsd
```

The fixture passed against both official archive XSDs. See the [recorded schema provenance](payment-schema-evidence.md). The lab wrapper and rail-specific requirements are outside this schema check. The automated lab run is independent of the schema download service. [ISO 20022 message archive](https://www.iso20022.org/catalogue-messages/iso-20022-messages-archive)

## Sustained traffic and receiver restart

```sh
node src/load.mjs --payments-per-stage 30 --output artifacts/traffic.json
```

The loopback test submits a stream of signed payments one at a time to each receiver before rollover, during overlap, after retirement, and with an issuer CRL loaded. Policy switches happen between transactions while the same receiver stays up. Full-payment p95 and p99 include sender XML preparation, CMS signing, a new TLS connection, receiver validation and acknowledgment. A separate timing starts just before the TLS connection. The restart check launches a fresh receiver process with the same ledger, replays an accepted payment, and confirms acceptance of a new payment. These measurements describe the configured lab workload.

## Benchmark

```sh
node src/benchmark.mjs --samples 100 --output artifacts/benchmark.json
```

The report includes raw signature and TLS handshake measurements plus a complete signed-payment comparison. The payment arms alternate between X25519 with detached RSA-PSS CMS and X25519MLKEM768 with detached ML-DSA-65 CMS. Both use the same synthetic payment content, pinned RSA TLS certificate, Node/OpenSSL receiver, and duplicate ledger implementation. The benchmark verifies the selected TLS group from the ServerHello and checks each CMS signature algorithm during warm-up.

The payment section reports payload, CMS, frame, and encrypted transport bytes through receipt, along with p50/p95/p99 for preparation and signing, handshake, verification and receipt, and the full payment. It also includes throughput, error rate, host and runtime details, and Node harness CPU use. OpenSSL subprocess CPU is excluded. Timing uses fresh in-memory TLS connections and sequential payments. Network latency, HSM performance, and rail-specific load budgets require separate measurements.

## PKCS #11 pilot signer

The Bouncy Castle CMS encoder can delegate ML-DSA-65 signing to an OpenSC `pkcs11-tool` compatible with your PKCS #11 module. The token key remains behind the module interface. Follow the [signer integration guide](pkcs11-signer.md) for provisioning and verifying a detached CMS signature.

## External payment adapters

Run the same rollover, revocation, and restart scenarios against a receiver you implement. Start with the [adapter kit](payment-adapter.md) and the [standards comparison](standards-comparison.md).

## Release history

Earlier lab and release-gate milestones: [v0.2](release-v0.2.md) · [v0.3](release-v0.3.md) · [v0.4](release-v0.4.md) · [v0.5](release-v0.5.md) · [v0.6](release-v0.6.md) · [RSA Readiness Kit](rsa-readiness.md)

## Reference

- [Draft profile and threat model](profile.md)
- [Standards and requirements register](standards-register.md)
- [Financial messaging review runbook](financial-v0.1-review.md)
