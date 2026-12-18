# Trustspan

[Project website](https://trustspan.app/) · [Brand guide](docs/brand.md)

Trustspan is a self-hosted Trust Observability platform. See which customer workflows depend on digital trust, what breaks, who should respond, and what needs to change. Verify recovery with signed workflow evidence. The Trustspan Interop Lab exercises post-quantum transport and application behavior through reproducible CLI and CI checks. [Profile roadmap](docs/profiles.md)

## Trustspan 2.0 enterprise release candidate

Run the self-hosted coordinator on Kubernetes with HTTPS, OIDC, and persistent release history. The release includes a Linux amd64 image, Helm chart, CLI, and signed staging evidence. [Download 2.0 RC 25](https://github.com/iamfatness/Trustspan/releases/tag/v2.0.0-rc.25) · [Download stable 1.1.0](https://github.com/iamfatness/Trustspan/releases/tag/v1.1.0) · [Install the coordinator](docs/coordinator-install.md) · [Verify the release](docs/candidate-package.md)

Explore workflow discovery and ownership, scoped incident response, issuer lifecycle, advisory recommendations, and signed recovery evidence. [Interactive demo](https://trustspan.app/demo/dashboard/) · [Operator guide](docs/trust-operations.md)

Evaluate one workflow in the browser, in the local operator demo, or on staging. Share what passed and what blocked you. [Testing guide](https://trustspan.app/platform/#start) · [Validation by integration](docs/trust-observability-support.md) · [Test feedback](https://github.com/iamfatness/Trustspan/issues/new?template=trustspan-evaluation.yml)

## RSA Readiness Kit

Inventory RSA in sampled website and API certificate paths, then check its removal in staging CI. [Download v0.6.1](https://github.com/iamfatness/Trustspan/releases/tag/v0.6.1) · [Quickstart](docs/rsa-readiness.md) · [Response runbook](docs/rsa-response.md)

## v0.6 release control plane

Connect cryptographic change approval, GitHub PR checks, Argo CD staging, live verification, and rollback to a durable signed release history. [Operator install](docs/release-v0.6.md) · [Partner kit](docs/partner-kit-v0.6.md) · [Public evidence](https://trustspan.app/evidence/#release-control)

## v0.5 operator-owned staging

Rehearse an Envoy trust-chain cutover in Docker or Kubernetes. Approve a baseline, block a stale candidate, verify the corrected deployment, and verify rollback. The same signed evidence contract covers authenticated upload rotation and synthetic ISO 20022 signing. [Install guide](docs/release-v0.5.md) · [Public evidence](https://trustspan.app/evidence/#operator-staging)

## v0.4 staging release gate

The same release workflow compares an Envoy trust-chain cutover, an authenticated upload retry, and a synthetic ISO 20022 signing-key cutover against approved baselines. [Quickstart](docs/release-v0.4.md) · [Public evidence](https://trustspan.app/evidence/#staging-release)

## v0.3 trust-chain cutover preview

See a healthy client connection, a stale upstream trust bundle, and recovery with the expected workload result. [Run the check](docs/release-v0.3.md) · [Verified evidence](https://trustspan.app/evidence/#cutover)

## v0.2 release check

[Reproduce the release check](docs/release-v0.2.md) · [Passing and regression evidence](https://trustspan.app/evidence/)

## Assess websites and service APIs

From your network or CI runner, check endpoints you operate for hybrid TLS support, classical compatibility, and HTTP readiness. Private services can use a custom trust root and client certificates. The assessor can inventory RSA server authentication on each observed certificate path or enforce its removal in CI. [HTTPS assessment guide](docs/https-assessment.md) · [RSA incident runbook](docs/rsa-response.md)

## Website and data transport profiles

[Reproduce the public HTTPS and upload-retry reports](docs/https-pilot.md) or [run the HTTPS migration gate in CI](docs/https-gate.md).

```sh
npm ci --ignore-scripts
node src/transport-profiles.mjs --output artifacts/transport-profiles.json
```

The website suite verifies direct HTTPS, each leg of an edge-to-origin request, certificate identity, and rejection of classical-only peers under strict policy. The data transport suite streams an upload and download over mutually authenticated HTTPS and checks content integrity, client authentication, and rejection of a mismatched digest. All endpoints bind to loopback.

## Run the payment harness

Use Node.js 24, OpenSSL 3.5 or later, Java 21, and Maven. The Bouncy Castle dependency version is pinned in [the Maven configuration](java/pom.xml).

```sh
npm ci --ignore-scripts
mvn -B -ntp -f java/pom.xml org.apache.maven.plugins:maven-dependency-plugin:3.9.0:copy-dependencies
export TRUSTSPAN_BC_CLASSPATH="$PWD/java/target/dependency/*"
node src/interop.mjs --output artifacts/interop.json --junit artifacts/interop.xml --summary artifacts/summary.md
```

The command exercises detached CMS ML-DSA-65 over the same synthetic payment bytes and checks rejection after a changed amount. It sends the original and modified payments with detached CMS signatures over TLS 1.3 in both directions. A [versioned scenario suite](fixtures/migration.json) exercises key policy before, during, and after rollover, as well as simulated revocation and recovery. The two-stack run also applies staged key policy updates while each receiver stays up and checks revocation with a lab-issued certificate revocation list. The receiver verifies the bytes it receives, checks the signed parties and message identity, and returns an explicit verdict. Duplicate tests cover a fresh receiver, re-signing altered bytes under the same business identifier, and concurrent delivery. The harness records the selected group from the ServerHello. The transport uses a pinned RSA server credential, while message signing uses a separate lab signing chain. See the [draft profile](docs/profile.md) for framing and pending payment policy decisions.

For an OpenSSL-only diagnostic, run `node src/interop.mjs --openssl-only`. JSON records the scope and runtime versions. The optional Markdown summary is suitable for review, and the optional JUnit report maps test outcomes to profile requirements. Executables can be selected with `TRUSTSPAN_OPENSSL`, `TRUSTSPAN_JAVA`, and `TRUSTSPAN_JAVAC`. Generated credentials are ephemeral and are excluded from reports.

## ISO 20022 fixture validation

To check the fixture header and body against the pinned ISO message editions, download the schemas from the ISO 20022 archive and provide their local paths. Pinned mode checks the payment and both schema digests before validation. Its JSON output records the three digests for offline review.

```sh
java java/SchemaCheck.java --pinned fixtures/payment.xml head.001.001.02.xsd pacs.008.001.08.xsd
```

The fixture passed against both official archive XSDs. See the [recorded schema provenance](docs/payment-schema-evidence.md). The lab wrapper and rail-specific requirements are outside this schema check. The automated lab run is independent of the schema download service. [ISO 20022 message archive](https://www.iso20022.org/catalogue-messages/iso-20022-messages-archive)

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

The Bouncy Castle CMS encoder can delegate ML-DSA-65 signing to an OpenSC `pkcs11-tool` compatible with your PKCS #11 module. The token key remains behind the module interface. Follow the [signer integration guide](docs/pkcs11-signer.md) for provisioning and verifying a detached CMS signature.

## External payment adapters

Run the same rollover, revocation, and restart scenarios against a receiver you implement. Start with the [adapter kit](docs/payment-adapter.md) and the [standards comparison](docs/standards-comparison.md).

## Project documents

- [Financial messaging release candidate review runbook](docs/financial-v0.1-review.md)
- [Draft profile and threat model](docs/profile.md)
- [Standards and requirements register](docs/standards-register.md)
- [Bank and HSM pilot brief](docs/pilot-brief.md)

This is a synthetic conformance lab. A verification result represents a lab outcome. Payment-rail certification, production security review, and standards adoption are separate milestones.

## License

Trustspan is licensed under the [Business Source License 1.1](LICENSE). You may use it in production within your own organization. You may not offer a competing paid product or service that includes or depends on it. Each version converts to the Apache License, Version 2.0, four years after it is published. For commercial licensing, contact the licensor through [GitHub](https://github.com/iamfatness). Third-party components are covered by their [upstream terms](THIRD_PARTY_NOTICES.md). The project name, logos, and artwork are governed by separate permissions.

## Trust Operations pilot

Discover critical workflows from Dynatrace and ServiceNow, monitor their trust health, and rehearse and verify changes across rollout waves. See the [pilot configuration and release acceptance guide](docs/trust-operations.md).
