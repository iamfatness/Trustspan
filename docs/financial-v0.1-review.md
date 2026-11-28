# Financial messaging v0.1 release candidate review

Trustspan Interop Lab exercises a synthetic `pacs.008.001.08` credit transfer with a signed `head.001.001.02` header. The review covers both OpenSSL and Java/Bouncy Castle receivers, their detached CMS signatures, and the observed TLS 1.3 key agreement. The lab authenticates TLS endpoints with a pinned RSA certificate. Software signers and local credentials cover the reference runs.

## Reproduce the evidence

Use a clean checkout of the Trustspan commit being reviewed on Linux with Node.js 24, OpenSSL 3.5 or later, Java 21 and Maven. Run from the repository root and record the exact commit, runtime versions and host information. The [Interop Lab workflow](../.github/workflows/interop.yml) uses the same commands and publishes the reports as `interop-evidence`.

```sh
git rev-parse HEAD
node --version
openssl version
java -version
mvn --version
npm ci --ignore-scripts
mvn -B -ntp -f java/pom.xml org.apache.maven.plugins:maven-dependency-plugin:3.9.0:copy-dependencies
export TRUSTSPAN_BC_CLASSPATH="$PWD/java/target/dependency/*"

node src/interop.mjs --output artifacts/interop.json --junit artifacts/interop.xml --summary artifacts/summary.md
node src/load.mjs --payments-per-stage 30 --output artifacts/traffic.json
node src/benchmark.mjs --samples 100 --output artifacts/benchmark.json
bash test/pkcs11-contract.sh
sha256sum artifacts/interop.json artifacts/interop.xml artifacts/summary.md artifacts/traffic.json artifacts/benchmark.json
```

| Evidence | What to verify |
|---|---|
| `interop.json`, `interop.xml`, `summary.md` | Both wire directions agree on protected bytes, participant and recipient checks, credential trust, strict TLS group policy, cutover, revocation and duplicate outcomes. Review `TS-FRESH-01` for the fixed reference clock, signed time boundaries and reuse of the same payment ID after rejection. |
| `traffic.json` | Valid traffic continues across the tested policy transitions. A fresh receiver rejects the previously accepted payment ID and accepts a new one using the same ledger. |
| `benchmark.json` | The classical and hybrid arms use the same synthetic workload and both verify successful delivery. Compare bytes and timing by phase. The run uses sequential in-memory TLS. CPU figures cover the Node harness, and pilot performance targets require a representative workload. |
| PKCS #11 contract step | Both stacks verify output from the software command double. Confirm that the mismatched signing key is rejected. A partner module and actual HSM supply the hardware evidence. |
| [ISO schema evidence](payment-schema-evidence.md) | Verify the fixture and archive schema hashes if independently repeating the ISO 20022 schema check. |

## Independent review and pilot gates

- A cryptography reviewer checks detached CMS encoding, protected byte boundaries, signer trust, revocation, TLS key agreement and the separation of transport authentication from payment signing.
- A payment security reviewer checks sender and recipient binding, the timestamp policy and clock, duplicate handling around failure and recovery, and the assumptions that will require rail-specific rules.
- Record each finding against the relevant requirement and scenario, along with its severity, disposition and follow-up evidence.
- Use the [pilot brief](pilot-brief.md) to recruit a bank or payment operator and a gateway or HSM vendor. Agree on the rail-specific envelope, clock and key policy, workload and measurement budgets before collecting evidence from an independent adapter and an HSM-backed signer.
