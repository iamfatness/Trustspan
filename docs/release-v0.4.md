# Trustspan v0.4 staging release gate

Use one release-check command and GitHub Actions workflow to evaluate a staged cryptographic change. A run records what happened, compares the observations with an approved baseline when supplied, and identifies the first blocking rule.

| Profile | Known-good behavior | Seeded failure | Missing observation |
| --- | --- | --- | --- |
| `envoy-trust-chain-cutover` | The client reaches Envoy. Envoy verifies the origin under the approved bundle. The client verifies the workload receipt and digest. | Envoy still trusts A-only after the origin moves to B. The client connects and the upstream chain fails verification. | Withholding the corresponding Envoy observation returns unknown even when the workload succeeds. |
| `upload-rotation` | A full retry under the replacement credential commits one object. Reading it verifies the bytes and digest. | The fixture admits a retired credential and the release check catches the extra commit. | Withholding origin TLS evidence returns unknown. |
| `payment-signing-cutover` | OpenSSL and Java/Bouncy Castle accept valid synthetic payments through rotation. Both reject the retired or revoked key and reject a replay after restart. | The old key remains on the allowlist after retirement. Both real receivers accept the seeded payment and the release check catches it. | Withholding the Java receiver's restart result returns unknown. |

## Quickstart

Use a Linux runner with Node.js 24, Go as pinned in [go.mod](../staging/https-gate/go.mod), bash, jq, Docker, Java 21, Maven, OpenSSL with ML-DSA support, and curl with TLS 1.3 hybrid group support. Review the [verified release run](https://github.com/iamfatness/Trustspan/releases/tag/v0.4.0) for the tested runner and dependency details.

```sh
git clone https://github.com/iamfatness/Trustspan.git
cd Trustspan
git checkout v0.4.0
npm ci --ignore-scripts
go -C staging/https-gate build -o "$PWD/https-gate" .
export TRUSTSPAN_HTTPS_GATE="$PWD/https-gate"
docker pull "$(cat staging/https-gate/envoy-image.txt)"
mvn -B -ntp -f java/pom.xml org.apache.maven.plugins:maven-dependency-plugin:3.9.0:copy-dependencies
export TRUSTSPAN_BC_CLASSPATH="$PWD/java/target/dependency/*"

for profile in envoy-trust-chain-cutover upload-rotation payment-signing-cutover; do
  bash test/staging-release.sh "$profile" "artifacts/staging/$profile"
  node test/export-staging-evidence.mjs "$profile" "artifacts/staging/$profile" "artifacts/public/$profile"
done
```

Each test command exits zero after checking the expected passing, failing, and unknown cases. The underlying release check exits `0` for pass, `1` for fail, and `2` for unknown. Inspect `artifacts/public/<profile>/summary.md` and `report.json` for the comparisons, expected and observed values, and the first blocking rule. The native local output remains under `artifacts/staging`. Payment verdict bytes in the report use 0 for accepted and 1 for signature or key rejection. The published package also retains the exact approved baseline projection with its original source revision.

## Use an approved baseline in CI

The [Staging release gate workflow](../.github/workflows/staging-release.yml) runs the three profiles for pull requests and pushes to main. The check summary identifies the case and rule and links to the sanitized evidence artifact for each profile. Successful main push runs retain an eligible baseline for each profile. Select a run after review and use its ID for the approved comparison. Set the repository Actions variable `TRUSTSPAN_APPROVED_BASELINE_RUN_ID` to use that reviewed run automatically in pull-request checks. Without a configured run, the PR matrix compares its controlled fixtures with a fresh reference run from the same CI job.

Run **Staging release gate** manually with that ID. Start with **report-only** to record the decision in the job summary. Use **enforce** to make any fail or unknown block the check. The download helper checks the repository, specific workflow, main push event, source commit, and passing reference report. The release checker also checks target, topology, policy, fixture and rule compatibility. A candidate cannot approve its own run.

## How the Envoy example measures the cutover

The runner starts a loopback TLS origin and a local Envoy container with ephemeral material for each stage. The Go client verifies Envoy's certificate and observes its negotiated group. Envoy verifies the origin and reports the upstream group, peer certificate, and failure reason in an access record for the request. Envoy handshake and verifier counters corroborate that record. The fixture derives the anchor for the observed leaf from its controlled roots. For recovery, the runner applies the approved trust configuration to a fresh Envoy process while the origin keeps its certificate.

The payment and upload examples use synthetic workloads. Published evidence uses a field allowlist. It includes results and hashes, while the local native evidence can retain additional diagnostics. Independent reproduction and deployment compatibility can be shared through the [staging intake](https://github.com/iamfatness/Trustspan/issues/new?template=trustspan-staging.yml). [Public evidence](https://trustspan.iamfatness.us/evidence/#staging-release)
