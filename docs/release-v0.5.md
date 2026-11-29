# Trustspan v0.5 operator staging

Use a disposable Linux staging runner to rehearse a cryptographic change. Trustspan observes the deployed target and checks it against a separately approved baseline. The operator applies the candidate and rollback. The public rehearsal uses Trustspan-controlled gateways and synthetic workloads.

## Install and run

Use Linux with Git, Node.js 24, Go 1.25, Docker, Bash, curl, jq, and OpenSSL 3.5 or later. Add kind v0.33.0 and kubectl for Kubernetes. Add Java 21 and Maven for the payment profile. The release evidence records the exact tested runtime versions and elapsed times. The rehearsals use an Envoy image pinned by digest.

```sh
git clone --branch v0.5.0 --depth 1 https://github.com/iamfatness/Trustspan.git
cd Trustspan
npm ci --ignore-scripts
bash test/operator-gateway.sh standalone-envoy artifacts/operator/standalone-envoy
```

The standalone runner starts two TLS origins and a gateway in a disposable Docker network. The Kubernetes runner creates a temporary namespace with two origin Pods and Services and an Envoy Pod. The Kubernetes runner pins the `kind-trustspan` context. It expects the cluster name `trustspan` and free loopback ports 18444 and 19901. Run the two gateway rehearsals sequentially on a shared host.

```sh
go install sigs.k8s.io/kind@v0.33.0
export PATH="$(go env GOPATH)/bin:$PATH"
kind create cluster --name trustspan --wait 90s
bash test/operator-gateway.sh kubernetes-envoy artifacts/operator/kubernetes-envoy
kind delete cluster --name trustspan
```

The fixture setup requires Docker access for image builds and, in Kubernetes, permission to create and delete a namespace and to manage its Pods, Services, Secrets, and ConfigMaps. The observer only reads Envoy's scoped admin data and gateway logs and calls the dedicated workload route. A Kubernetes operator can give the observer access to read gateway Pod logs within the target namespace and port-forward to the gateway Pod. The fixture deployment grants no service account token to its Pods.

Run the upload and payment conformance suites from the checkout. Both generate their own synthetic workloads and ephemeral credentials.

```sh
mkdir -p artifacts
go -C staging/https-gate build -o "$PWD/artifacts/https-gate" .
export TRUSTSPAN_HTTPS_GATE="$PWD/artifacts/https-gate"
bash test/operator-profile.sh upload-rotation artifacts/operator/upload-rotation

mvn -B -ntp -f java/pom.xml org.apache.maven.plugins:maven-dependency-plugin:3.9.0:copy-dependencies
export TRUSTSPAN_BC_CLASSPATH="$PWD/java/target/dependency/*"
bash test/operator-profile.sh payment-signing artifacts/operator/payment-signing
```

| Profile | Expected outcomes |
| --- | --- |
| Website and API TLS | Approved TLS and workload baseline. Changing to the new origin with stale trust blocks promotion. Applying the new trust restores the workload. A missing upstream observation blocks promotion as unknown. Rollback restores the approved origin, trust, and workload. |
| Authenticated uploads | A replacement mTLS credential retries an interrupted transfer and commits a single digest-verified object. Accepting a retired credential blocks promotion. Withheld readback yields unknown. |
| Synthetic ISO 20022 | OpenSSL and Java/Bouncy Castle receivers exercise key overlap, retirement, revocation, and replay rejection after restart. Accepting the retired key blocks promotion. Withheld replay evidence yields unknown. |

## Verify the public evidence

Download `trustspan-v0.5.0-evidence.zip` and `SHA256SUMS` from the tagged release, then run these commands with the v0.5.0 checkout and the files in the current directory.

```sh
sha256sum -c SHA256SUMS
unzip -q trustspan-v0.5.0-evidence.zip -d public-proof
for name in standalone-envoy kubernetes-envoy upload-rotation payment-signing; do
  proof="public-proof/operator-$name"
  node src/operator-stage.mjs verify \
    --manifest "$proof/target.json" --trust "$proof/trust.json" \
    --bundle "$proof/bundle.json" --at "$(cat public-proof/verified-at.txt)"
done
```

The release demonstrates historical verification at the time recorded by its publishing workflow. For fresh operational verification, omit `--at` to use the current clock. The example policy allows observations up to 24 hours old and approvals up to seven days old. The approver signs the exact baseline envelope. The verifier uses separate allowed Ed25519 public keys for observations and approvals and rejects stale evidence, a wrong signer or environment, changed signatures, and replayed observations. Obtain the demo trust files through the authenticated GitHub release. For your environment, distribute the expected manifest and trust policy independently of any evidence under review. To rehearse an evidence key rotation, add the replacement observer public key to the trusted set, confirm fresh observations signed by either key, then remove the retired key and confirm its signatures are rejected. The conformance suite checks acceptance during the overlap and rejects a signer outside the trusted set.

## Connect an operator-owned target

Start from [the version 1 manifest schema](../schemas/operator-target.v1.schema.json). Set `environment` and `targetId` to stable identifiers, select the topology and profile, and put the SHA-256 digest of the exact local policy file in `policySha256`. Use `node src/operator-stage.mjs validate --manifest target.json` to get the canonical target digest. Use the example `trust.json` structure with that digest and your separate observer and approver public keys. Store their private keys with their respective roles.

Run the trusted read-only adapter from a runner with access to the target and its independent observations. The gateway observer correlates the client request with Envoy's upstream observations and reads the active upstream address, port, and CA to fingerprint the applied revision. Its built-in adapter is scoped to the documented Envoy configuration and fixture. For another configuration use an operator-controlled executable that emits schema version 1, echoes `TRUSTSPAN_STAGE_CHALLENGE` and `TRUSTSPAN_STAGE_TARGET`, and reports `revision` and a `checks` array containing check IDs and `pass`, `fail`, or `unknown`. The profile IDs and required check IDs are in [the verifier](../src/operator-evidence.mjs). Supply the expected revision separately from the observed configuration. Restrict the gateway admin port and credentials to the operator staging network.

```sh
node src/operator-stage.mjs collect --manifest target.json --policy policy.json \
  --adapter "$TRUSTED_ADAPTER" --phase baseline --revision "$BASELINE_REVISION" \
  --source-commit "$SOURCE_COMMIT" --key "$EVIDENCE_KEY" --out baseline.json

node src/operator-stage.mjs approve --manifest target.json --trust trust.json \
  --baseline baseline.json --key "$APPROVAL_KEY" --out approval.json

node src/operator-stage.mjs collect --manifest target.json --policy policy.json \
  --adapter "$TRUSTED_ADAPTER" --phase promotion --revision "$CANDIDATE_REVISION" \
  --source-commit "$SOURCE_COMMIT" --key "$EVIDENCE_KEY" --out candidate.json

node src/operator-stage.mjs gate --enforce --manifest target.json --trust trust.json \
  --baseline baseline.json --approval approval.json --candidate candidate.json \
  --phase promotion --revision "$CANDIDATE_REVISION"
```

Use a passing promotion gate before advancing the proposed change. After applying the approved candidate, use `deployment` for both collect and gate to verify it live. After reapplying the approved baseline, use `rollback` and its revision. The guard exits 0 on pass, 1 on fail, and 2 for missing or rejected evidence. The public output includes identifiers, digests, verifier outcomes, and fixture runtime metadata. The operator runner retains responsibility for the adapter, staging infrastructure, approvals, and private material.

[Tagged release](https://github.com/iamfatness/Trustspan/releases/tag/v0.5.0) · [Public evidence](https://trustspan.iamfatness.us/evidence/#operator-staging)
