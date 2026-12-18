# Trustspan v0.6 operator install

Trustspan connects a proposed cryptographic change to its staging baseline, approval, deployment, workload result, and verified rollback. The coordinator runs in the operator network and stores its signed history in SQLite. A separate reviewer can verify an export without credentials to the coordinator or Kubernetes.

## Reproduce the release

Use a disposable Linux host with Docker, Node.js 24, Go 1.25, Java 21, Maven, OpenSSL 3.5 or later, Git, curl, jq, kubectl and Bash. The rehearsal creates a dedicated kind v0.33.0 cluster called **trustspan-release** and installs Argo CD v3.5.8. It uses two separately enrolled staging namespaces and retains their gateway applications, Git history, identities, and release database across all three repetitions. The coordinator uses a different Kubernetes credential from the fixture installer, and the rehearsal checks that it can read and patch only its two named applications. Keep ports 8788, 28444, and 29901 free on loopback.

~~~sh
git clone --branch v0.6.0 --depth 1 https://github.com/iamfatness/Trustspan.git
cd Trustspan
npm ci --ignore-scripts
go install sigs.k8s.io/kind@v0.33.0
export PATH="$(go env GOPATH)/bin:$PATH"
mvn -B -ntp -f java/pom.xml org.apache.maven.plugins:maven-dependency-plugin:3.9.0:copy-dependencies
export TRUSTSPAN_BC_CLASSPATH="$PWD/java/target/dependency/*"
state="$(mktemp -d)"
bash test/control/bootstrap.sh "$state"
export TRUSTSPAN_HTTPS_GATE="$state/build/https-gate"
bash test/control/clean-runner.sh build "$state"
for ordinal in 1 2 3; do
  bash test/control/clean-runner.sh "$ordinal" "$state" "rehearsal/$ordinal"
done
node test/control/verify-matrix.mjs rehearsal "$(git rev-parse HEAD)"
~~~

The gateway path observes a healthy baseline, rejects stale upstream trust, rejects missing upstream evidence, accepts the corrected candidate, and verifies Argo CD applied the approved change. The operator stops the active upstream, verifies that the workload fails, then uses Argo CD to restore the last approved Git revision. A fresh TLS and response-digest observation confirms recovery. The test restarts the coordinator after submitting promotion and rollback operations. It resends each request with the same idempotency key. Argo CD history must show exactly one sync of that revision during the attempt.

The upload and synthetic ISO 20022 cases use the existing native harnesses as read-only candidate evaluations. Upload tests exercise the interrupted transfer and authenticated readback. Payment tests exercise both OpenSSL and Java/Bouncy Castle, with a synthetic credit transfer. Both produce signed passing, blocked, and missing-evidence histories. They exercise report-only enrollment.

When finished with a disposable setup, stop the coordinator and remove its dedicated kind cluster with kind delete cluster --name trustspan-release. The state directory contains fixture secrets and is private. Remove it according to your staging retention policy.

## Connect your staging environment

1. Run the service host inside the operator network. Start with a v1 target manifest and an independently distributed trust policy as documented in the [v0.5 guide](release-v0.5.md). Verify the exact policy bytes when collecting each observation.
2. Use one manually synchronized, single-source Argo CD Application per deployment target. Pin its Kubernetes context, application and Argo namespace, AppProject, Git repository and path, and destination namespace. Set the source targetRevision to a full approved Git commit. Limit the AppProject to the staging namespace, Git source, and resource kinds. Give the coordinator Kubernetes get and patch only on the named Application. Reserve that writer for Trustspan while an operation is active. Keep the repo-server and Kubernetes control plane on the operator network.
3. Give each operator, approver, and reviewer a separate random 32-byte role token. Record only its SHA-256 hash in the coordinator configuration. Give each reviewer their own Ed25519 approval key and configure its SHA-256 fingerprint over the SPKI DER bytes. Keep observation, approval, and coordinator signing keys distinct and under their respective roles.
4. Use a report target for read-only candidate evaluation, or a deploy target for Argo CD. The public verification configuration contains manifest, trust, mode, coordinatorKey, and deploymentBinding. For deploy mode, deploymentBinding is the SHA-256 of the canonical JSON Argo coordinates used by release-state.mjs. For report mode use null and set argo to null. The [fixture enrollment generator](../test/control/enroll.mjs) shows the exact JSON shape and creates a runnable example for the dedicated test cluster.
5. Start from the checked-out release with node src/release-server.mjs config.json release.sqlite. Mount the database and signing key on local persistent storage. The service listens on 127.0.0.1:8788 by default. Use a local browser, SSH port forwarding, or an authenticated HTTPS reverse proxy under your operator policy. Give reviewers read roles. The console displays release decisions, supports signed approval requests, and exports evidence.
6. Close active changes before replacing target policy, coordinator identities, or application coordinates. Each release retains its enrolled public-key snapshot and signed checkpoint so previous exports remain verifiable. Continue to distribute that historical public trust independently of the evidence.

The [partner kit](partner-kit-v0.6.md) includes the PR gate, API calls, and a report-only adoption path.

## Verify public evidence

Download the [signed evidence ZIP](https://trustspan.app/evidence/archive/v0.6.0/trustspan-v0.6.0-evidence.zip) and [SHA256SUMS](https://trustspan.app/evidence/archive/v0.6.0/SHA256SUMS) from the evidence archive. Install Node.js 24 and use the tagged source.

~~~sh
sha256sum -c SHA256SUMS
unzip -q trustspan-v0.6.0-evidence.zip -d public-proof
node test/control/verify-matrix.mjs public-proof "$(git rev-parse HEAD)"

node src/release-cli.mjs verify \
  --config public-proof/1/stage-east-trust.json \
  --bundle public-proof/1/stage-east-lifecycle.json
~~~

The historical verifier reconstructs decisions from signatures, observation/approval freshness at the recorded decision, and the signed final checkpoint. Use the check command for a current promotion check. It revalidates freshness and requires the exact source commit and a present approval. For a real staging target, obtain the expected public keys and target verification configuration through a trusted operator channel. Review export policy before sharing anything beyond the coded synthetic evidence.

[Public evidence](https://trustspan.iamfatness.us/evidence/#release-control)
