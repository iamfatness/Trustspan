# Verify and install Trustspan 1.1

The release contains the Linux amd64 coordinator image, Helm chart, CLI archive and SPDX inventory of locked CLI dependencies. The evidence archives contain the signed control-plane rehearsals, signed RSA cutover and rollback histories, and live trust overlap observations from the same source commit. A second runner verifies both signed histories offline and installs the packaged image and chart on a clean Kubernetes cluster.

Download the assets from the [v1.1.0 release](https://github.com/iamfatness/Trustspan/releases/tag/v1.1.0) into one directory. Resolve the published tag to the expected source commit. Use GitHub CLI to verify the manifest signature and then verify every package against it.

```sh
expected_commit="$(gh api repos/iamfatness/Trustspan/commits/v1.1.0 --jq .sha)"
gh attestation verify SHA256SUMS --bundle SHA256SUMS.sigstore.json \
  --repo iamfatness/Trustspan --signer-workflow iamfatness/Trustspan/.github/workflows/candidate-package.yml \
  --source-ref refs/heads/main --source-digest "$expected_commit" --deny-self-hosted-runners
sha256sum --strict -c SHA256SUMS
test "$(cat SOURCE_COMMIT)" = "$expected_commit"
```

Load the verified image and mirror it to the operator-approved registry. Use the registry digest in the Helm values. See [coordinator installation](coordinator-install.md) for OIDC, TLS, durable storage and Argo CD configuration. Extract the CLI archive and use Node.js 24 with `npm ci --ignore-scripts` to install the locked runtime dependencies before running a command.

The coordinator uses one writer and a Recreate rollout. Plan for a brief interruption during pod replacement and follow the [backup and restore guide](coordinator-backup.md) before upgrading.

## Verify the partner outage in a candidate package

Candidate builds include `partner-order-outage.json` in `trustspan-release-evidence.zip`. The package job repeats the scenario using the extracted CLI and verifies both reports against the candidate's source commit. The report captures the order path, its healthy control, the support group's incident delivery, the correlated acknowledgment and the later observer gap. The run uses a disposable coordinator and local HTTPS connector fixtures.

```sh
node test/control/verify-partner-outage.mjs /path/to/partner-order-outage.json "$(cat /path/to/SOURCE_COMMIT)"
```

The same connected fixture generation also records `delegated-agent-action.json`. An independent runner reproduces the authorized action, revocation, unaffected authorized control, and recovery from the extracted CLI. This fixture uses a local HTTPS verifier and application outcome signer.

```sh
node test/control/verify-delegated-action.mjs /path/to/delegated-agent-action.json "$(cat /path/to/SOURCE_COMMIT)"
```

## Verify the shared CA cutover on a current candidate

The RSA evidence directory contains three signed policy and recovery rehearsals per staging target. Current candidates also include five live gateway observations in each target’s `trust-overlap` directory. The independent verifier checks that each cluster uses its own coordinator signing key and trust anchors. It checks acceptance of both chains during overlap, rejection of the retired upstream chain while ingress TLS still works, and successful workload delivery using the replacement chain.

Run from the candidate source checkout after extracting the RSA evidence archive. The directory passed to the verifier must contain both `stage-east` and `stage-west`.

```sh
node test/control/verify-rsa-matrix.mjs /path/to/extracted-rsa-evidence "$(cat /path/to/SOURCE_COMMIT)"
```

## Verify emergency rotation and supply-chain recovery

The candidate evidence archive also includes `emergency-rotation.json` and `artifact-recovery.json`. An independent install runner reproduces both scenarios from the extracted CLI and verifies the installed and packaged reports against the source commit. The emergency drill uses two isolated target fixtures, and artifact recovery uses local HTTPS and a file-backed deployment. The signed reports carry the hold, the affected paths and consumer state, the manual response, and the recovery evidence.

```sh
node test/control/verify-recovery-scenarios.mjs /path/to/extracted-evidence "$(cat /path/to/SOURCE_COMMIT)"
```
