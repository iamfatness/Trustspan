# Trustspan 1.0 candidate package

The candidate workflow builds the Linux amd64 coordinator image, versioned Helm chart, CLI archive and SPDX inventory of locked CLI dependencies. The evidence archives contain the signed control-plane rehearsals, signed RSA cutover and rollback histories, and live trust overlap observations from the same source commit. A second runner verifies both signed histories offline and installs the packaged image and chart on a clean Kubernetes cluster.

Download the `trustspan-candidate-package` artifact from a successful run on the repository's main branch. Set `expected_commit` to the full source commit recorded in the run. Use a current GitHub CLI to verify the manifest signature and then verify every package against it.

```sh
gh attestation verify SHA256SUMS --bundle SHA256SUMS.sigstore.json \
  --repo iamfatness/Trustspan --signer-workflow iamfatness/Trustspan/.github/workflows/candidate-package.yml \
  --source-ref refs/heads/main --source-digest "$expected_commit" --deny-self-hosted-runners
sha256sum --strict -c SHA256SUMS
test "$(cat SOURCE_COMMIT)" = "$expected_commit"
```

Load the verified image and mirror it to the operator-approved registry. Use the registry digest in the Helm values. See [coordinator installation](coordinator-install.md) for OIDC, TLS, durable storage and Argo CD configuration. Extract the CLI archive and use Node.js 24 with `npm ci --ignore-scripts` to install the locked runtime dependencies before running a command.

This package rehearses the distribution and fresh installation processes. Production canary evidence and release authorization are separate 1.0 gates.
