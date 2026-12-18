# Artifact admission and deployment evidence

An artifact-enrolled release binds a publisher-signed build to an independently approved Git revision, a required workflow path, and the deployed bytes. Retired signers and mismatched builds are recorded as blocked release proposals. A successful deployment receipt establishes the Git revision. A separately signed file observation establishes the bytes present at the deployment.

## Enroll a target

Add `artifactPolicy` to the target's verification JSON. Set `allowedKeys` and `retiredKeys` to arrays of Ed25519 public PEMs. Retired keys remain enrolled so a signed rejection can be verified independently. Set `verifierKey` to the admission verifier's public PEM and `deploymentKey` to the deployment observer's public PEM. Use separate keys for these roles, artifact publishers, coordinator, approvers, and existing release observers. The deployment observer runs where it can read the mounted artifact used by the workflow. The deploy-mode configuration retains its existing `deploymentBinding`.

The policy is scoped to the target. An active release retains the verification scope under which it began. Close an undeployed release and submit a new proposal when its artifact policy changes. The current enrollment is checked before dispatch and older signed exports remain independently verifiable using their original verification scope.

## Sign, admit, and approve

1. In the publisher's build, sign the artifact bytes and their Git revision.
2. Run the admission command with the verifier key and the candidate bytes. In CI, use its exit status to stop deployment on a denial. Preserve the output for a blocked release record. The verifier checks the manifest signature, artifact digest, Git revision, and enrolled signer policy.
3. Include `artifacts` in the release proposal with `workflow`, `candidate`, and `recovery`. `workflow` contains the confirmed `id`, `version`, and required `path`. `candidate` and `recovery` contain the signed admissions for the proposed Git revision and the selected recovery Git revision. The standard independent approval covers both admissions. A release with a denied admission is blocked and has no deployment intent.

```text
node src/release-cli.mjs sign-artifact --config verification.json --artifact build.bin --git <git-revision> --publisher ci-build --key publisher.pem --out build-manifest.json
node src/release-cli.mjs admit-artifact --config verification.json --artifact build.bin --git <git-revision> --manifest build-manifest.json --key admission-verifier.pem --out build-admission.json
```

`admit-artifact` exits `0` on acceptance, `1` for a signed denial, and `2` on a command or verification error. It writes the signed result for either policy decision. Omit `--manifest` to record that a manifest is missing.

## Trace affected workflows before retiring a signing key

Open **Directed trust graph** and use **Find an artifact signing key**. Enter the SHA-256 fingerprint of the publisher's DER SubjectPublicKeyInfo. The report traces signed installed bytes and accepted runtime use to their respective workflow paths and support groups. Deployment evidence binds the release, Git revision, and mounted digest. Runtime evidence records the digest verified for the latest signed operation and shows its application outcome separately. A signed denial records the attempted artifact under **Runtime artifact signing evidence**. Missing or expired installation and runtime observations have separate Unknown coverage entries. If the searched key is enrolled for retirement, the same report identifies its workflow and support group and shows whether the verifier still accepts the key, rejects it on a verified control, or has Unknown retirement evidence.

Download the signed report for offline replay using the enrolled target verification file. The [candidate recovery rehearsal](candidate-package.md#verify-emergency-rotation-and-supply-chain-recovery) checks altered bytes, rollback, replacement, expiry, and zero matches for the superseded publisher. See the [workflow impact acceptance criteria](must-have-features.md#p0--first-partner-order-pilot) and the [owned staging drill](candidate-package.md#verify-installed-artifact-signer-impact).

Use **Find a cryptographic algorithm** and choose **Artifact signing algorithm** to find observed uses of a proposed algorithm across the target. A signed deployed artifact and a current, accepted runtime verifier decision can each establish a match. The report shows their paths and support groups and preserves separate Unknowns for missing deployment or runtime algorithm evidence. Enter a proposed algorithm name to review zero matches and outstanding coverage. [Transition planning](trust-operations.md#measure-cryptographic-transitions)

## Export runtime signing evidence

In **Trust health**, use **Download workflow CBOM evidence**. Each required artifact verifier reports the signed decision for its workflow path and observer. An accepted operation with current receipts contributes opaque references to the verified bytes and publisher. Native verifier decisions also attest to the signature algorithm. An older decision without an algorithm still identifies the accepted artifact and publisher and leaves algorithm coverage Unknown. A rejected or inconclusive attempt stays in the evidence and adds no runtime dependency.

A retirement challenge has its own evidence and status. The paired export lets a reviewer verify the latest signed operation, probe timing, and application outcome offline. Supply the matching signed release separately to verify the installed artifact on the same path. [Workflow CBOM replay](trust-operations.md#export-the-cryptographic-inventory) · [Installed replay](candidate-package.md#verify-installed-artifact-signer-impact)

## Verify a retired publisher at runtime

For each required runtime verifier, set `retiredCredentialSha256` on its workflow decision rule to the retired publisher's key fingerprint. Keep its public key in the target's retired artifact policy so the verifier can authenticate a controlled challenge. Submit a signed operation decision for the approved replacement, then call the same artifact verifier with `purpose: 'retirement'`, the same operation reference, and the approved retired artifact, manifest, and producer commit. Submit the signed control to the workflow verifier endpoint. The control uses the runtime policy and never authorizes workload execution.

A verified retired manifest with matching bytes and commit can prove rejection. A manifest or bytes mismatch leaves the control unverified. If a stale policy accepts the retired publisher, the incident remains open and a new test operation is required. The fixture replays those cases and verifies that a signed acknowledgment alone leaves the incident open until the same recovery operation has a valid rejection. [Offline replay](candidate-package.md#verify-emergency-rotation-and-supply-chain-recovery)
The installed Helm/Argo staging drill verifies the same acknowledged checkout with a missing control, a mismatched challenge, and a valid rejection. [Installed replay](candidate-package.md#verify-installed-artifact-signer-impact)

## Verify deployment or rollback

Once the deployment worker records an applied receipt, the deployment observer reads the actual installed artifact and signs its digest for the exact release and operation. Supply the intent's `releaseId`, `operationId`, and `git` plus the signed release observation's `requestId` in `operation.json`.

```text
node src/release-cli.mjs observe-artifact --config verification.json --artifact <installed-artifact> --request operation.json --key deployment-observer.pem --out deployed-artifact.json
```

Submit the signed result as `artifactDeployment` alongside the existing signed `observation` in the release's `observe` request. The coordinator checks signer, target, deployment binding, operation ID, Git revision, freshness, receipt time, and approved artifact digest. A mismatch records `deployed-artifact-mismatch` and requires rollback. For a rollback request, include a fresh `artifactAdmission` for the exact recovery artifact digest approved in the proposal. The recovery observer rechecks the installed bytes after rollback using its new operation ID.

The included `node test/control/artifact-admission.mjs` fixture exercises a retired publisher, mismatched mounted bytes, a verified rollback, and an independently approved replacement observed from a localhost HTTPS workflow. The same fixture switches away from the candidate policy and verifies that switching back requires fresh workflow and consumer evidence. Set `TRUSTSPAN_ARTIFACT_EVIDENCE` to save the signed release and workflow exports for offline verification. Production qualification requires the deployed-artifact observer to read from the actual deployment's trusted runtime or mounted path.
