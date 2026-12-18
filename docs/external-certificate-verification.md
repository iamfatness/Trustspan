# Verify an externally managed certificate change

Use the `external` certificate deployment profile when a pipeline or certificate manager owns the binding. Trustspan authorizes the scope, signs the external read-back, and derives the decision from independent TLS and application checks. The external tool owns activation, exclusive access, run deduplication, and rollback. [Certificate deployment plan](certificate-deployment-plan.md) · [Planned change requirements](must-have-features.md#p1--planned-cryptographic-change)

## Enroll one binding and workflow

Use the same enrollment fields as the [NGINX profile](nginx-certificate-deployment.md) with `adapter: "external"`. Pin the target, enrollment revision, exact SNI and port, CA file digest, denied leaves, and one read-only operation with a known HTTP 200 response body. Set `bindingSha256` to the digest of a stable binding descriptor that the pipeline can read independently of the active certificate version. Re-enroll when the approved scope or verification policy changes.

Enroll separate Ed25519 keys for the proposer, approver, read-back signer (`runner`), and two observers. Give observers only their own key, the approved CA file, and the public evidence for the change. Compute `before` and `after` references from public certificate bundles with `bundle fullchain.pem`. Keep TLS private keys in the external deployment system.

## Connect a pipeline

Run commands through `node src/trust-certificate-deploy.mjs`. Standard output is JSON.

| Command and arguments | Pipeline use |
| --- | --- |
| `propose enrollment.json operation.json operator.pem` | Sign `action`, `changeId`, `before`, `after`, and `predecessor`. Use one external run or change-step ID and set `predecessor` to null for deploy. Retain the signed proposal with the pending run. |
| `approve enrollment.json proposal.json approver.pem` | Obtain approval of the exact proposal from the separately enrolled approver. |
| `external-authorize enrollment.json input.json` | Verify scope and approval before activation. Compare the returned binding and `before` reference with live configuration within the writer's exclusive window. Apply only the returned `after` reference through the external tool. |
| `external-record enrollment.json input.json readback.json runner.pem` | Sign the external tool's read-back. Provide `changeId`, `bindingSha256`, UTC ISO `appliedAt`, and `configured` from the actual binding. Use null for unknown configuration. |
| `probe enrollment.json observer-id ca.pem receipt.json observer.pem` | From each enrolled location, open a fresh connection, check the approved chain and served leaf, and sign the result of the workflow request. |
| `report enrollment.json input.json receipt.json east.json west.json` | Combine the signed evidence. A missing, stale, or failing required check cannot produce a verified result. |
| `external-gate enrollment.json proposal.json report.json` | Pass the current run's pinned proposal, held separately by the pipeline. An exit code of 0 permits the next rollout wave. Code 3 means stop progression, including after a verified rollback. Code 2 means the evidence was rejected. Publish the decision and report link to the pipeline or change record. |
| `verify enrollment.json report.json` | Recompute historical disposition offline using the independently pinned enrollment. |

`input.json` contains `proposal`, `approval`, and `predecessor`. For rollback, pass the held deployment report as `predecessor` and pin its canonical SHA-256 (using `hash` from `release-state.mjs`) in the new operation. Use a separate run ID and independent approval. The rollback must reverse the exact certificate references and satisfy the current denied-leaf policy and fresh client checks. Keep the next wave held after rollback and prepare a new proposal for any further rollout.

## Rehearse in Trustspan-owned staging

Run `node test/control/external-certificate-staging.mjs IMAGE [OUTPUT]` from the repository root on a Trustspan-controlled Docker host. Use a Linux image with Node 24, NGINX, OpenSSL 3, and GNU coreutils, such as the local `trustspan-linux-tls-test:latest` image. The command creates an isolated Docker network, an NGINX listener with an order lookup service, and two separately signed client containers. It verifies the reports from a separate container with networking disabled.

The drill verifies a passing baseline, holds the next wave when both clients see the exact new certificate and the West lookup still reports the same order pending, then verifies recovery at both locations after an approved external rollback. It exercises the live gate with missing, stale, and unrelated evidence. A separate enrollment prohibits the retained leaf and verifies that the proposal and prior rollback approval are rejected before the listener is changed. The output directory defaults to `artifacts/external-certificate-staging` and contains the public enrollment, three signed deployment reports, the rollback denial inputs, and a run summary. The endpoints and synthetic order are specific to the staging drill.

Use the signed rollback request and the prohibited-leaf enrollment from the current drill to replay rejection of the earlier approval. The authorization command exits with code 2. Verify the separate signed client checks to confirm both locations still saw the candidate after rejection.

```sh
node src/trust-certificate-deploy.mjs external-authorize artifacts/external-certificate-staging/denied-rollback-enrollment.json artifacts/external-certificate-staging/prior-rollback-input.json
node src/trust-certificate-deploy.mjs verify artifacts/external-certificate-staging/enrollment.json artifacts/external-certificate-staging/held-after-denial.json
```

The checked-in [staging evidence](evidence/external-certificate-staging/summary.json) can be verified offline using the included public enrollment. The hold must report `held` and the recovery must report `rollback-verified`.

```sh
node src/trust-certificate-deploy.mjs verify docs/evidence/external-certificate-staging/enrollment.json docs/evidence/external-certificate-staging/hold.json
node src/trust-certificate-deploy.mjs verify docs/evidence/external-certificate-staging/enrollment.json docs/evidence/external-certificate-staging/rollback.json
```
