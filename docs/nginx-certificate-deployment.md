# Linux web server certificate replacement runner

The Linux runner exercises the first NGINX profile from the [certificate deployment specification](certificate-deployment-spec.md). The integration test uses a disposable private CA, a real NGINX master and two separately signed loopback probes of an application route. Each real deployment needs an enrolled issuer, a dedicated NGINX instance and probes operated independently at the two enrolled locations.

## Enroll the listener

Use Node 24, NGINX and OpenSSL 3 on the host. Reserve a canonical directory owned by the runner identity, with no other writers and no symlinks in its ancestry. Set up protected `versions` and `dispatch` subdirectories. The dedicated NGINX master and the runner need access to that directory. Use the distribution's dedicated NGINX binary path and qualify its filesystem permissions in staging.

The configuration profile serves a single exact DNS name and TLS port and proxies to one HTTP application on a fixed loopback port. Run `node src/trust-certificate-deploy.mjs configuration identity.json local.json` to get the generated configuration and binding digest. Save the configuration as `nginx.conf` in the directory and start the dedicated NGINX master with that prefix and configuration. The runner pins the whole configuration. A shared instance, wildcard name, shared key directory or extra config include requires a different profile.

`local.json` has `directory`, `upstreamPort`, `nginx` (absolute binary path) and `caFile` (the enrolled trust anchors). The enrollment contains `schemaVersion` (1), `adapter` (`nginx`), `target`, `revision`, the exact `hostname` and `port`, `bindingSha256` from generation, `caSha256` of the anchor file, the approved probe `path` and `responseSha256` of its expected HTTP 200 response body, and a `deniedLeaves` array of disallowed leaf fingerprints. Enroll distinct Ed25519 public keys for `operator`, `approver`, `runner` and two `observers`. Each role has `id` and `publicKey`. Each observer also records its exact destination IP in `address`.

Generate the key and CSR at the host. Use the enrolled issuer workflow to obtain the public certificate. Use `bundle fullchain.pem` to get the exact public bundle digest and leaf fingerprint. Stage the bundle in `versions/<bundleSha256>/fullchain.pem` and the matching owner-only key in `versions/<bundleSha256>/privkey.pem`. Create the first `current` relative symlink to the enrolled predecessor's version and retain that version during the rollout. Keep the version files immutable while the runner owns the change. Use a bounded read-only application operation with a deterministic response. The probes verify hostname and chain using the pinned anchors and hash the body without storing it.

## Dispatch and verify

Use the `src/trust-certificate-deploy.mjs` entry point. Each command emits JSON on standard output. Keep signing keys at their own role boundary.

| Command and arguments | Purpose |
| --- | --- |
| `propose enrollment.json operation.json operator.pem` | Sign an operation with `action`, `before` and `after` bundle references, and `predecessor` (null for deployment, SHA-256 of the canonical held report for rollback). |
| `approve enrollment.json proposal.json approver.pem` | Sign the exact proposal using the independent approval key. |
| `apply enrollment.json local.json input.json runner.pem` | Persist the dispatch, preflight the key and config, switch the bundle, then request graceful reload and read back the listener. |
| `inspect enrollment.json local.json input.json runner.pem` | Recover a lost receipt using the recorded dispatch and the configured and serving state. Inspection sends no reload. |
| `probe enrollment.json observer-id ca.pem receipt.json observer.pem` | Connect with the enrolled SNI, verify the TLS chain and fingerprint, perform the application check, and sign the observation against the receipt. |
| `report enrollment.json input.json receipt.json observer1.json observer2.json` | Collect public signed evidence. A missing observer produces a hold. |
| `verify enrollment.json report.json` | Independently derive the lifecycle disposition from the signed evidence and independently pinned enrollment. |

`input.json` contains the `proposal` and `approval` signed documents, `predecessor` (the held report for rollback, otherwise null), and `previousReport` (the last verified deployment or rollback for a subsequent deployment, otherwise null). The runner retains the active deployment identity and rejects a new rollout until the last one reaches a verified disposition. A held rollout with the candidate configured can be rolled back through a separately signed proposal that reverses the exact original binding. Reconcile configured and live state before requesting rollback. Confirm the predecessor is currently eligible under the enrolled trust policy.

A terminated runner can leave an `active` lock. Inspect the existing dispatch first. The host owner can remove the orphaned lock directory after confirming the original runner process has exited and preserving the dispatch files. A missing or incomplete dispatch record requires review on the enrolled host. Preserve the certificate versions and deploy receipts during recovery.

Run the integration exercise on Linux with NGINX installed using `node test/control/nginx-deployment.mjs`. The test covers a successful rollout, a mismatched key, binding drift, read-only recovery of a lost response, application failure with the new leaf serving, and a separately approved rollback. [NGINX graceful reload behavior](https://nginx.org/en/docs/control.html)

## Verify the issuer handoff

For a renewed leaf, retain the signed `issuer-action-report` and the signed deployment report. Ask the reviewer for a binding file based on trusted enrollment. Its JSON fields are `schemaVersion` (1), `provider`, `workflow`, `version`, `policy`, `path`, `verification` (the full issuer-target verification object), and `deployment` (the full listener enrollment). The workflow, revision, and path identify the approved issuer impact. The reviewer’s policy must match the signed monitoring checkpoint. Both deployment observer IDs and their public keys must match the locations in signed workflow evidence. For a workflow with a pinned HTTPS request target, the listener must check that same request target. Its hostname and port follow the separately approved deployment enrollment.

```sh
node src/trust-renewal-deployment.mjs binding.json issuer-action.json deployment.json
node src/trust-renewal-deployment.mjs binding.json issuer-action.json held-deployment.json rollback.json
```

The offline verifier matches the approved predecessor and confirmed replacement to the deployment and checks the issued leaf for the exact enrolled hostname. Both observers must verify the application check for a successful installation. A held report exits with status 3 and includes the observed disposition. A rollback report must reference that exact held deployment and show both observers succeeding on the predecessor. An invalid packet exits with status 2. [Certificate deployment plan](certificate-deployment-plan.md#delivery-sequence) · [Owned staging replay](candidate-package.md#verify-a-shorter-certificate-lifetime)

## Apache HTTP Server

Use the same commands, signed evidence and key custody for a dedicated Apache HTTP Server 2.4 instance on Debian-compatible Linux. Set the enrollment adapter to `apache` and replace the local `nginx` field with an `apache` field pointing to `/usr/sbin/apache2`. Use the generated configuration as `httpd.conf` in the enrolled directory. It uses the Debian module paths, the `www-data` worker identity and one TLS virtual host with a loopback HTTP upstream. Run the control command and parent server under the authorized identity that can read the key and signal the dedicated parent process. Apache applies the change with a graceful restart. [Apache server commands](https://httpd.apache.org/docs/2.4/programs/httpd.html) · [Apache graceful restart](https://httpd.apache.org/docs/2.4/stopping.html)

Run `node test/control/nginx-deployment.mjs --apache` in the isolated Apache environment. The rehearsal verifies that a request already in flight completes during the graceful restart, new connections see the issued leaf, and the application check controls the hold and rollback. The [owned-staging Vault packet](candidate-package.md#verify-a-shorter-certificate-lifetime) also binds the exact issued leaf to signed Apache activation, rollback, and final application checks.
