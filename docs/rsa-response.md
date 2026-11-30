# RSA incident response

Use this runbook when assessing a claim about RSA or rehearsing RSA retirement. The HTTPS assessor can report RSA dependencies and enforce an operator-selected policy for observed TLS 1.3 server authentication paths. The v0.6 release coordinator records approvals, Argo CD operations, live observations, and recovery for enrolled staging targets.

## Decide when to act

| Evidence | Operator action |
|---|---|
| Rumor or unverified report | Inventory in report-only mode and rehearse replacement and recovery in staging. |
| Credible technical result with uncertain deployment impact | Record the source, algorithm, key sizes, use cases, attack practicality, and affected owners. Ask the incident lead to decide whether to pause scoped changes while validating the impact. |
| Verified practical impact on deployed RSA | Authorize a versioned retirement policy for the affected scope. Stage compatible substitutes, restrict use of exposed trust paths, and collect independent recovery evidence. |

Record the authoritative advisory or independently validated result in the change record. Track each cryptographic use independently. A practical RSA key recovery result can affect RSA signatures and RSA-encrypted or wrapped material within its demonstrated scope. Past TLS 1.3 sessions that used ephemeral key exchange have forward secrecy against disclosure of the server's long-term authentication key. The negotiated hybrid group and the server's certificate path answer separate questions. [TLS 1.3 specification](https://datatracker.ietf.org/doc/rfc9846/)

## Locate dependencies

- Run `node src/assess.mjs --config endpoints.json --output artifacts/rsa-exposure.json` with `serverAuthenticationPolicy` set to `report-only` for each enrolled website, API or directly reachable origin. Use an operator-side runner for private endpoints. Record the owner, expected identity, client or region, and leaf, issuer and anchor findings for each observed path.
- Inspect the real CDN-to-origin and mesh paths from their own telemetry or probes. Track mTLS client and server credentials, identity and signed-token verification, payment and artifact signing, and legacy encryption or key wrapping as distinct dependencies. Prioritize trust anchors and credentials with broad signing or decrypting authority.
- Record Trustspan's own observation, approval and export keys and the deployment access path. v0.6 uses Ed25519 for the signed release record. A confirmed result against elliptic-curve cryptography would give those signers a separate migration priority. Evaluate standardized post-quantum replacements with the affected operators. [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final)

## Rehearse and recover

1. Capture current observations and agree on a compatible replacement with each service owner. Stage a recovery revision that meets the same incident policy as the candidate. Keep the exact commits, policy digest, certificate fingerprints, client coverage and owning team in the change record.
2. Set `serverAuthenticationPolicy` to `rsa-denied` for the staged endpoints where the operator requires all RSA to be retired. Run the assessor as a staging CI check. Exercise an RSA leaf, an RSA issuer or anchor, missing evidence, and the corrected path. Require a fresh check on the approved revision and repeat after Argo CD applies it.
3. Verify workload behavior separately. Check an authenticated upload for a single commit and digest readback, and check that the synthetic ISO 20022 receiver accepts the replacement identity and refuses the retired one. Retain the release history and the HTTPS assessment together for review.
4. Trigger a staged regression. Use the prequalified recovery revision or isolate the target if no eligible recovery exists. Recheck the certificate path and workload after recovery. The v0.6 rollback action targets the previously approved baseline, so confirm that exact revision clears the incident policy before invoking it.
5. Confirm retirement at the actual relying parties and track any historical data affected by RSA key wrapping or encryption. Save the time, affected scope, policy, approvals, observations, recovery outcome and independently verifiable release export.

## Signed staging drill

The development profile `gateway-rsa-retirement` requires fresh certificate evidence on both gateway paths using `policies/operator-rsa-retirement.v1.json`. It records the currently served revision as a baseline even if that baseline depends on RSA. Approvals bind the candidate and a separate recovery Git revision and configuration digest. A rollback request supplies a new signed `recovery-preview` observation for the approved recovery revision. Both the approval and that observation must still be fresh when Argo CD is about to dispatch.

The observer's `--workload-git` value is supplied by the trusted runner after verifying the live Argo CD revision or the provenance of the staged preview. The Envoy reference observer expects a fixture with a directly issuing upstream root. Missing or incomplete certificate paths produce an unknown result and block enforcement.

From a disposable Linux runner with the [v0.6 staging prerequisites](release-v0.6.md), run the controlled drill against two namespaced applications in a dedicated kind cluster.

```sh
state="$(mktemp -d)"
bash test/control/bootstrap.sh "$state" rsa
node test/control/rehearse.mjs "$state" rehearsal 1 rsa
node src/release-cli.mjs verify --config rehearsal/stage-east-trust.json --bundle rehearsal/stage-east-rsa-recovered.json
```

[Signed RSA cutover workflow](https://github.com/iamfatness/Trustspan/actions/workflows/rsa-cutover.yml)

## Policy epochs for enrolled RSA retirement targets

Set a positive integer `policyEpoch` in the strict target's verification enrollment. Include that epoch in every new proposal. The exact proposal digest signed by the approver binds the epoch together with the target, source and staged revisions. Increment the epoch when the effective policy or enrollment changes. The coordinator records the highest enrolled epoch in its database and rejects a lower epoch or a changed enrollment at the same epoch.

When a new epoch is loaded, an undeployed proposal from an earlier epoch can be closed and replaced with new evidence and a fresh approval. An already started operation requires operator reconciliation before a new release. The coordinator keeps its earlier signed history available for review. Retain the deployed enrollment and its current epoch outside the backup database so a restored backup can be checked against current policy.

## Activate an emergency TLS hold

A scoped operator prepares a request containing their `owner` principal ID, an incident or advisory `reference` and a UTC `expiresAt` within 24 hours. A separately enrolled approver reviews the request and signs it for the current target and policy epoch. Use a new SHA-256 idempotency key for each hold. Retrying the same signed request with the same key is safe.

```sh
node src/release-cli.mjs sign-hold --config verification.json \
  --request hold-request.json --key approver.key --out hold.json
curl --fail --request POST --header "Authorization: Bearer $TRUSTSPAN_OPERATOR_TOKEN" \
  --header "Idempotency-Key: $TRUSTSPAN_HOLD_KEY" --header 'Content-Type: application/json' \
  --data-binary @hold.json https://coordinator.example/api/v1/policy-holds/my-target
```

An active hold blocks new Argo CD operations for the target even if its epoch changes. A receipt for an operation already in flight remains recordable. On expiry, load a new policy epoch and obtain new approval for any deployment. Evidence collection and review can continue while the hold is active. In an incident handoff, retain the approved hold document outside the coordinator backup and restore any still-current signed hold recorded after the snapshot before resuming the coordinator. Reconcile an older hold that targets a superseded enrollment with the independent approver before resuming.
