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

The HTTPS check currently produces a separate CI report. The next control-plane milestone is to bind these findings to signed promotion, deployment and rollback observations so the coordinator can enforce the same policy on the candidate and the recovery revision. The first full drill should cover both staging environments, with a scoped RSA failure, successful cutover, post-deployment regression, and recovery under the same policy.
