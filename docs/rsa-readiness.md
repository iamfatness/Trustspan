# Trustspan RSA readiness quickstart

Inventory RSA in the server certificate paths your clients rely on. Rehearse replacement in staging and fail CI if a sampled path still uses RSA or cannot be verified.

## Run from your network

1. Download and extract [trustspan-rsa-readiness-v2.0.0-rc.26.zip](https://github.com/iamfatness/Trustspan/releases/download/v2.0.0-rc.26/trustspan-rsa-readiness-v2.0.0-rc.26.zip). Use Node.js 24. The assessment needs no package installation.
2. Edit `endpoints.json` and replace the example with a DNS hostname and read-only route you operate that supports HEAD. Add a separate entry for each directly reachable origin or gateway. Run from a network that can reach those endpoints. Use the [HTTPS assessment guide](https://github.com/iamfatness/Trustspan/blob/main/docs/https-assessment.md) for custom trust roots and expected HTTP status.
3. Run the assessment and keep the JSON output with your change record.

```sh
node src/assess.mjs --config endpoints.json --output rsa-exposure.json
```

Review `hybrid.serverAuthentication` and `classical.serverAuthentication` for each endpoint.

| Result | What to do |
| --- | --- |
| `rsa-observed` | Use the certificate role and fingerprint to identify the dependent service or CA. `rsaBits` distinguishes 2,048-bit keys when the runtime reports the size. |
| `no-rsa-observed` | The complete sampled certificate path reached a local trust anchor and contained no RSA keys. Record which hostname, client and network were exercised. |
| `unknown` | Check reachability, TLS 1.3 support, trust configuration, and missing certificate evidence. Re-run from the appropriate network. |

Report-only mode preserves the existing transport and HTTP verdict. For example, a service that only accepts the classical probe can still produce usable certificate findings when the overall command exits with status 1. Treat the JSON as operator data. It contains endpoint names and certificate fingerprints.

## Rehearse the cutover

Set `serverAuthenticationPolicy` to `rsa-denied` on the staging endpoints where you want CI to require a complete path free of RSA. Run the same command before promotion and after deployment. Track the relevant relying parties and workload tests. Exercise recovery to a revision that clears the same policy.

This release evaluates sampled TLS 1.3 **server** authentication paths. Repeat the assessment for different routing and client trust configurations. Inventory mTLS client credentials, legacy protocols, signing keys, and wrapped data separately. The assessor produces a CI report alongside the existing release coordinator.

See the [RSA response runbook](https://github.com/iamfatness/Trustspan/blob/main/docs/rsa-response.md) for the incident decision criteria and recovery drill.
