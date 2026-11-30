# Assess HTTPS endpoints you operate

Trustspan checks whether websites and service APIs meet an intended post-quantum migration policy. An assessment runs one hybrid TLS 1.3 request and one classical TLS 1.3 request per configured endpoint. It observes the selected group from the ServerHello, verifies the certificate and hostname, checks a configured HTTP status, and produces a JSON report for CI or release review. Each completed probe includes the TLS version, verified peer leaf SHA-256 fingerprint, negotiated group, and elapsed request time.

Use Node.js 24 in the Trustspan checkout. Save an inventory like this as `endpoints.json`.

```json
{
  "endpoints": [
    {
      "id": "public-website",
      "url": "https://www.example.com/health",
      "policy": "dual-compatible",
      "serverAuthenticationPolicy": "report-only"
    },
    {
      "id": "private-service",
      "url": "https://api.example.com/health",
      "policy": "hybrid-required",
      "expectedStatus": 204,
      "caFile": "./certificates/internal-ca.pem",
      "clientCertFile": "./certificates/service-client.pem",
      "clientKeyFile": "./certificates/service-client-key.pem"
    }
  ]
}
```

```sh
node src/assess.mjs --config endpoints.json --output artifacts/https-assessment.json
```

| Policy | Pass condition |
|---|---|
| `dual-compatible` | Both X25519MLKEM768 and X25519 complete TLS 1.3 and return the expected HTTP status. |
| `hybrid-required` | X25519MLKEM768 completes and returns the expected status. The X25519 attempt receives a handshake refusal before TLS completes. A timeout, local trust error, or HTTP error fails the gate. |

Use a DNS name and a read-only route that supports HEAD. Each configuration accepts up to 30 endpoints. Certificate file paths resolve relative to the configuration. The operating environment must be able to reach the endpoints and read the configured credentials. The expected status defaults to 200. The assessment neither follows redirects nor sends application credentials. It omits URL paths, queries, and certificate and key paths from the report. Exit status 1 indicates a failed assessment or invalid configuration.

Each result describes the endpoint reached from the runner, such as the edge of a public site or an internal API. Assess a directly reachable origin as a separate endpoint. Evidence from that run describes the runner-to-origin path. The loopback website profile independently checks both hops in its controlled edge-to-origin setup. The endpoint assessment records whether a client certificate was configured. Use a separate test without it to verify whether the service requires mTLS.

## RSA exposure and enforcement

Set `serverAuthenticationPolicy` on an endpoint to inspect its server certificate path. The setting applies separately to each TLS probe that must succeed.

| Setting | Behavior |
|---|---|
| `report-only` | Report what each successful probe observed. The existing transport and HTTP rules determine the exit status. |
| `rsa-denied` | Require a complete observed path to a local trust anchor and no RSA or RSA-PSS keys at the leaf, any issuer, or the anchor. An incomplete or unobservable path fails the gate. |

Each observation reports the certificate's role, SHA-256 fingerprint, public key type, RSA modulus size when available, and certificate signature OID when the runtime exposes it. Trustspan checks the links in the path exposed by the runtime and matches the terminal certificate to a configured or default self-signed trust anchor. `rsa-observed` identifies a dependency, and `unknown` identifies missing path evidence. The policy applies to the sampled TLS 1.3 server paths for the specified hostname and runner. Other clients, routes, regions, TLS versions, and alternate certificate chains require separate coverage. A configured mTLS client credential is outside this server authentication check.

Use [the RSA incident runbook](rsa-response.md) to turn findings into a staged change and recovery rehearsal.
