# Trustspan HTTPS migration gate

Use the gate to verify the TLS key exchange and certificate identity on the client-to-edge and origin hops. The origin authenticates an observation with HMAC-SHA256 for each fresh request ID and a per-environment evidence key. The checker verifies that observation against the expected origin certificate, SNI, and time window. Keep the evidence key between the origin and checker. Use a different key for each staging environment.

## Run the staging matrix

Use Go 1.25 or newer. The test brings up a TLS edge and an HTTPS origin on loopback with different certificates. It verifies hybrid negotiation on both hops, permitted X25519 fallback, a classical peer rejected at the strict edge, a classical-only origin failing strict policy, and an HTTP access block after a successful handshake.

```sh
cd staging/https-gate
go test -race -v ./...
go build -o https-gate .
```

The [GitHub Actions workflow](../.github/workflows/https-gate.yml) also creates an ephemeral Cloudflare hostname and a Trustspan HTTPS origin with a short-lived fixture certificate. It verifies the public edge and the connector-to-origin hop independently. The connector-to-Cloudflare TLS connection stays unknown because the per-request observation does not cover that span. The hostname expires when the workflow stops. The script waits for the assigned hostname to appear in Cloudflare Public DNS before using the runner's resolver for the HTTPS health request. If the DNS API is unavailable, the runner can still check the route directly. When readiness expires, the attempt records the DNS state and last HTTP status before the connector is stopped. [Cloudflare DNS over HTTPS](https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/make-api-requests/) GitHub Actions queues the Cloudflare staging jobs in this repository so one job at a time provisions a Quick Tunnel. The staged policy checks can run in parallel. A provisioning or readiness HTTP 429 can trigger two retries. The first waits 30–39 seconds and the next waits 60–69 seconds. A run that exhausts its attempts fails the hosted check and retains the diagnostics. Every failed attempt records a JSON diagnostic, including when provisioning fails before Cloudflare assigns a hostname. A failed readiness attempt also produces measured JSON and Markdown reports when its hostname is available for an HTTPS check. Once readiness succeeds, each policy check runs once and retains its measured verdict. [Cloudflare Quick Tunnel availability](https://developers.cloudflare.com/tunnel/get-started/quick-tunnels/)

To reproduce the tunneled run locally, install [cloudflared](https://developers.cloudflare.com/tunnel/downloads/), OpenSSL, curl, and jq. Run `bash cloudflare-staging.sh` from `staging/https-gate`. Reports go under `artifacts/cdn-gate/`.

## Gate your staging hostname

Run the origin on a staging host that the CDN can reach over HTTPS. Configure the CDN to verify the origin certificate and use the name covered by it. Forward `/__trustspan/tls` and its query to the origin, with caching disabled. Use a full certificate chain trusted by your CDN. Set `TRUSTSPAN_ORIGIN_EVIDENCE_KEY` on the origin and checker to the same 32 random bytes encoded as hex.

```sh
./https-gate origin -listen 0.0.0.0:8443 -cert origin-chain.pem -key origin-key.pem
```

From the runner, use the public staging hostname and a pinned copy of the leaf certificate. Use `-route direct` for a CDN that connects directly to this TLS endpoint. Use `-route tunnel` when the request traverses a Cloudflare Tunnel connector. Supply `-edge-ca edge-ca.pem` when the edge uses private staging trust roots.

```sh
./https-gate check -url "https://staging.example.com/__trustspan/tls" \
  -origin-name origin.example.com -origin-cert origin-leaf.pem \
  -policy strict -client hybrid -route direct
```

Commit the public origin certificate and build or install the checker on the runner. A GitHub Actions step can enforce the exit code directly.

```yaml
- name: Check HTTPS migration policy
  env:
    TRUSTSPAN_ORIGIN_EVIDENCE_KEY: ${{ secrets.TRUSTSPAN_ORIGIN_EVIDENCE_KEY }}
  run: |
    cd staging/https-gate
    go build -o https-gate .
    ./https-gate check -url "https://staging.example.com/__trustspan/tls" \
      -origin-name origin.example.com -origin-cert ../../ci/origin-leaf.pem \
      -policy strict -client hybrid -route direct
```

| Exit code | Meaning |
| --- | --- |
| `0` | Both TLS hops met policy, and the request returned authenticated origin evidence. |
| `1` | At least one hop failed TLS policy. A peer TLS handshake alert is recorded separately from a negotiated but disallowed group. |
| `2` | At least one required observation is missing, or execution/configuration failed. |

The check writes `artifacts/https-gate.json` and `artifacts/https-gate.md`. Use `-output` and `-summary` to select paths. The `strict` policy requires X25519MLKEM768. The `fallback` policy explicitly permits X25519 as well. Use `-client classical` to offer only X25519.

The [earlier public probe](https://trustspan.iamfatness.us/evidence/) received HTTP 403 from its GitHub runners. Cloudflare security events for that hostname and time show Bot Fight Mode managed challenges. The gate reports `access-blocked` for an HTTP 403 or a Cloudflare challenge and records the response’s Ray ID when present. A policy failure requires TLS evidence independent of the HTTP status.
