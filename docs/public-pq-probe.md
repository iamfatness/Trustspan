# Trustspan public post-quantum probe

The first-party probe uses the same TLS observer as the Trustspan HTTPS assessor. It makes separate hybrid and classical TLS 1.3 attempts against the same public IPv4 address on port 443, with the enrolled hostname preserved for SNI and certificate verification. It reports the group observed on each verified connection, a TLS handshake refusal, or an inconclusive result. HTTP status is independent of the TLS observation. The probe issues only a HEAD request to the root and does not follow redirects.

The first release accepts an operator-managed allowlist of up to 32 public hostnames. A deployment operator enrolls only endpoints they are authorized to measure. A private or mixed public/private DNS response is rejected before any connection. Both attempts use the same resolved address. Four host lookups can be in flight, repeated requests for the same host share a result, and cached observations include the original UTC timestamp. IPv6-only destinations remain inconclusive.

## Wire it to the public checker

Run the service on Node.js 24 with current OpenSSL and a supported hybrid group, or build the dedicated image.

```sh
docker build -f deploy/public-pq-probe.Dockerfile -t trustspan-public-pq-probe .
```

Provide the service with `TRUSTSPAN_PROBE_HOSTS`, a comma-separated allowlist, and `TRUSTSPAN_PROBE_TOKEN`, a randomly generated base64url token from your secret store. The standalone service binds to 127.0.0.1 unless `BIND_HOST` is configured. It uses port 8789 unless `PORT` is set. The health endpoint is `GET /health`. The probe endpoint is `GET /v1/post-quantum?host=trustspan.app` using bearer authentication.

Run the container on a Trustspan-operated host with an HTTPS ingress and isolated egress. Keep the probe in its own runtime away from the release coordinator, with no access to cloud metadata or private service networks. Bind the ingress to the service without exposing the raw HTTP listener publicly. Configure the website Worker with the HTTPS ingress origin in `TRUSTSPAN_PQ_PROBE_ORIGIN` and store the same bearer token in the Worker secret `TRUSTSPAN_PQ_PROBE_TOKEN`. The checker will render the first-party results for enrolled hostnames. The public Radar link remains available if the probe is unconfigured or unavailable.

A successful measurement applies to the public endpoint reached by this probe. If a CDN terminates TLS, checking the origin needs an independent observer with access to it. General self-service enrollment requires an ownership check and deployment-level rate limits.
