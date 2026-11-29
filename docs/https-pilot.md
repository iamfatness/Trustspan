# Reproduce Trustspan’s public HTTPS and upload-retry evidence

## Website HTTPS

The [dedicated probe](https://trustspan-https.iamfatness.us/) runs on Cloudflare and fetches a Trustspan-owned fixture pinned to a commit on GitHub Raw. Run the command from a network that can reach the public probe hostname.

```sh
npm ci --ignore-scripts
npm install --no-save --package-lock=false --ignore-scripts playwright@1.58.2
npx playwright install chromium
node src/https-pilot.mjs
```

The command writes `artifacts/https-pilot.json` and `artifacts/https-pilot.md`. Use `--output` and `--summary` to change the paths. Chromium DevTools reports the selected key exchange and the edge certificate. A separate Node/OpenSSL TLS 1.3 client offers only X25519 and records its selected group, verified certificate identity, and HTTP response. Each request has a different probe ID to correlate it with the fixture response.

The trial policy requires X25519MLKEM768 and a verified peer identity. A known classical group or rejected certificate fails that policy. A successful HTTP response records compatibility independently of the policy. A connection with incomplete TLS evidence is unknown. The upstream HTTP status and fixture hash are recorded when the Worker can obtain them. The Worker runtime does not expose the upstream handshake or certificate. The GitHub-managed upstream may serve the pinned object from its own cache.

The optional `--browser-evidence path.json` takes captured Chromium DevTools evidence and runs a fresh classical-only probe. That JSON accepts `client`, `probe`, `observedAt`, `httpStatus`, `httpProtocol`, `tlsProtocol`, `keyExchangeGroup`, `certificate` (subject, issuer, sans, verified), `fixture` (the JSON response body), and `source`. Only use input from a verified navigation to this fixture. Reports keep each observation timestamp.

## Authenticated upload retry

Run on a host with loopback networking, Node.js 24, OpenSSL 3.5 or newer, and curl linked against a TLS backend that supports X25519MLKEM768, such as OpenSSL 3.5. Set `TRUSTSPAN_OPENSSL` or `TRUSTSPAN_CURL` to select a binary.

```sh
npm ci --ignore-scripts
node src/data-retry.mjs
```

The command creates short-lived RSA lab identities, starts a loopback HTTPS receiver, and uses the independently implemented curl client to send a deterministic 4 MiB fixture. The receiver interrupts the first upload after receiving at least 512 KiB. A GET must return 404 before the complete retry. The retry must authenticate, negotiate the hybrid group, and commit a single object. A separate GET must return the exact bytes and SHA-256 digest. The command writes `artifacts/data-retry.json` and `artifacts/data-retry.md` and exits nonzero if the scenario cannot be verified. The lab restarts the upload from the beginning at retry.
