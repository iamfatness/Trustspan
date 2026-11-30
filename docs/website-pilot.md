# Website and CDN pilot

The managed staging route at `trustspan-pilot.iamfatness.us` connects to three isolated origin listeners through a dedicated Cloudflare Tunnel. Chrome and Firefox use normal public certificate verification. The runner captures the TLS ServerHello on the client-to-edge connection. The origin reports its own negotiated group and certificate fingerprint. Request IDs correlate the observations. The connector's strict post-quantum QUIC mode has a separate configuration and registration check.

The origins enforce hybrid-only, classical-only or compatible TLS. The test also verifies a CLI classical edge request and direct origin controls that accept and decline the intended groups. The pilot hostname has only the explicitly enrolled fixture paths.

The workflow publishes a one-run public handoff request on the `website-pilot-handoff` branch. An authenticated operator seals the dedicated connector token to that request. The P-256, HKDF and AES-GCM envelope binds the run ID, attempt, and reviewed source commit. Only ciphertext is published. The private key and connector token stay in the runner's private workspace. The temporary connector and listeners are stopped at job exit.

The [website pilot workflow](https://github.com/iamfatness/Trustspan/actions/workflows/website-pilot.yml) retains the browser, CLI, origin and filtered connector evidence for review.
