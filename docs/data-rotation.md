# Reproduce the certificate rotation scenario

The reference lab uses Node 24, OpenSSL 3.5 or newer, and curl with a TLS backend that supports X25519MLKEM768. It generates short-lived lab certificates and uses loopback HTTPS.

~~~sh
npm ci --ignore-scripts
node src/data-rotation.mjs
~~~

The run writes artifacts/data-rotation.json and artifacts/data-rotation.md. The receiver interrupts an upload under certificate A, permits A and B during overlap, and commits a full retry with B. Both certificates represent the same authenticated service principal. Once A is retired, fresh requests authenticated with A and requests held before commit are denied. A separate read under B verifies the expected bytes and digest. The scenario also exercises concurrent retries, a lost commit response, another principal, a bad digest, and conflicting data under the same upload ID.

The reference receiver holds fixture state in process memory. The result describes a controlled authorization-policy transition and synthetic payload.
