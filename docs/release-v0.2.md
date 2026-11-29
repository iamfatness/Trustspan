# Trustspan v0.2 release check

Trustspan evaluates a staged cryptography change against a versioned policy, reports what the workload did, and shows the differences from an explicitly selected passing run. This release exercises a controlled HTTPS staging topology and a synthetic authenticated upload through client certificate rotation.

## Reproduce the reference case

Use Node.js 24, Go 1.25 or later, OpenSSL 3.5 or later, and curl with support for X25519MLKEM768. Use a runner with loopback access. The GitHub Actions example uses Ubuntu 26.04.

~~~sh
npm ci --ignore-scripts
node src/release-check.mjs --output-dir artifacts/known-good
node src/release-check.mjs --require-baseline \
  --baseline artifacts/known-good/release-check.json \
  --output-dir artifacts/candidate
~~~

The command builds the Go checker if necessary. Set TRUSTSPAN_HTTPS_GATE to an absolute path to a compatible prebuilt checker. TRUSTSPAN_OPENSSL and TRUSTSPAN_CURL select compatible local binaries.

~~~sh
node src/release-check.mjs --require-baseline \
  --baseline artifacts/known-good/release-check.json \
  --fixture retired-credential-accepted \
  --output-dir artifacts/regression
~~~

The regression accepts the retired certificate in the isolated reference fixture. The command exits 1 and reports the resulting change at rotation.retired-credential-denied. The missing-origin-evidence fixture exits 2 with a separate missing-observation reason. The reference receiver keeps the object and its operation ledger in process memory. Each upload retry starts at byte zero.

Each run writes release-check.json, summary.md, rotation.json, and https.json. The release report records the verdict and stable rule IDs, and includes the referenced evidence from each native report. The baseline comparison ignores variable disconnect byte counts after the policy confirms the interruption was within range. Per-run certificate fingerprints and request IDs remain in supporting evidence.

| Exit | Meaning |
| --- | --- |
| 0 | Required checks passed and the required baseline was compatible. |
| 1 | A mandatory policy or workload outcome failed. |
| 2 | The run could not produce a decision because required evidence, configuration, or baseline compatibility was missing. |

## Enforce an approved baseline in GitHub Actions

The [Release check workflow](../.github/workflows/release-check.yml) exercises the clean, regression, missing-evidence, and incompatible-baseline cases. Select a successful **push** run from main, then approve its run ID in your deployment process. Use **Run workflow** on main with that explicit run ID. The workflow downloads the passing reference artifact, verifies the workflow and source commit, and runs the candidate check. Any nonzero status blocks the enforcement job. The result is retained as approved-baseline-comparison even when the check fails.

For your own CI, retrieve the baseline from a trusted, immutable run approved by your team. The following step assumes the repository has been checked out, Node and Go are installed, and your earlier artifact step placed the approved report under approved-baseline.

~~~yaml
- name: Enforce the approved Trustspan release policy
  run: |
    npm ci --ignore-scripts
    node src/release-check.mjs --policy policies/upload-rotation.v1.json \
      --require-baseline --baseline approved-baseline/release-check.json \
      --output-dir artifacts/trustspan
- name: Retain release evidence
  if: always()
  uses: actions/upload-artifact@v4
  with:
    name: trustspan-candidate
    path: artifacts/trustspan/
~~~

## Run on another staging stack

Use synthetic content and dedicated staging credentials. Keep the test controls out of public data routes. The adapter must be a trusted local executable selected by absolute path through TRUSTSPAN_RELEASE_ADAPTER. Copy the versioned policy and give the staging deployment its own targetId and topology.id. This release uses the reference fixture size, credential roles, scenario IDs and hop labels. Use the exact same policy bytes for baseline and candidate.

The executable is invoked as collect with the absolute policy path as its only argument after the subcommand. It is responsible for staging setup and teardown, advancing credential policy on acknowledged revisions, forcing the isolated interruption, and correlating each request with the receiver’s observation. Return one JSON object on standard output and use a nonzero exit on execution failure. Include the following fields.

| Field | Contract |
| --- | --- |
| schemaVersion | 1 |
| targetId and topologyId | Match the selected policy. |
| https | Array of scenario IDs and native Go gate reports with id and report fields. Use the existing checker and correlate origin evidence for the selected route. |
| rotation | Native schema version 1 with attempts and rules arrays. Each rule needs a stable ID, an observed outcome, an expected outcome, a verdict, and evidence referencing an attempt that contains a receiver observation. |
| Missing observations | Omit unobserved fields or mark them unknown. A required observation without usable evidence blocks release promotion. |

Use the published native artifacts and [HTTPS setup guide](https-gate.md) as examples. The release runner checks the adapter contract and required coverage. Choose an adapter whose observations and rule evaluations you trust. Keep private keys, bearer tokens, raw payloads, and production endpoint names out of published reports.

For independent validation, ask the operator to run the baseline and a deliberately changed staging candidate. Capture the stack and versions, time to the first decision, any missing evidence or false blocks, and the exact change the report helped them identify. Link a sanitized report and note which components they operated. The goal is a first actionable result in under 30 minutes after prerequisites.

## Evidence boundary

The reference run exercises hybrid TLS key exchange and lab certificate authentication separately. Its data-integrity results cover the tested receiver and fixture. The Cloudflare tunnel test can observe the client-to-edge and connector-to-origin handshakes. Required TLS evidence for an unobserved intermediary span stays unknown. The public example is reference-lab evidence pending validation on an independently operated stack.
