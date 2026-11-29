# Trustspan v0.3 technical preview

Trustspan checks a certificate trust-chain cutover across a TLS client, proxy, and origin. The controlled lab shows a healthy client-to-proxy connection, a failed proxy-to-origin verification when the proxy has stale trust, and a passing workload after the approved bundle is applied.

The reference runner binds to loopback, generates ephemeral ECDSA lab certificates, and verifies TLS 1.3 with X25519MLKEM768 on both connections. The wrong-group control records its classical negotiation and blocks it explicitly. The certificate checks and key-exchange checks establish distinct properties. The standard workload checks a correlated 41-byte synthetic response and its SHA-256 digest.

## Reproduce the cutover

Prerequisites are Git, Node.js 24 or newer, Go 1.25 or newer, and OpenSSL 3.5 or newer for the legacy upload and full release suite. The trust-chain fixture itself uses the Go standard library. The command builds the HTTPS gate when an existing trusted binary is unavailable.

~~~sh
git clone https://github.com/iamfatness/Trustspan.git
cd Trustspan
git checkout v0.3.0
npm ci --ignore-scripts
node src/release-check.mjs --policy policies/trust-chain-cutover.v1.json --output-dir artifacts/cutover/baseline
node src/release-check.mjs --policy policies/trust-chain-cutover.v1.json --require-baseline --baseline artifacts/cutover/baseline/release-check.json --fixture stale-origin-trust --output-dir artifacts/cutover/stale
node src/release-check.mjs --policy policies/trust-chain-cutover.v1.json --require-baseline --baseline artifacts/cutover/baseline/release-check.json --fixture approved-origin-trust --output-dir artifacts/cutover/recovery
node src/release-check.mjs --policy policies/trust-chain-cutover.v1.json --require-baseline --baseline artifacts/cutover/baseline/release-check.json --fixture missing-upstream-evidence --output-dir artifacts/cutover/hidden
~~~

| Run | Exit code | What to look for |
| --- | --- | --- |
| Baseline | 0 | Ten controlled scenarios pass, including A/B overlap, B-only retirement, wrong identity, disallowed group, HTTP denial, and bad receipt controls. |
| Stale proxy | 1 | The client hop passes. The first finding is `trust-chain.cutover-b.proxy-to-origin` with `untrusted-chain`, and the workload receives a gateway error. |
| Approved recovery | 0 | The same origin leaf is rejected under A-only and then accepted under A+B. The fresh recovery request receives and verifies the expected bytes. |
| Hidden upstream | 2 | The client and workload are observed. Missing proxy evidence prevents a passing release decision. |

Open `summary.md` for a readable result, `release-check.json` for CI and baseline comparison, and `cutover.json` for the underlying observations. See the [policy and public cases](trust-chain-cases.md) for the scenario and evidence IDs.

A confirmed failure takes priority over missing evidence. Codes 1 and 2 both block promotion in an enforcing job. Preserve artifacts even on failure. Use a report-only job during adoption, then enforce the approved baseline in a separate job. The release test checks the [v0.2 upload rotation](release-v0.2.md) and the new profile in the same workflow.

## Enforce an optional workload timing budget

The release check on `main` accepts a positive integer `timingBudgetMs` at the top level of a copy of the trust-chain policy. For each scenario expected to deliver the workload, it measures one sample from client request initiation through receipt and body verification. The reference runner records its Go version alongside the Node version. The rule reports the sample count, elapsed time, and configured limit. A successful workload above the limit fails its timing rule. Missing timing yields an unknown timing rule.

Keep the same budget in the approved baseline and candidate policy. Comparison uses the within-budget outcome and retains the measured time for diagnosis. The single sample describes that rehearsal and its environment. Collect repeated runs before setting a rollout limit.

## Use an approved CI baseline

The Release check workflow publishes `trustspan-cutover-known-good` from a passing push to `main`. Review the run's source revision, profile, and evidence before approving its run ID. The [retrieval helper](../test/fetch-approved-baseline.sh) checks workflow identity, repository, branch, event, success, source commit, and profile before accepting its report.

~~~sh
bash test/fetch-approved-baseline.sh "$APPROVED_RUN_ID" artifacts/approved trust-chain-cutover
node src/release-check.mjs --policy policies/trust-chain-cutover.v1.json --require-baseline --baseline artifacts/approved/release-check.json
~~~

Set `GITHUB_REPOSITORY` to the expected owner and repository and supply Actions read access to `gh` when running the retrieval helper outside Actions. Keep the approved run ID in the review record. The comparison requires policy and fixture digests, target and topology IDs, adapter type, and matching rule definitions. Ephemeral case identifiers and leaf fingerprints are retained in native evidence and excluded from stable comparisons.

## Copyable GitHub Actions job

Save this example under `.github/workflows/` in a Trustspan checkout that runs the existing Release check workflow. Supply an explicitly approved baseline run ID for this repository and the trust-chain profile. Start in `report-only` to retain results for review. Use `enforce` after the project verifies a known-good baseline and the expected negative controls. Both modes require successful baseline retrieval.

~~~yaml
name: Trust-chain promotion check
on:
  workflow_dispatch:
    inputs:
      baseline_run_id:
        description: Approved successful main-branch Release check run ID
        type: string
        required: true
      mode:
        description: Record the decision or enforce it
        type: choice
        options: [report-only, enforce]
        default: report-only
permissions:
  contents: read
  actions: read
jobs:
  candidate:
    runs-on: ubuntu-26.04
    timeout-minutes: 6
    steps:
      - uses: actions/checkout@v6
        with:
          persist-credentials: false
      - uses: actions/setup-node@v6
        with:
          node-version: '24'
      - uses: actions/setup-go@v6
        with:
          go-version-file: staging/https-gate/go.mod
          cache: false
      - run: npm ci --ignore-scripts
      - name: Retrieve the approved baseline
        env:
          GH_TOKEN: ${{ github.token }}
          BASELINE_RUN_ID: ${{ inputs.baseline_run_id }}
        run: bash test/fetch-approved-baseline.sh "$BASELINE_RUN_ID" "$RUNNER_TEMP/known-good" trust-chain-cutover
      - name: Evaluate the candidate
        env:
          MODE: ${{ inputs.mode }}
        run: |
          status=0
          node src/release-check.mjs --policy policies/trust-chain-cutover.v1.json --require-baseline \
            --baseline "$RUNNER_TEMP/known-good/release-check.json" --output-dir artifacts/candidate || status=$?
          printf 'Trustspan release check exit code is %s.\n' "$status" >> "$GITHUB_STEP_SUMMARY"
          if [[ "$MODE" == enforce || "$status" -gt 2 ]]; then exit "$status"; fi
      - name: Retain candidate evidence
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: trustspan-cutover-candidate
          path: artifacts/candidate/
          if-no-files-found: warn
~~~

## Operator-owned staging

Run only on a staging route you operate or have permission to exercise. Use synthetic traffic and an isolated trust bundle. Keep production credentials outside the fixture. An operator adapter is a trusted local executable. It runs the actual requests and supplies observations gathered on the client and proxy sides. Use an explicit staging target and service identities in a copy of the policy. Keep the policy version, payload, and matrix unchanged.

Set `TRUSTSPAN_RELEASE_ADAPTER` to the absolute adapter executable path and pass your staging policy via `--policy`. The runner calls `<adapter> collect <absolute-policy-path>` from the policy directory. It sets `TRUSTSPAN_RUN_CHALLENGE` for the current invocation and expects one JSON object on stdout. The adapter should return an envelope with these fields:

| Field | Required value |
| --- | --- |
| `schemaVersion`, `profile` | `1`, `trust-chain-cutover` |
| `targetId`, `topologyId` | Exact identifiers from the staging policy |
| `runChallenge` | Current `TRUSTSPAN_RUN_CHALLENGE` |
| `cutover` | Array of per-scenario observations in the shape of `cutover.json`. Use distinct random 32-hex request IDs, and tie every hop observation to its request. |

Use `client` and `proxy` as the evidence sources. For verified TLS, provide the negotiated group, TLS version, fresh-connection flag, and leaf SHA-256. Record origin anchor role and SHA-256 when supported by the verified path. A certificate rejection needs a typed verifier outcome and the presented leaf fingerprint when it is available. Report unknown observations with a missing or unknown hop. The gateway status and workload receipt are separate observations. See [the reference adapter](../staging/https-gate/cutover.go) for the envelope row fields.

The run challenge prevents accidentally reusing an earlier envelope. The operator is responsible for trusting its adapter, the quality of the observations, and the protection of its environment. Review evidence to remove private names, network addresses, and infrastructure details before sharing. Report tool versions, timing after prerequisites, which team operated each hop, and which evidence the stack exposed.

The preview evidence covers controlled reference runs. Independent staging reproduction and broader stack compatibility remain open. [Report a staging reproduction](https://github.com/iamfatness/Trustspan/issues/new?template=trustspan-staging.yml) or [view release evidence](https://trustspan.iamfatness.us/evidence/).
