# Trustspan v0.6 partner kit

Start with one staging target and one change. The operator chooses the policy and keeps access to the infrastructure and raw logs. Share the verification configuration through the approved channel and send an export to a reviewer. Reviewers can reconstruct the pass, fail, or unknown decision offline.

| Profile | Candidate for a joint rehearsal | Evidence to review |
| --- | --- | --- |
| Website and API TLS | An origin certificate or trust-root transition | The independently verified client and upstream hops, active revision, and workload result |
| Authenticated uploads | An mTLS client credential replacement | Retirement enforcement, interrupted retry, a single commit, and digest readback |
| Synthetic ISO 20022 | A signing-key rollover in a fixture receiver | Rejection of retired and revoked keys, workload continuity, and replay handling after restart |

## First run in report mode

1. Follow the [install guide](release-v0.6.md). Enroll the target with mode set to report. Keep the observer and reviewer keys separate, and choose an environment name approved for disclosure.
2. Collect baseline and promotion observations with the [v0.5 staging CLI](release-v0.5.md#connect-an-operator-owned-target). Verify the adapter's evidence contract against test cases that pass, fail, and withhold a required observation.
3. Create a proposal using POST /api/v1/releases with the operator bearer token and a stable 64-character hex Idempotency-Key. Pass a JSON object with target and proposal. The proposal contains sourceCommit, baselineGit, candidateGit, expectedRevision, baseline, and candidate. Use full Git commits. The last two fields are the signed observation JSON objects from the CLI.
4. Use the review console with the approver role. Inspect the proposal and download its approval request. Sign it locally and upload the resulting signed approval while still using the approver role.

~~~sh
node src/release-cli.mjs sign-approval --config verification.json \
  --request approval-request.json --key approver.key --out approval.json
~~~

5. Export the release from the console with your reviewer role. Have a separate machine verify it using the pinned v0.6 CLI and the expected public verification configuration. Evaluate who owns the decision, the run, the deployment system, and the evidence before allowing enforcement.

## Publish a GitHub pull-request check

Use the [reusable GitHub Actions check](../.github/workflows/release-decision.yml) pinned to v0.6.0. Supply the evidence artifact name and the run ID that published it. Configure the caller's independently distributed verification JSON as verification_configuration. For a manual check, run the following in a protected, operator-triggered workflow once the evidence is collected and signed. Set SOURCE_COMMIT to the exact candidate commit the pull request is proposing. Provide verification.json from the operator's trusted configuration and evidence.json from the approved exporter.

~~~sh
set +e
node src/release-cli.mjs check --config verification.json --bundle evidence.json \
  --source-commit "$SOURCE_COMMIT" --out decision.json
result=$?
set -e
if test -f decision.json; then
  jq -r '"Decision: " + .status + "\n\nBlocking check: " + (.finding // "none")' decision.json >> "$GITHUB_STEP_SUMMARY"
fi
exit "$result"
~~~

The check exits zero on an approved release or an approved report and exits nonzero on a blocked, stale, unsigned, incorrectly scoped, or unapproved proposal. Use a protected environment or trusted branch for runner credentials. Public pull requests run the isolated fixture instead of receiving access to operator credentials.

## Share a result

Use the [staging intake template](https://github.com/iamfatness/Trustspan/issues/new?template=trustspan-staging.yml) with the profile, runtime versions, verdict, and expected adaptation needed for another operator. Share sanitized evidence through the channel you agree on. Request review before public attribution.
