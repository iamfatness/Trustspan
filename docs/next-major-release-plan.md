# Trustspan next major release plan

## Release objective

Make Trustspan the place a platform security team can find out what breaks when trust changes, get the right owners involved, and prove recovery or retirement across the workflows customers rely on.

The first audience is a platform security team coordinating a CA or issuer migration across service teams. The first release covers public TLS and internal workload identity using one discovery, monitoring, rehearsal, and rollout workflow.

The primary measure is elapsed time from an approved retirement decision to verified removal across every required path. Keep the clock running while a required path is unverified. During the pilot, also record time to detect the break, time to reach the responsible team, and which required paths lacked evidence at the start. Use the pilot to establish baselines before committing to targets.

## Current position

**Local implementation and verification are complete. Live pilot preparation is the current phase.**

- The Trust Operations implementation is on `release/trust-operations` at `27f68b5`. The branch includes the CA retirement preview.
- Local checks exercised discovery and ownership with fixtures, alert routing logic, TLS and mTLS probes, rollout gating and recovery, signed evidence, browser behavior, and a clean Kubernetes install.
- The homepage update is ready for launch review. It uses an illustrative checkout incident to show why detection, response, and proof matter when AI agents and partner systems act on customers’ behalf.
- Live tenant behavior, real incident delivery, and the end-to-end pilot acceptance scenario remain unverified. No pilot service, named owner, launch date, or version tag has been confirmed.

## Execution sequence

| Phase | Status | Work and exit criteria | Proposed owner |
| --- | --- | --- | --- |
| 1. Build and verify locally | Complete | Discovery, ownership review, monitoring, rehearsals, rollout controls, and signed evidence pass local verification. The homepage renders and the incident walkthrough works on desktop and mobile. | Trustspan engineering |
| 2. Enroll the pilot | Ready to start once access is available | Select one business-critical service with public ingress, an internal identity dependency, and a batch or partner path. Identify the service owner, support group, deployment operator, and independent reviewer. Provision read-scoped Dynatrace and ServiceNow credentials in the deployment secret store and choose a test notification destination. Confirm the environments and rollout authority. | Pilot sponsor and integration owners |
| 3. Establish the baseline | Pending | Connect both tenants. Reconcile Dynatrace services to ServiceNow records. Confirm which paths are required, including one with no recent trace evidence. Enroll client-side probes and record a healthy baseline and the initial coverage gaps. | Service owner and Trustspan engineering |
| 4. Run the acceptance drill | Pending | Rehearse a shared CA retirement. Introduce a controlled client trust failure, deliver the alert to the actual support group, and show that the next wave halts. Verify recovery, resume with the approved revision, confirm rejection of the old identity on every required path, and verify the signed record offline. Run an emergency-hold drill using the same ownership and approval paths. | Deployment operator and independent reviewer |
| 5. Prepare the release and launch together | Pending | Review the pilot evidence, close release-blocking defects, and agree on the version and launch date. Build and verify the release artifacts from the approved commit. Review the website claims against the evidence, publish the website with the release, and smoke-test the public site, install path, and evidence links. | Release owner and website owner |

## What ships

- Workflow discovery using Dynatrace calls and traces, with ServiceNow ownership and declared dependencies. The owner reviews which paths are required and where evidence is missing.
- Continuous client-side TLS and mTLS checks, an incident view, and owner-routed Slack or webhook notifications for trust breaks, policy violations, and stale evidence.
- Isolated rehearsals, rollout waves gated by signed evidence, a recovery path, and independently verifiable exports.
- The updated homepage, the operator pilot guide, and a walkthrough that pairs the customer impact story with reproducible evidence.

Software signing and cloud KMS changes are follow-on use cases. Their release scope can be decided after the pilot shows how well the workflow generalizes.

## Launch decision

The release owner and independent reviewer should review the same evidence package. Launch requires confirmed ownership, a delivered alert, a blocked and resumed rollout, successful recovery, and fresh evidence that each required client rejects the retired trust. A missing check, an unowned required path, or a failed evidence verification holds launch. Use the existing emergency hold and signed recovery procedure if a release regression appears.

The website launch uses the public promise **Know when trust breaks. Prove it’s restored.** The checkout walkthrough stays labeled as illustrative. Published pilot claims should link to evidence approved for public release.

## Next decision

Name the pilot service and owner, select the Dynatrace and ServiceNow environments, and choose the incident test destination. Those decisions let engineering begin the live baseline and turn the execution sequence into a dated release schedule.

[Operator setup and technical acceptance](trust-operations.md)
