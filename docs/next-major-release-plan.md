# Trustspan next major release strategy

## North Star

**In a world where AI agents and partner systems act for customers, knowing when trust has broken and how your business responds will shape how your clients see you.**

Trustspan should give teams the evidence to respond well. Discover which business workflows depend on digital trust, detect when a required path breaks, identify the responder, and prove what recovered. Use the same workflow to decide whether a cryptographic change is ready to ship and verify that rollback works.

A critical workflow is the unit of the product. It has a business outcome, an accountable owner, required paths, and a repeatable way to verify that those paths work. The workflow connects discovery, live monitoring, incident response, rehearsals, rollout, and evidence.

The release must work across public TLS and internal workload identity, across more than one environment, and across organizational boundaries such as a partner or batch workflow. A shared CA retirement is one acceptance scenario. An unexpected trust break is a separate launch scenario. The North Star covers both.

## Requirements and exit evidence

| Workstream | What the release must deliver | Evidence required to call it ready |
| --- | --- | --- |
| Continuous workflow discovery | Make discovery a platform feature. Start from a business service, propose critical paths from Dynatrace service topology, distributed traces, and available synthetic workflows. Include declared dependencies from ServiceNow and let owners confirm outcomes and required paths. Keep trace-observed links, declared dependencies, and gaps visible. Surface new or changed paths for review. | Discover a traced ingress-to-service path and a separate declared partner or batch dependency with no recent trace. Review a newly discovered dependency. Reproduce against connector fixtures and report tenant validation as it becomes available. |
| Accountable ownership | Link services and dependencies to the ServiceNow CMDB. Reuse stable Dynatrace-to-CI bindings where available and expose missing or ambiguous matches. Show the business owner, support group, and change group, then use them in incident and rollout workflows. | Resolve a real mapping, change ownership in the source of record, and verify that the next incident reaches the correct team. |
| Live trust health and notifications | Monitor required client paths continuously. Distinguish failed trust, a working connection that still accepts retired trust, and missing or stale evidence. Show the affected workflow, last good check, failing path, and its owner. Deliver an incident notification with evidence and a verified recovery update through the configured Slack or webhook route. | Detect a controlled customer-facing break, deliver the notification to the assigned destination, and verify recovery. Also detect an old trust path that still works and an overdue probe. |
| Rehearsals and change execution | Test what happens under a future policy or emergency revocation in an isolated environment. Exercise the business outcome as well as TLS or identity resolution. Gate independently approved rollout waves on fresh observations, pause on a failed or unverified required path, and support recovery and resumption. | Rehearse a planned trust change across ingress and internal identity in two environments. Catch a stale client, hold the next wave, recover, and resume. Run a separate unexpected-break or emergency-hold drill. |
| Proof of outcome | Export signed evidence of the approved revision, actions taken, checks performed, restored workflows, and any unresolved gaps. When a change retires a trust path, verify both that the replacement works and that the retired identity is rejected on required paths. | An independent reviewer verifies the evidence offline and can tell which customer-critical operations recovered, when they did, and which required paths remain unverified. |
| Website and launch story | Explain why trust operations are urgent as AI agents, automated systems, and partners act on customers’ behalf. Show what a customer experiences when an invisible trust dependency fails. Explain how quickly the business detects impact, reaches the right team, restores the workflow, and proves recovery. Make the incident walkthrough, release evidence, and pilot entry point easy to find. | Review the story with a platform or security lead, verify desktop and mobile, validate the links and calls to action, and match every public launch claim to releasable evidence. |

## Execution strategy

1. **Build a self-serve release.** Provide an installable coordinator, a reproducible scenario with synthetic workflows and connector fixtures, an operator guide, and a signed evidence export. The team can exercise the entire workflow using its own staging environment and test receiver. Teams with Dynatrace and ServiceNow can connect their own tenants using scoped access.
2. **Run three tracks in parallel.** Engineering exercises discovery, monitoring, and rollout. Release verification rehearses with owned staging, configures probes and a test notification receiver, and records what was proven. Website work builds the customer narrative, incident walkthrough, evidence pages, and GitHub intake while the scenarios are being verified.
3. **Run both acceptance scenarios.** In the first, a trust break disrupts a business workflow. Use the platform to detect it, identify customer impact, notify the responsible team, coordinate the response, and prove the workflow recovered. In the second, plan an issuer or CA retirement. Rehearse it, catch a stale dependency, hold and resume the rollout, and prove every required client accepts the replacement and rejects the retired trust. Record exceptions and unresolved evidence explicitly.
4. **Make a go/no-go decision from work we control.** Verify a clean install, both scenarios, and offline evidence from the approved commit. Use a separate runner to recheck the artifacts. Publish the site and package together with the demonstrated scope and deployment instructions. Use GitHub issues for feedback. Customer tenant access is required to claim tenant-specific validation, and teams can provide that evidence after the self-serve release is available. The size of the advancement does not require a 2.0 label.

## How we measure it

Measure coverage as the share of required paths for critical workflows that have an accountable owner and fresh evidence. Measure incident response from the first failed observation to a routed notification and to verified business recovery. For planned changes, measure the time from approval to verified retirement on every required path. Establish the baseline in the pilot before setting targets.

## Current status

- **Built and verified locally.** The Trust Operations implementation includes discovery and ownership review, monitoring and notifications, rehearsals, rollout controls, signed evidence, and the new homepage. A connected checkout run exercised HTTPS connector fixtures, a CMDB support group change, a failed TLS check, incident and recovery delivery, and offline verification of a candidate rehearsal. Separate local checks covered TLS and mTLS probes, rollout gating and recovery, a clean Kubernetes install, and Chrome. [Rehearsal record](../site/evidence/trust-operations-checkout.json)
- **Release work under our control.** Package the repeatable scenarios and evidence with the self-serve install. Run the complete change scenario on the final package, review its independently verified evidence, and check the public claims against that scope.
- **Tenant validation.** Real Dynatrace and ServiceNow tenant behavior and delivery to a customer-owned notification destination remain unverified. Track results and integration gaps through GitHub issues as people try the release.

[Operator setup and technical acceptance](trust-operations.md) · [Website source](../site/index.html)
