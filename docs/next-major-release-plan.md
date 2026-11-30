# Trustspan next major release strategy

## North Star

**Trustspan tells an enterprise which customer-critical workflows depend on digital trust, when that trust has broken, who must respond, and whether the business recovered. It also lets teams rehearse and safely execute changes to what those workflows trust.**

A critical workflow is the unit of the product. It has a business outcome, an accountable owner, required paths, and a repeatable way to verify that those paths work. The workflow connects discovery, live monitoring, incident response, rehearsals, rollout, and evidence.

The release must work across public TLS and internal workload identity, across more than one environment, and across organizational boundaries such as a partner or batch workflow. A shared CA retirement is one acceptance scenario. An unexpected trust break is a separate launch scenario. The North Star covers both.

## Requirements and exit evidence

| Workstream | What the release must deliver | Evidence required to call it ready |
| --- | --- | --- |
| Continuous workflow discovery | Make discovery a platform feature. Start from a business service, propose critical paths from Dynatrace service topology, distributed traces, and available synthetic workflows. Include declared dependencies from ServiceNow and let owners confirm outcomes and required paths. Keep trace-observed links, declared dependencies, and gaps visible. Surface new or changed paths for review. | Discover an ingress-to-service path from live Dynatrace data and surface a separate partner or batch dependency with no recent trace. Review and verify a newly discovered dependency. |
| Accountable ownership | Link services and dependencies to the ServiceNow CMDB. Reuse stable Dynatrace-to-CI bindings where available and expose missing or ambiguous matches. Show the business owner, support group, and change group, then use them in incident and rollout workflows. | Resolve a real mapping, change ownership in the source of record, and verify that the next incident reaches the correct team. |
| Live trust health and notifications | Monitor required client paths continuously. Distinguish failed trust, a working connection that still accepts retired trust, and missing or stale evidence. Show the affected workflow, last good check, failing path, and its owner. Deliver an incident notification with evidence and a verified recovery update through the configured Slack or webhook route. | Detect a controlled customer-facing break, deliver the notification to the assigned destination, and verify recovery. Also detect an old trust path that still works and an overdue probe. |
| Rehearsals and change execution | Test what happens under a future policy or emergency revocation in an isolated environment. Exercise the business outcome as well as TLS or identity resolution. Gate independently approved rollout waves on fresh observations, pause on a failed or unverified required path, and support recovery and resumption. | Rehearse a planned trust change across ingress and internal identity in two environments. Catch a stale client, hold the next wave, recover, and resume. Run a separate unexpected-break or emergency-hold drill. |
| Proof of outcome | Export signed evidence of the approved revision, actions taken, checks performed, restored workflows, and any unresolved gaps. When a change retires a trust path, verify both that the replacement works and that the retired identity is rejected on required paths. | An independent reviewer verifies the evidence offline and can tell which customer-critical operations recovered, when they did, and which required paths remain unverified. |
| Website and launch story | Explain why trust operations are urgent as AI agents, automated systems, and partners act on customers’ behalf. Show what a customer experiences when an invisible trust dependency fails. Explain how quickly the business detects impact, reaches the right team, restores the workflow, and proves recovery. Make the incident walkthrough, release evidence, and pilot entry point easy to find. | Review the story with a platform or security lead, verify desktop and mobile, validate the links and calls to action, and match every public launch claim to releasable evidence. |

## Execution strategy

1. **Confirm the release brief and get the pilot ready.** Agree on the customer-critical outcome and the business workflows that represent ingress, internal identity, and partner or batch traffic. Identify the pilot sponsor, ServiceNow and Dynatrace owners, service support group, deployment operator, independent reviewer, release owner, and website owner. Secure scoped tenant access and a notification destination through the existing deployment secret workflow. These are proposed roles until people are named.
2. **Run three tracks in parallel.** Engineering exercises discovery, monitoring, and rollout against staged and pilot data. Pilot operations reconcile ownership, set up synthetic probes and notification routing, and establish the healthy baseline. Website work builds the customer narrative, incident walkthrough, evidence pages, and pilot intake while the product scenarios are being verified.
3. **Run both acceptance scenarios.** In the first, a trust break disrupts a business workflow. Use the platform to detect it, identify customer impact, notify the responsible team, coordinate the response, and prove the workflow recovered. In the second, plan an issuer or CA retirement. Rehearse it, catch a stale dependency, hold and resume the rollout, and prove every required client accepts the replacement and rejects the retired trust. Record exceptions and unresolved evidence explicitly.
4. **Make a go/no-go decision.** Review each workstream’s exit evidence and resolve material gaps. Name the approved release commit, version, and launch date. Package and verify the release from that commit. Use approved evidence for the website claims, publish the site and release together, and verify the public experience and install path.

## How we measure it

Measure coverage as the share of required paths for critical workflows that have an accountable owner and fresh evidence. Measure incident response from the first failed observation to a routed notification and to verified business recovery. For planned changes, measure the time from approval to verified retirement on every required path. Establish the baseline in the pilot before setting targets.

## Current status

- **Built and verified locally.** The Trust Operations branch at `27f68b5` has discovery and ownership review, monitoring and notification logic, rehearsals, rollout controls, signed evidence, and the new homepage. Local verification used connector fixtures, TLS and mTLS probes, a clean Kubernetes install, and desktop and mobile Chrome.
- **Pending live evidence.** Dynatrace and ServiceNow behavior in the pilot tenants, actual notification delivery, ownership changes, both end-to-end acceptance scenarios, and the final launch review still need verification.
- **Open decisions.** Pilot workflow and sponsor, tenant access, notification destination, named workstream owners, version, and launch date.

[Operator setup and technical acceptance](trust-operations.md) · [Website source](../site/index.html)
