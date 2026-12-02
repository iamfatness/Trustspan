# Trustspan Trust Observability product plan

The [next major release strategy](next-major-release-plan.md) records delivered scope and release status. Use this plan for the delivery sequence, the [coverage and gap analysis](trust-observability-gap-analysis.md) for remaining qualification, and the [technical specification](trust-observability-spec.md) for acceptance criteria.

## Product objective

Trustspan gives infrastructure, security, and service owners a way to follow a trust decision to its business outcome. When a partner, workload, or AI agent acts for a customer, the team can see what the workflow depended on, what each system accepted or rejected, who was affected, who owns the response, and whether the operation recovered.

The entry point is a critical business workflow with an accountable owner and a verifiable outcome. Start with public TLS, internal mTLS, and partner or batch paths. Routine renewal and unexpected failures establish ongoing value. CA retirement and post-quantum migration exercise the same product during planned changes. Delegated agent authority extends that product to a new kind of trust decision.

## Starting point

Trustspan 2.0 RC 23 is the packaged baseline for the [enterprise transition](project-planning.md). It includes the coordinator, console, Helm chart, CLI, and signed evidence histories. The release strategy records fixture and owned staging validation and the tenant qualification that remains. [Operator guide](trust-operations.md) · [Release status](next-major-release-plan.md#current-status) · [RC 23 release](https://github.com/iamfatness/Trustspan/releases/tag/v2.0.0-rc.23)

## Delivery sequence

| Milestone | Deliver | Exit evidence |
| --- | --- | --- |
| **M0 · Baseline the current release** | Package the coordinator and operator kit. Give the partner outage and shared CA retirement fixed scenario manifests that identify the workflow, required paths, locations, policies, outcome checks, and evidence files. Reuse the active release work. | A second runner installs the package, runs both scenarios on the approved revision, and verifies the exports offline. The release records fixture, staging, and live tenant validation separately. |
| **M1 · Observe the workflow and its trust graph** | Add business outcome checks and versioned, directed graph edges for required paths, credentials, consumers, trust stores, owners, and evidence. Populate them from the existing connector and certificate sources. | The partner outage traces through ingress and an internal dependency to the failed operation. A missing observer yields Unknown. Restoring the handshake while order acknowledgments still fail leaves the incident open. |
| **M2 · Model impact and rehearse rotation** | Add a scoped TLS and mesh CBOM, forward and reverse impact queries, cohort transition metrics, and issued, distributed, loaded, and exercised state. Use sanitized proxy telemetry and issuer events. Add expiring exceptions, shadow checks, and an emergency drill. | Show a pinned consumer, a process that failed to reload, and an unknown dependency. A two-environment drill holds on the stale client, resumes under current policy, and proves replacement acceptance and retirement rejection. Export the graph revision, CBOM, traffic breakdown, and drill evidence. |
| **M3 · Observe token and federated authority** | Integrate one IdP or gateway and one downstream verifier. Model service accounts, delegated agents, issuer-to-audience relationships, and SAML or OIDC federation where enrolled. Add token and federation telemetry, including partner webhook verification. | A signing-key or grant transition identifies a stale verifier or revoked grant, a failed business operation, and a healthy control. Recovery succeeds under valid trust. An offline reviewer can verify the sequence. |
| **M4 · Extend and qualify platform coverage** | Publish versioned adapter and evidence contracts. Qualify AD CS and DNS sources, then add SSH, code and artifact signing, and other partner adapters in pilot order. Exercise a signed artifact policy in CI/CD. Qualify scope isolation, collector health, retention, backup and restore, and upgrades. | An independent team adds an adapter, enrolls a workflow, investigates a controlled failure, and verifies the export. Publish the supported source and mechanism matrix with fixture, staging, and customer validation identified. |
| **M5 · Operate across environments** | Extend the self-hosted deployment across environments with shared policy, coordinated changes, and customer-managed evidence storage. Qualify broader telemetry and agent-specific policy when the corresponding critical workflows are enrolled. | Use pilot data to set production capacity, retention, and service objectives. Verify them on the intended infrastructure and measure how independently operators can recover service and review evidence. |

M1 depends on the M0 packaging and scenario baseline. M2 and M3 share the workflow and decision contracts from M1. Agent connector discovery can proceed while M2 ships. Stabilize the common adapter contract after exercising it with distinct trust mechanisms. Use one public work item per requirement family in the [technical specification](trust-observability-spec.md) once implementation is scheduled.

The Phase 0 baseline passed at `0adc8c9`. Begin Phase 1 qualification with the partner order acknowledgment workflow and carry the observed, declared, and unknown evidence states into the pilot. [Agenda and acceptance evidence](agenda.md#phase-0-acceptance-evidence)

## Pilot and measurement

Start with a platform security team, an application owner, and a responder who can exercise the workflow. Enroll one customer or partner operation with public ingress, an internal dependency, and a business acknowledgment. Use scoped read-only sources and dedicated synthetic operations for initial enrollment. Establish the pilot baseline before setting numerical targets. Record the workflow revision, sample size, observer locations, and freshness windows with every reported measure.

Use partner order acknowledgment as the first controlled pilot workflow. The candidate path starts at public order ingress, follows the partner verifier to internal order intake, and closes only when the same order is acknowledged. Retain a healthy control partner and record an observer gap separately from recovery. The fixture assigns incident routing to the partner's support group. Before enrolling an external target, confirm the corresponding application owner, responder, support group, and permission to run a dedicated test order.

Use one Dynatrace read identity scoped to the selected environment and service telemetry and one ServiceNow read identity scoped to the entry, partner, and acknowledgment CIs and their relationships and owner records. Enroll those CIs through [Trust setup](trust-operations.md#set-up-integrations-in-the-console), then confirm the draft's paths and add a manual relationship when the partner dependency needs owner verification. Run the signed application assertion alongside transport and verifier checks. Keep issuer actions, deployment changes, and writes to the pilot systems outside initial enrollment. Record the observed operations, connector access, manual verification source, and any coverage gaps in the pilot evidence packet. [Verify the packet offline](trust-operations.md#verify-the-partner-order-pilot-offline)

Run each connector preflight when its read connection is available. Use the Dynatrace result to check ingress visibility and recent trace coverage. Use the ServiceNow result to check CI ownership, support routing, ingress correlation, and expected relationship records. Review any missing partner link with the workflow owner before declaring it manually. Collect signed graphs while the order is pending and after recovery. The pending graph must show incomplete trace coverage and the reviewed partner link. The pilot exit requires the linked owner and evidence of partner order acknowledgment. [Dynatrace preflight](trust-operations.md#check-dynatrace-access-before-enrollment) · [ServiceNow preflight](trust-operations.md#check-servicenow-ownership-before-enrollment)

Start the pilot CBOM profile with server TLS and, where the selected ingress or internal dependency uses Envoy, verified mTLS client and issuer fingerprints. Maintain separate fields for the TLS group, server certificate signature, and server public-key algorithm. Track the effective and exercised CA bundle digest at each enrolled process. Keep manually declared partner dependencies visible when runtime evidence is unavailable. The reload and negotiated TLS drills establish the fixture baseline for these measurements. [Reload evidence](candidate-package.md#verify-a-consumer-reload-and-its-remaining-impact) · [Transition evidence](candidate-package.md#verify-negotiated-tls-transition-counts)

| Measure | Definition |
| --- | --- |
| Verified coverage | Required path and vantage pairs with an owner and fresh eligible evidence divided by all required pairs. Report unknown and stale counts alongside the percentage. |
| Known consumer readiness | Known in-scope consumer cohorts with verified successor use and retirement evidence where policy requires it, divided by known in-scope cohorts. Report unknown consumers and uncovered scope separately. |
| Dual-trust adoption | Report observed legacy, successor, hybrid, other, failed, and unknown counts by workflow, cohort, time window, and cryptographic use. Publish the denominator and sampling or collection gaps alongside any rate. |
| Distribution and reload lag | Measure time from approved issuance or publication to observed distribution, process load where available, and first verified use. Report missing stages. |
| Impact query and signal latency | Collect signed impact reports for representative pilot queries. Report the coordinator elapsed time, graph size, and source observation age. Use the signed runtime report for the measured interval from a collector failure event to the workflow alert queue. |
| Time to detect and time to route | Measure from the first qualifying failed observation to incident creation, and from creation to confirmed delivery. Report delivery failures and missing timestamps. |
| Time to verified recovery | Measure from the first qualifying failed observation to the point when fresh live evidence verifies all required affected paths and the business outcome. |
| Time to verified retirement | Measure from approved policy activation to observed replacement acceptance and retired trust rejection on every required path, with unresolved pairs listed. |
| Operator and reviewer success | Record whether a responder can identify the affected operation and owner and whether an independent reviewer can validate the outcome using the shipped export and verifier. |

Measure baseline path coverage from a signed workflow-health export. Derive detection, confirmed routing, verified recovery, and coverage at incident checkpoints from the signed incident export. Record the environment class alongside those results and use separate traffic and process evidence for transition and reload metrics. [Offline workflow coverage](trust-operations.md#measure-workflow-coverage-offline) · [Offline incident measurements](trust-operations.md#measure-a-verified-incident-offline)

Derive retirement timing from the signed emergency rollout. Record when the candidate policy entered monitoring, when its release was verified, and when the last required observation was recorded for each target. Report paths and consumers without verified retirement evidence alongside the timing. [Offline retirement measurements](candidate-package.md#measure-emergency-retirement-offline)

## Launch and positioning

Use **Trust Observability for critical business workflows** as the category. Publish the scenarios, install steps, redacted sample evidence, verifier, compatibility matrix, and dated validation results. Label what ran against fixtures, owned staging, and customer environments. Demonstrate the full sequence from the trust decision through the business outcome and verified recovery. Treat a superlative such as **world’s first** as a separate claim that requires a dated competitive review with an explicit category definition and supporting evidence. The initial market scan established overlap with certificate lifecycle, cryptographic posture, network observability, and agent identity products. [Keyfactor Command](https://docs.keyfactor.com/command-saas/latest/introduction-and-architecture) · [IBM Guardium Cryptography Manager](https://www.ibm.com/docs/en/guardium-cm/2.0.x?topic=overview) · [Datadog Network Health](https://docs.datadoghq.com/network_monitoring/cloud_network_monitoring/network_health/) · [Affinidi](https://www.affinidi.com/)

## Decisions to make during delivery

| Decision | Make it when |
| --- | --- |
| First external pilot and workflow owner | Before M1 pilot enrollment. Select a team that can exercise both a trust failure and a real business acknowledgment in a controlled environment. |
| First issuer and delegated-identity integrations | Before M2 and M3 implementation. Choose based on reproducible access, source decision visibility, and the ability to verify negative and positive controls. |
| Initial proxy, mesh, and CBOM profiles | Begin with TLS and Envoy mTLS where available. Before M2 validation, pin the pilot gateway and collector versions and confirm which fields they expose. |
| Capacity, retention, and service objectives | Before claiming production scale. Set them from pilot volumes, data handling needs, storage benchmarks, and restore exercises. |
| Launch claim and supported scope | Before publication. Review each claim against its scenario and evidence class in the [validation matrix](trust-observability-support.md). |
