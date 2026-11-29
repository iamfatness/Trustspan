# Trustspan v0.3 preview launch kit

## GitHub release

Trustspan v0.3 rehearses a certificate trust-chain change across a client, TLS proxy, and origin. Compare the candidate against a known-good run, find the failed connection, and verify the workload after recovery.

The technical preview covers the controlled reference fixture. Staging operators can reproduce the scenario and share sanitized observations using the linked intake.

[Quickstart](https://github.com/iamfatness/Trustspan/blob/v0.3.0/docs/release-v0.3.md) · [Evidence](https://trustspan.iamfatness.us/evidence/#cutover) · [Staging intake](https://github.com/iamfatness/Trustspan/issues/new?template=trustspan-staging.yml)

## LinkedIn draft

A client can connect to a gateway while the gateway rejects the origin's new certificate chain. The user sees a gateway error. The change owner needs to know which connection failed and whether their recovery actually restored the workload.

We rehearsed that failure in Trustspan v0.3. The reference reports show the healthy client connection, the rejected upstream chain, and a successful retry after the approved trust bundle was applied. Read the evidence and run the same check in the lab.

https://trustspan.iamfatness.us/evidence/#cutover

## Staging invitation draft

We are inviting operators to reproduce the v0.3 trust-chain cutover on a staging route they operate. Start from known-good trust, introduce a stale proxy bundle, and verify the workload after recovery. Please share the stack versions, time to the first result after prerequisites, the observations available at each hop, and what the report helped you decide. Use synthetic workloads and a sanitized report.

## Shareable evidence

| Asset | Description for sharing |
| --- | --- |
| [Release summary screenshot](https://github.com/iamfatness/Trustspan/releases/download/v0.3.0/trustspan-cutover-preview.png) | The stale-trust run shows verified client TLS, an untrusted origin chain, a gateway error, and a failed release check. |
| [Reference comparison image](media/cutover-comparison.png) | Baseline and recovery pass. Stale upstream trust fails while the client connection remains verified. A hidden upstream observation produces an unknown release verdict. |
| [Captioned 72-second demo and transcript](https://trustspan.iamfatness.us/evidence/#cutover-demo-title) | Four scenes show the baseline, stale trust, recovery, and hidden-upstream control using the published v0.3.0 reports. |

The [tagged clean-checkout run](https://github.com/iamfatness/Trustspan/actions/runs/46220151871) spent 37 seconds in the combined release reproduction step after setup. A later [clean runner on main](https://github.com/iamfatness/Trustspan/actions/runs/46228986710) reran the reference matrix. Both runs used Trustspan's synthetic loopback fixture. The 37-second measurement describes a CI step and excludes time to read the guide, install tools, and interpret the finding.

## Publication and follow-through

| Milestone | Evidence or action |
| --- | --- |
| Technical preview | Verified main tag, attached reports and demo, deployed evidence page, accessible quickstart, and working staging intake. |
| Outreach | Obtain approval for the message and recipient before sending. Ask separately before attributing an operator name, logo, or quote. |
| Full launch | Record an independently operated v0.3 run, its evidence review, approved claim language, chosen distribution license, and a named support owner. |
| Post-launch review | Count successful reference reproductions, independent staging attempts, and use in an actual change review. Record time to first useful finding and all false passes, false blocks, and unknown results. Treat release downloads as interest. |

The public reference results support claims about the fixture. Broader compatibility and operator outcomes require evidence from those environments.
