# Trust-chain cutover research and fixture contract

The reference case uses a client, a TLS-terminating proxy, and a TLS origin. A passing connection to the proxy can coexist with an origin verification failure. The check follows the same synthetic request across both connections and verifies the returned bytes after recovery.

| Case | Public evidence | Operational lesson | Trustspan test |
| --- | --- | --- | --- |
| TS-R01 | Cloudflare reported that a post-quantum authentication rollout tightened certificate key usage checks, affecting some origin connections. The report describes the corrective rollout. [Cloudflare engineering](https://blog.cloudflare.com/post-quantum-authentication-to-origins/) | Keep upstream certificate validation and downstream reachability as distinct outcomes. | Leave the proxy on an A-only bundle after the origin switches to B. Confirm that the proxy rejects the chain and that the workload is undelivered. |
| TS-R02 | Chrome documented a transition from experimental Kyber to ML-KEM that required coordinated client and server support. [Google Security Blog](https://security.googleblog.com/2024/09/a-new-path-for-kyber-on-web.html) | Staged compatibility requires evidence of the actual group negotiated. | Test a classical upstream connection under a hybrid-required policy and record the group rule and workload outcome. |
| TS-R03 | NIST's crypto agility guidance describes changing cryptographic mechanisms while maintaining security and operations. [NIST CSWP 39upd1](https://csrc.nist.gov/pubs/cswp/39/upd1/considerations-for-achieving-crypto-agility/final) | Rehearse overlap, cutover, recovery, and retirement with a workload outcome. | Verify A and B during overlap, restore the approved bundle when a candidate fails, and verify that B-only trust rejects A. |
| TS-R04 | The IETF TLS service identity standard specifies how a client verifies the presented identity. [RFC 9525](https://www.rfc-editor.org/info/rfc9525/) | Hostname validation and certificate chaining address distinct requirements. | Present a B-issued certificate for a different DNS name and require an identity mismatch from the verifier. |

These fixtures exercise related failure modes in a controlled lab. Each published report should identify its topology and measured boundaries.

## Versioned policy

[`trust-chain-cutover.v1.json`](../policies/trust-chain-cutover.v1.json) declares the policy. `client-to-proxy` and `proxy-to-origin` identify separate TLS sessions verified by the client and proxy respectively. The proxy uses its own root for incoming TLS. A and B designate isolated origin roots. All fixture requests use fresh connections and an expected DNS identity. The payload is the UTF-8 line `Trustspan trust-chain cutover fixture v1` followed by a single LF. Its byte count and SHA-256 are pinned in the policy.

The scenario ID is stable across runs. A candidate changes the evidence for `cutover-b` while the other scenarios stay comparable. The approved trust revision for that stage is `a-and-b`. The stale candidate presents B with `a-only`. The recovery candidate restores `a-and-b` and retries the same fixture under a fresh connection. Each reference stage and candidate requires its own correlated request and observed trust bundle revision.

| Rule suffix | Evidence |
| --- | --- |
| `client-to-proxy` | Client-observed secure connection, verified proxy identity, TLS version, and negotiated group. |
| `proxy-to-origin` | Proxy-observed outbound attempt, expected identity, typed verification result, and negotiated group where captured. For an accepted chain, record a trust anchor only when the verified path supports it. |
| `trust-revision` | Acknowledged effective proxy trust revision for the same request. |
| `workload` | Correlated application receipt and byte integrity, or the expected gateway or application rejection. A generic gateway error cannot establish a TLS cause. |

Rules use `trust-chain.<scenario-id>.<suffix>`. Missing or uncorrelated observations are unknown. A deliberately rejected request passes its control when the observed rejection matches policy. A normal cutover request that cannot complete is a policy failure. Under `--require-baseline`, an incompatible or absent baseline blocks promotion independently of the observed workload.
