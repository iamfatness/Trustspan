# Certificate deployment and issuance delivery plan

Proposed for the Trustspan 2.0 RC 24 baseline. [Certificate deployment and issuance specification](certificate-deployment-spec.md)

## Outcome

An operator can request a certificate from an enrolled issuer, deploy its exact leaf to an enrolled TLS endpoint, and show that clients can still complete the business operation. When a deployment fails, Trustspan holds the rollout and verifies recovery under the last approved binding. Start with human approval and one application. Expand the same workflow to each deployment target without changing the evidence standard.

RC 24 already supplies AD CS enrollment and renewal, scoped Vault replacement issuance, CertCentral same-order reissue, Windows IIS deployment and rollback for AD CS renewals, and Cloudflare edge inventory. The work here adds first-time CertCentral orders, initial Vault PKI enrollment for new hostnames, and native replacement on NGINX, Apache HTTP Server, Cloudflare custom edge certificates, F5 BIG-IP, Azure Application Gateway, and Azure API Management. [RC 24 operator guide](https://github.com/iamfatness/Trustspan/blob/v2.0.0-rc.24/docs/trust-operations.md)

## Delivery sequence

Trustspan-owned staging verified a Vault renewal through native NGINX and Apache deployment. Both observers saw the exact renewed leaf while the checkout lookup still failed. A separately approved rollback restored the lookup, and a later deployment verified the renewed leaf and checkout together. The [signed candidate replay](candidate-package.md#verify-a-shorter-certificate-lifetime) checks the certificate lineage and both observers using the [offline issuer handoff](nginx-certificate-deployment.md#verify-the-issuer-handoff).

Sequence by evidence gates. The first candidate slice uses an existing PKI issuer so we can verify deployment and recovery while the CertCentral ordering work proceeds. Work on later adapters can begin once the coordinator contract is stable. A release may include an adapter at fixture or owned-staging status if the supported scope is clearly identified.

| Milestone | Deliverable | Dependencies | Exit evidence |
| --- | --- | --- | --- |
| **1. First end-to-end deployment** | Add the shared deployment record, approval, runner claim, verification and rollback contract. Use one existing approved issuer and one owned NGINX listener. Surface the actual stage and hold reason in the console and demo. | Owned Linux staging host, enrolled TLS hostname, CSR custody, two client observers, one test transaction and an independent approver. Use the existing IIS deployment and rollback flow as a regression baseline. | A new leaf is issued, installed, observed at both locations, and verified against the business operation. A second run fails the application check, holds the next wave, restores the predecessor with separate approval, and verifies recovery. Signed export validates offline. |
| **2. Initial issuance and Apache** | Add a restricted CertCentral new-order flow and initial Vault PKI enrollment under an approved signing role. Add Apache deployment on the Linux runner contract. | CertCentral test division or approved low-risk account, validated names, one approved product and an authorized buyer. An enrolled Vault issuer and role, Apache staging host and the milestone 1 verifier. | Verify a first-time request for each issuer against its CSR and policy. Exercise a lost CertCentral response without a duplicate billable order. Exercise Apache deployment and rollback on a staged listener, and combine initial issuance and deployment where custody and certificate policy allow it. |
| **3. Cloudflare and BIG-IP** | Add scoped custom edge certificate deployment and F5 BIG-IP client-side TLS deployment. Keep provider inventory and client success visible at separate checkpoints. | Cloudflare zone with custom certificate entitlement, a canary hostname or zone and a retained rollback certificate. BIG-IP staging device or HA lab, version and configuration ownership agreement, and an isolated virtual server/profile. | Exercise upload or import, controlled activation, delayed or uncertain provider state, and rollback. Verify the exact leaf and a passing request from each required client. Cover Cloudflare pack identity changes and BIG-IP configuration sync and failover before claiming support for those topologies. |
| **4. Azure Application Gateway and APIM** | Add separate adapters for Application Gateway v2 HTTPS listeners and APIM gateway custom domains. Reuse Key Vault issuance and renewal records to bind the intended certificate version to the change. | Owned Azure resources, managed identities, Key Vault access, and a supported SKU and custom hostname. A known-good restore reference for each target, qualified against that service's API. | Wait for the Azure operation to settle and verify the live gateway in each required region. Exercise propagation delay, a competing resource edit, missing vault access and restore to the prior reference. Document which configurations support managed refresh and which have verified manual promotion and rollback. |
| **5. Scheduled renewal** | Turn due findings into one durable renewal job per enrolled certificate lineage and due window. Start with proposals and escalation. Allow automatic execution only under an explicitly approved policy for a qualified issuer and target pair. | Repeated successful and failed runs for that pair, renewal ownership, retry policy, maintenance windows, spending approval where applicable and an on-call route. | Repeated renewals execute once, recover after a restart without duplicate issuer or deployment writes, and escalate before expiry when an approval or check is missing. |

## Release and verification gates

- Land coherent changes on `main` one PR at a time. For each adapter, land the contract and fixture coverage before enabling its write path for a staging target.
- Run connector contract tests, coordinator and console regression tests, and an end-to-end exercise with a real TLS listener and a business transaction. Each introduced provider write needs cases for success, rejection, drift and a lost response after commit.
- Package the supported flow and verify the exact release on a clean install. Publish a site walkthrough that shows a successful replacement and one held or rolled-back change. Label signed evidence as fixture, owned staging, or customer validation.
- Claim supported write operations only for the provider versions, target types, custody modes and rollback paths exercised in staging. Qualify tenant-specific access, topology and service objectives during an authorized customer pilot.

## What to measure

Record approval-to-issuance time, issuance-to-first-observed deployment time, time to full workflow verification, and time to verified rollback when one occurs. Capture pending and unverified paths, duplicate dispatch attempts, and the share of upcoming expiries with a healthy renewal path. Publish denominators and observation windows with the results. Set service targets after representative pilot measurements.

For a completed renewal, compare the predecessor and replacement validity periods and check whether the verified schedule advancement beat the predecessor certificate's expiry. The signed completion record retains the prior schedule and exact replacement evidence. The verifier uses those checkpoints to measure approval to observed issuance, issuance to the first retained probe, issuance to all required evidence, and issuance to schedule advancement. [Offline verification](trust-operations.md#schedule-a-certificate-renewal)

## Initial scope decisions

- The first release targets one named listener or frontend hostname per operation. Multi-target rollout uses explicit waves. Bulk enrollment, migration and fleet-wide execution follow the single-target gates.
- Direct Cloudflare writes start with uploaded custom edge certificates. Universal and provider-managed Advanced Certificate Manager certificates remain inventory unless a separate order and activation workflow is qualified.
- Azure Application Gateway and APIM are separate connectors. Backend TLS, client mTLS, Azure Front Door, Kubernetes ingress and API Gateway products from other vendors are outside this plan.
- Existing AD CS and IIS controls stay available. A cross-issuer IIS deployment path requires its own key association and binding qualification before the product advertises it.
