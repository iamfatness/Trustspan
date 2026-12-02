# BIG-IP Client SSL certificate replacement

The BIG-IP profile rotates one pre-staged certificate, key and intermediate chain tuple on a dedicated Client SSL profile. An independent approval binds the exact object paths, file checksums and candidate leaf fingerprint. Trustspan reads the running profile back and requires two independently signed TLS and application checks. Keep the predecessor objects for a separately approved rollback. The integration fixture simulates the BIG-IP management API and uses a real TLS listener. Qualify the installed BIG-IP release on an owned appliance before enabling a staging writer. [F5 Client SSL resource](https://clouddocs.f5.com/api/icontrol-rest/APIRef_tm_ltm_profile_client-ssl.html) · [F5 certificate and key validation](https://my.f5.com/manage/s/article/K37982927)

## Prepare the target

- Enroll a standalone device, one named Client SSL profile and exactly one virtual server that attaches the profile on its client side. The profile must select the exact enrolled hostname by SNI and use one server certificate tuple. Keep the profile out of application service ownership and give the runner exclusive write ownership during the change. The runner checks the device and virtual server inventory before patching. It holds when the device has more than 40 virtual servers or a provider response indicates an incomplete collection.
- Stage distinct, versioned certificate and key objects and a separate intermediate chain object in the same partition. Keep the private key on the approved custody path to the appliance. Trustspan reads file metadata and checksums. The runner sends only object references to the profile. [F5 virtual server profiles](https://clouddocs.f5.com/api/icontrol-rest/APIRef_tm_ltm_virtual.html)
- Use an expiring iControl REST token scoped to management inventory and updates to the enrolled profile. Install the management TLS trust anchors separately from application client trust anchors. Give the two observers distinct signing keys and probe paths. Enroll a dedicated Linux runner state directory for this binding and keep it on durable storage.

Use the enrollment and approval format in the [Linux web server runner guide](nginx-certificate-deployment.md) with adapter `bigip`. The runner's local settings contain:

| Setting | Value |
| --- | --- |
| `origin` | Bare HTTPS management origin, including the port when needed |
| `managementCaFile`, `managementCaSha256` | Local trust bundle and its SHA-256 for the management connection |
| `caFile` | Trust anchors for the served application certificate |
| `tokenEnv` | Environment variable name supplying the iControl token |
| `stateDirectory` | Canonical runner-owned directory for the dispatch journal |
| `virtualServer`, `profile` | Absolute object paths such as `/Pilot/orders` and `/Pilot/orders-clientssl` |
| `exclusiveWriter` | `true` once the profile owner assigns the change window |
| `versions` | Array with two to eight objects containing `name`, `cert`, `key` and `chain` for the pre-staged versions |

Run `node src/trust-certificate-deploy.mjs configuration identity.json local.json` to calculate the enrolled binding digest. Run `node src/trust-certificate-deploy.mjs candidate enrollment.json local.json VERSION` to retrieve public bundle references for the before and after versions. Use those references in the normal `propose` and `approve` steps.

The `apply` command patches the profile once. If the provider call is interrupted or client propagation is pending, use `inspect` and collect fresh signed checks against the new receipt. Preserve the local journal during recovery. Resolve an orphaned `active` lock only after confirming the original runner has stopped. Shared or inherited configurations, automated object import, device-group sync, failover and saving the device-wide configuration require separate staging exercises. For a persistent appliance change, have the profile owner save the verified configuration under their existing procedure.

Run `node test/control/bigip-deployment.mjs` to exercise profile isolation, an interrupted response after commit, client-side hold and exact rollback. The optional file argument writes public fixture evidence.
