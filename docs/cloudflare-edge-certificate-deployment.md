# Cloudflare Legacy edge certificate promotion

This adapter swaps the priorities of two pre-uploaded Legacy custom certificates for one exact edge hostname. Separate approvals authorize promotion and rollback. Both uploads remain available throughout the change. Provider priority and signed observations of the actual served leaf and application outcome are verified separately. The integration test simulates the Cloudflare API and exercises a real TLS listener. [Cloudflare certificate priority](https://developers.cloudflare.com/ssl/reference/certificate-and-hostname-priority/) · [Re-prioritize SSL certificates](https://developers.cloudflare.com/api/resources/custom_certificates/subresources/prioritize/methods/update/)

## Enroll the edge hostname

Use an isolated Enterprise zone with enough Legacy custom certificate capacity for two packs. Pre-upload both certificates and confirm they are standalone Legacy packs for the same exact hostname. Establish the known-good predecessor as the active priority winner before granting the runner an exclusive change window. The enrolled mode attests to the Legacy type where the provider omits the type field. The runner holds for additional custom uploads, shared hostnames, equal priorities, Keyless SSL and restricted key placement. [Cloudflare custom certificate availability](https://developers.cloudflare.com/ssl/edge-certificates/custom-certificates/)

Use the common JSON enrollment with adapter `cloudflare-edge`, port 443, two independent observers, and the normal public trust anchors and application check. The Linux runner settings contain:

| Setting | Value |
| --- | --- |
| `accountId`, `zoneId`, `zoneName` | Exact account and active Cloudflare zone |
| `caFile`, `stateDirectory` | Public client trust anchors and canonical runner-owned dispatch directory |
| `readTokenEnv`, `writeTokenEnv` | Separate environment variable names for the zone read and custom certificate write tokens |
| `exclusiveWriter`, `mode` | `true` for the authorized window and `legacy-custom-priority` for the enrolled profile |
| `versions` | Exactly two objects with `name`, Cloudflare upload `id`, and absolute `certificateFile` path to that upload's public PEM |

Run `node src/trust-certificate-deploy.mjs configuration identity.json local.json` for the enrolled binding digest, then `candidate enrollment.json local.json VERSION` with the same CLI for each upload's public bundle reference. Submit those references for independent approval. The runner reads both active uploads and the externally served predecessor before calling Cloudflare once. The priority API is tracked through read-back. An absent response, ambiguous upload, or lagging edge holds progression. Run `inspect`, then have both observers collect fresh signed evidence against the new receipt.

Rollback swaps the priorities back under a new independent approval. The fixture checks propagation lag, an interrupted provider response, enterprise entitlement, and the retained predecessor. Modern SNI custom uploads and in-place replacement require their own qualification because Cloudflare may remove the predecessor record during an edit. [Cloudflare custom certificate edit semantics](https://developers.cloudflare.com/api/resources/custom_certificates/methods/edit/)
