# Azure gateway certificate replacement

The Application Gateway and API Management adapters switch one enrolled binding to an exact Key Vault certificate version. They use the same independent approvals, durable dispatch claims and signed client reports as the [Linux web server runner](nginx-certificate-deployment.md). The runner reads public Key Vault certificates. Azure uses the enrolled gateway managed identity to retrieve the corresponding secret. The local fixtures exercise the management contracts and a real TLS listener. Confirm your Azure API version, SKU and private networking in an owned staging resource before enabling a writer.

## Enroll a gateway binding

Use a dedicated Linux runner with Azure CLI authenticated to the intended subscription. Give the runner identity access to the enrolled gateway and public Key Vault certificate metadata. Give the gateway's own user-assigned identity access to the enrolled Key Vault secrets. The deployment references the versioned secret URL. A versionless reference follows provider-managed refresh and needs a separate enrollment. [Application Gateway Key Vault certificates](https://learn.microsoft.com/en-us/azure/application-gateway/key-vault-certs) · [APIM Key Vault custom domains](https://learn.microsoft.com/en-us/azure/api-management/configure-custom-domain)

- **Application Gateway v2.** Pre-stage two SSL certificate resources linked to versioned Key Vault secrets. Enroll one named HTTPS listener with the exact SNI hostname. The runner checks that the certificate resource is ready and switches the listener using the Azure CLI's SSL certificate argument. [Application Gateway HTTP listener update](https://learn.microsoft.com/en-us/cli/azure/network/application-gateway/http-listener#az-network-application-gateway-http-listener-update)
- **API Management.** Enroll one existing custom gateway hostname in a single Azure region. Use a Key Vault-backed SNI hostname with the dedicated identity. The runner changes the hostname collection via ARM PATCH, preserving adjacent Key Vault-backed hostname settings. It holds when a neighboring custom certificate uses a custody model it cannot preserve. The default APIM gateway hostname remains provider-managed. [API Management service update](https://learn.microsoft.com/en-us/rest/api/apimanagement/api-management-service/update?view=rest-apimanagement-2024-05-01)

The local settings contain:

| Setting | Value |
| --- | --- |
| `resourceId` | Exact ARM resource ID for the Application Gateway or APIM service |
| `listener` | Application Gateway HTTPS listener name, or `null` for APIM |
| `identityResourceId`, `identityClientId` | ARM resource ID and client ID of the user-assigned gateway identity |
| `exclusiveWriter` | `true` once the resource owner assigns a change window to this writer |
| `az` | Absolute Azure CLI executable path on the Linux runner |
| `stateDirectory`, `caFile` | Canonical runner-owned dispatch directory and public client certificate trust bundle |
| `versions` | Two to eight pre-staged versions containing a `name` and versioned Key Vault `secret` URL. For Application Gateway, the name is its staged SSL certificate resource name. For APIM, the name labels a Key Vault version. |

Use adapter `azure-app-gateway` or `azure-apim` in the enrollment. Run `configuration identity.json local.json` to calculate the binding digest, then `candidate enrollment.json local.json VERSION` to read a version reference with `src/trust-certificate-deploy.mjs`. Submit the two exact references for approval and use the normal runner commands for dispatch and offline review.

The exclusive writer check applies to the entire Azure resource because both Azure operations can update resource configuration. Pause other writers during the change window and retain both Key Vault versions. A successful mutation response establishes dispatch only. Use `inspect` to read the full resource status and binding until provisioning settles. Collect two fresh signed client observations against the resulting receipt, then verify application recovery. APIM provisioning failure holds the rollout and can permit a separately approved restore when the provider still reports the exact candidate reference.

Run `node test/control/azure-gateway-deployment.mjs` on isolated Linux with access to port 443 to replay both provider contracts. The optional output directory writes the public fixture reports. The exercise rejects stale scope and denied Key Vault access, recovers an accepted operation after an interrupted response, preserves the neighboring APIM hostname and verifies the exact restored leaf.
