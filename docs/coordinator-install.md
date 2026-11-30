# Install the coordinator

For a target that requires signed build artifacts, enroll the artifact policy alongside its release evidence keys. [Artifact admission and deployment evidence](artifact-admission.md)

The Dockerfile builds the Node coordinator with a fixed kubectl version. Install the Helm chart into a private Kubernetes namespace with an approved image reference, a persistent volume and TLS credentials. The coordinator runs as one writer and requires HTTPS and OIDC access tokens on its network listener.

```sh
docker build -f deploy/coordinator.Dockerfile -t your-registry/trustspan-coordinator:approved .
helm upgrade --install trustspan deploy/chart --namespace trustspan --create-namespace \
  --set image=your-registry/trustspan-coordinator:approved \
  --set configSecret=trustspan-config --set tlsSecret=trustspan-tls
```

Supply `config.json` in the configuration Secret along with coordinator signing key files. Set each `coordinatorKeyPath` to its path under `/etc/trustspan/config`. Use the existing target enrollment and verifier trust structure. Supply `tls.crt` and `tls.key` in the TLS Secret. Configure `network.ingressFrom` for explicitly permitted clients or ingress gateways. Set `issuerCAConfigMap` if the configured issuer needs a private CA. The ConfigMap key is `ca.pem`.

Add `oidc` to the coordinator configuration. Provide the exact HTTPS issuer, JWKS URL on the same origin, audience and signing algorithm. The supported algorithms are ES256 and RS256. Replace each principal's token hash with the exact access-token `sub` from your issuer. Continue to assign the target list and role in the enrollment. Approval still requires the independent signing key tied to that role.

```json
{
  "oidc": {
    "issuer": "https://identity.example.com",
    "jwksURL": "https://identity.example.com/.well-known/jwks.json",
    "audience": "trustspan-release",
    "algorithm": "ES256"
  }
}
```

Use dedicated single-audience access tokens with the JWT access token type and a lifetime of at most 15 minutes. The CLI or console accepts the bearer token obtained through your identity provider. Keep the SHA-256 bearer token enrollment pattern for the loopback-only rehearsal.

For deploy-mode enrollment, grant the coordinator service account access to the exact Argo CD applications through `argo.applications`. A trusted kubeconfig in `kubeconfigSecret` supplies the named contexts used by those admissions. Keep the target AppProject, repository and destination restrictions in Argo CD. The package test exercises the chart and an HTTPS identity provider on a controlled cluster.

[JWT access token profile](https://www.rfc-editor.org/rfc/rfc9068.html) · [Coordinator backup and restore](coordinator-backup.md)
