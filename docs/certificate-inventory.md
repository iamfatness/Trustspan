# Certificate inventory

Run from the operator network with Node.js 24 and kubectl. Enroll the endpoints and Kubernetes resources you own. The collector uses the Kubernetes contexts and roles you supply. It compares the public certificate from the enrolled CertificateRequest and the public anchors from the enrolled trust-manager ConfigMap with the paths observed by the existing HTTPS assessor.

```json
{
  "schemaVersion": 1,
  "targets": [{
    "id": "api-edge",
    "environment": "staging",
    "owner": "platform",
    "endpoint": {
      "url": "https://api.example.test/health",
      "policy": "dual-compatible",
      "caFile": "./public-ca.pem"
    },
    "certificate": {
      "context": "staging",
      "namespace": "gateway",
      "name": "api-edge",
      "request": "api-edge-3"
    },
    "bundle": {
      "context": "staging",
      "namespace": "gateway",
      "name": "platform-ca",
      "key": "trust-bundle.pem"
    }
  }]
}
```

```sh
node src/inventory.mjs --config enrollment.json --output before.json
node src/inventory.mjs --config enrollment.json --previous before.json --output observed.json
```

The collector issues named `get` operations for the enrolled Certificate, CertificateRequest, Bundle, and target ConfigMap. Grant permission for only those names. The Bundle resource is cluster-scoped. Use the current, approved CertificateRequest name and update it when a renewal creates a new request. The collector checks the owner's UID and certificate revision. It uses report-only TLS policy and reads public certificate material from CertificateRequest status and the published ConfigMap. Keep the report private because its TLS evidence contains observations about enrolled paths.

A successful issuance can coexist with an older certificate still being served. The report presents `issued`, `trust`, and each probe's `leafComparison` and `anchorComparison` separately. A `different` result describes the sampled mismatch; repeat it after rollout or renewal to confirm whether it persists. A missing matching request, denied read, or stale resource status yields incomplete evidence. Endpoints can be enrolled without a Certificate or Bundle reference when the platform uses another PKI path.

[cert-manager Certificate API](https://cert-manager.io/docs/reference/api-docs/#cert-manager.io/v1.Certificate) · [trust-manager](https://cert-manager.io/docs/trust/trust-manager/)

The [certificate inventory workflow](https://github.com/iamfatness/Trustspan/actions/workflows/certificate-inventory.yml) stages an RSA-to-EC renewal and measures the serving discrepancy before a workload restart, using cert-manager v1.21.2 and trust-manager v0.26.0 in a disposable cluster.

## Share an observation in the review console

Generate the inventory JSON on the scoped observer. Sign the selected target's certificate metadata with its enrolled evidence key. The signer includes the target hash, observation time, owner, certificate metadata and observed transport and authentication paths. The signed statement excludes connection coordinates, PEM files and private key material.

```sh
node src/release-cli.mjs sign-inventory --config verification.json \
  --report inventory.json --key observer.key --out inventory.signed.json
curl --fail --request POST --header "Authorization: Bearer $TRUSTSPAN_OPERATOR_TOKEN" \
  --header 'Content-Type: application/json' --data-binary @inventory.signed.json \
  https://coordinator.example/api/v1/inventory/my-target
```

The certificate inventory view shows only targets assigned to the signed-in principal. It distinguishes unobserved targets and stale evidence using each enrollment's freshness window. It displays the cert-manager issued leaf and trust bundle alongside the live hybrid and classical paths. A mismatch remains visible even if issuance succeeded.
