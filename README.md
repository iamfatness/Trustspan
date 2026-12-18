# Trustspan

[Website](https://trustspan.app/) · [Interactive demo](https://trustspan.app/demo/dashboard/) · [Latest release](https://github.com/iamfatness/Trustspan/releases/tag/v2.0.0-rc.25)

Trustspan is a self-hosted trust observability platform. It maps which business workflows depend on certificates, keys and trust stores, shows what breaks when one of them changes, routes the incident to the owning team, and records signed evidence that recovery worked.

## What it does

- **Discover:** builds a map of workflows and their trust dependencies from observability and CMDB data (Dynatrace and ServiceNow connectors).
- **Monitor:** probes TLS, LDAPS and certificate chains, and flags expiring, revoked or retired credentials.
- **Respond:** scopes incidents to affected workflows and routes them to owners.
- **Change safely:** rehearses certificate and trust-chain changes in staging, gates the release, and verifies rollback.
- **Prove it:** records each check as Ed25519-signed evidence that anyone can verify offline.

## Run it

The coordinator runs on Kubernetes with HTTPS, OIDC sign-in and persistent history. Releases ship a Linux amd64 image, a Helm chart and a CLI.

- [Install the coordinator](docs/coordinator-install.md)
- [Verify a release package](docs/candidate-package.md)
- [Operator guide](docs/trust-operations.md)
- [Integration support matrix](docs/trust-observability-support.md)

Requirements: Node.js 24, Kubernetes and Helm for the coordinator, and OpenSSL 3.5 or later for the post-quantum probes.

## Status

Trustspan 2.0 is a release candidate. Version 1.1.0 is the latest stable release. It has been tested against reproducible staging environments and fixtures. It has not yet run in a customer production deployment.

## Interop lab

The repository also contains a post-quantum interop lab with HTTPS assessment, RSA retirement checks, ISO 20022 payment signing, and benchmarks. See the [interop lab guide](docs/interop-lab.md).

## Security

Report vulnerabilities privately. See [SECURITY.md](SECURITY.md).

## License

Trustspan is licensed under the [Business Source License 1.1](LICENSE). You may use it in production within your own organization. You may not offer a competing paid product or service that includes or depends on it. Each version converts to the Apache License, Version 2.0, four years after it is published. For commercial licensing, contact the licensor through [GitHub](https://github.com/iamfatness). Third-party components are covered by their [upstream terms](THIRD_PARTY_NOTICES.md). The project name, logos and artwork are not licensed for reuse; see the [brand guide](docs/brand.md).
