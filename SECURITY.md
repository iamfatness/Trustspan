# Security policy

## Supported versions

| Version | Security fixes |
| ------- | -------------- |
| 2.0 release candidates (latest RC only) | Yes |
| 1.1.x | Critical fixes only |
| Earlier releases | No |

## Reporting a vulnerability

Report privately through GitHub: open the repository's **Security** tab and choose **Report a vulnerability**. Do not open a public issue for a suspected vulnerability.

Include the affected version or commit, the component (coordinator, CLI, Helm chart, console, or site), reproduction steps, and the impact you observed.

What to expect:

- Acknowledgement within 5 business days.
- An initial assessment, including whether the report is accepted, within 15 business days.
- For accepted reports, a fix or mitigation in the next release, with credit in the advisory unless you ask to stay anonymous.

## Scope

In scope: code in this repository and the release artifacts published on its GitHub Releases page.

Out of scope: the interop lab's synthetic fixtures and test credentials, which are intentionally insecure. Third-party services that Trustspan integrates with are also out of scope, along with findings that need an already-compromised host or cluster administrator.

## Known limitations

- The coordinator signs evidence with a single Ed25519 key. Key rotation and KMS/HSM-backed signing are not yet supported. Protect the key file and restrict access to the coordinator's data volume.
- Some probes deliberately connect to endpoints whose certificates are expected to fail validation, to confirm that a retired credential is rejected. These connections pin the expected certificate fingerprint, check hostname and validity manually, and send no application data.
