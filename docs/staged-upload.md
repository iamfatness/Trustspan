# Deployed authenticated upload rehearsal

Run the fixture in a disposable Kubernetes cluster with Node.js 24, OpenSSL, Docker, kubectl and kind. It starts a reference HTTPS receiver with a persistent SQLite volume and two enrolled mTLS client credentials.

```sh
state="$(mktemp -d)"
bash test/staged-upload-live.sh "$state"
```

The old credential starts a partial upload. The receiver records the interruption and reports that no object was committed. The Argo CD promotion enables the replacement credential and retires the old credential. A retry returns a new receipt, a duplicate returns the existing receipt, and a readback verifies the complete synthetic content digest. The recovery sync restores the approved fixture policy and verifies the same durable object through a new process.

The test reaches the Kubernetes Service through a runner-local port and uses a deployment identity restricted to the staging Argo CD application. The coordinator's signed report-only upload checks remain available for operators validating their own endpoints. [Workflow](https://github.com/iamfatness/Trustspan/actions/workflows/staged-upload.yml)

The fixture publishes two immutable Git revisions. The release deployment adapter dispatches each sync with a unique operation identifier and checks the returned receipt before the workload probe runs. The upload database and network Service remain provisioned during both changes.
