# Deployed authenticated upload rehearsal

Run the fixture in a disposable Kubernetes cluster with Node.js 24, OpenSSL, Docker, kubectl and kind. It starts a reference HTTPS receiver with a persistent SQLite volume and two enrolled mTLS client credentials.

```sh
state="$(mktemp -d)"
bash test/staged-upload-live.sh "$state"
```

The old credential starts a partial upload. The receiver records the interruption and reports that no object was committed. The rollout enables the replacement credential and retires the old credential. A retry returns a new receipt, a duplicate returns the existing receipt, and a readback verifies the complete synthetic content digest. The recovery rollout restores the approved fixture policy and verifies the same durable object through a new process.

The test uses a named Kubernetes Deployment and a runner-local port forward. The project also provides the signed report-only upload checks through the release coordinator. The separate test lets operators reproduce observable workload behavior before wiring a deployed upload target to the rollout gate. [Workflow](https://github.com/iamfatness/Trustspan/actions/workflows/staged-upload.yml)
