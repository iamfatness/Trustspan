# Trustspan

Trustspan is an open standards project for post-quantum interoperability in financial messaging. **Trustspan Interop Lab** is its first deliverable. The lab is a CLI and CI suite for testing independently implemented payment security behavior. Its results feed the draft Trustspan Post-Quantum Financial Messaging Profile.

## Run the feasibility harness

Use Node.js 24, OpenSSL 3.5 or later, Java 21, and Maven. The Bouncy Castle dependency version is pinned in [the Maven configuration](java/pom.xml).

```sh
mvn -B -ntp -f java/pom.xml org.apache.maven.plugins:maven-dependency-plugin:3.9.0:copy-dependencies
export TRUSTSPAN_BC_CLASSPATH="$PWD/java/target/dependency/*"
node src/interop.mjs --output artifacts/interop.json
```

The command exercises detached CMS ML-DSA-65 over the same synthetic payment bytes and checks rejection after a changed amount. It also exchanges a lab challenge over TLS 1.3 in both client/server directions and records the selected group from the ServerHello. The transport test uses a pinned RSA server credential and the CMS test uses a dedicated lab signing chain. The probes run separately at this stage. Application transport of the CMS payment and payment policy decisions are tracked in the [draft profile](docs/profile.md).

For an OpenSSL-only diagnostic, run `node src/interop.mjs --openssl-only`. The report identifies its scope and runtime versions. Executables can be selected with `TRUSTSPAN_OPENSSL`, `TRUSTSPAN_JAVA`, and `TRUSTSPAN_JAVAC`. Generated credentials are ephemeral and are excluded from reports.

## Project documents

- [Draft profile and threat model](docs/profile.md)
- [Standards and requirements register](docs/standards-register.md)

This is a synthetic conformance lab. A verification result represents a lab outcome. Payment-rail certification, production security review, and standards adoption are separate milestones.
