# Website pilot

The pilot uses short-lived Cloudflare Tunnel connectors and three loopback HTTPS origins with one lab CA. The automated workflow uses one temporary Cloudflare hostname and a loopback TCP relay. The runner changes the relay's destination between browser cases, and each origin closes its connection after responding. The connector validates the same lab CA and server name in each mode. A manual run can select the dedicated staging hostname. Chrome and Firefox are tested with normal public certificate verification through a runner-local CONNECT observer restricted to the staging hostname. The observer records the TLS 1.3 ServerHello key exchange group. The origins independently record the group reported to the connector, plus the lab server certificate identity. Request identifiers correlate the observations.

| Leg | Evidence |
|---|---|
| Browser to Cloudflare edge | Browser version, TLS and public certificate details, observed group, browser connection time, and HTTP result |
| Cloudflare edge to connector | Strict post-quantum QUIC configuration and successful connector registration. Connector logs report the eligible curves if available. |
| Connector to origin | Independently observed group and origin certificate metadata. The connector validates the local CA and host name. |

The origin matrix covers hybrid-only, classical-only, and compatible TLS policy. Direct controls verify the strict origin accepts a hybrid client and refuses a classical-only client. The compatible origin accepts the classical-only client. The staging edge is tested with its normal compatibility policy. The pilot leaves the domain-wide TLS settings alone.

GitHub Actions creates each pilot origin and the connector for the duration of a run. The operator encrypts the dedicated connector token to a run-specific public key and hands off only ciphertext. The runner generates and retains the corresponding private key locally until decryption. The report artifact contains browser and origin observations and a filtered connector log. The staging hostname requires an active pilot connector to serve the routes.
