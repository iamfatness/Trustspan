# Website browser evidence

The website pilot records Chrome and Firefox connections to the public homepage and evidence page. It observes the TLS ServerHello key share and checks for a successful HTTPS response with a Cloudflare correlation ID. The browsers use their default certificate validation. Where the browser returns certificate and protocol metadata, the report includes those fields.

The workflow also runs a local origin fixture. A classical client must fail the hybrid-only origin, succeed against the compatible origin, and negotiate the expected group. A hybrid client must succeed against the hybrid-only origin. These local controls use separate connections from the public browser checks.

## Managed origin observation

The `measure` mode checks the managed staging hostname with browsers in compatible, hybrid-only, and classical-only routes. Run it from a trusted machine when the designated staging connector is already operating and the routes point to the matching fixture origins. Configure the staging route to authenticate the origin against the current fixture CA and verify the expected origin hostname. The probe requires each HTTPS response to carry the origin's TLS group and certificate fingerprint and to match the browser request identifier.

The public browser workflow has read-only repository permissions and needs zero tunnel credentials. Only a successful `measure` run provides linked browser-to-edge and connector-to-origin observations.
