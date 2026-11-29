# Trustspan public website

The site uses semantic HTML, responsive CSS, a first-party SVG logo, and optional Motion animation on the profile disclosures. The native disclosures work independently of script and respect reduced motion. The bridge photograph is AI-generated editorial artwork. Brand usage is documented in the [brand guide](../docs/brand.md).

Build the self-contained Cloudflare Worker with Node 24:

```sh
node site/build-worker.mjs trustspan-site.mjs
```

The Worker publishes the root page and four named assets. The production custom domain is `trustspan.iamfatness.us` and the Worker service is `trustspan-site`.
