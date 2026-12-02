# Trustspan public website

The site uses semantic HTML, responsive CSS, and SVG brand assets. Native disclosures work without JavaScript and respect reduced motion. Space Grotesk and DM Sans use local Latin WOFF2 subsets with [their license notices](fonts/licenses.txt). The bridge photograph is AI-generated editorial artwork. The [brand guide](../docs/brand.md) links to the standalone mark and the wordmark variants.

The design and release checks follow the [AI-Skills UI Quality workflow](https://github.com/iamfatness/AI-Skills/blob/main/skills/ui-quality/SKILL.md). The Worker serves a script-free Content Security Policy. The evidence page allows only the GitHub asset origins it uses for the existing cutover demo.

Build the self-contained Cloudflare Worker with Node 24:

```sh
npm ci --ignore-scripts
node site/build-worker.mjs trustspan-site.mjs
node test/release-site.mjs trustspan-site.mjs
```

The Worker service is `trustspan-site` and the production custom domain is `trustspan.app`. The `trustspan.iamfatness.us` custom domain redirects old links to the same path and query on the production site.
