# Trustspan public website

The site uses semantic HTML, responsive CSS, SVG brand assets, and optional Motion animation on the profile disclosures. Native disclosures work with JavaScript disabled and respect reduced motion. The bridge photograph is AI-generated editorial artwork. The [brand guide](../docs/brand.md) links to the standalone mark and the wordmark variants.

The design and release checks follow the [AI-Skills UI quality workflow](https://github.com/iamfatness/AI-Skills/blob/main/skills/ui-quality/SKILL.md) and the [AI-UI-Skills Motion workflow](https://github.com/iamfatness/AI-UI-Skills/blob/main/skills/motion-ui/SKILL.md).

Build the self-contained Cloudflare Worker with Node 24:

```sh
node site/build-worker.mjs trustspan-site.mjs
```

The Worker service is `trustspan-site` and the production custom domain is `trustspan.app`. The `trustspan.iamfatness.us` custom domain redirects old links to the same path and query on the production site.
