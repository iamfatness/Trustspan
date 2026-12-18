__TRUSTSPAN_SITE_CHECK__
const assets = __TRUSTSPAN_ASSETS__;
const githubAssets = 'https://github.com https://release-assets.githubusercontent.com https://objects.githubusercontent.com';
const cloudflareInsights = 'https://static.cloudflareinsights.com';

export default {
  fetch(request, env) {
    const url = new URL(request.url);
    if (!['GET', 'HEAD'].includes(request.method)) {
      return new Response('Method not allowed', { status: 405, headers: { Allow: 'GET, HEAD' } });
    }
    const isLegacyHost = url.hostname === 'trustspan.iamfatness.us';
    const isInsecureCanonical = url.hostname === 'trustspan.app' && url.protocol === 'http:';
    if (isLegacyHost || isInsecureCanonical) {
      url.protocol = 'https:';
      url.hostname = 'trustspan.app';
      url.port = '';
      return Response.redirect(url.href, 308);
    }

    const { pathname } = url;
    if (pathname === '/demo' || pathname === '/demo/cirg' || pathname === '/demo/dashboard' || pathname === '/demo/console' || pathname === '/site-check') {
      url.pathname += '/';
      return Response.redirect(url.href, 308);
    }
    if (!Object.hasOwn(assets, pathname)) return new Response('Not found', { status: 404 });

    const { mime, content, encoding } = assets[pathname];
    const isHtml = mime.startsWith('text/html');
    const isSiteCheck = pathname === '/site-check/';
    const host = isSiteCheck ? url.searchParams.get('host') : null;
    const headers = {
      'Content-Type': mime,
      'Cache-Control': isHtml ? 'public, max-age=300' : 'public, max-age=3600',
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'strict-origin-when-cross-origin',
    };

    if (url.protocol === 'https:' && url.hostname === 'trustspan.app') {
      headers['Strict-Transport-Security'] = 'max-age=31536000';
    }
    if (isSiteCheck) {
      headers['Referrer-Policy'] = 'no-referrer';
      if (host !== null) {
        headers['Cache-Control'] = 'private, no-store';
        headers['X-Robots-Tag'] = 'noindex';
      }
    }
    if (isHtml) {
      const mediaPolicy = pathname === '/evidence/'
        ? `img-src 'self' ${githubAssets}; media-src 'self' ${githubAssets}`
        : "img-src 'self'";
      // Cloudflare injects Web Analytics (beacon from static.cloudflareinsights.com, reporting to /cdn-cgi/rum)
      // and a bot-detection inline script that loads /cdn-cgi/challenge-platform/. Cloudflare copies this
      // per-response nonce onto the inline script it injects, so no 'unsafe-inline' is needed.
      const nonce = btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(16))));
      const scriptPolicy = `script-src 'self' 'nonce-${nonce}' ${cloudflareInsights}; connect-src 'self'`;
      headers['Content-Security-Policy'] =
        `default-src 'none'; ${scriptPolicy}; style-src 'self'; font-src 'self'; ${mediaPolicy}; base-uri 'none'; form-action ${isSiteCheck ? "'self'" : "'none'"}; frame-ancestors 'none'`;
      headers['X-Frame-Options'] = 'DENY';
      headers['Permissions-Policy'] = 'camera=(), geolocation=(), microphone=(), payment=(), usb=()';
    }
    if (request.method === 'HEAD') return new Response(null, { headers });
    if (isSiteCheck) {
      if (host !== null) return siteCheckResponse(content, host, headers, env);
      return new Response(content.replace('__SITE_CHECK_HOST__', '').replace('__SITE_CHECK_INVALID__', '')
        .replace('__SITE_CHECK_ERROR__', '').replace('__SITE_CHECK_RESULTS__', ''), { headers });
    }
    if (encoding === 'utf8') return new Response(content, { headers });
    const bytes = Uint8Array.from(atob(content), character => character.charCodeAt(0));
    const body = encoding === 'gzip'
      ? new Blob([bytes]).stream().pipeThrough(new DecompressionStream('gzip'))
      : bytes;
    return new Response(body, { headers });
  },
};
