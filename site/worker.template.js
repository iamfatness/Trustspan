const assets = __TRUSTSPAN_ASSETS__;
const githubAssets = 'https://github.com https://release-assets.githubusercontent.com https://objects.githubusercontent.com';

export default {
  fetch(request) {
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
    if (pathname === '/demo' || pathname === '/demo/cirg' || pathname === '/demo/dashboard') {
      url.pathname += '/';
      return Response.redirect(url.href, 308);
    }
    if (!Object.hasOwn(assets, pathname)) return new Response('Not found', { status: 404 });

    const { mime, content, encoding } = assets[pathname];
    const isHtml = mime.startsWith('text/html');
    const headers = {
      'Content-Type': mime,
      'Cache-Control': isHtml ? 'public, max-age=300' : 'public, max-age=3600',
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'strict-origin-when-cross-origin',
    };

    if (url.protocol === 'https:' && url.hostname === 'trustspan.app') {
      headers['Strict-Transport-Security'] = 'max-age=31536000';
    }
    if (isHtml) {
      const mediaPolicy = pathname === '/evidence/'
        ? `img-src 'self' ${githubAssets}; media-src 'self' ${githubAssets}`
        : "img-src 'self'";
      const isDemo = pathname === '/demo/' || pathname === '/demo/cirg/' || pathname === '/demo/dashboard/';
      const scriptPolicy = isDemo ? "script-src 'self'; connect-src 'self'" : "script-src 'none'";
      headers['Content-Security-Policy'] =
        `default-src 'none'; ${scriptPolicy}; style-src 'self'; font-src 'self'; ${mediaPolicy}; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`;
      headers['X-Frame-Options'] = 'DENY';
      headers['Permissions-Policy'] = 'camera=(), geolocation=(), microphone=(), payment=(), usb=()';
    }
    if (request.method === 'HEAD') return new Response(null, { headers });
    if (encoding === 'utf8') return new Response(content, { headers });
    const bytes = Uint8Array.from(atob(content), character => character.charCodeAt(0));
    const body = encoding === 'gzip'
      ? new Blob([bytes]).stream().pipeThrough(new DecompressionStream('gzip'))
      : bytes;
    return new Response(body, { headers });
  },
};
