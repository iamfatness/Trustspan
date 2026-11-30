const assets = __TRUSTSPAN_ASSETS__;

export default {
  fetch(request) {
    const url = new URL(request.url);
    if (!['GET', 'HEAD'].includes(request.method)) {
      return new Response('Method not allowed', { status: 405, headers: { Allow: 'GET, HEAD' } });
    }
    if (url.hostname === 'trustspan.iamfatness.us') {
      url.protocol = 'https:';
      url.hostname = 'trustspan.app';
      url.port = '';
      return Response.redirect(url.href, 308);
    }

    const { pathname } = url;
    if (!Object.hasOwn(assets, pathname)) return new Response('Not found', { status: 404 });

    const { mime, content, binary } = assets[pathname];
    const headers = {
      'Content-Type': mime,
      'Cache-Control': pathname === '/' ? 'public, max-age=300' : 'public, max-age=3600',
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'strict-origin-when-cross-origin',
    };

    if (request.method === 'HEAD') return new Response(null, { headers });
    const body = binary ? Uint8Array.from(atob(content), character => character.charCodeAt(0)) : content;
    return new Response(body, { headers });
  },
};
