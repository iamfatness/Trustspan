const assets = __TRUSTSPAN_ASSETS__;
const mime = {
  '/': 'text/html; charset=utf-8',
  '/style.css': 'text/css; charset=utf-8',
  '/site.js': 'text/javascript; charset=utf-8',
  '/mark.svg': 'image/svg+xml',
  '/bridge.png': 'image/png',
};

export default {
  fetch(request) {
    const { pathname } = new URL(request.url);
    if (!['GET', 'HEAD'].includes(request.method)) {
      return new Response('Method not allowed', { status: 405, headers: { Allow: 'GET, HEAD' } });
    }
    if (!Object.hasOwn(assets, pathname)) return new Response('Not found', { status: 404 });
    const headers = {
      'Content-Type': mime[pathname],
      'Cache-Control': pathname === '/' ? 'public, max-age=300' : 'public, max-age=3600',
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'strict-origin-when-cross-origin',
    };
    const body = request.method === 'HEAD' ? null : pathname === '/bridge.png'
      ? Uint8Array.fromBase64(assets[pathname]) : assets[pathname];
    return new Response(body, { headers });
  },
};
