const origin = 'https://raw.githubusercontent.com/iamfatness/Trustspan/a17ab028da1b5ce0cce4b17b6381eca3afa37909/site/mark.svg';

export default {
  async fetch(request) {
    const url = new URL(request.url);
    if (url.pathname !== '/') return new Response('Not found', { status: 404 });
    if (request.method !== 'GET') return new Response('Method not allowed', { status: 405, headers: { Allow: 'GET' } });
    const probe = url.searchParams.get('probe');
    if (probe && !/^[a-zA-Z0-9_-]{1,80}$/.test(probe)) return new Response('Invalid probe ID', { status: 400 });

    const upstream = new URL(origin);
    if (probe) upstream.searchParams.set('probe', probe);
    let originStatus = null;
    let fixtureSha256 = null;
    try {
      const response = await fetch(upstream, { cache: 'no-store', redirect: 'manual', signal: AbortSignal.timeout(5000) });
      originStatus = response.status;
      if (response.ok) {
        const hash = await crypto.subtle.digest('SHA-256', await response.arrayBuffer());
        fixtureSha256 = Array.from(new Uint8Array(hash), byte => byte.toString(16).padStart(2, '0')).join('');
      }
    } catch {
      // A failed subrequest leaves the upstream status and fixture fingerprint unknown.
    }

    return Response.json({
      fixture: 'trustspan-https-probe-v1',
      probe,
      edgeTlsVersion: request.cf?.tlsVersion ?? null,
      origin: { hostname: upstream.hostname, httpStatus: originStatus, fixtureSha256 },
    }, { status: fixtureSha256 ? 200 : 502, headers: { 'Cache-Control': 'no-store' } });
  },
};
