// Threat Recap push subscriptions: a tiny store on Cloudflare Workers + KV.
// The site posts a browser's push subscription here; the GitHub update job reads the list (with a secret
// token) and sends the alerts itself. Nothing else is stored: no IP addresses, no accounts.
//
//   POST /subscribe      { subscription, topics: ["zeroday","kev","stack","breach","exploit","country","major","cve"], vendors: ["Fortinet", ...], cves: ["CVE-2026-1234", ...], country: "SA", tz: "Asia/Riyadh" }
//   POST /unsubscribe    { subscription }
//   GET  /subscriptions          (Authorization: Bearer ADMIN_TOKEN)  -> the list, for the update job
//   DELETE /subscriptions/<id>   (Authorization: Bearer ADMIN_TOKEN)  -> remove an expired one

const TOPICS = ['zeroday', 'kev', 'stack', 'breach', 'exploit', 'country', 'major', 'morning', 'latest', 'cve'];
// Only real browser push services, so the store can't be used to make the update job call arbitrary URLs.
const PUSH_HOSTS = /^(fcm\.googleapis\.com|updates\.push\.services\.mozilla\.com|web\.push\.apple\.com|[a-z0-9-]+\.notify\.windows\.com)$/i;

const allowed = env => (env.ALLOWED_ORIGINS || 'https://threatrecap.com,https://hvvix.github.io').split(',').map(s => s.trim());
const cors = (env, origin) => ({
  'access-control-allow-origin': allowed(env).includes(origin) ? origin : allowed(env)[0],
  'access-control-allow-methods': 'POST, OPTIONS',
  'access-control-allow-headers': 'content-type',
  'access-control-max-age': '86400',
  vary: 'origin',
});
const json = (body, status = 200, headers = {}) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json', ...headers } });
async function idOf(endpoint) {
  const h = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(endpoint));
  return [...new Uint8Array(h)].map(b => b.toString(16).padStart(2, '0')).join('');
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url), origin = req.headers.get('origin') || '';
    if (req.method === 'OPTIONS') return new Response(null, { headers: cors(env, origin) });

    if (req.method === 'POST' && (url.pathname === '/subscribe' || url.pathname === '/unsubscribe')) {
      const h = cors(env, origin);
      if (!allowed(env).includes(origin)) return json({ error: 'origin not allowed' }, 403, h);
      const text = await req.text();
      if (text.length > 8000) return json({ error: 'too large' }, 413, h);
      let body; try { body = JSON.parse(text); } catch { return json({ error: 'bad json' }, 400, h); }
      const sub = body.subscription || {};
      let host; try { host = new URL(sub.endpoint).hostname; } catch { return json({ error: 'bad endpoint' }, 400, h); }
      if (!PUSH_HOSTS.test(host)) return json({ error: 'unknown push service' }, 400, h);
      const id = await idOf(sub.endpoint);
      if (url.pathname === '/unsubscribe') { await env.SUBS.delete(id); return json({ ok: true }, 200, h); }
      if (!sub.keys?.p256dh || !sub.keys?.auth) return json({ error: 'missing keys' }, 400, h);
      // Single CVEs this device follows (topic "cve").
      const cves = [...new Set((Array.isArray(body.cves) ? body.cves : []).filter(c => typeof c === 'string' && /^CVE-\d{4}-\d{4,7}$/.test(c)))].slice(0, 100);
      const topics = [...new Set((body.topics || []).filter(t => TOPICS.includes(t) && (t !== 'cve' || cves.length)))];
      const vendors = (body.vendors || []).filter(v => typeof v === 'string' && v.length <= 60).slice(0, 60);
      const country = /^[A-Z]{2}$/.test(body.country || '') ? body.country : '';
      // Time zone for the morning recap, e.g. 'Asia/Riyadh' (an IANA name; nothing else is accepted).
      const tz = typeof body.tz === 'string' && body.tz.length <= 40 && /^[A-Za-z]+(\/[A-Za-z0-9_+-]+){0,2}$/.test(body.tz) ? body.tz : '';
      if (!topics.length) { await env.SUBS.delete(id); return json({ ok: true, removed: true, cves: 0 }, 200, h); }
      await env.SUBS.put(id, JSON.stringify({ sub: { endpoint: sub.endpoint, keys: { p256dh: sub.keys.p256dh, auth: sub.keys.auth } }, topics, vendors, ...(cves.length ? { cves } : {}), country, tz, at: Date.now() }));
      return json({ ok: true, cves: cves.length }, 200, h);
    }

    const authed = env.ADMIN_TOKEN && req.headers.get('authorization') === `Bearer ${env.ADMIN_TOKEN}`;
    if (url.pathname === '/subscriptions' && req.method === 'GET') {
      if (!authed) return json({ error: 'unauthorized' }, 401);
      const out = []; let cursor;
      do {
        const page = await env.SUBS.list({ cursor });
        for (const k of page.keys) { const v = await env.SUBS.get(k.name, 'json'); if (v) out.push({ id: k.name, ...v }); }
        cursor = page.list_complete ? null : page.cursor;
      } while (cursor);
      return json(out);
    }
    if (url.pathname.startsWith('/subscriptions/') && req.method === 'DELETE') {
      if (!authed) return json({ error: 'unauthorized' }, 401);
      await env.SUBS.delete(url.pathname.split('/').pop());
      return json({ ok: true });
    }
    if (url.pathname === '/') return new Response('Threat Recap push service', { headers: { 'content-type': 'text/plain' } });
    return json({ error: 'not found' }, 404);
  },
};
