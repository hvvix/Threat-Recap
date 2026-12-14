// Security headers for a static site on GitHub Pages, which can't send real HTTP headers: a
// Content-Security-Policy and a Referrer-Policy as <meta> tags in every HTML page under public/.
// The few inline scripts (theme switch, start-up error message) are allowed by their SHA-256 hash,
// recomputed on every run, so editing one never breaks the page. Safe to run any number of times.
// Called at the end of build.js; run alone with `node csp.js`.
// PUSH_API (the push-alert Worker's address) is added to connect-src when it is set.
import fs from 'node:fs/promises';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const META_RE = /<meta http-equiv="Content-Security-Policy"[^>]*>(<meta name="referrer"[^>]*>)?/i;
const INLINE_RE = /<script(?![^>]*\bsrc=)([^>]*)>([\s\S]*?)<\/script>/gi;

const origin = u => { try { return new URL(u).origin; } catch { return ''; } };

export function policy(hashes, { pushApi = '' } = {}) {
  const push = origin(pushApi);
  return [
    "default-src 'self'",
    `script-src 'self' ${[...hashes].sort().map(h => `'sha256-${h}'`).join(' ')} https://gc.zgo.at`.replace(/\s+/g, ' '),
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
    "font-src 'self' https://fonts.gstatic.com",
    "img-src 'self' https: data:",
    `connect-src 'self' https://*.goatcounter.com${push ? ` ${push}` : ''}`,
    "frame-src 'self'",
    "worker-src 'self'", "manifest-src 'self'", "object-src 'none'", "base-uri 'self'",
    "form-action 'self' https://buttondown.com",
    'upgrade-insecure-requests',
  ].join('; ');
}

export function withCsp(html, opts) {
  const hashes = new Set();
  for (const [, attrs, body] of html.matchAll(INLINE_RE)) {
    if (/type=["']?application\/(ld\+)?json/i.test(attrs)) continue;   // data blocks are never run
    hashes.add(crypto.createHash('sha256').update(body, 'utf8').digest('base64'));
  }
  const tag = `<meta http-equiv="Content-Security-Policy" content="${policy(hashes, opts)}"><meta name="referrer" content="strict-origin-when-cross-origin">`;
  if (META_RE.test(html)) return html.replace(META_RE, tag);
  return html.replace(/<meta charset="utf-8">/i, m => m + tag);
}

async function* htmlFiles(dir) {
  for (const e of await fs.readdir(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) { if (e.name !== 'data' && e.name !== 'icons' && e.name !== 'flags') yield* htmlFiles(p); }
    else if (e.name.endsWith('.html')) yield p;
  }
}

export async function applyCsp(pub, opts = {}) {
  let n = 0;
  for await (const f of htmlFiles(pub)) {
    const html = await fs.readFile(f, 'utf8');
    if (!/<meta charset="utf-8">/i.test(html)) continue;   // fragments, e.g. email bodies
    const out = withCsp(html, opts);
    if (out !== html) { await fs.writeFile(f, out); n++; }
  }
  return n;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const root = path.dirname(fileURLToPath(import.meta.url));
  applyCsp(path.join(root, 'public'), { pushApi: process.env.PUSH_API || '' }).then(n => console.log(`CSP: updated ${n} pages`));
}
