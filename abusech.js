// Live threat feeds from abuse.ch for the IOCs and Malware sections. Called from build.js; writes
// public/data/abusech.json. Free, but since October 2026 every abuse.ch API and export needs a key:
//
//   ABUSECH_AUTH_KEY=...   a free Auth-Key from https://auth.abuse.ch/ (docs/SETUP.md has the steps).
//                          Without it nothing is fetched: the last snapshot (cache/abusech.json) is
//                          reused for up to 2 days, then the feeds disappear from the site.
//
//   ThreatFox      fresh IOCs (IPs, domains, URLs, hashes) labelled by malware family
//   URLhaus        URLs currently serving malware
//   MalwareBazaar  newly shared malware samples
//
// Each feed is fetched on its own, so one failing call keeps the previous copy of that feed.
// Values are malicious: the site shows them as defanged text, never as links.

import fs from 'node:fs/promises';
import path from 'node:path';

const DAY = 864e5;
const KEEP_STALE = 2 * DAY;
const LIST = 300;            // rows kept per feed (newest first)

// abuse.ch dates look like "2026-11-29 07:00:00 UTC" (MalwareBazaar leaves the zone off; it is UTC too).
const ms = v => { const t = Date.parse(String(v || '').replace(' UTC', '').replace(' ', 'T') + 'Z'); return Number.isFinite(t) ? t : null; };
const tagList = v => (Array.isArray(v) ? v : typeof v === 'string' ? v.split(',') : []).map(x => String(x).trim()).filter(Boolean).slice(0, 6);
const top = (list, n = 15) => Object.entries(list.reduce((m, k) => (k ? ((m[k] = (m[k] || 0) + 1), m) : m), {})).sort((a, b) => b[1] - a[1]).slice(0, n);

async function call(key, url, body, form = false) {
  const r = await fetch(url, {
    method: body ? 'POST' : 'GET',
    headers: { 'Auth-Key': key, accept: 'application/json', ...(body ? { 'content-type': form ? 'application/x-www-form-urlencoded' : 'application/json' } : {}), 'user-agent': 'ThreatRecap/1.0 (+https://threatrecap.com/)' },
    body: !body ? undefined : form ? new URLSearchParams(body).toString() : JSON.stringify(body),
    signal: AbortSignal.timeout(45000),
  });
  const j = await r.json().catch(() => null);
  if (!r.ok || !j) throw new Error(`HTTP ${r.status}${j?.error ? ` ${j.error}` : ''}`);
  return j;
}

const FEEDS = {
  // [value, type, threat, malware family, confidence %, first seen, tags, ThreatFox id]
  threatfox: async key => {
    const j = await call(key, 'https://threatfox-api.abuse.ch/api/v1/', { query: 'get_iocs', days: 1 });
    if (j.query_status !== 'ok' && j.query_status !== 'no_result') throw new Error(j.query_status || 'bad answer');
    const rows = (Array.isArray(j.data) ? j.data : []).map(x => [String(x.ioc || ''), x.ioc_type || '', x.threat_type_desc || x.threat_type || '', x.malware_printable || '', +x.confidence_level || 0, ms(x.first_seen), tagList(x.tags), x.id || null])
      .filter(r => r[0] && r[5]).sort((a, b) => b[5] - a[5]);
    return { total: rows.length, families: top(rows.map(r => r[3]).filter(f => f && !/^unknown/i.test(f))), types: top(rows.map(r => r[1]), 8), rows: rows.slice(0, LIST) };
  },
  // [url, online/offline, threat, first seen, tags, host, URLhaus link]
  urlhaus: async key => {
    const j = await call(key, `https://urlhaus-api.abuse.ch/v1/urls/recent/limit/${LIST}/`);
    if (j.query_status !== 'ok' && j.query_status !== 'no_results') throw new Error(j.query_status || 'bad answer');
    const rows = (j.urls || []).map(x => [String(x.url || ''), x.url_status || '', x.threat || '', ms(x.date_added), tagList(x.tags), x.host || '', x.urlhaus_reference || ''])
      .filter(r => r[0] && r[3]).sort((a, b) => b[3] - a[3]);
    return { total: rows.length, online: rows.filter(r => r[1] === 'online').length, tags: top(rows.flatMap(r => r[4])), rows };
  },
  // [sha256, file name, file type, malware family, first seen, tags, origin country]
  bazaar: async key => {
    const j = await call(key, 'https://mb-api.abuse.ch/api/v1/', { query: 'get_recent', selector: '100' }, true);
    if (j.query_status !== 'ok') throw new Error(j.query_status || 'bad answer');
    const rows = (j.data || []).map(x => [String(x.sha256_hash || ''), x.file_name || '', x.file_type || '', x.signature || '', ms(x.first_seen), tagList(x.tags), x.origin_country || ''])
      .filter(r => /^[a-f0-9]{64}$/i.test(r[0]) && r[4]).sort((a, b) => b[4] - a[4]);
    return { total: rows.length, families: top(rows.map(r => r[3]).filter(Boolean)), types: top(rows.map(r => r[2]), 8), rows };
  },
};

export async function buildAbuse({ root, log = console.log }) {
  const cacheFile = path.join(root, 'cache', 'abusech.json'), out = path.join(root, 'public', 'data', 'abusech.json');
  let prev = null; try { prev = JSON.parse(await fs.readFile(cacheFile, 'utf8')); } catch {}
  const key = (process.env.ABUSECH_AUTH_KEY || '').trim();
  const now = Date.now();
  let snap = prev;
  if (!key) log('abuse.ch feeds: skipped (no ABUSECH_AUTH_KEY)');
  else {
    const parts = { ...(prev?.parts || {}) }, at = { ...(prev?.at || {}) }, failed = [];
    await Promise.all(Object.entries(FEEDS).map(async ([k, fn]) => {
      try { parts[k] = await fn(key); at[k] = now; } catch (e) { failed.push(`${k} (${e.message})`); }
    }));
    const okCount = Object.keys(FEEDS).length - failed.length;
    log(`abuse.ch feeds: ${okCount}/${Object.keys(FEEDS).length}${failed.length ? '; failed: ' + failed.join(', ') : ''}`);
    if (okCount) snap = { generated: now, parts, at };
    if (snap) for (const k of Object.keys(snap.parts)) if (now - (snap.at[k] || 0) > KEEP_STALE) { delete snap.parts[k]; delete snap.at[k]; }
    if (snap) { await fs.mkdir(path.dirname(cacheFile), { recursive: true }); await fs.writeFile(cacheFile, JSON.stringify(snap)); }
  }
  if (snap && Object.keys(snap.parts || {}).length && now - snap.generated < KEEP_STALE) {
    await fs.writeFile(out, JSON.stringify({ ...snap.parts, at: snap.at, generated: snap.generated }));
    return true;
  }
  await fs.rm(out, { force: true }).catch(() => {});
  return false;
}
