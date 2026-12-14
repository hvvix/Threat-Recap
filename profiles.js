// Background profiles for the threat-actor pages, so a group that is quiet in the news (Anonymous Sudan,
// whose leaders were charged in 2024) still gets a useful page. From the MISP threat-actor galaxy
// (github.com/MISP/misp-galaxy, CC0): description, suspected sponsor, victim countries, target sectors,
// kinds of attacks and references. Matched to actors.js by name and aliases. Downloaded at most once a
// week into cache/actor-profiles.json; a failed download keeps the last copy.
// Run on its own with `node profiles.js "Anonymous Sudan"` to print one profile.

import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ACTOR_INFO } from './actors.js';

const DAY = 864e5;
const URL = 'https://raw.githubusercontent.com/MISP/misp-galaxy/main/clusters/threat-actor.json';
const norm = s => String(s).toLowerCase().replace(/[^a-z0-9]/g, '');
const uniq = a => { const seen = new Set(); return [].concat(a || []).map(x => String(x).trim()).filter(x => x && !seen.has(x.toLowerCase()) && seen.add(x.toLowerCase())); };
const http = u => /^https?:\/\//i.test(u);

export function buildProfiles(galaxy, actors = ACTOR_INFO) {
  const idx = new Map();
  for (const v of galaxy.values || []) for (const n of [v.value, ...(v.meta?.synonyms || [])]) {
    const k = norm(n); if (k.length >= 3 && !idx.has(k)) idx.set(k, v);
  }
  const out = {};
  for (const a of actors) {
    // The first of our own names that MISP knows: the canonical name first, then aliases in order.
    const v = [a.name, ...a.aliases].map(n => idx.get(norm(n))).find(Boolean); if (!v) continue;
    const m = v.meta || {};
    out[a.name] = {
      misp: v.value,
      d: String(v.description || '').replace(/\s+/g, ' ').trim().slice(0, 1200),
      sponsor: uniq(m['cfr-suspected-state-sponsor']).join(', '),
      country: uniq([].concat(m.country || [])).join(', '),
      victims: uniq([...(m['cfr-suspected-victims'] || []), ...(m['suspected-victims'] || [])]).slice(0, 25),
      sectors: uniq([...(m['cfr-target-category'] || []), ...(m['targeted-sector'] || [])]).slice(0, 15),
      types: uniq(m['cfr-type-of-incident']).slice(0, 6),
      motive: uniq([].concat(m.motive || [])).join(', '),
      since: String(m.since || '').slice(0, 20),
      also: uniq(m.synonyms).filter(s => !a.aliases.some(x => norm(x) === norm(s))).slice(0, 12),
      refs: uniq(m.refs).filter(http).slice(0, 8),
    };
  }
  return out;
}

export async function loadProfiles({ root, log = () => {}, now = Date.now() }) {
  const file = path.join(root, 'cache', 'actor-profiles.json');
  let cache = null;
  try { cache = JSON.parse(await fs.readFile(file, 'utf8')); } catch {}
  if (cache && now - (cache.ck || 0) < 7 * DAY && Object.keys(cache.p || {}).length) return cache.p;
  try {
    const r = await fetch(URL, { headers: { 'user-agent': 'ThreatRecap/1.0 (+https://threatrecap.com/)' }, signal: AbortSignal.timeout(120000) });
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    cache = { ck: now, p: buildProfiles(await r.json()) };
    await fs.writeFile(file, JSON.stringify(cache));
    log(`Actor profiles: ${Object.keys(cache.p).length} of ${ACTOR_INFO.length} actors found in the MISP galaxy`);
  } catch (e) {
    log('Actor profiles download failed, keeping the last copy:', e.message);
    if (cache) { cache.ck = now - 6 * DAY; await fs.writeFile(file, JSON.stringify(cache)).catch(() => {}); }
  }
  return cache?.p || {};
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const p = await loadProfiles({ root: path.dirname(fileURLToPath(import.meta.url)), log: console.log });
  console.log(JSON.stringify(p[process.argv[2] || 'Anonymous Sudan'] || 'not found', null, 1));
}
