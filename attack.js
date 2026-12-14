// MITRE ATT&CK: the techniques MITRE has documented for each threat group (G-numbers in actors.js).
// These are confirmed by MITRE from public reporting, unlike the keyword guesses on stories (taxonomy.js).
// Downloads the Enterprise ATT&CK bundle (about 50 MB) at most once a week and keeps only the small
// group → techniques table in cache/attack.json. A failed download keeps the last copy.
// Run on its own with `node attack.js G0007` to print one group.

import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const DAY = 864e5;
const URL = 'https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json';
// Kill-chain order, for grouping a group's techniques the way MITRE's matrix does.
export const TACTICS = [
  ['reconnaissance', 'Reconnaissance'], ['resource-development', 'Resource development'], ['initial-access', 'Initial access'],
  ['execution', 'Execution'], ['persistence', 'Persistence'], ['privilege-escalation', 'Privilege escalation'],
  ['stealth', 'Stealth'], ['defense-impairment', 'Defense impairment'], ['defense-evasion', 'Defense evasion'], ['credential-access', 'Credential access'], ['discovery', 'Discovery'],
  ['lateral-movement', 'Lateral movement'], ['collection', 'Collection'], ['command-and-control', 'Command and control'],
  ['exfiltration', 'Exfiltration'], ['impact', 'Impact'],
];

// MITRE descriptions carry "(Citation: …)" markers and [markdown](links); keep the plain text.
const cleanDesc = t => String(t || '').replace(/\(Citation:[^)]*\)/g, '').replace(/\[([^\]]+)\]\([^)]*\)/g, '$1').replace(/<[^>]+>/g, '').replace(/[ \t]+([.,;])/g, '$1').replace(/[ \t]{2,}/g, ' ').trim().slice(0, 1500);
const extId = o => (o.external_references || []).find(r => r.source_name === 'mitre-attack')?.external_id;

export function parseAttack(bundle) {
  const objs = bundle.objects || [];
  const live = o => !o.revoked && !o.x_mitre_deprecated;
  const tech = {}, groups = {};
  for (const o of objs) if (o.type === 'attack-pattern' && live(o)) {
    const id = extId(o); if (!id) continue;
    tech[o.id] = [id, o.name, (o.kill_chain_phases || []).filter(k => k.kill_chain_name === 'mitre-attack').map(k => k.phase_name)];
  }
  // Sub-techniques read better with their parent: "Acquire Infrastructure: Domains", not "Domains".
  const parent = Object.fromEntries(Object.values(tech).filter(t => !t[0].includes('.')).map(t => [t[0], t[1]]));
  for (const t of Object.values(tech)) { const p = t[0].includes('.') && parent[t[0].split('.')[0]]; if (p) t[1] = `${p}: ${t[1]}`; }
  const sets = {};
  for (const o of objs) if (o.type === 'intrusion-set' && live(o)) { const id = extId(o); if (id) sets[o.id] = { id, name: o.name, d: cleanDesc(o.description), first: o.first_seen || null, last: o.last_seen || null }; }
  for (const o of objs) {
    if (o.type !== 'relationship' || o.relationship_type !== 'uses' || !live(o)) continue;
    const g = sets[o.source_ref], t = tech[o.target_ref]; if (!g || !t) continue;
    const list = (groups[g.id] ||= { name: g.name, d: g.d, t: [] }).t;
    if (!list.some(x => x[0] === t[0])) list.push(t);
  }
  for (const g of Object.values(sets)) groups[g.id] ||= { name: g.name, d: g.d, t: [] };
  for (const g of Object.values(groups)) g.t.sort((a, b) => a[0].localeCompare(b[0]));
  const version = objs.find(o => o.type === 'x-mitre-collection')?.x_mitre_version || '';
  return { version, groups };
}

export async function loadAttack({ root, log = () => {}, now = Date.now() }) {
  const file = path.join(root, 'cache', 'attack.json');
  let cache = null;
  try { cache = JSON.parse(await fs.readFile(file, 'utf8')); } catch {}
  if (cache && now - (cache.ck || 0) < 7 * DAY) return cache;
  try {
    const r = await fetch(URL, { headers: { 'user-agent': 'ThreatRecap/1.0 (+https://threatrecap.com/)' }, signal: AbortSignal.timeout(180000) });
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    cache = { ck: now, ...parseAttack(await r.json()) };
    await fs.writeFile(file, JSON.stringify(cache));
    log(`MITRE ATT&CK${cache.version ? ` v${cache.version}` : ''}: techniques for ${Object.keys(cache.groups).length} groups`);
  } catch (e) {
    log('MITRE ATT&CK download failed, keeping the last copy:', e.message);
    if (cache) { cache.ck = now - 6 * DAY; await fs.writeFile(file, JSON.stringify(cache)).catch(() => {}); }   // retry tomorrow
  }
  return cache || { groups: {} };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const a = await loadAttack({ root: path.dirname(fileURLToPath(import.meta.url)), log: console.log });
  const g = a.groups[process.argv[2] || 'G0007'];
  console.log(g ? `${g.name}: ${g.t.length} techniques\n${g.t.map(t => `${t[0]} ${t[1]} (${t[2].join(', ')})`).join('\n')}` : 'not found');
}
