// "How to detect it": free, public detection and scanning content for each CVE, so the CVE panel can
// link straight to the right file instead of a search page. Called from build.js; nothing to set up.
//
//   Nuclei templates   projectdiscovery/nuclei-templates (its cves.json index): scan for the bug
//   Sigma rules        SigmaHQ/sigma (file names with a CVE ID): detect exploitation in your logs
//   Metasploit         rapid7/metasploit-framework (modules_metadata_base.json): test it yourself
//
// The three indexes are downloaded at most once a day into cache/detect.json; if a download fails the
// previous copy is kept. GITHUB_TOKEN (set in GitHub Actions) is only used for the Sigma file list.

import fs from 'node:fs/promises';
import path from 'node:path';

const DAY = 864e5;
const UA = 'ThreatRecap/1.0 (+https://threatrecap.com/)';
const CVE_RE = /CVE[-_](\d{4})[-_](\d{4,7})/i;
const cveOf = s => { const m = String(s).match(CVE_RE); return m ? `CVE-${m[1]}-${m[2]}` : null; };

async function get(url, { json = true, headers = {}, timeout = 120000 } = {}) {
  const r = await fetch(url, { headers: { 'user-agent': UA, ...headers }, signal: AbortSignal.timeout(timeout) });
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  return json ? r.json() : r.text();
}

// One JSON object per line: {"ID":"CVE-…","Info":{"Name":…,"Severity":…},"file_path":"http/cves/…"}
async function nuclei() {
  const text = await get('https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/cves.json', { json: false });
  const out = {};
  for (const line of text.split('\n')) {
    if (!line.trim()) continue;
    try {
      const t = JSON.parse(line), id = cveOf(t.ID);
      if (id && t.file_path) (out[id] ||= []).push([t.Info?.Name || id, t.file_path, t.Info?.Severity || '']);
    } catch {}
  }
  return out;
}

// Rule titles live inside the files; the file name says enough ("web_cve_2014_6287_hfs_rce" → "HFS RCE").
const PLATFORM = { win: 'Windows', lnx: 'Linux', macos: 'macOS', web: 'Web logs', proxy: 'Proxy logs', net: 'Network', cloud: 'Cloud', azure: 'Azure', aws: 'AWS', gcp: 'Google Cloud', m365: 'Microsoft 365', okta: 'Okta', zeek: 'Zeek', fortinet: 'Fortinet', paloalto: 'Palo Alto', cisco: 'Cisco' };
const ruleTitle = file => {
  const parts = file.replace(/\.yml$/, '').split('_');
  const where = parts.map(w => PLATFORM[w.toLowerCase()]).find(Boolean) || (parts.includes('proc') ? 'Process creation' : '');
  const words = parts.filter(w => !PLATFORM[w.toLowerCase()] && !/^(cve|\d+|or|and|proc|creation|file|event|connection|registry|set|exploit|exploitation|susp|attempt|security|application|auditd)$/i.test(w));
  let what = words.join(' ').replace(/\b(rce|sqli|xss|ssrf|lfi|hfs|ldap|smb|rdp|iis|vpn|api|sql|adcs|lsass|af|alg|rest|wp)\b/gi, w => w.toUpperCase());
  what = what ? what[0].toUpperCase() + what.slice(1) : 'Exploitation attempt';
  return where ? `${where}: ${what}` : what;
};
async function sigma(token) {
  const url = 'https://api.github.com/repos/SigmaHQ/sigma/git/trees/master?recursive=1', accept = 'application/vnd.github+json';
  let d;
  try { d = await get(url, { headers: { accept, ...(token ? { authorization: `Bearer ${token}` } : {}) } }); }
  catch (e) { if (!token) throw e; d = await get(url, { headers: { accept } }); }     // a bad token: try without one
  return sigmaFromPaths((d.tree || []).filter(f => f.type === 'blob').map(f => f.path));
}
export function sigmaFromPaths(paths) {
  const out = {};
  for (const p of paths) {
    if (!p.endsWith('.yml') || !/^rules/.test(p)) continue;   // skip tests and regression data
    const id = cveOf(p); if (!id) continue;
    (out[id] ||= []).push([ruleTitle(p.split('/').pop()), p]);
  }
  return out;
}

async function metasploit() {
  const d = await get('https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json', { timeout: 180000 });
  const out = {};
  for (const m of Object.values(d)) {
    for (const ref of m.references || []) {
      const id = /^CVE-/i.test(ref) ? cveOf(ref) : null; if (!id) continue;
      const list = (out[id] ||= []);
      if (!list.some(x => x[1] === m.fullname)) list.push([m.name, m.fullname, m.type, m.rank]);
    }
  }
  return out;
}

export async function loadDetections({ root, log = () => {}, now = Date.now() }) {
  const file = path.join(root, 'cache', 'detect.json');
  let cache = {};
  try { cache = JSON.parse(await fs.readFile(file, 'utf8')); } catch {}
  const parts = { nuclei: () => nuclei(), sigma: () => sigma(process.env.GITHUB_TOKEN), msf: () => metasploit() };
  let changed = false;
  for (const [k, fn] of Object.entries(parts)) {
    if (cache[k] && now - (cache[k].ck || 0) < DAY) continue;
    try { cache[k] = { ck: now, map: await fn() }; changed = true; }
    catch (e) { log(`Detection (${k}) failed, keeping the last copy:`, e.message); if (cache[k]) cache[k].ck = now - DAY + 3 * 36e5; }   // retry in ~3 h
  }
  if (changed) await fs.writeFile(file, JSON.stringify(cache));
  return {
    nuclei: cache.nuclei?.map || {}, sigma: cache.sigma?.map || {}, msf: cache.msf?.map || {},
  };
}

// The per-CVE block published in cves.json: only for the CVEs the site shows, short lists.
export function detectionsFor(ids, maps) {
  const det = {};
  for (const id of ids) {
    const n = maps.nuclei[id], s = maps.sigma[id], m = maps.msf[id];
    if (!n && !s && !m) continue;
    det[id] = {
      ...(n ? { n: n.slice(0, 3) } : {}),
      ...(s ? { s: s.slice(0, 4) } : {}),
      ...(m ? { m: m.slice(0, 3).map(x => [x[0], x[1], x[2]]) } : {}),
    };
  }
  return det;
}
