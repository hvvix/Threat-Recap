// "Am I affected?": checks a product and version against every CVE in CISA's exploited list, using the version
// ranges in data/affected.json. Everything runs in the browser; what you type is not sent anywhere.
import { check, isVersion, cmp } from './versions.js';

const el = id => document.getElementById(id);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
const link = u => (/^https?:\/\//i.test(u || '') ? esc(u) : '');
const store = { get() { try { return JSON.parse(localStorage.getItem('cih.checks')) || []; } catch { return []; } }, set(v) { try { localStorage.setItem('cih.checks', JSON.stringify(v)); } catch {} } };

// Names people use that differ from the ones in the records.
const ALIAS = [[/forti ?gate/i, ['fortios']], [/palo ?alto (firewall|fw)|globalprotect/i, ['pan-os']], [/net ?scaler|citrix (adc|gateway)/i, ['netscaler adc', 'netscaler gateway', 'citrix adc', 'citrix gateway', 'citrix netscaler', 'citrix application delivery controller']],
  [/(ivanti|pulse) ?connect secure|^ics$/i, ['connect secure', 'ivanti ics']], [/cisco asa\b/i, ['adaptive security appliance']], [/log4shell|log4j\b/i, ['log4j', 'log4j2']], [/^(ms )?exchange$/i, ['exchange server']], [/screen ?connect/i, ['screenconnect']], [/esxi/i, ['esxi']], [/big-?ip/i, ['big-ip']], [/chromium|google chrome|^chrome$/i, ['chrome', 'chromium']]];
const norm = s => String(s).toLowerCase().replace(/[-/']/g, '').replace(/[^a-z0-9.+]+/g, ' ').trim();
const hits = (name, tokens) => { const w = norm(name).split(' '); return tokens.every(t => w.some(x => (/^\d/.test(t) ? x === t : x.startsWith(t)))); };
const fullName = i => (i.p.toLowerCase().startsWith(i.v.toLowerCase()) ? i.p : `${i.v} ${i.p}`);

export function search(items, product) {
  const alts = (ALIAS.find(([re]) => re.test(product.trim()))?.[1] || [product]).map(a => norm(a).split(' ').filter(Boolean)).filter(a => a.length);
  const out = [];
  // A plugin or a hosting variant has its own version numbers, so "WordPress 6.4" must not be compared with them.
  const ADDON = /plug-?in|theme|squared|extension|add-?on/i, addon = ADDON.test(product);
  for (const i of items) {
    if (!addon && ADDON.test(`${i.p} ${i.n}`) && !(i.r || []).some(r => alts.some(t => hits(r.p, t)) && !ADDON.test(r.p))) continue;
    const ranges = (i.r || []).filter(r => (addon || !ADDON.test(r.p)) && alts.some(t => hits(r.p, t)));
    if (ranges.length) { out.push({ i, ranges }); continue; }
    // The CVE is about this product, but its record has no versions for it: report it as "can't tell", never as safe.
    const name = `${fullName(i)}`;
    if (alts.some(t => hits(name, t))) out.push({ i, ranges: i.r && !/multiple/i.test(i.p) ? i.r : [] });
  }
  return out;
}
export function verdict(ranges, version) {
  let unknown = !ranges.length, all = false, yes = null;
  for (const r of ranges) {
    if ((r.a || []).some(a => !a[0] && a[1] === '*')) { all = true; continue; }
    const exact = (r.a || []).length && !r.d && r.a.every(a => a[0] === a[1]);
    const c = check(r, version);
    if (c.r === 'yes') { if (!yes || (c.fix && (!yes.fix || cmp(c.fix, yes.fix) > 0))) yes = c; continue; }
    if (c.r === 'unknown') { unknown = true; continue; }
    // A short list of single versions, or names like "Windows 7", says little about an older or differently written version.
    if (exact && ((/windows/i.test(r.p) && r.a.every(a => a[0].split('.').length < 3)) || (r.a.length < 10 && r.a.some(a => cmp(version, a[0]) < 0)))) unknown = true;
  }
  return yes ? { r: 'yes', ...yes } : all ? { r: 'all' } : { r: unknown ? 'unknown' : 'no' };
}
export function run(items, product, version) {
  const groups = { yes: [], all: [], unknown: [], no: [] };
  for (const { i, ranges } of search(items, product)) { const v = verdict(ranges, version); groups[v.r].push({ i, v }); }
  for (const g of Object.values(groups)) g.sort((a, b) => (b.i.rw || 0) - (a.i.rw || 0) || b.i.d.localeCompare(a.i.d));
  return groups;
}

function resultHtml(g, product, version) {
  const total = g.yes.length + g.all.length + g.unknown.length + g.no.length, P = esc(product), V = esc(version);
  if (!total) return `<div class="panel verdict"><h2>No exploited CVEs found for “${P}”</h2><p>CISA’s list has nothing under that name. Check the spelling, or try a shorter name such as the product without its vendor. This does not mean the product has no vulnerabilities, only that none are on the exploited list.</p></div>`;
  const row = ({ i, v }, last) => `<tr><td class="nowrap"><a href="../cve/${esc(i.id)}.html"><strong>${esc(i.id)}</strong></a>${i.s != null ? `<br><span class="muted">CVSS ${esc(i.s)}</span>` : ''}</td><td>${esc(i.n)}${i.rw ? ' <span class="sev CRITICAL">ransomware</span>' : ''}</td><td>${last(i, v)}</td><td class="nowrap">${esc(i.d)}</td></tr>`;
  const table = (list, head, last) => `<div class="table-wrap"><table class="aff-table"><thead><tr><th>CVE</th><th>What it is</th><th>${head}</th><th>On the list since</th></tr></thead><tbody>${list.map(x => row(x, last)).join('')}</tbody></table></div>`;
  const adv = i => (link(i.u) ? `<a href="${link(i.u)}" rel="noopener nofollow">Vendor advisory</a>` : 'See the CVE page');
  const lastBad = g.yes.map(x => x.v.after).filter(Boolean).sort(cmp).at(-1);
  const fixes = g.yes.map(x => x.v.fix).filter(Boolean).sort(cmp), best = fixes.at(-1), noFix = g.yes.filter(x => !x.v.fix).length;
  const rw = g.yes.filter(x => x.i.rw).length;
  let head;
  if (g.yes.length) head = `<div class="panel verdict bad"><h2>Yes. ${P} ${V} is affected by ${g.yes.length} exploited ${g.yes.length === 1 ? 'vulnerability' : 'vulnerabilities'}</h2><p>${best ? `Update to <strong>${esc(best)}</strong> or later${g.yes.length > 1 && !noFix ? ' to fix all of them' : noFix ? (lastBad && cmp(lastBad, best) < 0 ? ' to be past every affected version' : `. For ${noFix} of them the record names no fixed version, so check the advisory`) : ''}.` : lastBad ? `Update to a version later than <strong>${esc(lastBad)}</strong>. The vendor advisories below name the exact release.` : 'The records don’t name a fixed version, so follow the vendor advisories below.'}${rw ? ` ${rw === g.yes.length && rw > 1 ? 'All of them are' : `${rw} ${rw === 1 ? 'is' : 'are'}`} known to be used by ransomware groups.` : ''}</p></div>`;
  else if (g.all.length || g.unknown.length) head = `<div class="panel verdict warn"><h2>No match, but ${g.all.length + g.unknown.length} could not be checked</h2><p>None of the version ranges we have cover ${P} ${V}. For ${g.all.length + g.unknown.length} exploited ${g.all.length + g.unknown.length === 1 ? 'CVE' : 'CVEs'} the record doesn’t say enough, so check ${g.all.length + g.unknown.length === 1 ? 'it' : 'those'} by hand.</p></div>`;
  else head = `<div class="panel verdict good"><h2>No. ${P} ${V} is outside every affected range</h2><p>We checked ${g.no.length} exploited ${g.no.length === 1 ? 'CVE' : 'CVEs'} for this product. Flaws that are not on CISA’s exploited list are not covered here.</p></div>`;
  const maybe = [...g.all, ...g.unknown];
  return `${head}
${g.yes.length ? `<div class="panel"><h2>Affects your version</h2>${table(g.yes, 'Fixed in', (i, v) => (v.fix ? `<strong>${esc(v.fix)}</strong>` : v.after ? `Later than ${esc(v.after)}. ${adv(i)}` : adv(i)))}</div>` : ''}
${maybe.length ? `<div class="panel"><h2>Check by hand</h2><p class="desc">The records for these list every version, or give no usable version numbers.</p>${maybe.length > 12 ? '<details><summary>Show ' + maybe.length + ' CVEs</summary>' : ''}${table(maybe, 'Where to check', adv)}${maybe.length > 12 ? '</details>' : ''}</div>` : ''}
${g.no.length ? `<details class="panel"><summary>${g.no.length} exploited ${g.no.length === 1 ? 'CVE does' : 'CVEs do'} not affect your version</summary><p class="chips">${g.no.map(x => `<a class="chip cve" href="../cve/${esc(x.i.id)}.html">${esc(x.i.id)}</a>`).join('')}</p></details>` : ''}`;
}

if (typeof document !== 'undefined' && el('aff')) (async () => {
  let D; const out = el('aff-out');
  const load = async () => { D ||= await (await fetch('../data/affected.json')).json(); for (const i of D.items) for (const r of i.r || []) if (r.x) { r.a = [...(r.a || []), ...r.x.map(v => [v, v, 1])]; delete r.x; } return D; };
  const save = (p, v, n) => store.set([{ p, v, n }, ...store.get().filter(x => x.p.toLowerCase() !== p.toLowerCase() || x.v !== v)].slice(0, 30));
  const renderSaved = () => {
    const list = store.get(), box = el('aff-saved'); box.hidden = !list.length; if (!list.length) return;
    box.innerHTML = `<h2>Your saved products</h2><p class="desc">Kept in this browser only and checked again each time you open this page.</p><ul class="saved-checks">${list.map((x, k) => { const n = run(D.items, x.p, x.v).yes.length; return `<li><button type="button" class="linkish" data-k="${k}"><strong>${esc(x.p)}</strong> ${esc(x.v)}</button> <span class="${n ? 'sev CRITICAL' : 'muted'}">${n ? `${n} exploited` : 'none found'}</span>${n > (x.n || 0) ? ` <span class="kev">${n - (x.n || 0)} new</span>` : ''} <button type="button" class="linkish muted" data-del="${k}" aria-label="Remove ${esc(x.p)} ${esc(x.v)}">Remove</button></li>`; }).join('')}</ul>`;
  };
  const go = async (push = true) => {
    const p = el('aff-p').value.trim(), v = el('aff-v').value.trim(), msg = el('aff-msg'); msg.textContent = '';
    if (!p) { msg.textContent = 'Type a product name first.'; el('aff-p').focus(); return; }
    if (!isVersion(v)) { msg.textContent = 'Type a version number, for example 7.4.3.'; el('aff-v').focus(); return; }
    if (/windows/i.test(p) && !/^\d+\.\d+\.\d+/.test(v)) { msg.textContent = 'For Windows, use the full build number, for example 10.0.19045.5011. Run winver, or “cmd /c ver”, to see yours.'; el('aff-v').focus(); return; }
    out.innerHTML = '<p class="muted">Checking…</p>';
    try { await load(); } catch { out.innerHTML = '<div class="empty">The CVE data could not be loaded. Try again in a minute.</div>'; return; }
    const g = run(D.items, p, v);
    const kinds = {}; for (const k of ['yes', 'all', 'unknown', 'no']) for (const x of g[k]) { const n = fullName(x.i); if (!/multiple| and /i.test(n)) kinds[n] = (kinds[n] || 0) + 1; }
    const names = Object.entries(kinds).sort((a, b) => b[1] - a[1]);
    out.innerHTML = `${names.length > 2 ? `<div class="panel"><h2>“${esc(p)}” matches several products</h2><p class="desc">Pick one for a precise answer. The result below covers all of them.</p><div class="chips">${names.slice(0, 14).map(([n, c]) => `<button type="button" class="chip" data-pick="${esc(n)}">${esc(n)} <span class="muted">${c}</span></button>`).join('')}</div></div>` : ''}${resultHtml(g, p, v)}<p><button type="button" class="save" id="aff-save">Save this product</button> <button type="button" class="save" id="aff-link">Copy link to this result</button></p>`;
    el('aff-save').addEventListener('click', e => { save(p, v, g.yes.length); renderSaved(); e.target.textContent = 'Saved'; });
    el('aff-link').addEventListener('click', async e => { try { await navigator.clipboard.writeText(location.href); e.target.textContent = 'Copied'; } catch { e.target.textContent = 'Copy the address from your browser'; } });
    if (push) history.replaceState(null, '', `?product=${encodeURIComponent(p)}&version=${encodeURIComponent(v)}`);
  };
  el('aff').addEventListener('submit', e => { e.preventDefault(); go(); });
  document.addEventListener('click', e => {
    const t = e.target.closest('[data-pick],[data-k],[data-del],[data-try]'); if (!t) return;
    if (t.dataset.pick) { el('aff-p').value = t.dataset.pick; go(); }
    else if (t.dataset.try) { el('aff-p').value = t.dataset.try; el('aff-v').value = ''; el('aff-v').focus(); }
    else if (t.dataset.k) { const x = store.get()[t.dataset.k]; el('aff-p').value = x.p; el('aff-v').value = x.v; go().then(() => save(x.p, x.v, run(D.items, x.p, x.v).yes.length)); }
    else { const l = store.get(); l.splice(+t.dataset.del, 1); store.set(l); renderSaved(); }
  });
  const q = new URLSearchParams(location.search);
  if (q.get('product')) el('aff-p').value = q.get('product');
  if (q.get('version')) { el('aff-v').value = q.get('version'); go(false); }
  try {
    await load();
    const names = [...new Set(D.items.filter(i => !/multiple/i.test(i.p)).map(fullName))].sort((a, b) => a.localeCompare(b));
    el('aff-names').innerHTML = names.map(n => `<option value="${esc(n)}">`).join('');
    renderSaved();
  } catch {}
})();
