// Top bar behaviour on every page except the home page: theme, search with suggestions, shortcuts, and the
// breaking-news bar. The home page has its own, fuller version of these in app.js.
(() => {
const { up, hide = '' } = document.body.dataset, $ = q => document.querySelector(q);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

// ----- theme: the same saved choice as the home page -----
const root = document.documentElement, saved = () => { try { const t = localStorage.getItem('cih.theme'); return t === 'light' || t === 'dark' ? t : 'system'; } catch { return 'system'; } };
function theme(mode, store) {
  if (mode === 'system') delete root.dataset.theme; else root.dataset.theme = mode;
  if (store) try { mode === 'system' ? localStorage.removeItem('cih.theme') : localStorage.setItem('cih.theme', mode); } catch {}
  for (const b of document.querySelectorAll('[data-theme-set]')) b.setAttribute('aria-pressed', b.dataset.themeSet === mode);
}
theme(saved());
document.addEventListener('click', e => { const b = e.target.closest('[data-theme-set]'); if (b) theme(b.dataset.themeSet, true); });
addEventListener('storage', e => { if (e.key === 'cih.theme') theme(saved()); });
addEventListener('pageshow', e => { if (e.persisted) theme(saved()); });

// ----- buttons whose panels live on the home page -----
for (const [id, what] of [['palette-btn', 'palette'], ['lang-btn', 'lang'], ['settings-btn', 'settings'], ['help-btn', 'help']]) $(`#${id}`)?.addEventListener('click', () => { location.href = `${up}?open=${what}`; });

// ----- search: Enter searches the news on the home page, suggestions jump to a profile or a CVE -----
const q = $('#q'), form = q.form, clear = $('#q-clear'), hint = $('#kbd-slash');
let names = null, at = -1, box = null;
const load = () => names ||= fetch(`${up}data/meta.json`).then(r => r.json()).then(m => [
  ...(m.actors || []).map(a => ['Threat actor', a.n, `actors/${a.sl}.html`, a.al]), ...(m.vendors || []).map(v => ['Vendor', v.n, `vendors/${v.sl}.html`]),
  ...(m.groups || []).map(g => ['Ransomware group', g.n, `groups/${g.sl}.html`]), ...(m.products || []).filter(p => p.sl).map(p => ['Product', p.n, `products/${p.sl}.html`]),
  ...(m.timelines || []).map(t => ['Timeline', t.n, `timelines/${t.id}.html`]),
]).catch(() => { names = null; return []; });
const close = () => { if (box) box.hidden = true; at = -1; q.setAttribute('aria-expanded', 'false'); };
const cveOf = v => (v.trim().match(/^(?:cve[- ]?)?(\d{4}-\d{4,7})$/i) || [])[1];
async function suggest() {
  const text = q.value.trim(); clear.hidden = !text; hint.hidden = !!text;
  if (text.length < 2) return close();
  const all = await load(); if (q.value.trim() !== text) return;
  const norm = s => s.toLowerCase().replace(/[-_]/g, ' '), t = norm(text), id = cveOf(text);
  const found = id ? [] : all.map(x => ({ x, at: Math.min(...[x[1], ...(x[3] || [])].map(n => { const i = norm(n).indexOf(t); return i < 0 ? 99 : i === 0 ? 0 : 1; })) })).filter(r => r.at < 99).sort((a, b) => a.at - b.at).slice(0, 7).map(r => r.x);
  if (!box) { box = document.createElement('div'); box.id = 'q-suggest'; box.className = 'suggest'; box.setAttribute('role', 'listbox'); form.append(box); q.setAttribute('aria-controls', 'q-suggest'); }
  box.innerHTML = `${id ? `<a class="sg" href="${up}?tab=cves#CVE-${id}"><span class="sg-main"><strong>CVE-${id}</strong></span><span class="sg-meta">open details</span></a>` : ''}${found.map(([kind, n, href]) => `<a class="sg" href="${up}${esc(href)}"><span class="sg-main"><span class="sg-kind">${kind}</span> <strong>${esc(n)}</strong></span></a>`).join('')}<a class="sg" href="${up}?q=${encodeURIComponent(text)}"><span class="sg-main">Search all stories for “${esc(text)}”</span></a>`;
  at = -1; box.hidden = false; q.setAttribute('aria-expanded', 'true');
}
let timer;
q.addEventListener('input', () => { clearTimeout(timer); timer = setTimeout(suggest, 120); });
q.addEventListener('focus', () => { load(); if (q.value.trim()) suggest(); });
q.addEventListener('keydown', e => {
  const rows = box && !box.hidden ? [...box.querySelectorAll('.sg')] : [];
  if ((e.key === 'ArrowDown' || e.key === 'ArrowUp') && rows.length) {
    e.preventDefault(); at = (at + (e.key === 'ArrowDown' ? 1 : at < 0 ? 0 : -1) + rows.length) % rows.length;
    rows.forEach((r, i) => r.classList.toggle('on', i === at)); rows[at].scrollIntoView({ block: 'nearest' });
  } else if (e.key === 'Escape') close();
  else if (e.key === 'Enter' && rows[at]) { e.preventDefault(); rows[at].click(); }
});
form.addEventListener('submit', e => { const id = cveOf(q.value); if (id || !q.value.trim()) { e.preventDefault(); if (id) location.href = `${up}?tab=cves#CVE-${id}`; } });
clear.addEventListener('click', () => { q.value = ''; suggest(); q.focus(); });
document.addEventListener('click', e => { if (!e.target.closest('.search')) close(); });
document.addEventListener('keydown', e => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); location.href = `${up}?open=palette`; }
  else if (e.key === '/' && !e.ctrlKey && !e.metaKey && !e.altKey && !e.target.closest('input, textarea, select')) { e.preventDefault(); q.focus(); q.select(); }
});

// ----- breaking-news bar -----
if (!hide.split(' ').includes('ticker')) fetch(`${up}data/ticker.json`).then(r => (r.ok ? r.json() : null)).then(T => T && window.TRTicker?.show(T, {
  link: i => (i.sid ? { href: `${up}?story=${encodeURIComponent(i.sid)}` } : i.cve ? { href: `${up}?tab=cves#${i.cve}` } : null),
})).catch(() => {});
})();
