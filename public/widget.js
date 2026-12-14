// Embeddable "latest exploited vulnerabilities" box (CISA KEV), for other sites and internal wikis.
// Embed:  <iframe src="https://threatrecap.com/widget.html?n=5" width="360" height="420" style="border:0" title="Latest exploited vulnerabilities"></iframe>
// Options (all optional):  n=1..20 rows · theme=light|dark (default: follows the reader's setting)
//                          vendor=microsoft (only that vendor, matched on the KEV vendor and product names)
//                          compact=1 (one line per CVE)
// Reads data/cves-core.json from this site; nothing about the reader or the host page is sent anywhere.
(() => {
  const q = new URLSearchParams(location.search);
  const n = Math.min(20, Math.max(1, parseInt(q.get('n'), 10) || 5));
  const theme = q.get('theme'), vendor = (q.get('vendor') || '').trim().toLowerCase(), compact = q.get('compact') === '1';
  if (theme === 'light' || theme === 'dark') document.documentElement.dataset.theme = theme;
  if (compact) document.getElementById('w').classList.add('compact');
  const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const site = new URL('./', location.href).href;
  const list = document.getElementById('w-list');
  if (vendor) document.getElementById('w-title').textContent = `Latest exploited ${q.get('vendor').slice(0, 40)} vulnerabilities`;
  const ago = t => { const d = Math.round((Date.now() - t) / 864e5); return d <= 0 ? 'today' : d === 1 ? 'yesterday' : `${d} days ago`; };

  fetch('data/cves-core.json', { cache: 'no-cache' }).then(r => { if (!r.ok) throw new Error(r.status); return r.json(); }).then(c => {
    let kev = (c.kev || []).slice().sort((a, b) => b.d.localeCompare(a.d) || b.id.localeCompare(a.id));
    if (vendor) kev = kev.filter(k => `${k.v} ${k.p}`.toLowerCase().includes(vendor));
    kev = kev.slice(0, n);
    const sev = c.sev || {}, poc = new Set(c.pocIds || []);
    list.innerHTML = kev.length ? kev.map(k => {
      const [s, v] = sev[k.id] || [];
      const what = `${k.v} ${k.p}`.replace(/^(\S+) \1\b/, '$1');
      return `<li><a href="${site}#${esc(k.id)}" target="_blank" rel="noopener">
        <span class="w-top"><span class="w-id">${esc(k.id)}</span>${s != null ? `<span class="w-sev ${esc(v)}">${esc(s)}</span>` : ''}${k.rw ? '<span class="w-flag">Ransomware</span>' : ''}${poc.has(k.id) ? '<span class="w-flag">Public exploit</span>' : ''}</span>
        <span class="w-what">${esc(what)}</span>
        <span class="w-meta">Added to CISA KEV ${esc(ago(Date.parse(k.d + 'T12:00:00Z')))} · patch by ${esc(k.due)}</span></a></li>`;
    }).join('') : '<li class="w-empty">No exploited vulnerabilities match.</li>';
    document.getElementById('w-age').textContent = c.generated ? `Updated ${new Date(c.generated).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' })}` : '';
  }).catch(() => { list.innerHTML = '<li class="w-empty">Couldn’t load the list right now.</li>'; });
})();
