// The breaking-news bar, on every page. TRTicker.show(data, { link, toast }): link(item) gives an address on
// this site ({ href, attrs }) or nothing, and then the item opens its article.
// A TV-style bar along the bottom: the topic everyone is writing about right now (found by build.js,
// e.g. "Microsoft IIS", which goes first), new CISA KEV entries, new public exploits and big breaches (data/ticker.json).
// It pauses on hover, on keyboard focus and with its pause button; with reduced motion it shows one
// headline at a time instead of scrolling. ✕ hides it until the lead story changes.
(() => {
const read = (k, d) => { try { const v = localStorage.getItem('cih.' + k); return v == null ? d : JSON.parse(v); } catch { return d; } };
const write = (k, v) => { try { localStorage.setItem('cih.' + k, JSON.stringify(v)); } catch {} };
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
const ago = t => { const m = Math.max(1, Math.round((Date.now() - t) / 6e4)); return m < 60 ? `${m}m ago` : m < 1440 ? `${Math.round(m / 60)}h ago` : `${Math.round(m / 1440)}d ago`; };
let opts = { link: () => null };
const BK_KIND = { exploit: 'Exploited', kev: 'CISA KEV', poc: 'Exploit code', breach: 'Breach', patch: 'Patch', ransom: 'Ransomware', news: 'News' };
const BK = { items: [], i: 0, timer: 0, paused: read('tickerPaused', false), still: matchMedia('(prefers-reduced-motion: reduce)') };
function show(T, o) {
  opts = o;
  const items = (T?.items || []).filter(i => i.t && BK_KIND[i.k]);
  const lead = T?.topics?.[0]?.name || '';
  const sig = `${lead}|${items[0]?.sid || items[0]?.cve || items[0]?.t || ''}`;
  let bar = document.getElementById('breaking');
  if (!items.length || read('tickerHidden', '') === sig) { if (bar) bar.hidden = true; document.body.classList.remove('has-breaking'); return; }
  if (!bar) {
    bar = document.createElement('div');
    bar.id = 'breaking'; bar.className = 'breaking'; bar.setAttribute('role', 'region'); bar.setAttribute('aria-label', 'Breaking security news');
    bar.innerHTML = `<div class="bk-flag"><span class="bk-dot" aria-hidden="true"></span><span class="bk-word">Breaking news</span></div>
      <div class="bk-track"><ul class="bk-list"></ul></div>
      <div class="bk-ctl"><button class="bk-btn" data-bk="prev" aria-label="Previous headline" title="Previous headline">‹</button><button class="bk-btn" data-bk="next" aria-label="Next headline" title="Next headline">›</button><button class="bk-btn" data-bk="pause" aria-pressed="false"></button><button class="bk-btn" data-bk="close" aria-label="Hide the breaking news bar" title="Hide until there is new breaking news">✕</button></div>`;
    document.body.append(bar);
    bar.addEventListener('click', e => {
      const b = e.target.closest('[data-bk]'); if (!b) return;
      const a = b.dataset.bk;
      if (a === 'pause') { BK.paused = !BK.paused; write('tickerPaused', BK.paused); bkState(); }
      else if (a === 'close') { write('tickerHidden', bar.dataset.sig); bar.hidden = true; document.body.classList.remove('has-breaking'); clearInterval(BK.timer); opts.toast?.('Breaking news bar hidden until the next big story'); }
      else { BK.i = (BK.i + (a === 'next' ? 1 : -1) + BK.items.length) % BK.items.length; bkShow(); }
    });
    BK.still.addEventListener?.('change', () => bkRender());
  }
  bar.dataset.sig = sig;
  BK.items = items; BK.i = 0;
  bar.hidden = false; document.body.classList.add('has-breaking');
  bkRender();
}
function bkItem(i, copy) {
  const own = opts.link(i), href = own?.href || (/^https?:/i.test(i.u || '') ? i.u : '#');
  const when = i.d ? ` <span class="bk-ago">${ago(i.d)}</span>` : '';
  return `<li><a href="${esc(href)}"${own ? own.attrs || '' : ' target="_blank" rel="noopener"'}${copy ? ' tabindex="-1"' : ''}><span class="bk-k bk-${i.k}">${BK_KIND[i.k]}</span><span class="bk-t">${esc(i.t)}</span>${when}</a></li>`;
}
function bkRender() {
  const bar = document.getElementById('breaking'); if (!bar || bar.hidden) return;
  const list = bar.querySelector('.bk-list'), still = BK.still.matches;
  bar.classList.toggle('still', still);
  clearInterval(BK.timer);
  if (still) bkShow();
  else {
    // Two copies side by side make a seamless loop; the copy is hidden from screen readers and Tab.
    list.innerHTML = BK.items.map(i => bkItem(i)).join('') + `<li class="bk-sep" aria-hidden="true"></li>`;
    list.insertAdjacentHTML('beforeend', `<li class="bk-copy" aria-hidden="true"><ul>${BK.items.map(i => bkItem(i, true)).join('')}<li class="bk-sep"></li></ul></li>`);
    requestAnimationFrame(() => { const w = list.scrollWidth / 2; list.style.setProperty('--bk-dur', `${Math.max(30, Math.round(w / 70))}s`); });
  }
  bkState();
}
function bkShow() {
  const list = document.querySelector('#breaking .bk-list'); if (!list) return;
  list.innerHTML = bkItem(BK.items[BK.i]);
  list.setAttribute('aria-label', `${BK.i + 1} of ${BK.items.length}`);
}
function bkState() {
  const bar = document.getElementById('breaking'); if (!bar) return;
  bar.classList.toggle('paused', BK.paused);
  const p = bar.querySelector('[data-bk="pause"]');
  p.setAttribute('aria-pressed', BK.paused); p.textContent = BK.paused ? '▶' : '❚❚';
  p.setAttribute('aria-label', BK.paused ? 'Play the ticker' : 'Pause the ticker'); p.title = p.getAttribute('aria-label');
  clearInterval(BK.timer);
  // One-at-a-time mode moves on every 7 seconds unless paused, hovered or focused.
  if (BK.still.matches && !BK.paused) BK.timer = setInterval(() => { if (bar.matches(':hover, :focus-within') || document.hidden) return; BK.i = (BK.i + 1) % BK.items.length; bkShow(); }, 7000);
}
window.TRTicker = { show };
})();
