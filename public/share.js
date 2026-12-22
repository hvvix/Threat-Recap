// "Save image" and "Share" for the charts on the yearly report pages. Each <figure data-chart='{…}'> holds its
// own numbers; the picture is drawn here in the reader's browser, so nothing is uploaded.
const C = { bg: '#f5f3ee', card: '#fffefb', line: '#e2ddd2', text: '#17181b', soft: '#43464d', muted: '#6b6c72', bar: '#2b5f9e', accent: '#c2410c' };
const SERIF = '"Source Serif 4", Georgia, serif', SANS = '"IBM Plex Sans", system-ui, sans-serif';
const fmt = n => Number(n).toLocaleString('en-US');

function wrap(g, text, max) {
  const out = []; let line = '';
  for (const w of String(text).split(/\s+/)) { const t = line ? `${line} ${w}` : w; if (g.measureText(t).width > max && line) { out.push(line); line = w; } else line = t; }
  if (line) out.push(line); return out;
}
const cut = (g, s, max) => { s = String(s); if (g.measureText(s).width <= max) return s; while (s.length > 1 && g.measureText(s + '…').width > max) s = s.slice(0, -1); return s.trimEnd() + '…'; };

export async function draw(chart) {
  try { await Promise.all([document.fonts.load(`700 44px ${SERIF}`), document.fonts.load(`500 22px ${SANS}`), document.fonts.load(`600 22px ${SANS}`)]); } catch {}
  const W = 1200, M = 64, rows = chart.rows, bars = chart.kind === 'bars', rowH = 40;
  const c = document.createElement('canvas'), g = c.getContext('2d');
  g.font = `700 44px ${SERIF}`; const title = wrap(g, chart.title, W - 2 * M);
  g.font = `400 22px ${SANS}`; const note = chart.note ? wrap(g, chart.note, W - 2 * M) : [];
  const top = 92 + title.length * 52 + note.length * 31 + 26, plot = bars ? rows.length * rowH : 340;
  const H = Math.max(675, top + plot + (bars ? 0 : 44) + 96);
  c.width = W; c.height = H;
  g.fillStyle = C.bg; g.fillRect(0, 0, W, H); g.fillStyle = C.accent; g.fillRect(M, 44, 56, 6);
  g.textBaseline = 'alphabetic'; g.fillStyle = C.text; g.font = `700 44px ${SERIF}`;
  let y = 104; for (const l of title) { g.fillText(l, M, y); y += 52; }
  g.fillStyle = C.soft; g.font = `400 22px ${SANS}`; y -= 6; for (const l of note) { g.fillText(l, M, y); y += 31; }
  const max = Math.max(1, ...rows.map(r => r[1])), y0 = top;
  if (bars) {
    const lab = 330, x0 = M + lab + 18, w = W - M - x0 - 130;
    rows.forEach(([k, n], i) => {
      const cy = y0 + i * rowH + rowH / 2;
      g.font = `500 22px ${SANS}`; g.fillStyle = C.text; g.textAlign = 'right'; g.fillText(cut(g, k, lab), M + lab, cy + 8);
      const bw = Math.max(3, (n / max) * w);
      g.fillStyle = C.bar; g.beginPath(); g.roundRect(x0, cy - 11, bw, 22, [0, 4, 4, 0]); g.fill();
      g.textAlign = 'left'; g.fillStyle = C.soft; g.font = `600 21px ${SANS}`; g.fillText(fmt(n), x0 + bw + 12, cy + 7);
    });
  } else {
    const slot = (W - 2 * M) / rows.length, bw = Math.min(64, slot * 0.66), base = y0 + plot;
    rows.forEach(([k, n], i) => {
      const cx = M + slot * (i + 0.5), h = Math.max(3, (n / max) * (plot - 40));
      g.fillStyle = C.bar; g.beginPath(); g.roundRect(cx - bw / 2, base - h, bw, h, [4, 4, 0, 0]); g.fill();
      g.textAlign = 'center'; g.fillStyle = C.soft; g.font = `600 20px ${SANS}`; g.fillText(fmt(n), cx, base - h - 12);
      g.fillStyle = C.text; g.font = `500 21px ${SANS}`; g.fillText(k, cx, base + 32);
    });
    g.fillStyle = '#c9c2b4'; g.fillRect(M, base, W - 2 * M, 2); g.textAlign = 'left';
  }
  g.fillStyle = C.line; g.fillRect(M, H - 72, W - 2 * M, 1);
  g.font = `400 18px ${SANS}`; g.fillStyle = C.muted; g.fillText(cut(g, `Source: ${chart.src}`, W - 2 * M - 270), M, H - 36);
  g.textAlign = 'right'; g.font = `700 22px ${SERIF}`; g.fillStyle = C.text; g.fillText('threatrecap.com', W - M, H - 36); g.textAlign = 'left';
  return c;
}
const blobOf = c => new Promise((ok, no) => c.toBlob(b => (b ? ok(b) : no(new Error('no image'))), 'image/png'));

for (const f of document.querySelectorAll('figure[data-chart]')) {
  const chart = JSON.parse(f.dataset.chart), name = `threat-recap-${chart.title.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '')}.png`;
  const link = `${location.origin}${location.pathname}#${f.id}`;
  const row = document.createElement('div'); row.className = 'share-row';
  const btn = (label, run) => { const b = document.createElement('button'); b.type = 'button'; b.className = 'save'; b.textContent = label; b.addEventListener('click', async () => { try { const said = await run(); if (said) { b.textContent = said; setTimeout(() => { b.textContent = label; }, 1800); } } catch (e) { if (e.name !== 'AbortError') { b.textContent = 'That did not work'; setTimeout(() => { b.textContent = label; }, 2200); } } }); row.append(b); };
  btn('Save image', async () => { const a = document.createElement('a'); a.href = URL.createObjectURL(await blobOf(await draw(chart))); a.download = name; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 10000); return 'Saved'; });
  if (navigator.share) btn('Share', async () => {
    const file = new File([await blobOf(await draw(chart))], name, { type: 'image/png' });
    await navigator.share(navigator.canShare?.({ files: [file] }) ? { files: [file], title: chart.title, text: `${chart.title} ${link}` } : { title: chart.title, url: link });
  });
  btn('Copy link', async () => { await navigator.clipboard.writeText(link); return 'Copied'; });
  f.append(row);
}
