// More threat actors than the hand-written list in actors.js, found at build time:
//   1. every group in MITRE ATT&CK (about 180), with MITRE's aliases;
//   2. groups from the MISP threat-actor galaxy (about 1,100) that actually appear in the news,
//      at least twice in the stories and archive, so there are no empty pages for groups nobody covers.
// A hand-written actor always wins: a MITRE or MISP group that shares a name with one is merged into it
// (the hand-written actor gets the MITRE ID if it had none). Names that are ordinary words ("Silence",
// "Leviathan") only match next to a word like "group" or "hackers" (see contextRegex in actors.js), and
// very short or generic names are never used, so stories are not tagged with the wrong group.
import { ACTOR_INFO, addActors, matcher } from './actors.js';

const norm = s => String(s).toLowerCase().replace(/[^a-z0-9]/g, '');
const regionNames = (() => { try { return new Intl.DisplayNames(['en'], { type: 'region' }); } catch { return null; } })();
const SHORT = { "People's Republic of China": 'China', Unknown: '', 'Iran (Islamic Republic of)': 'Iran', 'Korea (Republic of)': 'South Korea', "Korea (Democratic People's Republic of)": 'North Korea', 'Russian Federation': 'Russia', 'Viet Nam': 'Vietnam', 'Palestinian Territories': 'Palestine', 'Syrian Arab Republic': 'Syria', 'Taiwan, Province of China': 'Taiwan' };
const countryName = c => { let n = c; try { if (/^[A-Z]{2}$/.test(c)) n = regionNames?.of(c) || c; } catch {} return SHORT[n] || n; };

// Too generic to match on their own, even next to "group".
const NEVER = new Set(['unknown', 'anonymous', 'hacker', 'hackers', 'group', 'team', 'apt', 'other', 'unc', 'ta', 'storm', 'ghost', 'shadow', 'dragon', 'tiger', 'panda', 'bear',
  'spider', 'kitten', 'chollima', 'typhoon', 'blizzard', 'sleet', 'sandstorm', 'tempest', 'tsunami', 'hail', 'rain', 'cloud', 'dust', 'smoke', 'fire', 'lion', 'wolf', 'cobalt',
  'carbon', 'copper', 'gold', 'silver', 'iron', 'lead', 'zinc', 'mercury', 'phosphorus', 'potassium', 'sodium', 'boron', 'nickel', 'platinum', 'titanium', 'cerium',
  'operation', 'campaign', 'malware', 'ransomware', 'leviathan', 'turbine', 'inception', 'silence', 'machete', 'strider', 'patchwork', 'sidewinder', 'equation', 'magic hound',
  'silicon', 'venom', 'wildcard', 'mirage', 'el dorado', 'eldorado']);
// Clearly a name, safe to match anywhere: has a digit, inner capital or hyphenated code, or is two+ words.
const distinctive = a => /\d/.test(a) || /[a-z][A-Z]/.test(a) || /^[A-Z][A-Z0-9-]{3,}$/.test(a) || /\S\s+\S/.test(a);

// Split a group's names into ones that match anywhere and ones that need a "group"/"hackers" next to them.
function names(list) {
  const plain = [], ctx = [];
  for (const raw of list) {
    const a = String(raw).trim();
    if (a.length < 4 || NEVER.has(a.toLowerCase()) || /^[A-Z]{2,3}\d{0,2}$/.test(a)) continue;
    if (distinctive(a)) { if (!plain.includes(a)) plain.push(a); }
    else if (/^[A-Z][a-z]{4,}$/.test(a) && !ctx.includes(a)) ctx.push(a);
  }
  return { plain, ctx };
}

export function autoActors({ attack, galaxy, texts = '' }) {
  const taken = new Map();   // normalized name -> actor
  for (const a of ACTOR_INFO) for (const n of [a.name, ...a.aliases]) taken.set(norm(n), a);
  const owner = list => list.map(n => taken.get(norm(n))).find(Boolean);
  const misp = new Map();
  for (const v of galaxy?.values || []) for (const n of [v.value, ...(v.meta?.synonyms || [])]) if (!misp.has(norm(n))) misp.set(norm(n), v);
  const mispOf = list => list.map(n => misp.get(norm(n))).find(Boolean);
  const origin = v => {
    const m = v?.meta || {};
    const sponsor = [].concat(m['cfr-suspected-state-sponsor'] || [])[0], country = [].concat(m.country || [])[0];
    return sponsor ? countryName(sponsor) : country ? countryName(country) : '';
  };
  const extra = [], linked = [];

  // 1. MITRE ATT&CK groups
  for (const [id, g] of Object.entries(attack?.groups || {})) {
    const all = [g.name, ...(g.al || [])];
    const have = owner(all);
    if (have) { if (!have.mitre) { have.mitre = id; linked.push(have.name); } continue; }
    const { plain, ctx } = names(all);
    if (!plain.length && !ctx.length) continue;
    const a = { name: g.name, origin: origin(mispOf(all)), mitre: id, aliases: plain, ctx, auto: 'mitre' };
    extra.push(a); for (const n of all) taken.set(norm(n), a);
  }

  // 2. MISP groups that are in the news (prefilter with a plain substring search, then count real matches)
  const lower = texts.toLowerCase();
  for (const v of galaxy?.values || []) {
    const all = [v.value, ...(v.meta?.synonyms || [])];
    if (owner(all)) continue;
    const { plain, ctx } = names(all);
    if (!plain.length && !ctx.length) continue;
    if (![...plain, ...ctx].some(n => lower.includes(n.toLowerCase()))) continue;
    const a = { name: v.value, origin: origin(v), aliases: plain, ctx, auto: 'misp' };
    extra.push(a); for (const n of all) taken.set(norm(n), a);
  }
  return { extra, linked };
}

// Adds the groups to ACTOR_INFO / ACTORS. MISP groups are kept only with 2+ matching headlines or summaries.
export function applyAutoActors({ attack, galaxy, docs, log = () => {} }) {
  const { extra, linked } = autoActors({ attack, galaxy, texts: docs.join('\n') });
  const mitre = extra.filter(a => a.auto === 'mitre');
  const misp = extra.filter(a => a.auto === 'misp').filter(a => {
    const m = matcher(a); let n = 0;
    for (const d of docs) if (m.test(d) && ++n >= 2) return true;
    return false;
  });
  addActors([...mitre, ...misp]);
  log(`Threat actors: ${ACTOR_INFO.length} (${mitre.length} more from MITRE ATT&CK, ${misp.length} from MISP found in the news${linked.length ? `; MITRE IDs added for ${linked.join(', ')}` : ''})`);
  return { mitre: mitre.length, misp: misp.length, linked };
}
