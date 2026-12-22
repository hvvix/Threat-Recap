# Threat Recap: setup and development

How to run Threat Recap yourself, put it online and change its sources. For what the site does, see the [README](../README.md).

## Run it on your computer

Requires [Node.js](https://nodejs.org) 18 or newer. No `npm install` needed unless you want AI notes.

```sh
node server.js
```

Open <http://localhost:3000>. The first build takes about a minute, and the server rebuilds every 20 minutes.
To build once without the server, run `node build.js`; the output goes to `public/`.

## Put it online for free (GitHub Pages)

1. Create a **public** GitHub repository and push this folder, including `.github/`.
2. Go to **Settings → Pages** and under *Build and deployment* choose **Source: GitHub Actions**.
3. Go to **Actions → update-news → Run workflow**. After about 2 minutes the site is live at `https://<user>.github.io/<repo>/`.

The workflow has its own schedule, but GitHub runs scheduled workflows on a best-effort basis: on a new repository they were often hours late or skipped. For reliable updates, use a free external timer such as [cron-job.org](https://cron-job.org) to start the workflow (the live site uses one, every 30 minutes):

1. Create a fine-grained token at <https://github.com/settings/personal-access-tokens/new>: *Only select repositories* → this repository; *Repository permissions* → **Actions: Read and write**; nothing else.
2. Create a cron job that sends a `POST` to `https://api.github.com/repos/<user>/<repo>/actions/workflows/update-news.yml/dispatches` with the headers `Authorization: Bearer <token>`, `Accept: application/vnd.github+json` and `Content-Type: application/json`, and the body `{"ref":"main"}`. A test run should return **204 No Content**.
3. When the token expires (GitHub emails you first), create a new one and replace it in the job's `Authorization` header.

GitHub also pauses scheduled workflows in repositories with no activity for 60 days; the external timer keeps working regardless.

### Optional settings (Settings → Secrets and variables → Actions)

| Name | Type | What it does |
|---|---|---|
| `SITE_URL` | Variable | Your site's address, e.g. `https://you.github.io/threat-recap/`. Enables the sitemap, absolute share previews and links in the digest. |
| `NVD_API_KEY` | Secret | Free key from [NVD](https://nvd.nist.gov/developers/request-an-api-key). Makes CVE fetching faster and more reliable. |
| `ANTHROPIC_API_KEY` | Secret | Turns on one-line AI "why it matters" notes for up to 30 widely covered stories per run. That's roughly a few cents a day; leave it unset to stay completely free. |
| `CLOUDFLARE_API_TOKEN` | Secret | Turns on the **Internet pulse** section: outages, DDoS and web attack trends, BGP hijacks and route leaks from [Cloudflare Radar](https://radar.cloudflare.com) (free). Create it at <https://dash.cloudflare.com/profile/api-tokens> → *Create Token* → *Create Custom Token*; under *Permissions* choose **Account → Radar → Read**; nothing else. Without it the section stays hidden. |
| `ABUSECH_AUTH_KEY` | Secret | Turns on the live **threat feeds** in the IOCs section: fresh IOCs from ThreatFox, malware URLs from URLhaus and new samples from MalwareBazaar, plus malware family counts in the Malware section (all free, from [abuse.ch](https://abuse.ch)). Sign in at <https://auth.abuse.ch/>, generate an **Auth-Key** and save it here. Without it the feeds stay hidden. |
| `GOATCOUNTER` | Variable | Your [GoatCounter](https://www.goatcounter.com) code for privacy-friendly visitor counts (no cookies). |
| `HIDE_SECTIONS` | Variable | Sections left off the public site, comma-separated. Default `plugins,wall`: the Tenable plugins tab and the wall display (`wall.html`, a dashboard for a screen that stays on). Set it to `plugins` to publish the wall display, or to `none` to show everything. Local copies always show everything. |
| `BUTTONDOWN_USER` | Variable | Your [Buttondown](https://buttondown.com) username. Shows the optional email signup box and turns on the `email-digest` workflow: a weekly digest every Wednesday and a monthly recap on the 1st (everyone who subscribes gets both). |
| `BUTTONDOWN_API_KEY` | Secret | Buttondown API key, used to create the emails. |
| `DIGEST_AUTOSEND` | Variable | `true` sends the emails automatically. Otherwise each one is saved as a draft in Buttondown for you to review and send. |

### Your own domain

Buy a domain (about $10/year), add it under **Settings → Pages → Custom domain**, follow GitHub's DNS instructions, and set `SITE_URL` to it.

## Building the archive

Run the one-time backfill once (about an hour; it is resumable and rate limited to about one request per second to archive.org):

```sh
node backfill.js          # all CVEs of the year from NVD, then every news source
node build.js             # publishes public/data/archive/
```

After that, every regular build adds what it sees, so the archive keeps growing on its own. On GitHub, run the **backfill** workflow once from the Actions tab (Actions → backfill → Run workflow); it stores the result in the same cache the regular updates use.

## Adding or fixing sources

All sources are in `sources.json`:

```json
{"name":"Example Labs","cat":"research","site":"https://example.com/blog","feed":"https://example.com/feed/"}
```

- `cat` is `research`, `news`, `advisory`, `tool` (a link-only entry).
- `"filter": true` keeps only security-related posts from general-tech feeds.
- `"bulk": true` marks high-volume advisory feeds. These appear in *Advisories*, *CVEs* and search, but not in *Latest*.

Threat actors (aliases, origin, MITRE IDs) and malware families are in `actors.js`; tagging rules, vendors and ATT&CK keywords are in `taxonomy.js`. The **Sources** tab shows each feed's health.

## How it works

```
sources.json ─► build.js ─► public/data/news.json      stories (tagged, merged, AI notes)
CISA KEV · NVD · CVE.org · EPSS ─►   cves.json          KEV, CVSS, EPSS, new CVEs
PoC-in-GitHub · Exploit-DB ─────►   cves.json (poc)     public exploit code
research articles ─────────────►    iocs.json           extracted indicators
ransomware.live ───────────────►    ransomware.json     claims, stats, per-country days
Have I Been Pwned ─────────────►    breaches.json
GitHub Advisory Database ──────►    supply.json
world-atlas ───────────────────►    world.json          map shapes (built once)
                     site.js ─► public/actors|vendors|groups/*.html, feeds/*.xml, sitemap.xml
                   digest.js ─► public/digest.html (this week), public/monthly.html (last month)
                   layout.js ─► the shared top bar, menu and footer of every page except the home page
                                (top bar and footer come from public/index.html, the menu from public/nav.js)
public/index.html + app.js read those files; no server code or database.
```

`cache/` keeps 30 days of history, CVE scores, PoC lookups, IOCs and AI notes between runs (GitHub Actions stores it with `actions/cache`).

## Yearly reports, timelines and the version checker

- From December 1 to January 31 a strip under the top bar links to the summary of the year (`yearNotice()` in `layout.js`). On December 31, between noon and 9 PM their time, every push subscriber gets one alert about it (`yearMsg()` in `push.js`; who got it is kept in `cache/push-state.json`).
- `/2026/` and `/2026/ransomware.html` are rebuilt on every update from `cache/archive`. A new year starts automatically in February; earlier years stay online as final versions. For a share picture add `public/og-<year>.png` and `public/og-<year>-ransomware.png` (1200×630); without them the standard one is used.
- `/timelines/` pages come from the list `STORIES` in `timelines.js`. Add an entry (name, headline pattern, start date, short introduction) for a new big story. Coined names such as "NemesIIS" that many outlets use are picked up automatically, without an introduction.
- `/affected/` uses the version ranges in the official CVE records. After the first deploy it takes a few updates until all records are read; until then unread CVEs are shown as "check by hand".

## Push alerts (optional)

Visitors can get zero-day, newly-exploited-CVE and "my stack" alerts on their phone or computer even when the site is closed (Settings → Notifications → "Also when the app is closed"). iPhones need the site installed to the home screen first.

How it works: the browser's push subscription is stored by a small Cloudflare Worker (`push/worker.js`, free plan). After each build, `push.js` reads the list with an admin token, sends encrypted Web Push messages for anything new, removes expired subscriptions and remembers what it sent in `cache/push-state.json`.

Setup:

1. Create a free Cloudflare account. In `push/`, run `npm install`, then `npx.cmd wrangler login`.
2. `npx.cmd wrangler kv namespace create SUBS` and put the id into `push/wrangler.toml`.
3. Generate keys: `npx web-push generate-vapid-keys`, and a long random admin token.
4. `npx.cmd wrangler deploy`, then store the token: `npx.cmd wrangler secret put ADMIN_TOKEN` (feed it from a file with `<` so no line break is added).
5. In GitHub → Settings → Secrets and variables → Actions: variables `PUSH_API` (the Worker URL) and `VAPID_PUBLIC_KEY`; secrets `VAPID_PRIVATE_KEY` and `PUSH_ADMIN_TOKEN`.
6. Test: Actions → update-news → Run workflow → tick "Also send a test push to every subscriber".

After changing `push/worker.js`, deploy it again (`npx.cmd wrangler deploy` in `push/`) before or together with the site. Alerts for single CVEs ("Follow this CVE") need the version of the Worker that returns `cves` in its reply; until it is deployed, the site tells people that these alerts are not available yet.

If you get your own domain, add it to `ALLOWED_ORIGINS` in `push/wrangler.toml` and redeploy the Worker.

### Private health alerts for the owner (optional)

`health.js` watches each update and alerts only your own device. Nothing appears on the site: the state is kept in the Actions cache (`cache/health.json`).

- An update fails (while building or publishing): one alert, a reminder every 6 hours while it keeps failing, and one when it works again.
- A feed fails 3 updates in a row for at least 6 hours: one alert per feed until it recovers (change with the `HEALTH_FEED_RUNS` / `HEALTH_FEED_HOURS` variables in the workflow).
- If your device has the morning recap on, it gets an extra line such as `🩺 Site: 18/18 updates OK · 1 feed down: MDSec`.

Setup (needs push alerts working):
1. On your phone or computer, turn on push alerts on the site.
2. Actions → update-news → Run workflow, tick "Also send a test push". The test message shows a **Device ID**.
3. Add it as the secret `OWNER_PUSH_ID` (several devices: comma-separated).
4. Run the workflow again with "Also send a test health alert" ticked to check it.
