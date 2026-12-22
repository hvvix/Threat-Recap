<p align="center"><img src="public/icon.svg" width="72" alt=""></p>

<h1 align="center">Threat Recap</h1>

<p align="center"><b>Your daily cybersecurity recap: news, CVEs, breaches, APTs and zero-days on one page.</b><br>
Free, no ads, no account.</p>

<p align="center"><a href="https://threatrecap.com/"><b>Open Threat Recap →</b></a></p>

---

Threat Recap reads about 100 security news sites, research blogs and official advisories about every 30 minutes and puts everything on one searchable page, so you don't have to check dozens of sites every morning. The same story from several outlets is shown once, and every headline links to the original article.

## What's on it

- **Latest news**: headlines from security news, vendor research teams and government advisories, merged into stories.
- **Daily brief**: the last 24 hours at a glance, dated in your own time zone.
- **Vulnerabilities**: new and actively exploited CVEs (CISA KEV), exploitation likelihood (EPSS), public proof-of-concept code, how to fix each one, and a "patch first" list ranked by real-world risk.
- **Top of the decade**: the vulnerabilities that defined the last ten years, from EternalBlue and Log4Shell to this year's biggest.
- **Ransomware tracker**: claims by group, country and sector, with a live world map. These are claims posted by criminal groups, not verified facts.
- **How to detect it**: for each CVE, the free Nuclei scan templates, Sigma detection rules and Metasploit modules that cover it.
- **Am I affected?**: type a product and version to see which known exploited CVEs affect it and which version fixes them. The check runs in the browser.
- **Year in review, ransomware report and attack timelines**: the year's biggest stories day by day, with charts anyone can save and share.
- **Compare**: two ransomware groups or two products side by side.
- **Follow a CVE**: one alert when it is exploited or exploit code is published.
- **Threat actors, vendors and ransomware groups**: a profile page for each. Actor pages list the attack techniques MITRE ATT&CK has documented for the group, and the APT section shows which techniques are rising in the news.
- **Breaches, zero-days, malware, supply-chain attacks and IOCs**, each in its own section.
- **Archive**: every story and CVE since January 1.
- **Made for you**: pick the products you use to get a personal feed, save stories, hide topics and get notifications. All of this is stored only in your browser.

## Take it with you

- **RSS feeds** for every section, vendor and threat actor, to use in a feed reader, Slack or Teams.
- **Free JSON data** with no sign-up. See the [API page](https://threatrecap.com/api.html).
- **A widget for your own site**: a small box with the latest exploited vulnerabilities, for intranets and team wikis. See [Embed on your site](https://threatrecap.com/api.html#widget).
- **The recap by email** (optional): a weekly digest and a monthly recap. Sign up at the bottom of the site.
- Installs as an app on phones and desktops, and works offline.

## Good to know

- Tags, threat-actor names and IOCs are extracted automatically and can be wrong. Treat them as pointers and verify before acting.
- Ransomware entries are claims from leak sites. They're often exaggerated or recycled, and victim sites are never linked.
- Exploit code linked from the site is untrusted. Read it first, and only run it in a lab.
- The site shows headlines and short summaries only and always links to the publisher. Publishers who want to be removed can [open an issue](https://github.com/hvvix/Threat-Recap/issues).

## Help improve it

Spotted a wrong tag, a broken source or a site that should be included? [Open an issue](https://github.com/hvvix/Threat-Recap/issues/new). Every story on the site also has a **Report** link.

To run your own copy or change the sources, see [docs/SETUP.md](docs/SETUP.md).

## Credits

Data comes from the publishers themselves and from CISA, NIST NVD, MITRE CVE, MITRE ATT&CK, ProjectDiscovery nuclei-templates, SigmaHQ, Rapid7 Metasploit, FIRST EPSS, nomi-sec/PoC-in-GitHub, Exploit-DB, ransomware.live, Have I Been Pwned, the GitHub Advisory Database and the Wayback Machine. Hackmanac's cyber-attack alerts come from its public Bluesky account. Some feeds (Black Hills InfoSec, LevelBlue SpiderLabs, Apple and Adobe bulletins, IFIN analysis) come from the public [IFIN news feed](https://news.ifin.network/). Site icons come from DuckDuckGo and flags from [flag-icons](https://github.com/lipis/flag-icons).
