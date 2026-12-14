// Hand-picked milestones for the most-covered threat actors: major attacks, government advisories,
// charges, sanctions and takedowns. Every entry links to its source, preferably the government or
// vendor that published it. Shown on the actor's page next to MITRE ATT&CK campaigns.
// Format: actor name (as in actors.js) -> [[date 'YYYY-MM-DD', what happened, source URL], ...]
const CISA = id => `https://www.cisa.gov/news-events/cybersecurity-advisories/${id}`;

export const TIMELINES = {
  'APT28': [
    ['2018-07-13', 'US indicts 12 GRU officers (units 26165 and 74455) for hacking the DNC, the DCCC and the Clinton campaign during the 2016 election.', 'https://www.justice.gov/archives/opa/pr/grand-jury-indicts-12-russian-intelligence-officers-hacking-offenses-related-2016-election'],
    ['2025-05-21', 'CISA, NSA, FBI and allies warn that GRU unit 26165 is targeting logistics and technology companies helping Ukraine, including IP cameras at border crossings.', CISA('aa25-141a')],
  ],
  'APT29': [
    ['2020-12-17', 'CISA warns of the SolarWinds Orion supply chain compromise, later attributed to Russia’s SVR.', CISA('aa20-352a')],
    ['2021-04-26', 'US and UK agencies publish the SVR’s tactics and the vulnerabilities it exploits, after formally attributing SolarWinds.', CISA('aa21-116a')],
    ['2023-12-13', 'Joint advisory: the SVR is exploiting a JetBrains TeamCity flaw (CVE-2023-42793) at scale.', CISA('aa23-347a')],
    ['2024-01-19', 'Microsoft says Midnight Blizzard broke into corporate email accounts, including senior leadership, through a password spray.', 'https://msrc.microsoft.com/blog/2024/01/microsoft-actions-following-attack-by-nation-state-actor-midnight-blizzard/'],
    ['2024-02-26', 'Five Eyes advisory: the SVR is adapting to cloud services, with password spraying and stolen tokens.', CISA('aa24-057a')],
  ],
  'Sandworm': [
    ['2020-10-19', 'US charges six GRU unit 74455 officers for NotPetya, attacks on Ukraine’s power grid, the 2018 Olympics and the French election.', 'https://www.justice.gov/opa/pr/six-russian-gru-officers-charged-connection-worldwide-deployment-destructive-malware-and'],
    ['2022-02-23', 'UK and US agencies expose Cyclops Blink, Sandworm’s botnet of hacked firewalls and routers.', CISA('aa22-054a')],
    ['2022-04-12', 'ESET and Ukraine’s CERT stop an Industroyer2 attack on a Ukrainian energy company.', 'https://www.welivesecurity.com/2022/04/12/industroyer2-industroyer-reloaded/'],
  ],
  'Turla': [
    ['2023-05-09', 'The FBI disables Turla’s Snake malware network (Operation MEDUSA) and allies publish how to find it.', CISA('aa23-129a')],
  ],
  'Star Blizzard': [
    ['2023-12-07', 'The UK accuses FSB Centre 18 of a years-long hack-and-leak campaign against politicians; the US and UK sanction and charge two members.', 'https://www.gov.uk/government/news/uk-exposes-attempted-russian-cyber-interference-in-politics-and-democratic-processes'],
    ['2024-10-03', 'The US Justice Department and Microsoft seize more than 100 domains used for Star Blizzard spear phishing.', 'https://www.justice.gov/opa/pr/justice-department-disrupts-russian-intelligence-spear-phishing-efforts'],
  ],
  'Cadet Blizzard': [
    ['2022-01-15', 'Microsoft reports WhisperGate, wiper malware posing as ransomware, in Ukrainian government networks.', 'https://www.microsoft.com/en-us/security/blog/2022/01/15/destructive-malware-targeting-ukrainian-organizations/'],
    ['2024-09-05', 'Joint advisory attributes WhisperGate and attacks on NATO countries to GRU unit 29155; five officers are charged in the US.', CISA('aa24-249a')],
  ],
  'Lazarus Group': [
    ['2018-09-06', 'US charges North Korean programmer Park Jin Hyok over the Sony Pictures hack, the Bangladesh Bank heist and WannaCry.', 'https://www.justice.gov/opa/pr/north-korean-regime-backed-programmer-charged-conspiracy-conduct-multiple-cyber-attacks-and'],
    ['2022-04-18', 'US agencies warn of TraderTraitor, Lazarus attacks on crypto companies after the $620 million Ronin bridge theft.', CISA('aa22-108a')],
    ['2025-02-26', 'The FBI attributes the $1.5 billion theft from crypto exchange Bybit, the largest ever, to North Korea’s TraderTraitor.', 'https://www.ic3.gov/PSA/2025/PSA250226'],
  ],
  'Andariel': [
    ['2024-07-25', 'Allies warn Andariel is stealing military and nuclear secrets and funding itself with ransomware against US hospitals; a member is indicted.', CISA('aa24-207a')],
  ],
  'Kimsuky': [
    ['2020-10-27', 'CISA, FBI and US Cyber Command publish Kimsuky’s methods for collecting intelligence on Korea, nuclear policy and sanctions.', CISA('aa20-301a')],
  ],
  'DPRK IT workers': [
    ['2025-06-30', 'US actions in 16 states against North Korean remote IT worker schemes: 29 “laptop farms” searched, accounts and domains seized, people charged.', 'https://www.justice.gov/opa/pr/justice-department-announces-coordinated-nationwide-actions-combat-north-korean-remote'],
  ],
  'Volt Typhoon': [
    ['2023-05-24', 'Five Eyes agencies and Microsoft expose Volt Typhoon living off the land in US critical infrastructure, including Guam.', CISA('aa23-144a')],
    ['2024-01-31', 'A court-authorised FBI operation removes the KV botnet that Volt Typhoon ran on old routers.', 'https://www.justice.gov/usao-sdtx/pr/us-government-disrupts-botnet-peoples-republic-china-used-conceal-hacking-critical'],
    ['2024-02-07', 'US agencies warn Volt Typhoon is pre-positioning in energy, water and transport networks for disruptive attacks.', CISA('aa24-038a')],
  ],
  'Salt Typhoon': [
    ['2025-01-17', 'US Treasury sanctions Sichuan Juxinhe, a company it says took part in Salt Typhoon’s break-ins at US telecom companies.', 'https://home.treasury.gov/news/press-releases/jy2792'],
    ['2025-08-27', 'Joint advisory from 13 countries: Salt Typhoon has hacked telecom, government, transport and military networks worldwide since at least 2021.', CISA('aa25-239a')],
  ],
  'Silk Typhoon': [
    ['2021-03-02', 'Microsoft reports Hafnium exploiting four Exchange Server zero-days (ProxyLogon) against tens of thousands of servers.', 'https://www.microsoft.com/en-us/security/blog/2021/03/02/hafnium-targeting-exchange-servers/'],
    ['2025-03-05', 'US charges 12 Chinese contract hackers and police officers, including i-Soon staff and APT27 members.', 'https://www.justice.gov/opa/pr/justice-department-charges-12-chinese-contract-hackers-and-law-enforcement-officers-global'],
  ],
  'APT40': [
    ['2021-07-19', 'US charges four Chinese Ministry of State Security officers and hackers for APT40’s global campaign.', 'https://www.justice.gov/opa/pr/four-chinese-nationals-working-ministry-state-security-charged-global-computer-intrusion'],
    ['2024-07-08', 'Australia leads an eight-country advisory on how APT40 exploits new vulnerabilities within hours.', CISA('aa24-190a')],
  ],
  'APT41': [
    ['2020-09-16', 'US charges five APT41 members and two Malaysian businessmen for attacks on more than 100 companies.', 'https://www.justice.gov/opa/pr/seven-international-cyber-defendants-including-apt41-actors-charged-connection-computer'],
  ],
  'MuddyWater': [
    ['2022-02-24', 'US and UK agencies describe MuddyWater, a unit of Iran’s Ministry of Intelligence, and its tools.', CISA('aa22-055a')],
  ],
  'CyberAv3ngers': [
    ['2023-12-01', 'US agencies warn IRGC-linked CyberAv3ngers hacked Israeli-made Unitronics PLCs, including at a Pennsylvania water authority.', CISA('aa23-335a')],
    ['2026-07-23', 'Joint advisory: Iranian-affiliated actors exploit internet-exposed PLCs across US critical infrastructure.', 'https://www.aha.org/cybersecurity-government-intelligence-reports/2026-07-23-joint-cybersecurity-advisory-tlp-clear-iranian-affiliated-cyber-actors'],
  ],
  'Handala': [
    ['2026-03-20', 'The US seizes four Handala domains and says the group works for Iran’s Ministry of Intelligence.', 'https://www.securityweek.com/us-confirms-handala-link-to-iran-government-amid-takedown-of-hackers-sites/'],
  ],
  'Scattered Spider': [
    ['2023-11-16', 'FBI and CISA advisory on Scattered Spider’s help desk social engineering and its ALPHV ransomware attacks.', CISA('aa23-320a')],
    ['2024-11-20', 'US charges five alleged members over phishing and crypto theft.', 'https://krebsonsecurity.com/2024/11/feds-charge-five-men-in-scattered-spider-roundup/'],
    ['2025-07-10', 'UK National Crime Agency arrests four over the attacks on M&S, Co-op and Harrods.', 'https://www.nationalcrimeagency.gov.uk/news/retail-cyber-attacks-nca-arrest-four-for-attacks-on-m-s-co-op-and-harrods'],
  ],
  'ShinyHunters': [
    ['2025-09-12', 'FBI warning on UNC6040 and UNC6395 stealing data from companies’ Salesforce instances.', 'https://www.ic3.gov/CSA/2025/250912.pdf'],
    ['2026-10-05', 'The FBI confirms several arrests linked to ShinyHunters.', 'https://theregister.com/security/2026/10/05/fbi-confirms-multiple-arrests-related-to-shinyhunters-hack/5301178'],
  ],
  'NoName057(16)': [
    ['2025-07-16', 'Operation Eastwood: Europol and Eurojust take down more than 100 servers and issue arrest warrants against the group.', 'https://www.eurojust.europa.eu/news/hacktivist-group-responsible-cyberattacks-critical-infrastructure-europe-taken-down'],
  ],
  'Anonymous Sudan': [
    ['2023-06-16', 'Microsoft confirms Anonymous Sudan’s DDoS attacks caused outages in Outlook, OneDrive and Azure.', 'https://www.microsoft.com/en-us/security/blog/2023/06/16/microsoft-response-to-layer-7-distributed-denial-of-service-ddos-attacks/'],
    ['2024-10-16', 'Two Sudanese brothers are charged as the group’s leaders; its DDoS tool was seized in March 2024.', 'https://www.justice.gov/usao-cdca/pr/two-sudanese-nationals-indicted-alleged-role-anonymous-sudan-cyberattacks-hospitals'],
  ],
};
