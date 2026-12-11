# Threat Research: The 2021 Transnet Ransomware Attack

A threat-intelligence report on the July 2021 ransomware attack that forced South Africa's state logistics company to run its container ports by hand. It covers what happened, what is and isn't known, who was likely behind it, how that group operates, and how to detect and prevent an attack like it.

| | |
|---|---|
| **Victim** | Transnet SOC Ltd (Transnet Port Terminals), South Africa |
| **Date** | 22 July 2021 |
| **Type** | Ransomware (files encrypted, ransom note left) |
| **Likely family** | HelloKitty / FiveHands (also called "Death Kitty"), an assessment by CrowdStrike, not confirmed by Transnet |
| **Impact** | Force majeure declared at container terminals in Durban, Ngqura, Gqeberha (Port Elizabeth) and Cape Town; cargo processed by hand for about a week |
| **Sources** | Public reporting only, listed at the end. No leaked or private data was used. |
| **Author** | Yaseen Selemani |

## 1. Executive summary

On **22 July 2021**, Transnet's IT systems went down. Transnet confirmed a cyberattack days later. Its port division then declared **force majeure** on its container terminals, a legal notice that it could not meet its contracts. The attack hit the terminal operating system (reported as Navis), which tracks every container in the port. Staff had to fall back on paper documents and manual records. Durban, which handles about **60% of South Africa's container traffic**, was among the affected ports. The Institute for Security Studies (ISS) called the impact **"unprecedented"**: it was the first severe disruption of the country's maritime infrastructure by a cyberattack.

The attackers encrypted files and left a note telling Transnet to negotiate on the dark web. CrowdStrike said the note matched the **HelloKitty / FiveHands ("Death Kitty")** ransomware, a group the FBI says breaks in through stolen passwords or unpatched VPN appliances, steals data before encrypting it, and threatens to leak it. The government said operations were fully restored by **28 July** and that client data was not compromised.

Transnet never published how the attackers got in. So this report keeps two things apart: **what is confirmed about Transnet**, and **what this ransomware group is known to do**, which is the best guide to how it probably happened and how to defend against it.

## 2. Timeline

| Date (2021) | Event | Source |
|---|---|---|
| 22 July | Transnet container operations disrupted by a "cyberattack" | TechCentral |
| 22–26 July | Terminals switch to manual processes; Cape Town container terminals reported to stop working; vessel movements recorded by hand | ISS, Daily Maverick |
| 26 July | Transnet confirms a cyberattack; most computer systems reported restored | ISS, Wikipedia (citing Moneyweb) |
| 27 July | Transnet Port Terminals declares force majeure; ships begin bypassing SA ports; investigation still ongoing | Fin24, News24, Bloomberg |
| 28 July | Department of Public Enterprises says port operations fully restored and client data not compromised | Moneyweb |
| 29 July | CrowdStrike links the ransom note to the HelloKitty / FiveHands / "Death Kitty" ransomware | Bloomberg |

**Context:** the attack came a week after the July 2021 unrest, which had already paralysed Durban and Richards Bay for over a week and created a backlog. Some commentators asked whether the events were coordinated. The government said they were most likely unrelated, and no evidence has been published connecting them.

## 3. Impact

- **Operations:** the terminal operating system was disrupted, so container and vessel movements were recorded by hand. Shippers had to bring physical documents for manual checks, which increased how long cargo sat in port.
- **Ports affected:** container terminals at Durban, Ngqura, Gqeberha (Port Elizabeth) and Cape Town.
- **Trade:** some vessels diverted to other ports, and the backlog from the unrest got worse. Refrigerated cargo was among the hardest hit.
- **Business:** reports said employees' salary payments were at risk and Transnet's website was down for days.
- **Legal:** force majeure limited Transnet's liability to customers. ISS noted this may also explain why so little technical detail was disclosed.
- **Data:** the government said client data was not compromised. Note that this group normally steals data before encrypting (see section 4). Transnet did not say whether internal data was taken.

No official figure for the financial cost was published.

## 4. The likely threat actor: HelloKitty / FiveHands

**Attribution confidence: moderate.** It rests on the ransom note's resemblance to known HelloKitty notes (CrowdStrike, via Bloomberg). No malware sample or forensic report has been published, and Transnet has not confirmed the family.

| | |
|---|---|
| **Names** | HelloKitty, FiveHands, "Death Kitty". MITRE tracks HelloKitty as [S0617](https://attack.mitre.org/software/S0617/) and notes shared code with DEATHRANSOM and FIVEHANDS |
| **Active since** | At least 2020 (MITRE); FBI first observed it in January 2021 |
| **Origin** | Likely Eastern Europe or Russia (CrowdStrike) |
| **Known victims** | A Polish video game developer, a Brazilian electric power company (MITRE), and Transnet (likely) |
| **Business model** | **Double extortion**: steal data, encrypt systems, then threaten to publish or sell the data. Sometimes adds a **DDoS** attack on the victim's website to apply pressure. Ransom in Bitcoin, sized to what the victim can pay (FBI) |

**How the group operates, per FBI FLASH CU-000154-MW (28 October 2021):**

1. **Initial access:** compromised credentials, or exploiting **SonicWall** VPN/email-security flaws: CVE-2021-20016, CVE-2021-20021, CVE-2021-20022, CVE-2021-20023.
2. **Post-exploitation:** Cobalt Strike, PowerShell Empire or Mandiant's Commando toolkit, loaded with **BloodHound** (maps Active Directory) and **Mimikatz** (steals passwords).
3. **Discovery and lateral movement:** network scanners (Advanced IP Scanner, NetScan, RouterScan), PsExec and PAExec.
4. **Exfiltration:** **Rclone**, MEGA and pCloud clients and S3 Browser upload stolen data to cloud storage.
5. **Impact:** encrypt files with an embedded RSA-2048 key, delete Volume Shadow Copies through WMI so Windows can't restore them, and kill processes such as databases so their files can be encrypted (MITRE).

## 5. MITRE ATT&CK mapping

"Transnet" marks what is confirmed for this attack. "Group" marks what this group is documented doing, which is likely but unconfirmed at Transnet.

| Tactic | Technique | Basis |
|---|---|---|
| Initial Access | [T1190 Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/) (SonicWall CVEs) | Group (FBI) |
| Initial Access | [T1078 Valid Accounts](https://attack.mitre.org/techniques/T1078/) | Group (FBI) |
| Execution | [T1059.001 PowerShell](https://attack.mitre.org/techniques/T1059/001/) (PowerShell Empire) | Group (FBI) |
| Execution | [T1047 Windows Management Instrumentation](https://attack.mitre.org/techniques/T1047/) | Group (MITRE) |
| Credential Access | [T1003 OS Credential Dumping](https://attack.mitre.org/techniques/T1003/) (Mimikatz) | Group (FBI) |
| Discovery | [T1087.002 Domain Account Discovery](https://attack.mitre.org/techniques/T1087/002/) (BloodHound) | Group (FBI) |
| Discovery | [T1046 Network Service Discovery](https://attack.mitre.org/techniques/T1046/) (IP/port scanners) | Group (FBI) |
| Discovery | [T1135 Network Share Discovery](https://attack.mitre.org/techniques/T1135/), [T1057 Process Discovery](https://attack.mitre.org/techniques/T1057/) | Group (MITRE) |
| Lateral Movement | [T1569.002 Service Execution](https://attack.mitre.org/techniques/T1569/002/) (PsExec/PAExec) | Group (FBI) |
| Command and Control | [T1219 Remote Access Software](https://attack.mitre.org/techniques/T1219/) / Cobalt Strike | Group (FBI) |
| Exfiltration | [T1567.002 Exfiltration to Cloud Storage](https://attack.mitre.org/techniques/T1567/002/) (Rclone, MEGA, pCloud) | Group (FBI) |
| Impact | [T1490 Inhibit System Recovery](https://attack.mitre.org/techniques/T1490/) (shadow copies deleted) | Group (MITRE) |
| Impact | [T1486 Data Encrypted for Impact](https://attack.mitre.org/techniques/T1486/) | **Transnet** (Bloomberg) + Group |
| Impact | [T1489 Service Stop](https://attack.mitre.org/techniques/T1489/) / operational disruption | **Transnet** (terminal system down) |
| Impact | [T1498 Network Denial of Service](https://attack.mitre.org/techniques/T1498/) (DDoS for pressure) | Group (FBI) |

## 6. Detection opportunities

Each step in section 4 leaves traces a SOC could catch before encryption starts. That window is usually days.

| Stage | What to look for | Where |
|---|---|---|
| Initial access | VPN logins from new countries or impossible travel; logins to the VPN appliance outside working hours; SonicWall versions behind on patches | VPN/firewall logs, asset inventory |
| Credential theft | Process access to `lsass.exe` by non-system tools (Sysmon event 10); Mimikatz command-line strings | EDR, Sysmon |
| Discovery | One host querying LDAP for every user and group (BloodHound/SharpHound); one host connecting to many internal IPs on many ports | Domain controller logs, NetFlow, IDS. My [pcap-analyzer](https://github.com/yaseenselemane/pcap-analyzer) flags this pattern as a port scan or ping sweep |
| Lateral movement | `PSEXESVC` or `PAExec` services created (Windows event 7045); admin logons (4624 type 3) from a workstation to many servers | Windows Security/System logs. My [windows-login-monitor](https://github.com/yaseenselemane/windows-login-monitor) covers several of these logon patterns |
| Exfiltration | `rclone.exe` or MEGA/pCloud clients running on servers; large uploads to cloud storage, especially at night | EDR, proxy/firewall byte counts |
| Pre-encryption | `vssadmin delete shadows` or `wmic shadowcopy delete`; mass stopping of database and backup services | EDR, Sysmon event 1 |
| Encryption | Many files renamed with a new extension in minutes; ransom note files appearing across shares | File server auditing, EDR |

## 7. Recommendations

**For organisations running critical infrastructure (ports, rail, power, water):**

1. **Patch internet-facing appliances first.** VPNs and firewalls are this group's front door. Track their versions and patch within days of a critical CVE.
2. **MFA on every remote access path**, and on all admin accounts. Stolen passwords alone should not get anyone in.
3. **Separate IT from operational systems.** A ransomware outbreak in the office network shouldn't be able to reach the terminal operating system that moves cargo.
4. **Offline, tested backups** of the systems the business can't run without, including the terminal operating system. Rehearse a full restore, and keep a written manual-operations plan.
5. **Alert on the pre-encryption steps in section 6.** Rclone on a server or shadow-copy deletion should page someone at any hour.
6. **Have an incident response plan with a disclosure policy.** The lack of public detail after this attack made it harder for other South African organisations to check whether they were exposed to the same entry point.

**For South Africa (from ISS):** the Cybercrimes Act is a good first step, but police need the capacity to lead investigations, and the planned National Maritime Security Strategy should cover cyber threats. Transport, police, Transnet, private operators and security experts need to work together.

## 8. Analyst notes and gaps

- **Initial access is unknown.** Nothing published shows how the attackers got into Transnet. The SonicWall route is only what this group has used elsewhere.
- **Attribution is based on the ransom note.** Notes can be copied. Treat "HelloKitty" as likely, not proven.
- **Data theft is unclear.** "Client data not compromised" does not rule out theft of internal data, which this group usually takes.
- **Lesson for defenders:** what made this attack so damaging was not clever malware. A single IT outage stopped physical trade because the ports had no fast manual fallback and no isolated, ready-to-restore copy of their core system.

## Sources

1. TechCentral, "Transnet container operations hit by 'cyberattack'", 22 July 2021, and "Transnet likely hit by 'Death Kitty' ransomware attack: experts". [techcentral.co.za](https://techcentral.co.za/transnet-likely-hit-by-death-kitty-ransomware-attack-experts/109642)
2. Bloomberg, R. Gallagher and P. Burkhardt, "'Death Kitty' Ransomware Linked to South African Port Attack", 29 July 2021. [bloomberg.com](https://www.bloomberg.com/news/articles/2021-07-29/-death-kitty-ransomware-linked-to-attack-on-south-african-ports)
3. ISS Today, D. Reva, "Cyber attacks expose the vulnerability of South Africa's ports", 29 July 2021. [issafrica.org](https://issafrica.org/iss-today/cyber-attacks-expose-the-vulnerability-of-south-africas-ports)
4. FBI FLASH CU-000154-MW, "Tactics, Techniques, and Indicators of Compromise Associated with Hello Kitty/FiveHands Ransomware", 28 October 2021. [ic3.gov](https://www.ic3.gov/CSA/2021/211029.pdf)
5. MITRE ATT&CK, HELLOKITTY (S0617). [attack.mitre.org](https://attack.mitre.org/software/S0617/)
6. Moneyweb, S. Naidoo, "Data 'has not been compromised' in Transnet cyber attack, says Gordhan's department", 29 July 2021, via [Wikipedia: Transnet ransomware attack](https://en.wikipedia.org/wiki/Transnet_ransomware_attack)
7. UNCTAD Resilient Maritime Logistics, "Event: Cyberattack, 2021". [unctad.org](https://resilientmaritimelogistics.unctad.org/es/node/312)
8. Mandiant (FireEye), T. McLellan, J. Moore et al., "UNC2447 SOMBRAT and FIVEHANDS Ransomware: A Sophisticated Financial Threat", 29 April 2021. [fireeye.com](https://www.fireeye.com/blog/threat-research/2021/04/unc2447-sombrat-and-fivehands-ransomware-sophisticated-financial-threat.html)
