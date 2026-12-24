# Source register

- **SRC-001 — Microsoft Threat Intelligence - What defenders need to know about ARTEX** (2026-11-25)  
  https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/  
  Use: Primary ARTEX behavior, default user agents, tools, capabilities, behavioral threshold and hunting guidance.

- **SRC-002 — Microsoft Threat Intelligence - ARTEX abuse expands as cybercriminals target financial sector** (2026-11-06)  
  https://www.microsoft.com/en-us/security/blog/2026/11/06/artex-abuse-expands-as-cybercriminals-target-financial-sector/  
  Use: ARTEX exploitation observations including file upload, SSRF, web shells, brute force, password spraying, API abuse and database dumping.

- **SRC-003 — FBI/IC3 FLASH - Threat Overview of ARTEX Autonomous Penetration Testing Framework** (2026-11-13)  
  https://www.ic3.gov/CSA/2026/261113.Pdf  
  Use: ARTEX TTPs and historic campaign-specific network infrastructure indicators.

- **SRC-004 — FBI/IC3 PSA - Cyber Actors Use Super Intelligence to Automate Attacks** (2026-12-05)  
  https://www.ic3.gov/PSA/2026/PSA261205  
  Use: Broad agentic/SI-enabled attack indicators, historical IP list, spoofing and UA mutation caveats.

- **SRC-005 — CISA - Defending Against Malicious Use of Agentic Offensive Frameworks** (2026-12-01)  
  https://content.govdelivery.com/accounts/USDHSCISA/bulletins/434989d  
  Use: AOF set (ARTEX, Cairn, PentAGI, HexStrike, CyberStrikeAI), high-level defensive measures and behavior focus.

- **SRC-006 — MyCERT - Agentic AI Attack Frameworks Exploiting Vulnerabilities in Internet-Facing Products** (2026-12-10)  
  https://www.mycert.org.my/portal/advisory?id=MA-1517.122026  
  Use: Cross-framework fingerprints, WAF/HTTP signals, thresholds, and upstream detection repository references.

- **SRC-007 — Google Threat Intelligence Group - ARTEX and Friends: Enter Agentic Offensive Frameworks** (2026-10-30)  
  https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks  
  Use: Observed ARTEX, HexStrike and CAIRN activity; iterative exploitation and MySQL log poisoning to JSP web shell.

- **SRC-008 — Google Threat Intelligence Group - GTIG AI Threat Tracker: Agentic Threat Activity Crosses a Significant Threshold** (2026-11-16)  
  https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold  
  Use: Agentic offensive framework adoption and shared high-level behavior across tools.

- **SRC-009 — Proofpoint - Emerging Threats ARTEX Network Signatures** (2026-12-21)  
  https://www.proofpoint.com/us/blog/threat-insight/security-brief-emerging-threats-artex-signatures-available-community  
  Use: Published Suricata network rule categories, ARTEX UA markers, HTTP response headers/cookie and artex.lol infrastructure.

- **SRC-010 — Emerging Threats - Coverage for ARTEX and Agentic Offensive Frameworks** (2026-12-17)  
  https://community.emergingthreats.net/t/coverage-for-artex-and-agentic-offensive-frameworks-aofs/3623  
  Use: Public Suricata SID references and confidence grouping.

- **SRC-011 — ThreatDefence - agentic-attack-detections repository** (2026-12-24)  
  https://github.com/ThreatDefence/agentic-attack-detections  
  Use: Community MIT-licensed detection content for multiple AOF frameworks; includes Cloudflare/AWS/Azure WAF, Suricata, Sigma, Zeek, YARA and SIEM rules. Review latest release and test before production.

- **SRC-012 — OWASP Core Rule Set** (2026-12-24)  
  https://coreruleset.org/  
  Use: Baseline WAF coverage for SQLi, XSS, LFI/RFI, code injection, SSTI, shell injection, scanner/bot detection and related classes.


- **SRC-013 — BaaRai/ARTEX official repository** (checked 2026-12-24)  
  https://github.com/BaaRai/ARTEX  
  Use: Current architecture, multi-agent workflow, and bundled scanner toolchain. Main branch can change.

- **SRC-014 — BaaRai/ARTEX Scanner User-Agent documentation** (checked 2026-12-24)  
  https://github.com/BaaRai/ARTEX/blob/main/docs/scanner-user-agent.md  
  Use: Optional `ARTEX-Assessment/1.0` label, limited request-path coverage, and self-declared-header caveat.

- **SRC-015 — AWS Security Blog: How to detect and defend against ARTEX AI agent activity** (2026-12-18)  
  https://aws.amazon.com/blogs/security/how-to-detect-and-defend-against-artex-ai-agent-activity-in-your-aws-environment/  
  Use: Behavior-first detection, exposed credentials, SSRF to metadata, fast discovery bursts, and sequence correlation.

- **SRC-016 — Palo Alto Networks Unit 42: ARTEX Agent Prompts and Attacks** (2026-12-21)  
  https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-12-21-ARTEX-agent-prompts-and-attacks.txt  
  Use: Proxy rotation, agent workflow, and reported SQL keyword splitting / credential / private-key findings. The reported target outcomes were not independently verified by the decoys.
