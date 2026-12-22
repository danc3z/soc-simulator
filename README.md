<div align="center">

<img src="assets/preview.png" alt="SOC Simulator: alert triage training" width="100%">

# SOC Simulator

**A free SOC alert triage simulator that runs in your browser.**
Work a night shift in a SIEM console and decide: attack, benign or false positive?

### [▶ Play now](https://danc3z.github.io/soc-simulator/)

![Scenarios](https://img.shields.io/badge/scenarios-35-3ddc97?style=flat-square)
![Languages](https://img.shields.io/badge/lang-EN%20%7C%20RU-5aa9ff?style=flat-square)
![No install](https://img.shields.io/badge/install-none-f5b942?style=flat-square)
![MITRE ATT&CK](https://img.shields.io/badge/mapped%20to-MITRE%20ATT%26CK-ff5c5c?style=flat-square)

</div>

---

## What it is

It's 03:00 and incidents are landing in your queue. Each one is built from realistic telemetry: Windows Security events, Sysmon, firewall and IDS logs, DNS, WAF, mail gateway and DLP. You get the same things an analyst gets in a real SIEM: the events, an investigation graph, a process tree, enrichment cards and an analyst toolkit.

No hints. Rule names are neutral, enrichment shows raw facts only. Connecting the dots is your job. After every decision you get a breakdown: what gave it away, the Event ID or indicator, and the MITRE ATT&CK technique.

**Three verdicts, like in a real SOC:**

| Verdict | Meaning |
|---|---|
| 🔴 **Attack** | True Positive. Real malicious activity. |
| 🟡 **Benign** | The activity is real, but authorized or expected: a pentest, a change request, a backup job. |
| 🔵 **False positive** | The rule fired, but there is no threat. |

Then pick a response: close, escalate, isolate the host, block the IP or disable the account.

## Screenshots

<table>
<tr>
<td width="50%"><img src="assets/incident.jpg" alt="Incident view"><br><sub><b>Incident view:</b> queue, widgets, event histogram, fields, enrichment</sub></td>
<td width="50%"><img src="assets/graph.jpg" alt="Investigation graph"><br><sub><b>Investigation graph:</b> live, draggable IP / host / account links</sub></td>
</tr>
<tr>
<td width="50%"><img src="assets/process-tree.jpg" alt="Process tree"><br><sub><b>Process tree:</b> parent and child processes with command lines</sub></td>
<td width="50%"><img src="assets/breakdown.jpg" alt="Breakdown"><br><sub><b>Breakdown:</b> correct answer, MITRE technique, explanation</sub></td>
</tr>
</table>

## Scenarios

35 hand-written scenarios, about a third of them benign or false positives, because that's what a real queue looks like.

| Topic | Examples |
|---|---|
| **Windows & Active Directory** | password spraying, Kerberoasting, audit log cleared, privileged group changes |
| **EDR & endpoints** | Office macro launching PowerShell, LSASS access, LOLBins, persistence, PsExec |
| **Web & WAF** | SQL injection, XSS, path traversal, credential stuffing, scheduled pentests and load tests |
| **Network** | internal port scans, beaconing, DNS tunneling, SMB lateral movement |
| **Mail & DLP** | phishing, BEC, ISO/LNK attachments, insider data leaks, SPF/DMARC edge cases |

## Features

- **Three modes:** Training (no timer), Standard (3 minutes per incident), Expert (60 seconds)
- **SIEM-style console:** incident queue, SLA timer, risk score, incident log, dashboard
- **Investigation tools:** event table with raw events, timeline, investigation graph, process tree, correlation rule query
- **Pivoting:** click a field value to filter events; global event search with `field=value` syntax
- **Analyst toolkit:** Event ID reference (Windows, Sysmon, OWASP CRS), Base64 / URL decoder that handles PowerShell `-EncodedCommand`
- **Shift report:** accuracy by topic, mistakes to review, CSV export, rank from Trainee to L3 analyst
- **English and Russian** with one click

## Who it's for

- People preparing for a **SOC analyst** interview or their first shift
- Students and career switchers who want hands-on triage practice
- Team leads looking for a quick warm-up or discussion exercise

## Run locally

No build, no dependencies. Download the repository and open `index.html` in a browser.

## Notes

All hosts, users, domains and IP addresses are fictional. External IPs come from documentation ranges (RFC 5737), domains use `.example`. Any resemblance to real organizations is coincidental. The console design is inspired by common SIEM patterns and is not affiliated with any vendor.

## License

© 2026 danc3z. **All rights reserved.** You are welcome to play the game for free and share the link. Copying, redistributing or using the game or its scenarios in courses, corporate training, hiring assessments or commercial products requires written permission. See [LICENSE](LICENSE).

Interested in using SOC Simulator for your team or course? [Get in touch](https://github.com/danc3z).

---

<div align="center"><sub>Built by a security engineer who works in SIEM consoles every day.</sub></div>
