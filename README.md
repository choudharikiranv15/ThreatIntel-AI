# ThreatIntel AI

An AI threat intelligence assistant for security operations teams, available directly in Discord.

ThreatIntel AI helps analysts answer the questions that come up during a shift: *Is this vulnerability being exploited? Should we worry about this IP address? Is this email really from who it claims to be? What happened in the threat landscape in the last few hours?* It answers with evidence, not guesses.

## Why it was built

Security teams lose time switching between vulnerability databases, vendor advisories, reputation services, and research blogs, then reconciling what each one says. General-purpose AI chatbots seem like a shortcut, but they answer confidently even when they are wrong: they invent severity scores, claim exploitation that never happened, and call an indicator "safe" because they found nothing.

In security work, a confident wrong answer is worse than no answer. ThreatIntel AI was built to give analysts the speed of a conversational assistant without that risk:

- Every fact comes from a source it actually checked, and says when it was checked.
- When sources disagree, it shows the disagreement instead of picking a side.
- When it does not know, it says so.
- Answers are checked against the evidence before they are sent.

Its threat feed is tuned to the organisation it protects: the industry terms, lab, manufacturing and OT systems, and security products the team names in its configuration.

## What it helps with

**Vulnerability questions.** Ask about any CVE and get its severity, whether it is known to be exploited, how likely it is to be exploited in the next 30 days according to an industry-standard prediction model, which products and versions are affected, and where fixes are available, with the source and date of every fact. A prediction is always labelled as an estimate, never as proof of exploitation.

Each CVE answer carries a fixed **Exploitation intelligence** block, written by code from the sources rather than by the AI: the CVSS score with its version and who scored it, the FIRST EPSS probability and percentile with the date of the score, and the CISA KEV status with the catalog version. A score that is missing, failed or was not checked is stated, never left out, and the figures are never combined into a single score. A stored investigation is refreshed when its EPSS score may be out of date. The answer ends with **Evidence and references**, grouped by kind: the NVD record, vendor advisories, remediation, known exploitation (CISA KEV), the EPSS score and technical research. Articles the threat feed collected about the CVE lead the research links. Links that come from the NVD record are marked as listed there, not opened by the assistant.

**CVE comparison.** Ask to compare up to five CVEs and get one table of their CVSS score, EPSS probability and percentile, and CISA KEV status, each as its source gives it, followed by which to address first and why. If more than five are given, the answer says which were left out so they can be asked about next.

**Watchlist.** Choose the vulnerabilities that matter to your environment. The assistant keeps checking them and alerts the team when something meaningful changes, such as a new exploitation report, a severity change, a newly released fix, or a jump in its predicted likelihood of exploitation. It stays quiet otherwise.

**Threat feed.** Every three hours, the assistant reviews new advisories and research and posts only what is relevant and worth acting on, prioritised for the organisation. Each post names the threat, the affected products and platforms, a link to the original article, any indicators of compromise to hunt for, and the MITRE ATT&CK techniques the article itself names. Every advisory and attack-detection release from the organisation's SIEM vendor is posted. News reports are posted only when they tie an attack, or an exploited or severe flaw, to the team's tools, log sources or industry. Dark-web reporting (from SOCRadar) is posted only when it names one of the team's tools or log sources, and the post says it reports unverified claims made on criminal forums and markets. Advertising in a source's articles is removed or left unread, so it cannot make an article look relevant. Exploited vulnerabilities outside the organisation's scope are listed together in one digest instead of separate posts. A post lists the FIRST EPSS score, percentile and score date of up to five of its CVEs, and the digest shows the score next to each CVE; EPSS is shown for information only and never decides what is posted. When a post names a product the team runs, it says so, with the version the team runs, so the analyst knows to compare it with the affected versions. When nothing new is worth posting, it says so and shares a short security concept instead.

**Feed search.** Ask what the feed's trusted sources have said about a product, threat actor, malware family, CVE, ATT&CK technique or indicator, and get the matching advisories, research and news with their source, date and link, and whether each was posted to the feed channel. Everything the feed collected is searched: posted items are kept, the rest for 30 days. If that finds nothing, or you ask for the latest, the sources' own feeds are read at that moment, which also finds what was published since the last collection. For a product, you can ask for a minimum severity, only items in CISA KEV, and how many results to show (up to 10). Products that are known by more than one name, such as Azure AD and Microsoft Entra ID, or FortiGate and FortiOS, are also searched under their other names, and each match says which name it was found under. The answer says whether the vendor's own advisories are among the sources; when they are not, it says that matches come only from CISA, CISA KEV, research and news, so the list may be incomplete. When nothing matches, the answer says exactly which sources and dates were searched; it never says nothing was reported. It searches only the feed's trusted sources, never the wider web.

**Alert triage.** Paste a whole alert, log excerpt, or email and every IP address, domain, URL, and file hash in it is checked at once, defanged or not. Results come back ranked by what the sources reported, with the ones to look at first on top, links to each record, and a clear list of what was not checked and why. Internal hostnames and private addresses are never sent outside.

**Log and alert correlation.** Paste related records, such as firewall or flow logs with authentication logs, Windows events, cloud audit trails or EDR alerts, and the times are converted and compared by code, not by the AI. Records are paired as CONFIRMED, POSSIBLE or UNMATCHED; a log without a timezone is never called confirmed on time alone. File hashes in the records are looked up, and a detection name that the hash's own labels contradict is stated as a disagreement. The answer follows a fixed outline: what the records show, the correlation, disagreements and gaps, hypotheses, severity and next steps.

**Indicator checks.** Paste an IP address, domain, URL, or file hash, defanged or not, and get its reputation from established threat intelligence services: whether it has been reported as malicious, whether it is a known benign service, what is exposed on it, and when each service last saw activity, with reports older than 90 days marked as historical. For an IP address, the network details come first, one per line: ASN, ISP, country, usage type, network range, hostnames, and whether it is a Tor exit node, each with its source. "No reports" is always reported as no reports, never as "safe". Ask to re-check an indicator to get fresh answers instead of recent ones.

**Hunting queries.** Ask for a KQL query and get one for Microsoft Defender XDR advanced hunting or Microsoft Sentinel, either for the indicators you give or for common sign-in hunts (most sign-ins, failed sign-ins, sign-ins by country). Queries come from fixed templates, are never written or edited by AI, and are never run by the assistant. If your tables or columns are named differently, give their names and the query is written for them.

**False-positive feedback.** Mark an indicator or a feed post as a false positive, with a reason, or confirm it as malicious. The team sees the marks as counts and dates the next time the indicator comes up; who marked it and why stay private, and only the project owner can review the reasons. A mark never changes what the sources report.

**Activity report.** Ask for a weekly or management report: feed posts by priority with links to the main ones, watchlist changes, the vulnerabilities investigated most, indicator lookups, and analyst feedback, written from the records without AI.

**Case notes.** Ask for a "case note" in a conversation or thread and get a ready-to-paste summary for the ticket: every indicator, vulnerability and email checked there, each with its source, time and links, written from the evidence without AI, so the same investigation always gives the same note.

**Team memory.** Every check also says what the team already knows: whether the indicator was looked up before (how often and when, never by whom), whether a threat report in the feed listed it, and how analysts marked it. A vulnerability question also says which feed articles named the vulnerability, which of their indicators the team has checked, and whether it is on the watchlist. When a new report names an indicator the team checked in the last 90 days, the feed posts a retro-hunt alert, so earlier investigations get a second look.

**Email header analysis.** Paste the headers of a suspicious email to see whether it passed sender authentication, whether the sender, reply address, and display name are consistent, which server it came from, and what the sender's domain publishes. Attach the whole message as an .eml file and every link and attachment in it is checked too: links are unwrapped from Safe Links, attachments are fingerprinted (SHA-256) and looked up, and the reply points out risky file types, such as a .pdf.exe, and links whose text names one site but leads to another. This is useful for phishing and business email compromise triage.

## How to use it

Mention the assistant in your team's channel and ask in plain language:

- `@ThreatIntel AI tell me about CVE-2024-3400`
- `@ThreatIntel AI has anything changed for CVE-2024-3400 since we last checked?`
- `@ThreatIntel AI compare CVE-2024-3400, CVE-2023-4966 and CVE-2021-44228 and say which needs attention first`
- `@ThreatIntel AI triage this alert` (paste it, or attach it as a text file)
- `@ThreatIntel AI check 185.220.101[.]47`
- `@ThreatIntel AI look up hxxps://login-paypa1[.]com/verify`
- `@ThreatIntel AI case note` (in the same thread, when you are done)
- `@ThreatIntel AI analyse these email headers` (paste them or attach them as a text file)
- `@ThreatIntel AI analyse this email` (attach the .eml file saved from your mail client)
- `@ThreatIntel AI write a kql query to fetch top logins`
- `@ThreatIntel AI mark 8.8.8.8 as a false positive: our DNS resolver`
- `@ThreatIntel AI weekly report`
- `@ThreatIntel AI what have our sources said about Okta this month?`
- `@ThreatIntel AI any new reports on Akira ransomware? check the sources now`
- `@ThreatIntel AI show FortiGate vulnerabilities published in the last 30 days, high severity or above`
- `@ThreatIntel AI were any Microsoft Exchange vulnerabilities added to CISA KEV in the last 90 days?`

In the triage channel, no mention is needed: paste an alert or indicators and they are triaged at once; other conversation there is left alone.

A message that only asks to check indicators (one or several IPs, domains, URLs or hashes) is answered within seconds straight from the sources, without the AI model, so it works even when the model is busy. Ask a question to get discussion and interpretation.

Threat feed posts arrive in the feed channel, and watchlist alerts in the channel configured for them, automatically.

## Principles

- **Evidence first.** Facts come from checked sources, never from the AI's memory. Each answer shows where a fact came from and when.
- **No false reassurance.** An indicator with no reports is "not reported", not "clean". An email that passes authentication is shown to come from its domain, not declared legitimate.
- **Checked before sending.** Answers that contradict the evidence, such as a misquoted score or a result from a source that was not checked, are corrected or flagged before they reach you. Every check is recorded, without who asked or what was said, so the project owner can see how often answers needed correcting and why.
- **Privacy by default.** Private and internal addresses are never sent outside the organisation. Email recipients are never shown, and pasted email headers are not stored. Links, from an email or asked about directly, are checked without their query strings and without the end of the path from any segment that looks like an address, a token or an account id, since these often identify the recipient; ask for the full URL to check it whole. Names, accounts, email addresses, internal hosts and phone numbers in what you paste are replaced with placeholders before anything reaches the AI model, and passwords or keys are removed entirely; the real values appear only in the reply in your own conversation. Encoded values (base64, hex, percent-encoding) are decoded and checked the same way, random-looking keys are removed, and images, audio and files are not sent to the model: paste the relevant text instead. This redaction is pattern-based: labelled fields, email addresses, internal host names and private addresses are caught, but a name or host written in free text in an unusual form can pass through. Configured terms (such as team members' names) cover the common misses.
- **Confidential by design.** The assistant does not discuss how it is built or configured, and it never asks for passwords or API keys. Do not paste credentials into chat.

## Access

ThreatIntel AI is a private, internal tool. Access is granted by invitation to the team's Discord server. For access, questions, or feedback, contact the project owner.

## License

Proprietary. Copyright © 2026. All rights reserved. This project is not open source; no part of it may be copied, modified, or distributed without permission.
