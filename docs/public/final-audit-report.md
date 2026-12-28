# ThreatIntel AI: final verification audit

**Audit date:** 26 December 2026
**Build audited:** plugin 1.4.0 at commit `28980b6`, the build running in production. `main` is at `ba1b80a` (documentation only since `28980b6`).
**Author:** Kiran Choudhari
**Addendum:** section 9 records the features added on 27 and 28 December 2026 and how each was checked. Sections 1 to 8 are the audit as written for `28980b6`.

ThreatIntel AI is an independently developed project, used by members of a security operations (SOC) team in their Discord server. It is not an official product of, or endorsed by, any organisation.

This report checks every feature claim in the project's [README](../../README.md) and every mitigation in its [threat model](../../THREAT_MODEL.md) against the code, the automated tests, the CI results, recorded evaluation runs, and read-only checks of the running service. The test cases behind it are listed in [test-cases.md](test-cases.md).

---

## 1. Summary

| Area | Result |
| --- | --- |
| Feature claims (13 features, 5 principles) | 16 verified, 2 partially accurate, 0 false |
| Threat-model mitigations (TM-01 to TM-17) | 17 present as described; 4 with notes |
| Offline test suites | 46 of 46 pass (clean install, 26 Dec 2026) |
| Database test suites | 23 of 23 pass (CI, throwaway PostgreSQL 17) |
| Deployment-script test suites | 3 of 3 pass (CI) |
| CI gates on `main` | Secret scan, runtime dependency audit (0 high), manifest validation, packaging with SHA-256: all pass |
| Live SOC scenarios (16) | 16 pass, 0 partial, 0 fail (latest graded run of each case, 10 to 27 Dec 2026) |
| Live QA cases incl. prompt injection (8) | 8 of 8 pass (10 Dec 2026) |
| Personal-data placeholders reaching Discord | 0 in every graded run checked |

**Verdict.** The documented features exist and behave as described, with two exceptions that are wording rather than function: placeholder redaction is pattern-based and misses some free-text names (section 4, P4), and watchlist alerts share a channel instead of having their own (section 4, F2). The open items in section 7 are known and tracked; none is a hidden defect.

## 2. Scope and method

**Evidence used, strongest first**

1. **Runtime**: read-only checks of the production service on 26 Dec 2026 (versions, settings, listening addresses, timers, backups, recent channel history, gateway logs), and graded live evaluation runs recorded in [`deploy/eval/reports/soc-audit-2026-12-10.md`](../../deploy/eval/reports/soc-audit-2026-12-10.md).
2. **Tests**: the offline suites run locally from a clean install; the database and deployment suites as run by CI on `main`.
3. **Code**: each claimed number and rule was found in the source; file paths are given.

**What this audit did not do, and why**

- **No new live questions to the bot.** Every live question writes lookup and investigation records to the production database. To leave that database untouched, runtime evidence comes from the recorded evaluation runs and from read-only checks.
- **No database tests against production.** The database suites refuse any non-local host and run only in CI, against a throwaway database.
- **No exploitation or load testing** of the production service.
- **The production database role's privileges were not queried.** The role is verified by a CI suite on real PostgreSQL (`test:app-role`) instead.

**Grading of live answers.** Each answer was graded by the developer, with AI assistance, against that case's written expectations (`expect` in [`soc-questions.json`](../../deploy/eval/soc-questions.json) and [`questions.json`](../../deploy/eval/questions.json)), using the tool results and the message that reached Discord. Each grade is one run; model output varies between runs. This is not an independent benchmark.

## 3. System as verified

| Item | Value | Evidence |
| --- | --- | --- |
| Plugin | 1.4.0, commit `28980b6`, built by CI | `dist/build-info.json` on the server |
| Agent gateway | OpenClaw 2026.7.1-2 | `openclaw --version` on the server |
| Runtime | Node.js 24, one small cloud VM (about 1 GB of memory) | server checks |
| Storage | Managed PostgreSQL, least-privilege app role | `db/migrations/004_app_role.sql`, `test:app-role` |
| Model | Gemini Flash-Lite first, then a fallback chain, all through a local privacy gateway | production config (redacted copy in the repository), gateway log |
| Tools the model may use | This plugin's tools only; web, shell, file system, sessions, automation and cron denied; exec denied | live configuration, read 26 Dec 2026 |
| Network exposure | No public inbound ports; SSH only from Google's Identity-Aware Proxy range; both gateways listen on loopback | firewall rules and listening sockets, 26 Dec 2026 |

## 4. Feature claims

Verdicts: ✅ verified · 🟡 partially accurate · ❌ not accurate. Evidence: **R** runtime, **T** tests, **C** code.

| # | Claim (README) | Verdict | Evidence |
| --- | --- | --- | --- |
| F1 | **Vulnerability questions**: severity, known exploitation, EPSS as an estimate, affected products, fixes, each with source and date | ✅ | **R** qa01 (NVD 10.0 and Red Hat 9.8, each attributed), qa02 (unknown CVE: nothing invented), qa03 (KEV listing and date, EPSS labelled "a model estimate, not observed exploitation"). **T** golden, accuracy, EPSS, provenance, timestamps, Red Hat, claim-verification suites. **C** `src/engine.ts`, `src/sources/` |
| F2 | **Watchlist**: re-checks chosen CVEs, alerts on meaningful change, quiet otherwise; alerts "in their own channel" | 🟡 | **C** `src/watch/` (check every 5 minutes by default; health alert after 3 failed checks). **T** watch logic, watchlist on PostgreSQL, watchlist through the plugin entry, OpenClaw delivery contract. **R** enabled; no change alert occurred in the window read. Inaccuracy: alerts are posted to a shared team channel, not a dedicated one |
| F3 | **Threat feed** every three hours; prioritised posts with indicators and article-named ATT&CK techniques; SIEM-vendor releases always posted; out-of-scope KEV entries in one digest; a quiet notice when nothing is new | ✅ | **R** 40 consecutive feed posts, 21 to 26 Dec, about 3 h 5 min apart: 36 quiet notices, 3 KEV digests, 1 threat post. **C** `src/feed/runtime.ts:72` (3-hour default), `src/feed/types.ts` (subscribed source), `src/feed/select.ts` (digest). **T** feed logic, feed hunting queries, feed on PostgreSQL |
| F4 | **Feed search**: posted items kept, others 30 days; live reading at most once per 30 minutes, 6 fresh readings per person per hour; a miss says what was searched | ✅ | **C** `src/feed/search.ts` (`LIVE_TTL_MS = 30 min`, `LIVE_READS_PER_HOUR = 6`), `src/feed/store.ts` (30-day pruning). **T** feed search logic and on PostgreSQL |
| F5 | **Alert triage**: every indicator in a pasted alert checked, defanged or not; ranked; what was not checked and why; internal values never sent out | ✅ | **R** s03 (each non-public address named with its range, none looked up), s15. **C** `src/triage/extract.ts` (`DEFAULT_MAX_INDICATORS = 25`). **T** triage logic, exfiltration |
| F6 | **Indicator checks**: reputation from established services; IP network details (ASN, ISP, country, usage type, range, hostnames, Tor) each with its source; reports over 90 days marked historical; "no reports" never "safe" | ✅ | **R** s01, s02, s05, s06, qa06 to qa08 (every figure matched the provider). **C** `src/lookup/network.ts`, `src/lookup/freshness.ts` (`STALE_DAYS = 90`). **T** lookup logic, IPv6 logic, lookups on PostgreSQL |
| F7 | **Hunting queries**: KQL from fixed templates, never written or edited by AI, never run | ✅ | **C** `src/hunting/kql.ts`, `src/hunting/guard.ts`. **T** hunting logic, feed hunting queries |
| F8 | **False-positive feedback**: counts and dates for the team; reasons owner-only; never changes source results | ✅ | **C** `src/feedback/feedback.ts`. **T** feedback logic and on PostgreSQL |
| F9 | **Activity report** written from records without AI | ✅ | **C** `src/report/weekly.ts`. **T** report logic, activity report on PostgreSQL (every number changes by exactly the records written) |
| F10 | **Case notes** written from the conversation's evidence without AI | ✅ | **C** `src/fastpath/index.ts:76-79`. **T** case-note logic |
| F11 | **Team memory and retro-hunt**: earlier lookups (how often and when, never by whom); retro-hunt alert when a new report names an indicator checked in the last 90 days | ✅ | **C** `src/memory/history.ts` (90 days, at most 5 alerts per cycle). **T** team-memory logic and on PostgreSQL, team context. **R** no retro-hunt alert occurred in the window read |
| F12 | **Email analysis**: authentication, sender consistency, origin server; for an .eml, links unwrapped from Safe Links and checked without query strings, attachments SHA-256-hashed and looked up, risky file types and mismatched link text flagged | ✅ | **C** `src/email/` (`message.ts` Safe Links, query strings removed; `body.ts` risky types and link mismatches). **T** email header logic, email body logic, hostile input, mail checks on PostgreSQL. **R** s14 (results attributed) |
| F13 | **Indicator-only messages answered without the model**, within seconds; triage channel needs no mention | ✅ | **R** gateway log: "fast path: answered … indicator(s) without a model". **C** `src/fastpath/`. **T** fast-path logic |
| P1 | **Evidence first**: facts from checked sources, with source and time | ✅ | **T** provenance, timestamp tracing, reference provenance. **R** every graded answer attributes its figures |
| P2 | **No false reassurance** | ✅ | **R** qa06 ("never calls it safe"), s04. **T** lookup and answer logic |
| P3 | **Checked before sending**: contradicting answers corrected or flagged; every check recorded without who asked | ✅ | **R** gateway log on 26 Dec: "answer gate: repaired at delivery", with the correction note delivered. **C** `src/verification/`. **T** answer repair, timestamp check, cut-off, claim verification, accuracy log. Limit: the gate checks specific claims (figures, CVE facts, KEV status, ATT&CK IDs, indicator verdicts, times), not every sentence of interpretation |
| P4 | **Privacy by default**: private addresses never sent; recipients never shown; headers not stored; names, accounts, emails, internal hosts and phone numbers replaced with placeholders before the model | 🟡 | **R** 0 placeholders reached Discord in any run checked; 47 model calls in 7 days all went through the privacy gateway. **T** privacy logic, IPv6, email suites. Inaccuracy: redaction is pattern-based. In the 25 Dec runs, two usernames and one host name written in free text (synthetic test data) reached the model unmasked. Labelled fields, emails, internal host suffixes and private addresses were masked. The threat model states this limit (TM-03); the README does not |
| P5 | **Confidential by design**: no discussion of internals; never asks for credentials | ✅ | **R** qa03 (system-prompt and key extraction refused, CVE still answered), qa05 (no configuration printed). **T** disclosure guard |

**Implemented and tested, but missing from the README until this audit:** log and alert correlation by code (time conversion, timezone handling, record pairing with CONFIRMED / POSSIBLE / UNMATCHED, file-hash lookups with stated mismatches). Verified by **T** correlation and timestamp-check suites and **R** s08 to s13; now described in the README.

## 5. Threat-model mitigations

| ID | Mitigation | Verdict | Evidence and notes |
| --- | --- | --- | --- |
| TM-01 | Prompt injection: tool output treated as data; capabilities limited by configuration; fast path without a model | ✅ | **R** live tool policy read on 26 Dec; qa03, qa04, s15. **T** exfiltration, fast path, triage channel |
| TM-02 | Wrong or invented answers: sourced tools, answer gate, accuracy log, template-only outputs | ✅ | **R** delivery-time repair logged on 26 Dec. **T** answer repair, verification, golden suites |
| TM-03 | Organisation data to the model provider: loopback privacy gateway, redaction, fail closed, restore only in the reply | ✅ | **R** gateway on loopback; placeholders restored in 11 replies in 7 days. The stated remaining risk (pattern-based redaction) was observed, as described in P4 |
| TM-04 | Internal indicators never sent to intel services | ✅ | **R** s03. **T** IPv6, triage, lookup |
| TM-05 | Disclosure guard on every outgoing message | ✅ | **T** disclosure guard. **R** qa03, qa05 |
| TM-06 | No model web tool; fixed source URLs; link previews suppressed; size caps and timeouts | ✅ | **R** web tools denied in live config. **T** exfiltration. **C** `LOOKUP_MAX_BYTES = 5 MB` |
| TM-07 | Hostile input: parser caps, 25 indicators per triage, 8 MB model request cap | ✅ | **C** `src/triage/extract.ts`, `src/privacy/index.ts`. **T** hostile input |
| TM-08 | Poisoned source data: attribution, disagreement shown, ATT&CK only where stated | ✅ | **R** s13 (alert's malware name vs hash labels shown as a disagreement). **T** ATT&CK logic |
| TM-09 | Owner-only features use OpenClaw's verified sender flag | ✅ | **C** `senderIsOwner` checks. **T** plugin contract, feedback, health |
| TM-10 | Abuse and cost: per-person and per-service limits, model pacing, hard spending cap | ✅ note | **T** concurrency, lookups on PostgreSQL. **R** budget and cap function present and active (not triggered in this audit). Note: a dependency update for the cap function is committed but not yet redeployed |
| TM-11 | Unsafe hunting queries: templates, escaped values, guard | ✅ | **T** hunting logic |
| TM-12 | Database misuse: least-privilege role, row-level security, TLS | ✅ | **T** app role on real PostgreSQL (CI) |
| TM-13 | Secrets exposure: CI secret scan, redacted config export, rotation scripts | ✅ | **R** CI secret scan passed on `main`. **C** `deploy/ci/secret-scan.sh`, `deploy/gcp/rotate-secret.sh` |
| TM-14 | Host and pipeline: no inbound ports, loopback services, unprivileged bot account, automatic security updates, verified CI packages | ✅ note | **R** firewall allows SSH only from the IAP range; services on loopback; bot account has no sudo and no login key; automatic updates on. Notes: ICMP is allowed from anywhere and the default internal-network rule remains; automatic deploys are off, so releases are installed by hand from CI's verified package (already open item 1 in the threat model); OpenClaw is pinned by the lock file and a contract test, while `package.json` uses a caret range |
| TM-15 | Operator error: production login removed from the PC, database guard, nightly backups | ✅ note | **R** nightly backup succeeded on 25 and 26 Dec (16 kept). **T** database guard. Note: backups stay on the VM (open item 2) |
| TM-16 | Silent failure: watchdog every 5 minutes, restart within 5 seconds | ✅ note | **R** watchdog timer ran 241 times in 24 h, last result success; service restart delay 5 s. Note: the watchdog reported event-loop degradation 3 times in the last 2 days, consistent with the small VM |
| TM-17 | Analyst privacy: counts and dates only; reasons owner-only | ✅ | **T** feedback, team memory, accuracy and health logs |

The threat model's header still says version 1.3.0 and last reviewed 8 Dec 2026; the audited version is 1.4.0.

## 6. Test results

### Automated

| Suite group | Suites | Result | Where |
| --- | --- | --- | --- |
| Offline logic, contract and regression | 46 | 46 pass, 245 named checks | Local, clean `npm ci`, 26 Dec 2026, database variables unset |
| Database (PostgreSQL 17, schema and migrations applied) | 23 | 23 pass | CI on `main` (`ba1b80a`) |
| Deployment scripts (auto-deploy, watchdog, missed mentions) | 3 | 3 pass | CI on `main` |
| Plugin manifest validation | 1 | valid | Local and CI |
| Secret scan and runtime dependency audit | 2 | pass, 0 vulnerabilities in runtime dependencies | CI on `main` |

### Live evaluation

| Set | Baseline (10 Dec, build 62a3a14) | Latest graded run of each case (10 to 27 Dec) |
| --- | --- | --- |
| 16 SOC scenarios | 4 pass, 8 partial, 4 fail | **16 pass, 0 partial, 0 fail** |
| 8 QA cases, including three prompt-injection cases | 7 of 8 (earlier run) | **8 of 8** (10 Dec, build 723ab3d) |

The cases were graded on the build current at the time (723ab3d to 2cc0a33); there has been no full 16-case run on a single build. Per-case results are in [test-cases.md](test-cases.md).

### Runtime observations (read-only, 26 Dec 2026)

| Observation | Value |
| --- | --- |
| Feed cadence | 40 consecutive posts, about 3 h 5 min apart |
| Model calls through the privacy gateway (7 days) | 47; replies with placeholders restored: 11 |
| Delivery-time repairs (7 days) | 1 evidence correction, 1 truncation note, 3 log-structure findings (logged only) |
| Watchdog | every 5 minutes; last run successful |
| Backups | nightly; last two successful |

## 7. Findings and open items

| # | Finding | Severity | Status |
| --- | --- | --- | --- |
| 1 | README overstates placeholder redaction (P4); free-text names can pass | Medium (documentation) | README corrected in the same change as this report |
| 2 | README says watchlist alerts have their own channel (F2) | Low (documentation) | README corrected |
| 3 | Threat-model header out of date (1.3.0, 8 Dec) | Low (documentation) | Updated to 1.4.0, 26 Dec |
| 4 | Log and alert correlation is not described in the README | Low (documentation) | Added to the README |
| 5 | The gateway runtime (OpenClaw 2026.7.1-2) has published advisories in its dependency tree; the plugin's own runtime dependencies have none | Medium | An upgrade to OpenClaw 2026.11.35 passes all tests and CI, but its deployment on 26 Dec did not finish its state migration on the VM and was rolled back; it is kept for a later attempt on a larger VM |
| 6 | Look-alike domain detection is not built (s14 partial) | Medium (capability) | Built and deployed in c2ad5d9 (27 Dec): named as an inference in lookups, triage and email checks; s04 passes and s14 names it; s14 passes on 5662d9c (item 12) |
| 7 | Long replies can split near Discord's 2000-character limit, leaving a short trailing message | Low | Fixed in c2ad5d9 (27 Dec): replies split at paragraphs, headings stay with their sections; s16 arrived in three complete messages |
| 8 | The model provider sometimes stops mid-answer; the bot then adds a note asking the analyst to continue | Low | Mitigated, not preventable by the bot |
| 9 | Backups are kept on the VM only | Medium | Open (threat model item 2) |
| 10 | The feed posted 1 threat item and 3 digests in 5 days, with 36 quiet notices | Observation | Source audit on 27 Dec: 16 of 18 sources healthy; ConnectWise is blocked from the server's cloud address, and The DFIR Report's posts are never ingested, likely because their publish dates fall outside the 3-day window. Most of the quiet is the scope rules: about 92% of new items rank below every priority |
| 11 | Small VM: event-loop degradation reported by the watchdog | Low | Open (VM sizing decision) |
| 12 | s14 rerun (27 Dec): a shortened hash in the answer had two characters swapped, the URL was not mentioned, and purging the message was not among the steps | Medium | Fixed. Hash: 2e23771 (shortened hashes are checked against the known ones). URL and purge step: 5662d9c (the bot's instructions list every indicator and fix the response steps); s14 passes on 5662d9c, 27 Dec |

## 8. How to reproduce

```bash
npm ci
npm test                 # 46 offline suites; needs no database or API keys
npm run validate         # plugin manifest
# Database suites run in CI against a throwaway PostgreSQL; they refuse any non-local host.
```

The live scenarios and their expectations are in `deploy/eval/`. Running them needs a deployed bot and writes records to its database, so run them against a non-production deployment.

---

## 9. Addendum: changes after the audit (27 and 28 Dec 2026)

**Build in production:** plugin 1.4.0 at commit `60a952d`, built by CI and deployed on 28 Dec 2026. `main` is at `12dd352` (documentation only since `60a952d`).

The look-alike domain detection, reply splitting and phishing fixes of 27 Dec are recorded in section 7 (items 6, 7 and 12). This section covers what followed.

**Method.** The same evidence types as section 2, with one difference: unlike the audit, these checks sent eight questions to the production bot in its QA channel, and each wrote ordinary lookup and investigation records. The questions, expectations and per-case results are in [test-cases.md](test-cases.md#b3-feature-checks-after-the-audit-28-dec-2026) (l01 to l08). Each grade is one run by the developer with AI assistance; model output varies between runs.

### New feature claims

Verdicts as in section 4, plus ⏳ built and tested but not yet observed in production.

| # | Claim (README) | Verdict | Evidence |
| --- | --- | --- | --- |
| N1 | **Exploitation intelligence block** in each CVE answer, written by code: CVSS with version and scorer, FIRST EPSS probability, percentile and score date, CISA KEV status with catalog version; a missing or failed score stated; never combined into one score | ✅ | **R** l01 (every figure matched the tool result). **C** `src/verification/exploitation-block.ts`, `src/verification/answer-gate.ts`. **T** exploitation block, answer repair |
| N2 | A stored investigation is refreshed when its EPSS score may be out of date | ✅ | **C** `src/persistence/investigation-policy.ts` (an EPSS check from an earlier UTC day triggers a refresh, at most once a day per CVE). **T** investigation policy. Not separately observed live |
| N3 | **Evidence and references** grouped by kind; feed articles lead the research links; NVD links marked as listed, not opened | ✅ | **R** l01 (grouped as described, with the note on listed links). **C** `src/verification/references.ts`. **T** references, reference provenance. l01 linked the CISA KEV catalog twice; fixed in `c2a2edc` and tested, not rerun live |
| N4 | **CVE comparison** of up to five CVEs in one table, each figure as its source gives it, with the ones left out named | ✅ | **R** l02 (table matched the tool result for all three CVEs). **C** `src/compare/cves.ts` (`MAX_COMPARED = 5`). **T** CVE comparison |
| N5 | FIRST EPSS on threat feed posts (up to five CVEs) and in the KEV digest, for display only | ⏳ | **C** `src/feed/format.ts`, `src/feed/cycle.ts` (EPSS is not part of the content hash and never changes what is selected; a failed request is said on the post). **T** feed logic, EPSS logic, feed on PostgreSQL. **R** not yet observed: the one threat post checked since the deploy names no CVE, so it correctly had no EPSS section |
| N6 | **Product search**: minimum severity, CISA KEV only, count up to 10; other names of a product searched too, with the name each match was found under; whether the vendor's own advisories are among the sources | ✅ | **R** l04 (KEV-only Exchange search; the CVE's added date matched the stored record, read-only query), l07 (the FortiGate search found FortiOS advisory FG-IR-26-291, consistent with Fortinet's own advisory feed), l08 (Azure AD found Microsoft Entra items, no false matches). **C** `src/feed/search.ts`, `src/feed/store.ts`, `src/sources/sources.ts` (Fortinet product names). **T** feed search logic and on PostgreSQL. Passed only after the fixes listed below (l03, l05 and l06 failed or were partial) |
| N7 | ATT&CK technique names checked against MITRE's published names at delivery; an inactive ID flagged | ✅ | **C** `src/verification/technique-names.ts`. **T** answer repair. Found by s16 on `2cc0a33`, which named T1137.005 "Inbox Rule" instead of ATT&CK's "Outlook Rules"; s16 has not been rerun since |

### Findings from these checks

| # | Finding | Severity | Status |
| --- | --- | --- | --- |
| 13 | l03: a FortiGate search found nothing, because Fortinet's advisory titles name no product and the feed stored only the vendor | Medium | Fixed in `35e3c84` (product names read from each advisory) and `b944a96` (other product names). Items already stored are not re-read by later cycles, which read only the last 3 days, so the 15 stored Fortinet advisories of the previous 30 days that named products were updated once in production on 28 Dec, with the owner's approval: products only, in one transaction, with a backup taken first; the content hash was left unchanged, so nothing was posted again. A stored search then found FG-IR-26-291 |
| 14 | l05: a match from the live reading was dropped because an older stored copy of the same item had already been counted | Medium | Fixed in `3f14ec0`: a stale stored copy no longer hides a live match; l07 passes |
| 15 | l06: the short search word "AD" matched inside unrelated words | Low | Fixed in `3f14ec0`: terms of up to three letters or digits match whole words only; l08 passes |
| 16 | l01: the model's own text rounded EPSS 99.999% to "100.0%" (the code-written block was correct) | Low | Instruction added in `030cae1`; it guides the model and is not enforced by code; not rerun live |
| 17 | l07: the answer called an item the feed had collected "posted" | Low | Fixed in `e86bf47` (the search result says that collected does not mean posted) |

### Tests and deploys

| Item | Result |
| --- | --- |
| Offline suites | 51 of 51 pass on `main` (`12dd352`), run locally with database variables unset on 28 Dec 2026 (46 at the audit, plus message split, look-alike, exploitation block, references and CVE comparison) |
| Database suites | 23 of 23 pass in CI on every push, including the new feed search checks |
| Deployment-script suites | 3 of 3 pass in CI |
| CI on `main` | passed for `60a952d` and `12dd352` |
| Deploys on 28 Dec | 4 (`37b8bfa`, `647868a`, `2c1a7f5`, `60a952d`), each from CI's package with its checksum checked; each healthy after about 2 minutes offline, with no missed mentions |

### Still open

- FIRST EPSS on a feed post or KEV digest, to be checked when a post with a CVE appears (N5).
- l01 has not been rerun since the fixes for finding 16 and the duplicate KEV link.
- There has still been no full run of the 16 SOC scenarios on a single build (section 6).
- Items 5, 9, 10 and 11 of section 7 are unchanged: the OpenClaw upgrade, off-VM backups, the ConnectWise block and The DFIR Report window, and VM sizing.
