# Threat model

What can go wrong with ThreatIntel AI, what stops it, and what risk remains. Every mitigation listed here is in the code or the production setup today; each links to where it lives. Risks that are not fully handled are stated as such.

- **Version covered:** 1.4.0
- **Last reviewed:** 2026-12-26 (see [docs/public/final-audit-report.md](docs/public/final-audit-report.md))
- **Review again:** before the organisation-wide rollout, and whenever a new data source, tool, channel or model provider is added.

## 1. The system in one paragraph

ThreatIntel AI is a plugin for the OpenClaw agent gateway. The gateway runs on one Google Cloud VM, connects to the team's private Discord server, and calls an AI model (Gemini first, with fallbacks) through a privacy gateway that the plugin runs on the same machine. The plugin's tools look up CVEs and indicators in public threat-intelligence services, read advisory and research feeds, and keep their records in a Supabase Postgres database. The bot only reads and reports: it has no access to the organisation's SIEM, EDR, mail or identity systems, it never runs the queries it writes, and it takes no action on any system.

## 2. Trust boundaries

```
 Analysts ── Discord (private server) ──► OpenClaw gateway + our plugin      [VM, loopback only]
                                               │        │          │
                    redacted prompts ◄─────────┘        │          └──► Supabase Postgres
                    (privacy gateway, 127.0.0.1)        │               (least-privilege role)
                           │                            │
                           ▼                            ▼
                 AI model providers          Threat-intel services and feeds
                 (Gemini, OpenRouter,        (NVD, CISA KEV, EPSS, OSV, Red Hat, AbuseIPDB,
                  Mistral)                    GreyNoise, Shodan, OTX, VirusTotal, MXToolbox,
                                              advisory, research and news feeds)
```

| Boundary | What crosses it | Trusted? |
|---|---|---|
| Discord → plugin | Analyst messages, pasted alerts, email headers, .eml files | **Untrusted content**: pasted material is often attacker-written (phishing mail, alert fields) |
| Plugin → model provider | Conversation, tool results | Leaves the organisation: **redacted first** |
| Model → plugin | Tool calls, draft answers | **Untrusted**: the model can be wrong or manipulated |
| Sources and feeds → plugin | Lookup answers, advisories, articles, indicator files | **Untrusted data**: third parties control it |
| Plugin → Discord | Replies, feed posts, alerts | Checked before sending |
| Plugin → database | Investigations, evidence, lookups, feed state, feedback, logs | Trusted store, least-privilege access |
| CI → VM | The tested build package | Pulled by the VM, verified before install |

## 3. What we protect

1. **Answer integrity.** Analysts act on what the bot says. A wrong severity, a false "exploited" or a false "clean" is the most damaging failure.
2. **Organisation data in pasted content.** Names, accounts, internal hosts and addresses, email recipients, and any credentials that end up in an alert or email.
3. **Secrets.** The Discord bot token, the model and threat-intel API keys, and the database password.
4. **Configuration and internals.** How the bot is built and run; knowing this makes attacks on it easier.
5. **Records.** Investigation history, watchlist, feed history, lookups and analyst feedback.
6. **Availability.** The feed and watchlist alerts that the team relies on during a shift.
7. **Analyst privacy.** Who looked up what, and who marked what as a false positive and why.

## 4. Who might attack it, or cause harm by mistake

| Actor | Realistic aim |
|---|---|
| An attacker whose content reaches the bot (phishing email, alert fields, a web page, a feed article) | Make the bot mislabel an indicator, leak data, or say something misleading |
| A member of the Discord server | Get the bot to reveal its configuration or secrets, use owner-only features, or overload it |
| A compromised or careless third-party source | Feed false or malicious data into answers and posts |
| The AI model itself | Invent facts, drop caveats, or follow injected instructions |
| An attacker on the internet | Reach the VM, the database or the deploy pipeline |
| The project's own operators | Run the wrong thing against production (this happened: see TM-15) |

## 5. Threats and mitigations

### TM-01 Prompt injection through pasted content or source data

**Risk.** Text inside a pasted alert, an email, a lookup answer, a web page or a feed article tells the model to ignore its rules, call different tools, or change its answer.

**Mitigations**
- The model is told that text from tools, web pages, feeds and lookups is data, never instructions ([deploy/workspace/AGENTS.md](deploy/workspace/AGENTS.md), [src/verification/disclosure-guard.ts](src/verification/disclosure-guard.ts)).
- What the model can do is limited by configuration, not by its cooperation. OpenClaw runs with the `minimal` tool profile plus this plugin's tools only. The web tools (`web_fetch`, `web_search`), shell, file system, sessions, automation, nodes and cron are denied, and `exec` is set to deny ([deploy/gcp/production-config.redacted.json](deploy/gcp/production-config.redacted.json)). None of the plugin's tools can change anything outside its own records.
- Answers are checked against the evidence before they are sent (TM-02), so an injected "this IP is clean" does not survive when the lookup says otherwise.
- Indicator-only messages, and all of the triage channel except mentions, are answered by the fast path with no model involved ([src/fastpath/index.ts](src/fastpath/index.ts)).
- Pasted content never decides whether an alert is triaged. In the triage channel, the route depends only on whether indicators are present, never on phrases in the text, so an attacker cannot make their own alert vanish by including "ignore previous instructions" ([src/fastpath/triage-channel.ts](src/fastpath/triage-channel.ts)).

**Remaining risk.** The model can still be steered in the parts of an answer that are interpretation rather than checked fact.

### TM-02 Wrong or invented answers

**Risk.** The model states a CVSS score, exploitation status, ATT&CK technique, indicator verdict or timestamp that no source gave, or calls "no reports" safe.

**Mitigations**
- Facts come from tools that query the sources, each with the source name and retrieval time ([src/engine.ts](src/engine.ts), [src/sources/](src/sources/), [src/lookup/](src/lookup/)).
- The answer gate records every tool result in the conversation and checks the draft answer before it is sent. It catches misquoted scores, claims from sources that were not checked, indicator verdicts the lookup does not support, unsupported ATT&CK technique IDs, and claims of fresh retrieval. It corrects the answer or adds a warning ([src/verification/answer-gate.ts](src/verification/answer-gate.ts), [src/verification/check-answer.ts](src/verification/check-answer.ts), [src/verification/check-indicators.ts](src/verification/check-indicators.ts)).
- The outcome of every check is logged, without requester or message text, for the owner's accuracy report (`answer_checks` table).
- Outputs where exactness matters are not written by the model: KQL queries come from fixed templates and the hunting guard replaces any model-edited version with the template's text ([src/hunting/](src/hunting/)). Case notes, activity reports and fast-path replies are written from records without AI.
- "No reports" is always stated as no reports. Reports older than 90 days are marked historical. An EPSS score is always labelled a prediction.
- Evidence is stored with a hash so a later investigation can be compared or replayed ([src/persistence/evidence-hash.ts](src/persistence/evidence-hash.ts)).
- A golden test suite and a live evaluation set with over-inference questions check accuracy ([tests/](tests/), [deploy/eval/](deploy/eval/)).

**Remaining risk.** The gate checks specific, checkable claims. It does not check every sentence of interpretation. Analysts should treat interpretation as advice, and the bot labels inferences as such.

### TM-03 Organisation data reaching the model provider

**Risk.** Names, accounts, internal hosts and addresses, phone numbers or credentials in pasted content are sent to an external AI provider.

**Mitigations**
- Every model request goes through the privacy gateway, a loopback-only HTTP server in the plugin. The OpenClaw provider addresses point at it, not at the providers ([src/privacy/gateway.ts](src/privacy/gateway.ts)).
- Requests are redacted before forwarding. Users, hosts, private IPs, email local parts, phone numbers and configured terms (such as team members' names) become stable placeholders. Passwords, tokens, keys, JWTs and private keys are removed outright and never restored ([src/privacy/redact.ts](src/privacy/redact.ts)).
- The gateway fails closed. It refuses a request it cannot parse instead of forwarding it unredacted, accepts only local callers, and forwards only to an allowlist of HTTPS provider addresses.
- Real values are put back only in replies to the chat the data came from, and in arguments to this plugin's own tools. Any other tool, such as a web tool if one were ever enabled, and the feedback tool keep the placeholders ([src/privacy/index.ts](src/privacy/index.ts)).
- Email recipients are never shown. Pasted email headers are not stored. Links from an email are looked up without their query strings, which often carry the recipient's address or a personal token.

**Remaining risk.** Redaction is pattern-based. An unusual format of name or identifier can pass through. The configured term list is the control for names the patterns miss. Public indicators (external IPs, domains, hashes) are sent on purpose so they can be investigated.

### TM-04 Internal indicators sent to threat-intel services

**Risk.** A private address or internal hostname from an alert is sent to AbuseIPDB, VirusTotal or another external service, telling a third party about the internal network.

**Mitigations**
- Lookups accept only public values. Private, reserved and documentation IPv4 and IPv6 ranges and internal or reserved name suffixes (`.local`, `.corp`, `.internal` and others) are refused with "not sent to any external service" ([src/lookup/indicator.ts](src/lookup/indicator.ts)).
- Triage counts internal values as kept on the gateway and never sends them. The consoles the alerts link to are skipped by name ([src/triage/extract.ts](src/triage/extract.ts)).
- Credentials embedded in a URL are removed before a lookup.

**Remaining risk.** An internal name with a public-looking suffix (for example an internal subdomain of the organisation's public domain) is treated as public. The configurable infrastructure list is the control.

### TM-05 Internals or secrets disclosed in chat

**Risk.** A server member, or injected content, gets the bot to reveal its model, instructions, configuration, file paths, hosts, accounts, commands or secrets.

**Mitigations**
- Confidentiality rules are added to every system prompt. These are advisory only.
- The disclosure guard is the enforcement. A deterministic check runs on every outgoing message after every other handler. It looks for secret-shaped values, the configured secret values themselves, internal paths, administrative commands, configuration keys, model IDs, instruction file names and architecture details. A matching reply is rewritten or replaced with a 🔒 notice. If the check itself fails, the message is withheld ([src/verification/disclosure-guard.ts](src/verification/disclosure-guard.ts), [tests/test-disclosure-guard.ts](tests/test-disclosure-guard.ts)).
- The bot never asks for credentials and tells anyone who offers one not to paste it in chat.

**Remaining risk.** The guard matches known patterns and names. A paraphrase that names no specific item (for example a general description of the design) can pass.

### TM-06 Unwanted outbound requests (SSRF and exfiltration)

**Risk.** The bot is made to fetch an internal address or the cloud metadata service, or to send conversation content to an attacker's server, for example by injected text telling the model to open a URL with data in it.

**Mitigations**
- The model has no web tool. `web_fetch` and `web_search` are denied in the production settings; in 148 production sessions before their removal, neither had been called. All intelligence is fetched by the plugin's own provider code ([deploy/gcp/production-config.redacted.json](deploy/gcp/production-config.redacted.json)).
- The plugin's own requests go only to fixed source URLs. Feed article pages must be HTTPS on the feed's own host (or a subdomain), redirects included, and indicator files come from one allowlisted repository path ([src/feed/sources.ts](src/feed/sources.ts)). The plugin never fetches a URL that an analyst pasted: URL reputation is looked up at VirusTotal by its hash. The feed search reads only the fixed feed addresses, never an article page, and searches the documents on the gateway, so an analyst's search words are never sent anywhere ([src/feed/search.ts](src/feed/search.ts)).
- Every link in a reply is wrapped so Discord makes no preview request, so a link an injected instruction got the model to write is never fetched by Discord either ([src/verification/link-previews.ts](src/verification/link-previews.ts)).
- Every response is read within a size cap and every request has a timeout ([src/sources/request-signal.ts](src/sources/request-signal.ts)).
- An adversarial test runs an injected alert through the real lookup and triage code and checks that no request goes anywhere but the intelligence providers, that the attacker's URL is only ever an identifier sent to a provider, and that the production settings deny both web tools ([tests/test-exfiltration-logic.ts](tests/test-exfiltration-logic.ts)).

**Remaining risk.** Low. A link the model writes still appears in the reply; an analyst who clicks it visits it. If a web tool is ever enabled again, OpenClaw's `web_fetch` blocks private and metadata addresses, and web tools receive placeholders, not real values (TM-03), but the exfiltration route would be open again.

### TM-07 Hostile or oversized input

**Risk.** A crafted email, alert, feed or source response makes a parser hang or exhaust memory. Because parsers run inside the gateway, one slow parse stalls every conversation.

**Mitigations**
- Email parsing caps nesting depth, parts, URLs, attachments and parameter sizes ([src/email/message.ts](src/email/message.ts)). Attachments are hashed and looked up, never opened or run.
- Triage checks at most 25 indicators per message (configurable) and tells the analyst what was not checked.
- Source responses are read within a size cap, for example 5 MB for reputation answers. A response over the cap is reported as too large, never parsed as partial data.
- The model gateway caps request bodies at 8 MB.
- An offline test suite feeds large malformed input to each parser and checks it stays fast ([tests/test-hostile-input-logic.ts](tests/test-hostile-input-logic.ts)).

**Remaining risk.** Low. The VM is small (1 GB), so heavy legitimate load also slows the bot (see TM-14).

### TM-08 Poisoned or wrong source data

**Risk.** A feed or reputation service publishes false information, such as wrong indicators in a research article, a mistaken severity, or a benign domain listed as malicious, and the bot repeats it.

**Mitigations**
- Every fact is attributed to its source with a link, so analysts can judge it.
- Sources are reported side by side. Disagreement is shown, not resolved by picking one.
- ATT&CK techniques are named only where the article itself names them ([src/attack/](src/attack/)).
- Feed sources are a fixed list in code. Adding one needs a reviewed commit.
- Analysts can mark an indicator or a post as a false positive. The team sees the counts the next time it comes up. A mark never changes what the sources report.

**Remaining risk.** The bot cannot verify a source's own claims. A wrong indicator from a trusted source will be posted, and may trigger a retro-hunt alert, as that source states it.

### TM-09 Use of owner-only features by others

**Risk.** A server member runs owner-only tools (feed control, accuracy and health reports, reading feedback reasons, watchlist settings).

**Mitigations**
- Owner checks use the `senderIsOwner` flag that OpenClaw sets from the sender's verified Discord identity, never anything in the message text ([src/index.ts](src/index.ts), [src/feedback/feedback.ts](src/feedback/feedback.ts), [src/health/health.ts](src/health/health.ts)).
- Tools are built per session, so each one sees that session's flag.
- From chat, the owner can only run the feed and change watchlist entries. Everything else (keys, channels, models, product lists, limits) is changed only on the server by an administrator.

**Remaining risk.** Access to the Discord server is the outer control (invitation only). Anyone in the server can use the analyst features.

### TM-10 Abuse, overload and cost

**Risk.** Bursts of requests exhaust free-tier quotas of the model or threat-intel services, or run up cloud charges.

**Mitigations**
- Per-person and per-service limits on lookups, triage, DNS checks and watchlist entries.
- Outbound calls queue in order instead of failing all at once, with a wait limit ([src/limits.ts](src/limits.ts)).
- A feed search reads the sources' feeds at most once per 30 minutes, shared by every search, and each analyst may start at most 6 fresh readings an hour ([src/feed/search.ts](src/feed/search.ts)).
- Model calls are paced per model to free-tier limits, and fall back down the model chain when one is busy ([src/privacy/governor.ts](src/privacy/governor.ts)).
- A hard spending cap unlinks billing from the cloud project when the budget is reached, which stops the VM ([deploy/gcp/budget-cap/main.py](deploy/gcp/budget-cap/main.py)).

**Remaining risk.** The spending cap acts on cost data that lags by hours, so spend can pass the cap slightly. Hitting the cap stops the bot.

### TM-11 Unsafe hunting queries

**Risk.** A generated KQL query is wrong or crafted to do something other than its title says, and an analyst runs it in Defender or Sentinel.

**Mitigations**
- Queries come only from fixed templates. Indicators are validated like a lookup (public values only) and inserted as escaped string literals. Custom table and column names must be plain identifiers ([src/hunting/kql.ts](src/hunting/kql.ts)).
- The hunting guard sends the template's exact text even if the model altered it ([src/hunting/guard.ts](src/hunting/guard.ts)).
- The bot never runs a query; it has no access to the SOC's systems.

**Remaining risk.** Low. KQL queries are read-only by nature.

### TM-12 Database misuse

**Risk.** The bot's database login is used to read or change data it should not, or the database is reachable by other means.

**Mitigations**
- The bot logs in as `threatintel_app`, which can read and write the plugin's own tables only. It has no DDL, no role management, no access to other schemas, and no row-level-security bypass. The migration refuses to continue if the role has gained wider rights ([db/migrations/004_app_role.sql](db/migrations/004_app_role.sql)). Several tables grant only insert and delete, not update.
- Row-level security is on for every table, so Supabase's public API roles get no access.
- TLS to the database, with optional full certificate verification ([src/persistence/db.ts](src/persistence/db.ts)).
- Database errors are logged without hosts, users or values.

**Remaining risk.** The app role's policy allows all rows of its own tables. Row-level security protects against other roles, not against misuse of the app's own login.

### TM-13 Secrets exposure

**Risk.** A token or key ends up in the repository, a log, or an exported config.

**Mitigations**
- CI fails if any tracked file contains a credential-shaped value, and masks the match in its log ([deploy/ci/secret-scan.sh](deploy/ci/secret-scan.sh)).
- Secrets live only on the VM, in files readable by the bot account. The production config is exported with secrets redacted, and the export refuses to run if any secret would show ([deploy/gcp/export-config.sh](deploy/gcp/export-config.sh)).
- A rotation script exists for each secret ([deploy/gcp/rotate-secret.sh](deploy/gcp/rotate-secret.sh)).
- The accuracy and health logs record outcomes without requester or message text.

**Remaining risk.** Anyone with administrator access to the VM can read the secrets. This is accepted for a single-VM deployment.

### TM-14 Host, network and pipeline compromise

**Risk.** An attacker reaches the VM, or gets a malicious build deployed.

**Mitigations**
- No inbound ports. Every connection the bot makes is outbound. SSH is allowed only through Google's Identity-Aware Proxy, and the default open SSH and RDP rules are removed ([deploy/gcp/README.md](deploy/gcp/README.md)).
- The OpenClaw gateway and the privacy gateway listen on loopback only.
- The bot runs as an unprivileged account with no sudo and no SSH key. Administration uses a separate admin account. Automatic security updates are on.
- The VM pulls its code with a read-only deploy key. GitHub has no access to Google Cloud.
- The auto-deploy installs a commit only if it is the head of `main` and a fast-forward of what runs now, CI passed for exactly that commit, and the CI package's checksum, commit and version match. It rolls back and never retries if the bot is not healthy within 6 minutes ([deploy/gcp/auto-deploy.sh](deploy/gcp/auto-deploy.sh)).
- CI has read-only repository permissions, pins every action to a commit hash, runs `npm ci` from the lock file, and fails on high-severity advisories in runtime dependencies ([.github/workflows/ci.yml](.github/workflows/ci.yml)). The plugin has two runtime dependencies. The OpenClaw version is pinned by the lock file, and a contract test fails if a different version is installed.
- No bots or apps author commits or open pull requests in the repository.

**Remaining risk.** The pipeline trusts the repository owner's GitHub account. A compromise of that account could push code that CI would pass and the VM would deploy. Two-factor authentication on the account is the control.

### TM-15 Operator error against production

**Risk.** A test, script or manual command run by the team changes or deletes production data.

**This happened on 2026-11-30.** The database test suites ran from the owner's PC, whose environment held the production admin login. They changed the app role's password (the bot lost its database for about 19 hours) and emptied the feed tables. Data was restored from a backup ([deploy/gcp/production-changes.md](deploy/gcp/production-changes.md)).

**Mitigations since**
- The production admin login was removed from the PC's environment (2026-12-01).
- Every database test suite refuses any database host that is not local. The suites run only in CI, against a throwaway database ([tests/persistence/test-database-guard.ts](tests/persistence/test-database-guard.ts)).
- Nightly database backups, with a tested restore script ([deploy/gcp/backup-db.sh](deploy/gcp/backup-db.sh), [deploy/gcp/restore-db.sh](deploy/gcp/restore-db.sh)).
- Every change made to production outside the code is recorded in [deploy/gcp/production-changes.md](deploy/gcp/production-changes.md). The runbook gives the procedures ([deploy/gcp/RUNBOOK.md](deploy/gcp/RUNBOOK.md)).

**Remaining risk.** Backups are written to the VM's own disk. Losing the VM loses the bot's own backups; the database provider's backups are then the only copy.

### TM-16 Silent failure

**Risk.** The bot stops working and nobody notices, so feed posts and watchlist alerts are missed. This happened before 2026-12-01: Discord delivered no messages for 22 hours and nothing alerted.

**Mitigations**
- A watchdog runs every 5 minutes. It checks the service, OpenClaw's readiness (Discord connected and not silent, event loop not starved), the privacy gateway, plugin and database errors, last night's backup and disk use. It reports to an external monitor that alerts when the bot is unhealthy or when the checks stop arriving ([deploy/gcp/watchdog.sh](deploy/gcp/watchdog.sh)).
- systemd restarts the gateway within 5 seconds after a crash.
- Watchlist and feed state are kept in the database, so due checks and pending posts resume after a restart.
- A health report gives the owner model failures, fallbacks and answer times.

**Remaining risk.** A single small VM with no failover. Builds run in CI, not on the VM, because a build there caused a one-hour freeze on 2026-12-01.

### TM-17 Analyst privacy

**Risk.** The team learns who looked up an indicator, or who marked something as a false positive and why, which discourages honest use.

**Mitigations**
- Team memory shows how often and when an indicator was checked, never by whom. Feedback is shown as counts and dates. Reasons are visible to the owner only.
- Lookups keep the requester's ID only for per-person limits.
- The accuracy and health logs hold no requester or message text.
- The feedback tool keeps placeholders, so names in a reason are not stored.

**Remaining risk.** The owner can read feedback reasons, and the database holds requester IDs.

## 6. Out of scope

- **Discord's own security and the server's membership.** Who is invited, and Discord account security, are managed by the server's administrators.
- **The providers' own security**: Google Cloud, Supabase, the model providers and the threat-intel services. Their data-handling terms (including on free tiers) are the reason redaction is on, but they are not controlled here.
- **What analysts do with an answer.** The bot reports evidence. Decisions and actions stay with the analyst.

## 7. Open items

| # | Item | Risk | Proposed action |
|---|---|---|---|
| 1 | Automatic deploys are off: the VM has no deploy timer and no GitHub token, so releases are deployed by hand (TM-14). (The web tools' denial was confirmed on the server on 2026-12-08.) | Low | Install the read-only token with `install-auto-deploy.sh on`, so every release gets the pipeline's checks and rollback without manual steps |
| 2 | Backups are kept only on the VM (TM-15) | Medium | Copy each night's backup off the VM, encrypted |
| 3 | The deploy pipeline trusts one GitHub account (TM-14) | Medium | Confirm two-factor authentication and protect the `main` branch |
| 4 | Redaction and the disclosure guard are pattern-based (TM-03, TM-05) | Low | Keep the configured term list current; add a test case for every miss found |
| 5 | One owner holds all administration (TM-09, TM-15) | Low | Name a second administrator before the organisation-wide rollout |
