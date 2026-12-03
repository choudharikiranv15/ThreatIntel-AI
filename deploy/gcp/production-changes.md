# Production changes

Changes made to the production server outside the code, newest first. The settings as they stand are in `production-config.redacted.json`, written by `export-config.sh` (secrets redacted, refused if any would show). After a change: re-export, commit the export, and add a line here.

| Date (UTC) | Change | Why |
|---|---|---|
| 2026-12-03 | `feedLogSources`: "AWS" replaced by CloudTrail, GuardDuty, AWS IAM, IAM Identity Center, AWS credentials, AWS access keys, AWS keys; `feedSecurityProducts`: "Windows Defender" added | Feed audit: "AWS" matched every AWS developer-tool bulletin (17 headlines, 2 relevant); news calls Microsoft Defender Antivirus "Windows Defender" |
| 2026-12-03 | Deployed 1.1.0 from CI's package (no build on the VM): news reporting an attack on our tools (P2) or log sources (P3) is posted without a CVE | Feed audit: attacks on Microsoft 365, Entra and Defender were dropped (7 stories since 2026-11-18) |
| 2026-12-03 | Deployed 1.0.0 from CI's package (no build on the VM), tagged `v1.0.0` | The stable baseline; automatic deploys stay off until the read-only GitHub token is installed |
| 2026-12-02 | Deployed 0.36.6 (an IP's network block ends with the team history) | Every IP answer written by the model dropped the history (final check) |
| 2026-12-02 | Deployed 0.36.5 (database connect timeout 15 s, not 5) | 26 feed and watch cycles in 48 hours failed to connect while the CPU was busy |
| 2026-12-01 | **Incident, about 04:52 to 05:50:** the bot froze (event loop blocked up to 104 s, Discord dropped twice, no model calls) | A build (1.8 GB heap) ran together with the live evaluation on the 1 GB VM and it swapped. Rule since: nothing else runs on the VM during a build |
| 2026-12-01 | Deployed 0.36.4: tests moved out of `src/`, 67 stale test files removed from `dist/` | Repository clean-up; the production build has no tests |
| 2026-12-01 | Production Supabase admin login removed from the owner PC's Windows user environment | It let local tools reach production as admin (cause of the 2026-11-30 incident) |
| 2026-12-01 | `threatintel_app` password set again by the owner in Supabase and on the VM (`rotate-secret.sh db`) | Recovery from the 2026-11-30 incident |
| 2026-12-01 | Restored `feed_items` (417), `feed_runs` (127) and `watch_events` (131) from the 2026-11-30 07:20 backup, adding missing rows only, in one transaction | Recovery from the 2026-11-30 incident; the feed's history was empty and it could have reposted old advisories |
| 2026-12-01 | Gateway restarted | Discord had delivered no messages for 22 hours after a resumed connection; cause unknown, nothing alerted |
| 2026-11-30 | **Incident, 08:03 to 08:14:** the database test suites ran against production from the owner PC, as the admin. `test-app-role` changed the `threatintel_app` password (the bot lost its database for about 19 hours, and the 2026-12-01 nightly backup failed); `test-feed` emptied `feed_items`, `feed_runs` and the feed's `watch_events`. Leftovers still present: 1 `answer_checks` row (CVE-2097), 2 `indicator_lookups` rows (`stranger-id`), schema `app_role_probe` | The PC's shell held the production admin login. Since: every database suite refuses a non-local host (`tests/persistence/test-database-guard.ts`) |
| 2026-11-30 | Nightly backup job in the bot account's crontab (02:30), `postgresql-client-17` installed; migration 013 applied | Database backups (audit TI-04) |
| 2026-11-30 | Read-only deploy key added for the bot account; repository remote switched to SSH | The repository is private (TI-06) |
| 2026-11-30 | Admin account `tiadmin` created; the bot account lost sudo (`/etc/sudoers.d/zz-threatintel-bot-no-sudo`), its `lxd`, `adm` and `google-sudoers` memberships, and its SSH key | The bot must not have administrator rights (TI-05) |
| 2026-11-30 | Model order: Gemini 3.5 Flash-Lite first, then Flash | Flash was rate-limited on most answers (TI-11) |
| 2026-11-30 | Uninstalled the `mistral` and `perplexity` plugins and removed the 2026.11 Discord plugin copy | Leftovers of the 2026.11 attempt (TI-18) |
| 2026-11-30 | #soc-triage: `autoThread` off | With threads on, a message arrives in its new thread and the plugin cannot tell it came from #soc-triage |
| 2026-11-29 | #soc-triage: `requireMention` off; plugin `triageChannels` and `triageBotUserId` set | Pasted alerts are triaged without a mention |
| 2026-11-28 | Rolled back from OpenClaw 2026.11.10 to 2026.7.1-2; config and state database restored from before the upgrade | 2026.11 could not load the plugin on the 1 GB VM |
