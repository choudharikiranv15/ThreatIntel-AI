# Production changes

Changes made to the production server outside the code, newest first. The settings as they stand are in `production-config.redacted.json`, written by `export-config.sh` (secrets redacted, refused if any would show). After a change: re-export, commit the export, and add a line here.

| Date (UTC) | Change | Why |
|---|---|---|
| 2026-11-30 | Nightly backup job in the bot account's crontab (02:30), `postgresql-client-17` installed; migration 013 applied | Database backups (audit TI-04) |
| 2026-11-30 | Read-only deploy key added for the bot account; repository remote switched to SSH | The repository is private (TI-06) |
| 2026-11-30 | Admin account `tiadmin` created; the bot account lost sudo (`/etc/sudoers.d/zz-threatintel-bot-no-sudo`), its `lxd`, `adm` and `google-sudoers` memberships, and its SSH key | The bot must not have administrator rights (TI-05) |
| 2026-11-30 | Model order: Gemini 3.5 Flash-Lite first, then Flash | Flash was rate-limited on most answers (TI-11) |
| 2026-11-30 | Uninstalled the `mistral` and `perplexity` plugins and removed the 2026.11 Discord plugin copy | Leftovers of the 2026.11 attempt (TI-18) |
| 2026-11-30 | #soc-triage: `autoThread` off | With threads on, a message arrives in its new thread and the plugin cannot tell it came from #soc-triage |
| 2026-11-29 | #soc-triage: `requireMention` off; plugin `triageChannels` and `triageBotUserId` set | Pasted alerts are triaged without a mention |
| 2026-11-28 | Rolled back from OpenClaw 2026.11.10 to 2026.7.1-2; config and state database restored from before the upgrade | 2026.11 could not load the plugin on the 1 GB VM |
