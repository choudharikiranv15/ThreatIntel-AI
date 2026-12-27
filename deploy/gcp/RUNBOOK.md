# Runbook

What to do when something needs doing or something is wrong on the production VM. Every procedure here has been run at least once; the date says when.

Names in angle brackets are placeholders for your own values: `<vm-name>`, `<zone>`, `<admin-user>` (the account people use for SSH and sudo), `<bot-user>` (the account that runs the gateway) and `<channel-id>` (a Discord channel id).

**Connect** (always as `<admin-user>`, never a plain `gcloud compute ssh`):

```bash
gcloud compute ssh <admin-user>@<vm-name> --zone=<zone> --tunnel-through-iap
```

**Act as the bot** (from `<admin-user>`), which every command below assumes:

```bash
sudo -u <bot-user> -H bash -l
export XDG_RUNTIME_DIR=/run/user/$(id -u) PATH="$HOME/.npm-global/bin:$PATH"
```

The VM is an e2-micro (1 GB). After any restart the CPU is starved for 2 to 5 minutes: Discord can time out once, model answers are slow, then it settles. Do not restart again during that time.

**Two rules learned the hard way:**

- **Never run the database test suites anywhere but CI.** They delete rows and change the app role's password. On 2026-11-30 they ran against production from a PC whose shell held the admin login (see `production-changes.md`). They now refuse any non-local host; never rely on that.
- **Nothing else runs on the VM during a build.** A build needs most of the memory; on 2026-12-01 a build plus an evaluation made the VM swap and the bot froze for an hour. Run long jobs detached (`setsid nohup ... &`) so a dropped SSH session cannot stop them half way.

## Is it healthy?

```bash
systemctl --user is-active openclaw-gateway.service
J() { journalctl --user -u openclaw-gateway.service --since "-15min" --no-pager -o cat; }
J | grep -c 'channels resolved'                         # Discord connected (1 or more)
J | grep -o 'privacy gateway listening on [0-9.:]*'     # model calls can be made
J | grep -ciE 'invalid config|failed during load|threatintel.*(error|fail)'   # 0
tail -1 ~/backups/backup.log                            # last night's backup: "ok ... tables=14"
```

In Discord, the owner can ask the bot for its health report (model failures, fallbacks, answer times) and accuracy report.

## Health alerts (watchdog)

`deploy/gcp/watchdog.sh` runs every 5 minutes from a systemd user timer and reports to a Healthchecks.io check, which alerts you (email, Discord, phone) when the bot is unhealthy, and also when the pings stop: the VM, the timer or the script is down. It checks the service; OpenClaw's own readiness (`http://127.0.0.1:18789/readyz`: Discord running, connected, not stuck, not silent for 30 minutes, event loop not starved); the privacy gateway; plugin load and database login errors in the last 10 minutes; last night's backup; disk use. Two bad checks in a row (10 minutes) are needed for an alert, and the first 6 minutes after a restart do not count.

```bash
bash ~/ThreatIntel-AI/deploy/gcp/install-watchdog.sh on       # asks for the Healthchecks ping URL the first time
bash ~/ThreatIntel-AI/deploy/gcp/install-watchdog.sh check    # run the checks now
bash ~/ThreatIntel-AI/deploy/gcp/install-watchdog.sh status   # timer and recent results
bash ~/ThreatIntel-AI/deploy/gcp/install-watchdog.sh off      # pause the check in Healthchecks first, or it alerts
curl -s http://127.0.0.1:18789/readyz                         # what OpenClaw says about itself
```

Healthchecks.io set-up (once): create a check with period 5 minutes and grace 10 minutes, choose where it alerts you, and give its ping URL to `install-watchdog.sh on`. The URL is kept in `~/.config/threatintel/healthcheck-url` (mode 600) and never put on a command line.

## The bot does not answer

1. **Service down:** `systemctl --user restart openclaw-gateway.service`, then wait 5 minutes and check health.
2. **Service up, no Discord:** look for `channels resolved` in the journal. A first-connection timeout after a restart usually recovers by itself within minutes.
3. **"LLM request failed" or 🔒 replies:** read the journal for `model-fetch] response ... status=`. 429 means rate-limited (the chain falls back); 400 after a tool call on Gemini means thought signatures (fixed in 0.33.1); a 🔒 reply logs `disclosure guard: withheld ... (<category>)`.
4. **Plugin failed to load** (`threatintel-ai-engine failed during load`): the bot runs without its tools and its privacy gateway, so it cannot answer. Roll back the last deploy (below).
5. **Slow answers** (over 90 seconds): check the owner health report; Flash-Lite answers first, and the VM's CPU is the usual limit.
6. **Questions sent during a restart:** a restart keeps the bot off Discord for about 4 minutes, and Discord does not deliver those messages again (2026-12-08: a question sent 17 seconds before the bot reconnected got no answer). After a restart, list them, then answer or ask the analyst to resend:
   `bash ~/ThreatIntel-AI/deploy/gcp/missed-mentions.sh <restart time, ISO> <now, ISO> <channel id> ...` (the channels the bot answers in). It reads only, posts nothing, and covers mentions in the channel itself, not follow-ups inside threads. Every deploy runs it for the channel ids in `~/.config/threatintel/mention-channels` (one file, mode 600; `TI_MENTION_CHANNELS` overrides it); automatic deploys also post the count to the deploy-notify channel.
7. **The model chose silence:** `visible channel turn dispatched with no queued reply payloads` in the journal means the model answered NO_REPLY and nothing was posted. `AGENTS.md` forbids it for a person's message; count them with `journalctl _UID=$(id -u) | grep -c "no queued reply payloads"`.

## How a release reaches production

A merge to main is a release. Nothing else deploys.

1. **CI** (GitHub Actions, `.github/workflows/ci.yml`) runs on every push: secret scan, runtime dependency audit, all offline tests, plugin manifest, deployment-script tests, then the database suites in a throwaway PostgreSQL. On main, it then packages the tested build (`deploy/ci/package.sh`) as the artifact `plugin-<commit>`.
2. **The VM pulls it** (`deploy/gcp/auto-deploy.sh`, every 5 minutes from a systemd user timer). It deploys the head of main only if CI passed for exactly that commit, the package's checksum, commit and version match, and it is a fast-forward of what runs. It never builds on the VM.
3. **Health check and rollback:** after the restart it waits up to 6 minutes for Discord, the privacy gateway and a clean plugin load. If any is missing, it puts the previous build and commit back, restarts, and never retries that commit.

GitHub has no access to Google Cloud; the VM reads GitHub with a read-only token (Actions: read, this repository only). GitHub's free plan cannot require CI before a merge on a private repository, so the VM enforces it: a commit whose CI failed is never deployed.

## Automatic deploys: status, on, off

```bash
bash ~/ThreatIntel-AI/deploy/gcp/install-auto-deploy.sh status   # timer, what runs, last log lines
bash ~/ThreatIntel-AI/deploy/gcp/install-auto-deploy.sh off      # before any manual work on the VM
bash ~/ThreatIntel-AI/deploy/gcp/install-auto-deploy.sh on       # asks for the token the first time
bash ~/ThreatIntel-AI/deploy/gcp/install-auto-deploy.sh token    # a new token (they expire)
bash ~/ThreatIntel-AI/deploy/gcp/auto-deploy.sh --dry-run        # check CI and the package now, change nothing
tail -20 ~/.local/state/threatintel-deploy/deploy.log
```

A commit that failed is listed in `~/.local/state/threatintel-deploy/failed` and skipped. Fix it with a new commit on main; to retry the same commit, delete its line. With the optional `~/.config/threatintel/deploy-notify` holding `channel:<id>`, each deploy posts one line to that channel.

## Deploy by hand (fallback, 2026-11-30)

Only when the pipeline cannot run (no token, GitHub down). Turn automatic deploys off first, and run nothing else on the VM meanwhile.

```bash
cd ~/ThreatIntel-AI
git pull --ff-only                                    # read-only deploy key
git diff --stat HEAD@{1} HEAD -- package-lock.json    # dependencies changed? then:
NODE_OPTIONS=--max-old-space-size=1800 npm ci --no-fund --no-audit
NODE_OPTIONS=--max-old-space-size=1800 npm run build  # several minutes on this VM
install -m 600 deploy/workspace/AGENTS.md ~/.openclaw/workspace/AGENTS.md
systemctl --user restart openclaw-gateway.service
```

Then check health.

## Roll back a deploy

The pipeline rolls back by itself when the new version is not healthy. To go back to an earlier version that was healthy but wrong, **revert the bad commit on main** (a normal commit by the repository owner): CI tests it and the VM deploys it like any release. The build the pipeline replaced last is kept in `~/ThreatIntel-AI/dist.previous`.

By hand, when the pipeline is off (2026-11-28):

```bash
cd ~/ThreatIntel-AI
git log --oneline -5                                  # pick the last good commit
git checkout <commit>                                 # detached; main stays as it is
NODE_OPTIONS=--max-old-space-size=1800 npm ci --no-fund --no-audit
NODE_OPTIONS=--max-old-space-size=1800 npm run build
systemctl --user restart openclaw-gateway.service
```

Then revert the bad commit on main and return the VM to main with `git checkout main && git pull --ff-only`.

## Roll back an OpenClaw upgrade (2026-11-28)

An upgrade changes the global OpenClaw, the Discord plugin, the config and the state database. Before upgrading, copy `~/.openclaw/openclaw.json` and `~/.openclaw/state/openclaw.sqlite` (mode 600). To roll back: stop the service, `npm install -g openclaw@<previous version>`, restore both copies, rebuild the plugin at the commit that matches that version, start, check health. Shred the copies afterwards: the config holds keys. Do not upgrade OpenClaw past 2026.7.1-2 on this VM size: 2026.11 cannot load the plugin within its 15-second startup limit.

## Change a setting (2026-11-30)

Settings are in `~/.openclaw/openclaw.json` (mode 600, holds keys). Back it up to a 600 copy, edit it, then `openclaw config validate`, restart, check health, and shred the copy. Afterwards, from your PC: export the settings (`bash deploy/gcp/export-config.sh`), commit the export, and add a line to `production-changes.md`.

## Check the model has no web tools (QA F5, 2026-12-08)

Intelligence is fetched only by the plugin's own provider code. To confirm the model cannot fetch or search the web, as the bot account (`tests/test-exfiltration-logic.ts` checks the same offline):

```bash
SK=agent:main:discord:channel:<channel-id>        # any channel the bot answers in
openclaw gateway call tools.effective --json --params "{\"sessionKey\":\"$SK\"}"     # no web_fetch or web_search listed
openclaw gateway call tools.invoke --json --params "{\"name\":\"web_fetch\",\"args\":{\"url\":\"https://example.com/\"},\"sessionKey\":\"$SK\"}"   # "Tool not available: web_fetch"
openclaw gateway call tools.invoke --json --params "{\"name\":\"threatintel_lookup_indicator\",\"args\":{\"indicator\":\"8.8.8.8\"},\"sessionKey\":\"$SK\"}"   # "ok": true
```

## Restore a backup (2026-11-30)

Never into production. Restore into a scratch database with `deploy/gcp/restore-db.sh`; the README's Backups section shows the commands and the throwaway database used for the test on 2026-11-30. To recover data into production, restore into a scratch database first and copy across only the rows you need.

## Rotate a credential

`bash ~/ThreatIntel-AI/deploy/gcp/rotate-secret.sh <discord|nvd|abuseipdb|greynoise|otx|virustotal|mxtoolbox|db|openrouter>` asks for the new value without echoing it, updates every file that holds it, keeps backups, and restarts. Create the new key first, verify the bot works with it, then revoke the old one at the provider, and shred the backups the script kept. Never paste a key into chat.

## Turn something off quickly

| What | Setting (in `plugins.entries.threatintel-ai-engine.config`) |
|---|---|
| Threat feed posts | `feedEnabled: false` |
| Watchlist checks | `watchEnabled: false` |
| Auto-triage in #soc-triage | `triageChannels: []` (and set the channel's `requireMention` back to true) |
| Answers without a model | `lookupFastPath: false` |

Then restart and check health, and record the change in `production-changes.md`.
