# Runbook

What to do when something needs doing or something is wrong on the production VM. Every procedure here has been run at least once; the date says when.

**Connect** (always as `tiadmin`, never a plain `gcloud compute ssh`):

```bash
gcloud compute ssh tiadmin@threatintel-gateway --zone=us-central1-a --tunnel-through-iap
```

**Act as the bot** (from `tiadmin`), which every command below assumes:

```bash
sudo -u info_dokguru -H bash -l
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

## The bot does not answer

1. **Service down:** `systemctl --user restart openclaw-gateway.service`, then wait 5 minutes and check health.
2. **Service up, no Discord:** look for `channels resolved` in the journal. A first-connection timeout after a restart usually recovers by itself within minutes.
3. **"LLM request failed" or 🔒 replies:** read the journal for `model-fetch] response ... status=`. 429 means rate-limited (the chain falls back); 400 after a tool call on Gemini means thought signatures (fixed in 0.33.1); a 🔒 reply logs `disclosure guard: withheld ... (<category>)`.
4. **Plugin failed to load** (`threatintel-ai-engine failed during load`): the bot runs without its tools and its privacy gateway, so it cannot answer. Roll back the last deploy (below).
5. **Slow answers** (over 90 seconds): check the owner health report; Flash-Lite answers first, and the VM's CPU is the usual limit.

## Deploy a new version (2026-11-30)

Only from main, after CI is green.

```bash
cd ~/ThreatIntel-AI
git pull --ff-only                                    # read-only deploy key
git diff --stat HEAD@{1} HEAD -- package-lock.json    # dependencies changed? then:
NODE_OPTIONS=--max-old-space-size=1800 npm ci --no-fund --no-audit
NODE_OPTIONS=--max-old-space-size=1800 npm run build  # several minutes on this VM
install -m 600 deploy/workspace/AGENTS.md ~/.openclaw/workspace/AGENTS.md
systemctl --user restart openclaw-gateway.service
```

Then check health. Changes that touch only `deploy/` or tests need the pull only, no build or restart.

## Roll back a deploy (2026-11-28)

```bash
cd ~/ThreatIntel-AI
git log --oneline -5                                  # pick the last good commit
git checkout <commit>                                 # detached; main stays as it is
NODE_OPTIONS=--max-old-space-size=1800 npm ci --no-fund --no-audit
NODE_OPTIONS=--max-old-space-size=1800 npm run build
systemctl --user restart openclaw-gateway.service
```

Then revert the bad commit on main (as the repository owner, with a normal commit), and return the VM to main with `git checkout main && git pull --ff-only`.

## Roll back an OpenClaw upgrade (2026-11-28)

An upgrade changes the global OpenClaw, the Discord plugin, the config and the state database. Before upgrading, copy `~/.openclaw/openclaw.json` and `~/.openclaw/state/openclaw.sqlite` (mode 600). To roll back: stop the service, `npm install -g openclaw@<previous version>`, restore both copies, rebuild the plugin at the commit that matches that version, start, check health. Shred the copies afterwards: the config holds keys. Do not upgrade OpenClaw past 2026.7.1-2 on this VM size: 2026.11 cannot load the plugin within its 15-second startup limit.

## Change a setting (2026-11-30)

Settings are in `~/.openclaw/openclaw.json` (mode 600, holds keys). Back it up to a 600 copy, edit it, then `openclaw config validate`, restart, check health, and shred the copy. Afterwards, from your PC: export the settings (`bash deploy/gcp/export-config.sh`), commit the export, and add a line to `production-changes.md`.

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
