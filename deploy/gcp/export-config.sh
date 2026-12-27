#!/usr/bin/env bash
# Writes a redacted copy of the production OpenClaw settings, safe to commit:
#   bash ~/ThreatIntel-AI/deploy/gcp/export-config.sh > production-config.redacted.json
#
# Allowlist, not denylist: a value is kept only when its path is one of the
# settings below, known to hold no secret; every other string becomes
# "<redacted>" and every other number or flag is kept only under an allowed
# path. Then the output is checked against every value in ~/.openclaw/.env and
# against secret-shaped patterns; if anything matches, nothing is written.
set -euo pipefail

CONFIG="${HOME}/.openclaw/openclaw.json"
ENV_FILE="${HOME}/.openclaw/.env"

node - "$CONFIG" "$ENV_FILE" <<'JS'
const fs = require("fs");
const [configPath, envPath] = process.argv.slice(2);
const config = JSON.parse(fs.readFileSync(configPath, "utf8"));

// Paths whose values are kept. "*" matches one key; "**" matches the rest of the path.
const ALLOW = [
  "agents.defaults.model.**",
  "agents.defaults.workspace",
  "agents.defaults.models.*.alias", "agents.defaults.maxConcurrent",
  "skills.entries.*.enabled",
  "tools.profile", "tools.deny.**", "tools.allow.**", "tools.alsoAllow.**", "tools.elevated.**", "tools.exec.security", "tools.exec.ask",
  "messages.queue.**",
  "commands.**",
  "session.**",
  "gateway.bind", "gateway.port", "gateway.mode", "gateway.controlUi.enabled", "gateway.tailscale.mode", "gateway.nodes.commands.**", "gateway.nodes.denyCommands.**",
  "channels.discord.enabled", "channels.discord.groupPolicy", "channels.discord.dmPolicy", "channels.discord.streaming.**", "channels.discord.maxLinesPerMessage", "channels.discord.textChunkLimit",
  "channels.discord.guilds.*.requireMention", "channels.discord.guilds.*.channels.*.*",
  "plugins.allow.**", "plugins.deny.**", "plugins.load.paths.**",
  "plugins.entries.*.enabled",
  "plugins.entries.threatintel-ai-engine.config.*",
  "plugins.entries.threatintel-ai-engine.config.privacyGatewayLimits.**",
  "plugins.entries.threatintel-ai-engine.config.lookupDailyBudgets.**",
  "plugins.entries.threatintel-ai-engine.config.lookupSources.**",
  "plugins.entries.threatintel-ai-engine.config.feedSources.**",
  "plugins.entries.threatintel-ai-engine.config.feed*.**",
  "plugins.entries.threatintel-ai-engine.config.triage*.**",
  "plugins.entries.threatintel-ai-engine.config.piiTerms.**",
  "models.providers.*.api", "models.providers.*.baseUrl", "models.providers.*.models.*.id", "models.providers.*.models.*.name",
  "models.providers.*.models.*.contextWindow", "models.providers.*.models.*.maxTokens", "models.providers.*.models.*.reasoning",
];
// Never kept, whatever the path: anything named like a credential.
const SECRET_KEY = /(token|secret|password|passwd|api_?key|apikey|credential|private_?key|auth|cookie|session_?key|signature|headers)$/i;
// piiTerms are names of people: kept as a count only.
const COUNT_ONLY = /^plugins\.entries\.threatintel-ai-engine\.config\.piiTerms$/;

const glob = (pattern) => new RegExp("^" + pattern.split(".").map((p) => p === "**" ? ".+" : p === "*" ? "[^.]+" : p.replace(/[*]/g, "[^.]*").replace(/[-]/g, "\\-")).join("\\.") + "$");
const allowed = ALLOW.map(glob);
const isAllowed = (path) => allowed.some((re) => re.test(path));

// The repository is public: Discord ids (guild, channels, people) become
// <discord-id-N>, the same id always the same N, and home directories hide the
// account name. Applied to keys and kept values alike.
const ids = new Map();
const mask = (text) => text
  .replace(/\d{17,20}/g, (id) => { if (!ids.has(id)) ids.set(id, `<discord-id-${ids.size + 1}>`); return ids.get(id); })
  .replace(/^\/home\/[^/]+/, "/home/<bot-user>");

function redact(value, path, key) {
  if (COUNT_ONLY.test(path)) return `<${Array.isArray(value) ? value.length : 0} terms>`;
  if (key && SECRET_KEY.test(key)) return "<redacted>";
  if (Array.isArray(value)) return value.map((v, i) => redact(v, `${path}.${i}`, null));
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [mask(k), redact(v, path ? `${path}.${k}` : k, k)]));
  }
  if (!isAllowed(path)) return typeof value === "string" ? "<redacted>" : typeof value === "number" || typeof value === "boolean" ? "<redacted>" : value;
  return typeof value === "string" ? mask(value) : value;
}

const out = JSON.stringify(redact(config, "", null), null, 2);

// Second check: no value from the secrets file, and nothing secret-shaped.
const envValues = fs.readFileSync(envPath, "utf8").split("\n").map((l) => l.split("=").slice(1).join("=").trim()).filter((v) => v.length >= 8);
const leaked = envValues.filter((v) => out.includes(v)).length;
const shaped = [
  /\b[MNO][A-Za-z\d_-]{23,27}\.[A-Za-z\d_-]{6}\.[A-Za-z\d_-]{27,40}\b/, /\bsk-[A-Za-z0-9_-]{20,}/, /\bAIza[0-9A-Za-z_-]{30,}/,
  /postgres(?:ql)?:\/\/[^\s:@/]+:[^\s@/]+@/i, /-----BEGIN [A-Z ]*PRIVATE KEY-----/, /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/, /\bgh[pousr]_[A-Za-z0-9]{36,}\b/, /\bxox[abprs]-/,
].filter((re) => re.test(out)).length;
if (leaked || shaped) {
  console.error(`Refusing to write: ${leaked} secret value(s) and ${shaped} secret-shaped string(s) would be exposed.`);
  process.exit(1);
}
process.stdout.write(out + "\n");
JS
