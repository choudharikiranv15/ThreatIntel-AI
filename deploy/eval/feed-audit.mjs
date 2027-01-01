// Audits the threat feed against the team's product lists. Read-only.
//
//   node ~/ThreatIntel-AI/deploy/eval/feed-audit.mjs [days] > /tmp/feed-audit.md
//
// Run on the gateway VM as the bot account. It reads the product lists from
// the plugin's settings (feedSecurityProducts, feedLogSources, feedInventory;
// nothing else from that file is printed), every feed item the database holds
// from the last [days] (default: all), and uses the plugin's own matcher, so
// what it reports is what the feed does.
//
// For every item it takes the products the feed matched when it scored the
// item (its stored reasons: matched on the full article text) and the
// products named in its title, products and platforms today. Then it reports:
//   1. posted items, each with the products it names and why it was posted;
//   2. items that name a listed product but were not posted (possible misses);
//   3. per product: items naming it, posted and not;
//   4. inconsistencies: posted items that name no listed product and are not
//      posted for another stated reason, and reasons naming a product no
//      longer on the list.
import { createRequire } from "node:module";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const APP = process.env.TI_APP_DIR ?? path.join(os.homedir(), "ThreatIntel-AI");
const require = createRequire(path.join(APP, "package.json"));
const pg = require("pg");
const { matchTerms } = await import(path.join(APP, "dist/feed/classify.js"));

const days = Number(process.argv[2] ?? 0);

// Only the three list settings are read from the plugin config.
const config = JSON.parse(fs.readFileSync(path.join(os.homedir(), ".openclaw/openclaw.json"), "utf8"))?.plugins?.entries?.["threatintel-ai-engine"]?.config ?? {};
const lists = {
    security: (config.feedSecurityProducts ?? []).map(String),
    logs: (config.feedLogSources ?? []).map(String),
    inventory: (config.feedInventory ?? []).map((e) => String(e).split(":")[0].split("|")).flat().map((s) => s.trim()).filter(Boolean),
};
const allTerms = [...lists.security, ...lists.logs, ...lists.inventory];

// The same connection settings as the plugin; the transaction is read-only.
const env = Object.fromEntries(
    fs.readFileSync(path.join(os.homedir(), ".openclaw/.env"), "utf8").split("\n")
        .map((l) => l.match(/^\s*(THREATINTEL_DB_[A-Z_]+)\s*=\s*(.*)\s*$/)).filter(Boolean).map((m) => [m[1], m[2].replace(/^["']|["']$/g, "")]),
);
const client = new pg.Client({
    host: env.THREATINTEL_DB_HOST, port: Number(env.THREATINTEL_DB_PORT ?? 5432), database: env.THREATINTEL_DB_NAME,
    user: env.THREATINTEL_DB_USER, password: env.THREATINTEL_DB_PASSWORD,
    // Verified, as the plugin connects: unverified only when THREATINTEL_DB_SSL=require is set explicitly.
    ssl: env.THREATINTEL_DB_SSL === "require" ? { rejectUnauthorized: false } : { rejectUnauthorized: true, ...(env.THREATINTEL_DB_SSL_CA ? { ca: fs.readFileSync(env.THREATINTEL_DB_SSL_CA, "utf8") } : {}) },
    connectionTimeoutMillis: 15_000,
});
await client.connect();
await client.query("BEGIN READ ONLY");
const { rows } = await client.query(
    `SELECT item_key, source, title, url, published_at, first_seen_at, products, platforms, cves, severity, exploitation,
            priority, reasons, state, state_reason, last_published_at
       FROM public.feed_items
      WHERE $1::int = 0 OR coalesce(published_at, first_seen_at) > now() - make_interval(days => $1::int)
      ORDER BY coalesce(published_at, first_seen_at) DESC`,
    [days],
);
await client.query("ROLLBACK");
await client.end();

const scopeFromReasons = (reasons) => {
    const named = [];
    for (const r of reasons) {
        const m = /^(security products|log sources) in scope: (.+)$/.exec(r);
        if (m) named.push(...m[2].split(", ").map((s) => s.trim()));
    }
    return named;
};
const why = (item) => {
    const r = item.reasons.join(" | ").toLowerCase();
    if (/bio\/?pharma|pharma|biotech|life sciences/.test(r)) return "Bio/Pharma";
    if (/security products in scope|log sources in scope/.test(r)) return "our stack";
    if (/ics advisory|manufacturing/.test(r)) return "OT / ICS";
    if (/indicator|ioc/.test(r)) return "indicators to hunt";
    if (/digest/.test(r)) return "KEV digest";
    if (item.exploitation === "confirmed") return "exploited (other product)";
    return "other";
};
const day = (d) => (d ? new Date(d).toISOString().slice(0, 10) : "?");
const esc = (s) => String(s ?? "").replace(/\|/g, "\\|").replace(/\s+/g, " ").slice(0, 110);

const items = rows.map((row) => {
    const reasons = Array.isArray(row.reasons) ? row.reasons.map(String) : [];
    const scored = scopeFromReasons(reasons);
    const titleText = `${row.title}\n${(row.products ?? []).join("\n")}\n${(row.platforms ?? []).join("\n")}`;
    const now = matchTerms(titleText, allTerms);
    return { ...row, reasons, scored, now, named: [...new Set([...scored, ...now])], posted: row.last_published_at !== null };
});

const posted = items.filter((i) => i.posted);
const notPosted = items.filter((i) => !i.posted);
const missed = notPosted.filter((i) => i.named.length > 0);
const out = [];
const line = (s = "") => out.push(s);

line(`# Threat feed audit against our product lists`);
line();
line(`Generated ${new Date().toISOString().slice(0, 16).replace("T", " ")} UTC from ${items.length} feed items${days ? ` (last ${days} days)` : ""}: ${posted.length} posted, ${notPosted.length} not posted.`);
line(`Lists: ${lists.security.length} security products, ${lists.logs.length} log sources, ${lists.inventory.length} inventory names${lists.inventory.length ? "" : " (feedInventory is not set)"}.`);
line(`"Named" = the products the feed matched in the full article when it scored the item, plus any named in its title, products or platforms today.`);
line();

line(`## 1. Posted items (${posted.length})`);
line();
const byWhy = {};
for (const i of posted) (byWhy[why(i)] ??= []).push(i);
line(`| Why posted | Items | Name our products |`);
line(`|---|---|---|`);
for (const [k, v] of Object.entries(byWhy).sort((a, b) => b[1].length - a[1].length)) line(`| ${k} | ${v.length} | ${v.filter((i) => i.named.length).length} |`);
line();
line(`| Posted | Source | Priority | Why | Our products named | Title |`);
line(`|---|---|---|---|---|---|`);
for (const i of posted) line(`| ${day(i.last_published_at)} | ${i.source} | ${i.priority} | ${why(i)} | ${esc(i.named.join(", ")) || "none"} | ${esc(i.title)} |`);
line();

line(`## 2. Name our products but were not posted (${missed.length})`);
line();
if (missed.length === 0) line("None.");
else {
    line(`| Seen | Source | Priority | State | Severity / exploitation | Our products named | Title |`);
    line(`|---|---|---|---|---|---|---|`);
    for (const i of missed) line(`| ${day(i.published_at ?? i.first_seen_at)} | ${i.source} | ${i.priority} | ${esc(i.state)}${i.state_reason ? `: ${esc(i.state_reason)}` : ""} | ${i.severity} / ${i.exploitation} | ${esc(i.named.join(", "))} | ${esc(i.title)} |`);
}
line();

line(`## 3. Coverage per product`);
line();
line(`| List | Product | Items naming it | Posted | Not posted |`);
line(`|---|---|---|---|---|`);
for (const [list, terms] of [["security", lists.security], ["log source", lists.logs], ["inventory", lists.inventory]]) {
    for (const t of terms) {
        const hit = items.filter((i) => i.named.some((n) => n.toLowerCase() === t.toLowerCase()));
        line(`| ${list} | ${esc(t)} | ${hit.length} | ${hit.filter((i) => i.posted).length} | ${hit.filter((i) => !i.posted).length} |`);
    }
}
line();

line(`## 4. Inconsistencies`);
line();
const unexplained = posted.filter((i) => i.named.length === 0 && why(i) === "other");
const stale = [...new Set(items.flatMap((i) => i.scored).filter((n) => !allTerms.some((t) => t.toLowerCase() === n.toLowerCase())))];
const disagree = items.filter((i) => i.now.length > 0 && i.scored.length === 0 && i.priority === "ignore");
line(`- Posted with no listed product and no other stated reason: ${unexplained.length}${unexplained.length ? "" : " (none)"}`);
for (const i of unexplained) line(`  - ${day(i.last_published_at)} ${i.source}: ${esc(i.title)} (${i.priority}; ${esc(i.reasons.join("; "))})`);
line(`- Reasons naming a product no longer on the lists: ${stale.length ? stale.join(", ") : "none"}`);
line(`- Title names a listed product, but the feed matched none when scoring and ignored it: ${disagree.length}${disagree.length ? "" : " (none)"}`);
for (const i of disagree) line(`  - ${day(i.published_at ?? i.first_seen_at)} ${i.source}: ${esc(i.title)} (title names ${esc(i.now.join(", "))})`);

process.stdout.write(out.join("\n") + "\n");
