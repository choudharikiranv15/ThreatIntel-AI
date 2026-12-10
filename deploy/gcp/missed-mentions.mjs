// Lists the questions a restart dropped: messages that mention the bot, sent
// while the gateway was down, that got no thread and no reply. Discord does not
// deliver messages again to a bot that was offline (#general 2026-12-08: a
// question sent 17 seconds before the bot reconnected was never answered).
//
//   node missed-mentions.mjs <bot user id> <since ISO> <until ISO> <page.json> [...]
//
// Each page is the JSON of `openclaw message read --json` for one channel.
// Prints one line per missed question and a count; never prints anything but
// the time, the author's name, the message id and a short excerpt.
import fs from "node:fs";

const [bot, since, until, ...pages] = process.argv.slice(2);

if (!bot || !since || !until || pages.length === 0) {
    console.error("usage: node missed-mentions.mjs <bot user id> <since ISO> <until ISO> <page.json> [...]");
    process.exit(2);
}

const from = Date.parse(since);
const to = Date.parse(until);
const HAS_THREAD = 1 << 5;
const missed = [];

for (const page of pages) {
    let messages;
    try {
        messages = JSON.parse(fs.readFileSync(page, "utf8")).payload?.messages ?? [];
    } catch {
        console.log(`could not read ${page}`);
        continue;
    }

    const answered = new Set(messages.filter((m) => m.author?.bot && m.message_reference?.message_id).map((m) => m.message_reference.message_id));

    for (const m of messages) {
        const at = Date.parse(m.timestamp);
        const mentionsBot = (m.mentions ?? []).some((u) => u.id === bot) || String(m.content ?? "").includes(`<@${bot}>`);

        if (m.author?.bot || !mentionsBot || !(at >= from && at <= to)) continue;
        if ((Number(m.flags) & HAS_THREAD) !== 0 || m.thread || answered.has(m.id)) continue;

        missed.push(`${m.timestamp.slice(0, 19)}Z channel ${m.channel_id ?? "?"} message ${m.id} from ${m.author?.username ?? "?"}: ${String(m.content ?? "").replace(/<@!?\d+>/g, "").replace(/\s+/g, " ").trim().slice(0, 100)}`);
    }
}

for (const line of missed.sort()) console.log(`missed: ${line}`);
console.log(`missed mentions during the restart: ${missed.length}`);
