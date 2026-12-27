import { networkBlock } from "../lookup/network.js";
import type { IndicatorRejection } from "../lookup/indicator.js";
import type { LookupPayload } from "../lookup/lookup.js";
import { SOURCE_NAMES } from "../lookup/sources.js";
import type { Tier, TriagePayload } from "../triage/triage.js";

/*
 * Replies written from the evidence alone. Indicators sit in code spans and
 * links in angle brackets, so Discord neither links nor previews them, and
 * every sentence comes from a source's summary, never from a model.
 */

/*
 * The statements are written by this plugin from the sources' data, so they
 * need mention-proofing, not markdown escaping: escaping would show stray
 * backslashes in every sentence.
 */
function plain(text: string, limit: number): string {
    const clipped = text.length > limit ? `${text.slice(0, limit)}…` : text;

    return clipped
        .replace(/[\r\n]+/g, " ")
        // A zero-width space after @ stops @everyone, @here and user mentions.
        .replace(/@/g, "@\u200b")
        .replace(/<(?=[@#&!:a])/g, "<\u200b")
        .replace(/`/g, "'");
}

const FOOTER = "-# Answered from the sources only, without AI. No reports is not proof of safety. Ask a question for discussion.";

const code = (value: string) => `\`${value.replace(/`/g, "'")}\``;

const link = (name: string, url: string) => (/^https:\/\/[^\s<>()]+$/.test(url) ? `[${name}](<${url}>)` : null);

const at = (iso: string) => `${iso.slice(0, 16).replace("T", " ")} UTC`;

const TYPE_LABEL: Record<string, string> = { ipv4: "IPv4", ipv6: "IPv6", domain: "domain", url: "URL", md5: "MD5", sha1: "SHA-1", sha256: "SHA-256" };

export function formatLookupReply(payload: LookupPayload): string {
    const records = payload.sources
        .filter((s) => s.status === "success" && s.reference)
        .map((s) => link(SOURCE_NAMES[s.source], s.reference as string))
        .filter(Boolean);
    const newest = payload.sources.map((s) => s.checkedAt).sort().at(-1);

    return [
        `**${code(payload.indicator)}** · ${TYPE_LABEL[payload.type] ?? payload.type}`,
        ...(payload.network?.fields.length ? [networkBlock(payload.network.fields.map((f) => ({ ...f, value: plain(f.value, 160) })), "discord"), ""] : []),
        plain(payload.summary.statement, 900),
        ...(payload.lookalike ? [`**Look-alike:** ${plain(payload.lookalike.statement, 400)}`] : []),
        ...(payload.note ? [`-# ${plain(payload.note, 200)}`] : []),
        ...(payload.history && (payload.history.previousLookups > 0 || payload.history.feed.length > 0 || payload.history.feedback) ? [`**Seen before:** ${plain(payload.history.statement, 400)}`] : []),
        ...(records.length ? [`**Records:** ${records.join(" · ")}`] : []),
        ...(newest ? [`-# Checked ${at(newest)}.`] : []),
        FOOTER,
    ].join("\n");
}

const TIER_MARK: Record<Tier, string> = { flagged: "🔴", weak: "🟠", quiet: "⚪", unchecked: "⚫" };

export function formatTriageReply(payload: TriagePayload): string {
    const count = (tier: Tier) => payload.results.filter((r) => r.tier === tier).length;
    const parts = [
        `**Triage: ${payload.results.length} indicator${payload.results.length === 1 ? "" : "s"}** (${count("flagged")} flagged, ${count("weak")} low confidence, ${count("quiet")} no reports${count("unchecked") ? `, ${count("unchecked")} not checked` : ""})`,
        ...(payload.lookFirst.length ? [`**Look first:** ${payload.lookFirst.slice(0, 8).map(code).join(", ")}`] : []),
        "",
    ];

    for (const entry of payload.results) {
        const records = entry.records.map((r) => link(r.source, r.url)).filter(Boolean).slice(0, 4);

        parts.push(`${TIER_MARK[entry.tier]} ${code(entry.indicator)}: ${plain(entry.statement, 220)}${records.length ? ` ${records.join(" · ")}` : ""}`);

        if (entry.network?.length) parts.push(networkBlock(entry.network.map((f) => ({ ...f, value: plain(f.value, 160) })), "discord", "  "));

        if (entry.seenBefore) parts.push(`  ↳ ${plain(entry.seenBefore, 200)}`);

        if (entry.lookalike) parts.push(`  ↳ **Look-alike:** ${plain(entry.lookalike, 400)}`);
    }

    const notSent = [
        ...(payload.found.internal ? [`${payload.found.internal} internal value${payload.found.internal === 1 ? "" : "s"} kept on the server`] : []),
        ...(payload.found.skippedInfrastructure.length ? [`console domains skipped: ${payload.found.skippedInfrastructure.join(", ")}`] : []),
        ...(payload.found.overCap.length ? [`${payload.found.overCap.length} more over the limit, send them separately`] : []),
    ];

    for (const statement of payload.found.lookalikes ?? []) parts.push(`⚫ **Look-alike, not checked:** ${plain(statement, 400)}`);

    if (notSent.length) parts.push("", `-# Not checked: ${notSent.join("; ")}.`);

    parts.push(FOOTER);
    return parts.join("\n");
}

export function formatRefusal(rejection: IndicatorRejection | { error: string; message: string }): string {
    return `${plain(rejection.message, 700)}\n${FOOTER}`;
}
