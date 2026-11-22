import { sanitize } from "../watch/notify.js";
import type { Concept } from "./concepts.js";
import { inventoryMatches, type InventoryEntry } from "./inventory.js";
import type { EvaluatedItem, Ioc } from "./types.js";

/*
 * The post format the SOC asked for, and nothing else. Every value comes from
 * an external source, so text is escaped against mentions and markdown, and
 * indicators are put in code spans so Discord never turns them into links.
 */

const DISCORD_LIMIT = 1950;
export const NO_IOCS = "No IOCs published in the source.";
const NOT_SPECIFIED = "Not specified in the source.";

const IOC_LABELS: Record<Ioc["type"], string> = {
    ipv4: "IP",
    domain: "Domain",
    url: "URL",
    sha256: "SHA256",
    sha1: "SHA1",
    md5: "MD5",
    filename: "File",
};

function list(values: string[], limit = 8): string {
    const unique = [...new Set(values.map((value) => value.trim()).filter(Boolean))];

    if (unique.length === 0) {
        return NOT_SPECIFIED;
    }

    const shown = unique.slice(0, limit).map((value) => sanitize(value, 120)).join(", ");

    return unique.length > limit ? `${shown}, and ${unique.length - limit} more` : shown;
}

/** A code span that a backtick inside the value cannot break. */
function code(value: string): string {
    return `\`${value.replace(/`/g, "'")}\``;
}

/**
 * A retro-hunt match: an indicator the team looked up earlier is now listed in
 * an article. The indicator is shown as the article published it, in a code
 * span, so Discord never turns it into a link.
 */
export function formatRetroHuntAlert(match: {
    published: string;
    title: string;
    source: string;
    url: string;
    lookups: number;
    lastAt: string;
    days: number;
}): string {
    const times = match.lookups === 1 ? "once" : `${match.lookups} times`;

    return [
        POST_DIVIDER,
        "**Retro-hunt match**",
        `${code(match.published)} was looked up by the team ${times} in the last ${match.days} days (last on ${match.lastAt.slice(0, 10)}). It is now listed as an indicator in:`,
        `**${sanitize(match.title, 180)}** (${sanitize(match.source, 60)})`,
        /^https?:\/\/[^\s<>]+$/i.test(match.url) ? `<${match.url}>` : NOT_SPECIFIED,
        "Re-check the alerts and investigations where it appeared.",
    ].join("\n");
}

/** The heading: the threat or vulnerability name, never a generic label. */
export function threatName(item: Pick<EvaluatedItem, "title" | "cves">): string {
    const title = item.title.replace(/\s*\(Severity: \w+\)\s*$/i, "").trim();

    if (title) {
        // A bare bulletin id ("GCP-2026-079") says little; name its CVEs when there are few.
        if (!/\bCVE-\d{4}-\d+/i.test(title) && item.cves.length > 0 && item.cves.length <= 3) {
            return `${title}: ${item.cves.join(", ")}`;
        }

        return title;
    }

    return item.cves[0] ?? "Unnamed advisory";
}

/*
 * Discord groups consecutive messages from one sender under a single name, so
 * separate posts can read as one. The divider marks where each post starts.
 */
export const POST_DIVIDER = "━━━━━━━━━━━━━━━━━━━━━━━━━━━━";

/** The products the team runs that this item names: a prompt to compare versions, never a verdict. */
function inventorySection(item: EvaluatedItem, inventory: InventoryEntry[] | undefined): string[] {
    const matches = inventoryMatches(item, inventory ?? []);

    if (matches.length === 0) return [];

    const named = matches.map((entry) => `${sanitize(entry.names[0], 80)}${entry.version ? ` (we run ${sanitize(entry.version, 60)})` : ""}`);

    return [
        "**In Our Inventory:**",
        `${named.join(", ")}. Matched by product name only: check the affected versions in the article before acting.`,
        "",
    ];
}

export function formatFeedPost(item: EvaluatedItem, options: { updated?: boolean; inventory?: InventoryEntry[] } = {}): string {
    const head = [
        POST_DIVIDER,
        "**Threat Name:**",
        `${sanitize(threatName(item), 180)}${options.updated ? " (updated)" : ""}`,
        "",
        "**Affected Tools / Products:**",
        list(item.products),
        "",
        "**Affected Platforms:**",
        list(item.platforms),
        "",
        ...inventorySection(item, options.inventory),
        "**Article:**",
        // Angle brackets stop a link preview card; the link stays clickable.
        /^https?:\/\/[^\s<>]+$/i.test(item.url) ? `<${item.url}>` : NOT_SPECIFIED,
        "",
        "**IOCs to Hunt:**",
    ].join("\n");

    if (item.iocs.length === 0) {
        return `${head}\n${NO_IOCS}`;
    }

    // The source's own caution about its indicators, or a note that the list was capped.
    const notes = [...new Set(item.iocs.map((ioc) => ioc.note).filter((note): note is string => Boolean(note)))];
    const noteLine = notes.length > 0 ? `\n-# Source note: ${sanitize(notes[0], 240)}` : "";

    const lines: string[] = [];
    let length = head.length + noteLine.length;

    for (const [index, ioc] of item.iocs.entries()) {
        const line = `- ${IOC_LABELS[ioc.type]}: ${code(ioc.value)}`;
        const remaining = item.iocs.length - index;
        const tail = `\n- …and ${remaining} more in the article.`;

        if (length + line.length + 1 + tail.length > DISCORD_LIMIT) {
            lines.push(`- …and ${remaining} more in the article.`);
            break;
        }

        lines.push(line);
        length += line.length + 1;
    }

    return `${head}\n${lines.join("\n")}${noteLine}`;
}

/**
 * Posted when a cycle found nothing to post, so the channel shows the feed is
 * alive, with one short concept to make the message worth reading.
 */
export function formatQuietNotice(
    intervalHours: number,
    concept: Concept,
    sources: { failed: number; total: number } = { failed: 0, total: 0 },
): string {
    const hours = intervalHours === 1 ? "hour" : `${intervalHours} hours`;
    const lines = [
        POST_DIVIDER,
        `There's no latest feed in the last ${hours}.`,
    ];

    if (sources.failed > 0) {
        // Honest about coverage: silence from a source that did not answer proves nothing.
        lines.push(`-# ${sources.failed} of ${sources.total} sources could not be checked this cycle.`);
    }

    lines.push("", `**${concept.question}**`, concept.answer);

    return lines.join("\n");
}
