import { ATTACK_VERSION, technique, type Technique } from "../attack/attack.js";
import { percent, percentileText, type EpssScore } from "../sources/epss.js";
import { sanitize } from "../watch/notify.js";
import { isDarkWebPost } from "./classify.js";
import type { Concept } from "./concepts.js";
import { inventoryMatches, type InventoryEntry } from "./inventory.js";
import { SOURCE_LABELS, type EvaluatedItem, type Ioc } from "./types.js";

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
    ipv6: "IPv6",
    domain: "Domain",
    url: "URL",
    sha256: "SHA256",
    sha1: "SHA1",
    md5: "MD5",
    filename: "File",
};

/** Up to `limit` values and `maxChars` characters, with how many more there are. */
function list(values: string[], limit = 8, maxChars = 300): string {
    const unique = [...new Set(values.map((value) => value.trim()).filter(Boolean))];

    if (unique.length === 0) {
        return NOT_SPECIFIED;
    }

    const shown: string[] = [];

    for (const value of unique.slice(0, limit)) {
        const next = sanitize(value, 120);
        if (shown.length > 0 && [...shown, next].join(", ").length > maxChars) break;
        shown.push(next);
    }

    return unique.length > shown.length ? `${shown.join(", ")}, and ${unique.length - shown.length} more` : shown.join(", ");
}

const MAX_POSTED_URL = 400;

/**
 * A source link as posted (audit P1-L): whole when it fits, otherwise the
 * site's address and the reason, never a link cut short. Angle brackets stop
 * a link preview card; the link stays clickable.
 */
export function articleLink(url: string | null | undefined): string | null {
    if (!url || !/^https?:\/\/[^\s<>]+$/i.test(url)) return null;
    if (url.length <= MAX_POSTED_URL) return `<${url}>`;

    try {
        return `<${new URL(url).origin}/> (the article's own link is ${url.length} characters, too long to post; find it on that site)`;
    } catch {
        return null;
    }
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
        `${code(match.published.length > 300 ? `${match.published.slice(0, 300)}…` : match.published)} was looked up by the team ${times} in the last ${match.days} days (last on ${match.lastAt.slice(0, 10)}). It is now listed as an indicator in:`,
        `**${sanitize(match.title, 180)}** (${sanitize(match.source, 60)})`,
        articleLink(match.url) ?? NOT_SPECIFIED,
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
    const shown: string[] = [];

    for (const name of named) {
        if (shown.length > 0 && [...shown, name].join(", ").length > 300) break;
        shown.push(name);
    }

    const more = named.length > shown.length ? `, and ${named.length - shown.length} more` : "";

    return [
        "**In Our Inventory:**",
        `${shown.join(", ")}${more}. Matched by product name only: check the affected versions in the article before acting.`,
        "",
    ];
}

const MAX_POSTED_TECHNIQUES = 6;

/** Techniques the article itself names, never inferred; omitted when it names none. */
function attackSection(ids: string[] | undefined): string[] {
    const known = (ids ?? []).map(technique).filter((t): t is Technique => t !== null);

    if (known.length === 0) return [];

    const shown = known.slice(0, MAX_POSTED_TECHNIQUES).map((t) => `- ${code(t.id)} ${sanitize(t.name, 80)}`);
    const more = known.length > MAX_POSTED_TECHNIQUES ? [`- …and ${known.length - MAX_POSTED_TECHNIQUES} more in the article.`] : [];

    return [`**ATT&CK Techniques (as named in the source, ATT&CK v${ATTACK_VERSION}):**`, ...shown, ...more, ""];
}

const MAX_POSTED_EPSS = 5;

/*
 * The FIRST EPSS score of each CVE the post names (to-do item 1), shown on its
 * own: it never changes what is selected. Undefined: EPSS was not asked; null:
 * the request failed, and the post says so.
 */
export type FeedEpss = ReadonlyMap<string, EpssScore> | null | undefined;

function epssSection(cves: string[], scores: FeedEpss): string[] {
    if (scores === undefined || cves.length === 0) return [];
    if (scores === null) return ["-# EPSS could not be checked this cycle.", ""];

    const shown = cves.slice(0, MAX_POSTED_EPSS).map((cve) => {
        const score = scores.get(cve.toUpperCase());
        return score
            ? `- ${code(cve)}: ${percent(score.probability)}, ${percentileText(score.percentile)} percentile (scored ${score.scoreDate})`
            : `- ${code(cve)}: no score yet`;
    });
    const more = cves.length > MAX_POSTED_EPSS ? [`- …and ${cves.length - MAX_POSTED_EPSS} more in the article.`] : [];

    return ["**EPSS (FIRST's estimate of exploitation in the next 30 days, not evidence of it):**", ...shown, ...more, ""];
}

export function formatFeedPost(item: EvaluatedItem, options: { updated?: boolean; inventory?: InventoryEntry[]; epss?: FeedEpss } = {}): string {
    const build = (optional: { attack: boolean; epss: boolean }, trimmed: boolean) => [
        POST_DIVIDER,
        "**Threat Name:**",
        `${sanitize(threatName(item), 180)}${options.updated ? " (updated)" : ""}`,
        // A forum or market claim says so where the analyst reads the threat's name.
        ...(isDarkWebPost(item) ? [`-# A claim made on criminal forums or markets, as ${SOURCE_LABELS[item.source] ?? "the source"} reports it; not verified.`] : []),
        "",
        "**Affected Tools / Products:**",
        list(item.products),
        "",
        "**Affected Platforms:**",
        list(item.platforms),
        "",
        ...(optional.attack ? attackSection(item.attack) : []),
        ...(optional.epss ? epssSection(item.cves, options.epss) : []),
        ...inventorySection(item, options.inventory),
        ...(trimmed ? ["-# Some sections were left out to keep this to one message; see the article.", ""] : []),
        "**Article:**",
        articleLink(item.url) ?? NOT_SPECIFIED,
        "",
        "**IOCs to Hunt:**",
    ].join("\n");

    // One Discord message (audit P1-L): the optional sections give way first, EPSS then ATT&CK, and the post says so.
    const room = DISCORD_LIMIT - NO_IOCS.length - 1;
    let head = build({ attack: true, epss: true }, false);
    if (head.length > room) head = build({ attack: true, epss: false }, true);
    if (head.length > room) head = build({ attack: false, epss: false }, true);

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

const KEV_CATALOG = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog";

/**
 * The cycle's CISA KEV digest: newly exploited vulnerabilities in products
 * none of our scope lists name, grouped by product in one post instead of a
 * post each. Advisories are named by product with their CVEs; articles by
 * their title and link.
 */
export function formatKevDigest(items: Array<Pick<EvaluatedItem, "title" | "cves" | "products" | "url">>, epss?: FeedEpss): string {
    const groups = new Map<string, { cves: Set<string>; url: string | null; count: number }>();

    for (const item of items) {
        const product = item.products[0]?.trim();
        // Without a named product, the item stands alone under its own title and link.
        const label = product || threatName(item);
        const group = groups.get(label) ?? { cves: new Set<string>(), url: product ? null : item.url, count: 0 };

        item.cves.forEach((cve) => group.cves.add(cve));
        group.count += 1;
        groups.set(label, group);
    }

    const head = [
        POST_DIVIDER,
        "**Exploited elsewhere: CISA KEV additions outside our scope**",
        `${items.length} newly exploited item(s) in products none of our lists name, for awareness. Anything touching our tools, log sources or Bio/Pharma systems is posted on its own.`,
        "",
    ].join("\n");
    const epssNote = epss === null ? "\n-# EPSS could not be checked this cycle." : epss ? "\n-# EPSS: FIRST's estimate of exploitation in the next 30 days, where it has scored the CVE; not evidence of it." : "";
    const footer = `${epssNote}\nCatalog: <${KEV_CATALOG}>`;
    const lines: string[] = [];
    let length = head.length + footer.length;
    const entries = [...groups.entries()].sort((a, b) => b[1].count - a[1].count || a[0].localeCompare(b[0]));

    for (const [index, [label, group]] of entries.entries()) {
        const cves = [...group.cves].sort();
        const scoreOf = (cve: string) => {
            const score = epss ? epss.get(cve.toUpperCase()) : undefined;
            return score ? ` (EPSS ${percent(score.probability)})` : "";
        };
        const shown = cves.slice(0, 6).map((cve) => `${code(cve)}${scoreOf(cve)}`).join(", ");
        const more = cves.length > 6 ? `, and ${cves.length - 6} more` : "";
        const posted = articleLink(group.url);
        const link = posted ? ` ${posted}` : "";
        const count = group.count > 1 ? ` (${group.count})` : "";
        const line = `- **${sanitize(label, 120)}**${count}${shown ? `: ${shown}${more}` : ""}${link}`;
        const remaining = entries.length - index;
        const tail = `\n- …and ${remaining} more product(s) in the catalog.`;

        if (length + line.length + 1 + tail.length > DISCORD_LIMIT) {
            lines.push(`- …and ${remaining} more product(s) in the catalog.`);
            break;
        }

        lines.push(line);
        length += line.length + 1;
    }

    return `${head}${lines.join("\n")}${footer}`;
}
