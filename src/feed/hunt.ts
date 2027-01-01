import { buildHuntingQueries, kqlString } from "../hunting/kql.js";
import { threatName } from "./format.js";
import type { EvaluatedItem } from "./types.js";

/*
 * Ready hunting queries for serious feed posts (P1 and P2), sent as follow-up
 * messages after the post, so a post never grows past Discord's limit and a
 * code block is never cut in two. Every query comes from the fixed KQL
 * templates the hunting tool uses: each value passes the same validation as a
 * lookup and is written as an escaped string; no AI writes any part, and the
 * bot never runs a query (it has no access to the SOC's systems).
 *
 * For CVEs: which devices have the vulnerable software, from Defender's
 * vulnerability management table (Sentinel has no standard equivalent). For
 * indicators: the Defender XDR and Sentinel templates for addresses, domains,
 * URLs and file hashes. A query too long for one message has its indicators
 * split across two queries; nothing is dropped.
 */

export type HuntPlatforms = "both" | "defender" | "sentinel" | "off";

export const HUNT_PRIORITIES = new Set(["P1", "P2"]);
/** Indicators hunted per post: enough for the campaign, few enough to stay readable. */
export const MAX_HUNT_INDICATORS = 20;
export const MAX_HUNT_CVES = 20;
const LOOKBACK_DAYS = 30;
const MESSAGE_LIMIT = 1900;
const CVE = /^CVE-\d{4}-\d{4,7}$/;
const FENCE = "```";
const PLATFORM_NAMES = { defender: "Defender XDR", sentinel: "Sentinel" } as const;
const KIND_OF: Record<string, string> = { ipv4: "ip", ipv6: "ip", domain: "domain", url: "url", sha256: "hash", sha1: "hash", md5: "hash" };

type Block = { heading: string; query: string };

/** Devices exposed to these CVEs, from Defender Vulnerability Management. */
export function cveExposureQuery(cves: string[]): string {
    return [
        `let cves = dynamic([${cves.map(kqlString).join(", ")}]);`,
        "DeviceTvmSoftwareVulnerabilities",
        "| where CveId in (cves)",
        "| summarize Devices = dcount(DeviceId), DeviceNames = make_set(DeviceName, 50) by CveId, SoftwareVendor, SoftwareName, SoftwareVersion, VulnerabilitySeverityLevel, RecommendedSecurityUpdate",
        "| order by Devices desc",
    ].join("\n");
}

function plain(text: string, limit: number): string {
    const clipped = text.length > limit ? `${text.slice(0, limit)}…` : text;

    return clipped.replace(/[\r\n]+/g, " ").replace(/@/g, "@​").replace(/<(?=[@#&!:a])/g, "<​").replace(/`/g, "'");
}

function render(block: Block): string {
    return `**${plain(block.heading, 120)}**\n${FENCE}kql\n${block.query.split(FENCE).join("'''")}\n${FENCE}`;
}

/** Queries for one kind of indicator on one platform; a list too long for one message is split, never dropped. */
function indicatorBlocks(values: string[], platform: "defender" | "sentinel", room: number): Block[] {
    const result = buildHuntingQueries({ indicators: values, platform, lookbackDays: LOOKBACK_DAYS }) as { queries?: Array<{ title: string; query: string }> };
    const blocks = (result.queries ?? []).map((q) => ({ heading: `${PLATFORM_NAMES[platform]}: ${q.title}`, query: q.query }));

    if (values.length > 1 && blocks.some((block) => render(block).length > room)) {
        const half = Math.ceil(values.length / 2);

        return [...indicatorBlocks(values.slice(0, half), platform, room), ...indicatorBlocks(values.slice(half), platform, room)];
    }

    return blocks;
}

function blocksFor(item: EvaluatedItem, platforms: Exclude<HuntPlatforms, "off">, room: number): { blocks: Block[]; notes: string[] } {
    const blocks: Block[] = [];
    const notes: string[] = [];
    const cves = [...new Set(item.cves.map((cve) => cve.toUpperCase()).filter((cve) => CVE.test(cve)))];

    if (cves.length > 0 && platforms !== "sentinel") {
        const shown = cves.slice(0, MAX_HUNT_CVES);

        blocks.push({ heading: `Defender XDR: devices exposed to ${shown.length === 1 ? shown[0] : `these ${shown.length} CVEs`} (current inventory)`, query: cveExposureQuery(shown) });
        if (cves.length > shown.length) notes.push(`The exposure query covers the first ${shown.length} of ${cves.length} CVEs.`);
    }

    const iocs = [...new Map(item.iocs.filter((ioc) => KIND_OF[ioc.type]).map((ioc) => [ioc.value, ioc])).values()];
    const shown = iocs.slice(0, MAX_HUNT_INDICATORS);

    for (const platform of platforms === "both" ? (["defender", "sentinel"] as const) : [platforms]) {
        for (const kind of ["ip", "domain", "url", "hash"]) {
            const values = shown.filter((ioc) => KIND_OF[ioc.type] === kind).map((ioc) => ioc.value);

            if (values.length > 0) blocks.push(...indicatorBlocks(values, platform, room));
        }
    }

    if (iocs.length > shown.length) notes.push(`The indicator queries cover the first ${shown.length} of ${iocs.length} indicators in the post.`);

    return { blocks, notes };
}

/** The follow-up messages for one post: none when it is not P1/P2, or names no CVE or indicator. */
export function huntingMessages(item: EvaluatedItem, platforms: HuntPlatforms = "both"): string[] {
    if (platforms === "off" || !HUNT_PRIORITIES.has(item.priority)) return [];

    const name = plain(threatName(item), 120);
    const head = (label: string) => `🔎 **Hunting ${label}:** ${name}`;
    const room = MESSAGE_LIMIT - head("queries (10/10)").length - 1;
    const { blocks, notes } = blocksFor(item, platforms, room);

    if (blocks.length === 0) return [];

    // The exposure query reads today's software inventory; only the indicator queries have a time window.
    const exposure = blocks.some((block) => block.query.includes("DeviceTvmSoftwareVulnerabilities"));
    const indicators = blocks.some((block) => !block.query.includes("DeviceTvmSoftwareVulnerabilities"));
    const footer = [
        [
            "-# From fixed templates. Not run by the bot.",
            ...(exposure ? ["The CVE query lists devices that have the vulnerable software now: exposure, not evidence of exploitation."] : []),
            ...(indicators ? [`The indicator queries search the last ${LOOKBACK_DAYS} days; no results means no match in those tables, not that you are safe.`] : []),
        ].join(" "),
        ...notes.map((note) => `-# ${note}`),
    ].join("\n");
    const rendered = blocks.map(render);
    const groups: string[][] = [];
    let size = 0;

    for (const text of rendered) {
        if (groups.length > 0 && size + text.length + 1 <= room) {
            groups[groups.length - 1].push(text);
            size += text.length + 1;
        } else {
            groups.push([text]);
            size = text.length;
        }
    }

    // The footer goes with the last message, or on its own when that one is full.
    if (size + footer.length + 1 > room) groups.push([]);

    return groups.map((group, index) => [
        head(groups.length > 1 ? `queries (${index + 1}/${groups.length})` : rendered.length > 1 ? "queries" : "query"),
        ...group,
        ...(index === groups.length - 1 ? [footer] : []),
    ].join("\n"));
}
