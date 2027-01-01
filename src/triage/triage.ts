import type { NetworkField } from "../lookup/network.js";
import { randomUUID } from "node:crypto";

import type { Indicator } from "../lookup/indicator.js";
import { lookalikeOf } from "../lookup/lookalike.js";
import { withNetwork, runLookup, summarise, type LookupDeps, type LookupPayload, type LookupSettings } from "../lookup/lookup.js";
import { SOURCE_NAMES, type SourceResult } from "../lookup/sources.js";
import * as lookupStore from "../lookup/store.js";
import { extractIndicators, MAX_TRIAGE_INPUT, type Extraction } from "./extract.js";

/*
 * Alert triage: every indicator in a pasted alert, checked within the same
 * caches, budgets, and limits as single lookups, and ranked by what the
 * services said, never by the model. The whole triage counts as one lookup
 * against the per-person hourly limit.
 */

export type TriageSettings = {
    lookup: LookupSettings;
    maxIndicators: number;
    infrastructure: string[];
};

/** flagged: a service reports it. weak: only low-confidence signals. quiet: answered, no reports. unchecked: nothing answered. */
export type Tier = "flagged" | "weak" | "quiet" | "unchecked";

export type TriageEntry = {
    indicator: string;
    type: Indicator["type"];
    tier: Tier;
    statement: string;
    /** Records an analyst can open, for the services that have one. */
    records: { source: string; url: string }[];
    /** For an IP address: the network fields (ASN, ISP, location, usage, range), with sources. */
    network?: NetworkField[];
    /** What the team and the feed already know about it. */
    seenBefore?: string;
    /** For a domain or URL whose name imitates a brand: how, inferred from the name alone. */
    lookalike?: string;
};

/** Names each non-public address and its range, so an answer lists it instead of dropping it. */
function notPublicLine(list: Array<{ value: string; range: string }>): string {
    return list.length ? ` Not looked up: ${list.slice(0, 30).map((entry) => `${entry.value} (${entry.range})`).join("; ")}.` : "";
}

/**
 * Values that look like an indicator but are not one, each with the reason, so
 * an answer never guesses it (SOC baseline 2026-12-10, s07: "abcd1234" was
 * called a 4-character string).
 */
export function notIndicators(text: string): string[] {
    const out: string[] = [];
    const add = (value: string, why: string) => {
        if (out.length < 15 && !out.some((entry) => entry.startsWith(`${value} (`))) out.push(`${value} (${why})`);
    };

    for (const m of text.matchAll(/(?<![\w.])(\d{1,3}(?:\.\d{1,3}){3})(?![\w.])/g)) {
        if (m[1].split(".").some((octet) => Number(octet) > 255)) add(m[1], "not an IPv4 address: an octet is over 255");
    }

    for (const m of text.matchAll(/(?<![\w./:-])([0-9a-fA-F]{6,128})(?![\w./:-])/g)) {
        const value = m[1];
        if (/[a-fA-F]/.test(value) && /\d/.test(value) && ![32, 40, 64, 128].includes(value.length)) {
            add(value, `${value.length} hexadecimal characters: not an MD5 (32), SHA-1 (40) or SHA-256 (64) hash`);
        }
    }

    for (const m of text.matchAll(/\b(h[tx]{2}ps?:\/\/[^\s<>"'`]+)/gi)) {
        const url = m[1].replace(/[),.;:!?]+$/, "");
        const host = url.replace(/\[\.\]|\(\.\)|\{\.\}/g, ".").replace(/^h[tx]{2}ps?:\/\//i, "").split(/[/?#]/)[0].replace(/:\d+$/, "");
        if (/\.\.|^\.|\.$/.test(host) || host === "") add(url, "malformed URL: its host name has an empty label");
    }

    return out;
}

export type TriagePayload = {
    kind: "triage";
    found: { checked: number; internal: number; notPublic: Array<{ value: string; range: string }>; skippedInfrastructure: string[]; overCap: string[]; lookalikes?: string[] };
    lookFirst: string[];
    results: TriageEntry[];
    notes: string[];
};

export type TriageRejection = { error: "invalid_input" | "no_indicators" | "rate_limited"; message: string };

const TIER_ORDER: Record<Tier, number> = { flagged: 0, weak: 1, quiet: 2, unchecked: 3 };
const CONCURRENCY = 4;
const STATEMENT_LIMIT = 420;
const SHORTENED = " (Shortened: the rest is in the lookup records.)";

/**
 * Shortens a statement only between sentences, so a figure or a date is never
 * cut in half ("last seen 2026-11-2" read as a real date). A shortened
 * statement says so; the full one is in the indicator's lookup records.
 */
export function clipStatement(statement: string, limit: number = STATEMENT_LIMIT): string {
    if (statement.length <= limit) return statement;

    const room = limit - SHORTENED.length;
    const ends = [...statement.slice(0, room + 1).matchAll(/[.!?](?=\s|$)/g)].map((m) => (m.index ?? 0) + 1);
    const cut = ends.filter((end) => end <= room).at(-1);

    if (cut) return `${statement.slice(0, cut)}${SHORTENED}`;

    // One long sentence: cut at a space, so a date or figure is never split.
    const space = statement.lastIndexOf(" ", room);

    return `${statement.slice(0, space > 0 ? space : room)}…${SHORTENED}`;
}

const NOTES = [
    "Ranked by what the services reported, flagged first; the ranking is not a verdict.",
    "No reports is not proof an indicator is safe. Indicators under 'unchecked' were not answered by any service.",
    "VirusTotal is asked about file hashes, URLs, and indicators another service flagged, within its per-minute limit; ask about any other indicator on its own for a VirusTotal check.",
    "Internal and private values were kept on the gateway and not sent anywhere.",
];

function tierOf(lookup: LookupPayload): Tier {
    const answered = lookup.sources.some((s) => s.status === "success" || s.status === "observed_absence");

    if (lookup.summary.threatReports.length > 0) return "flagged";
    if (lookup.summary.lowConfidence.length > 0) return "weak";
    return answered ? "quiet" : "unchecked";
}

async function inBatches<T, R>(items: T[], size: number, work: (item: T) => Promise<R>): Promise<R[]> {
    const out: R[] = [];

    for (let i = 0; i < items.length; i += size) {
        out.push(...(await Promise.all(items.slice(i, i + size).map(work))));
    }

    return out;
}

/** Merges the two stages of one indicator into a single lookup, re-summarised. */
function merge(first: LookupPayload, second: LookupPayload | null): LookupPayload {
    if (!second) return first;

    const sources: SourceResult[] = [...first.sources, ...second.sources];

    const { network: _old, ...rest } = first;

    return { ...rest, sources, summary: summarise(sources, first.type), ...withNetwork(sources, first.type), notes: first.notes, ...(first.history ? { history: first.history } : {}) };
}

export async function runTriage(
    raw: unknown,
    requestedBy: string,
    settings: TriageSettings,
    deps: LookupDeps = {},
): Promise<{ payload: TriagePayload; lookups: LookupPayload[] } | TriageRejection> {
    if (typeof raw !== "string" || raw.trim().length === 0) {
        return { error: "invalid_input", message: "Paste the alert, log lines, or email to triage." };
    }

    if (raw.length > MAX_TRIAGE_INPUT) {
        return { error: "invalid_input", message: `Triage takes up to ${MAX_TRIAGE_INPUT / 1000}k characters; paste the relevant part of the alert.` };
    }

    const extraction: Extraction = extractIndicators(raw, { maxIndicators: settings.maxIndicators, infrastructure: settings.infrastructure });

    const unread = notIndicators(raw);
    const unreadLine = unread.length > 0 ? ` Not indicators: ${unread.join("; ")}.` : "";

    if (extraction.indicators.length === 0) {
        return {
            error: "no_indicators",
            message: extraction.internal > 0
                ? `Only internal, private or reserved values were found (${extraction.internal}); they are not sent anywhere.${notPublicLine(extraction.notPublic)}${unreadLine}`
                : `No public IP addresses, domains, URLs, or file hashes were found in the text.${unreadLine}`,
        };
    }

    const data = deps.store ?? lookupStore;
    const lookupId = randomUUID();
    // The whole triage is one lookup for the per-person limit, counted before any service is asked (audit P1-E).
    const slot = await data.reserveLookup(lookupId, extraction.indicators[0], requestedBy, { perUserPerHour: settings.lookup.perUserPerHour, calls: [] });

    if ("error" in slot) {
        return { error: "rate_limited", message: `Lookup limit reached (${settings.lookup.perUserPerHour} per hour). Try again later.` };
    }

    try {
        return await triageLookups(extraction, unread, lookupId, requestedBy, settings, deps);
    } finally {
        // The recorded answers carry the same lookup id, so the person stays counted.
        await data.releaseLookup(slot.ids).catch(() => undefined);
    }
}

async function triageLookups(
    extraction: Extraction,
    unread: string[],
    lookupId: string,
    requestedBy: string,
    settings: TriageSettings,
    deps: LookupDeps,
): Promise<{ payload: TriagePayload; lookups: LookupPayload[] }> {
    const run = (indicator: Indicator, sources: LookupSettings["sources"]) =>
        runLookup(indicator.value, requestedBy, settings.lookup, deps, { lookupId, checkUserLimit: false, sources });

    /* Stage 1: every enabled service except VirusTotal. */
    const free = settings.lookup.sources.filter((s) => s !== "virustotal");
    const firstStage = await inBatches(extraction.indicators, CONCURRENCY, async (indicator) => {
        const result = await run(indicator, free);

        return "error" in result ? null : result;
    });

    /* Stage 2: VirusTotal, in priority order: hashes, URLs, then anything flagged above. */
    const vtEnabled = settings.lookup.sources.includes("virustotal");
    const wantsVt = (indicator: Indicator, first: LookupPayload | null) =>
        indicator.type === "md5" || indicator.type === "sha1" || indicator.type === "sha256" || indicator.type === "url" ||
        Boolean(first && (first.summary.threatReports.length > 0 || first.summary.lowConfidence.length > 0));
    const vtOrder = extraction.indicators
        .map((indicator, i) => ({ indicator, i }))
        .filter(({ indicator, i }) => vtEnabled && wantsVt(indicator, firstStage[i]));
    const secondStage = new Map<number, LookupPayload>();

    for (const { indicator, i } of vtOrder) {
        const result = await runLookup(indicator.value, requestedBy, settings.lookup, deps, { lookupId, checkUserLimit: false, sources: ["virustotal"], skipHistory: true });

        if (!("error" in result)) secondStage.set(i, result);
    }

    const lookups: LookupPayload[] = [];
    const results: TriageEntry[] = [];

    extraction.indicators.forEach((indicator, i) => {
        const first = firstStage[i];
        const second = secondStage.get(i) ?? null;
        const lookup = first ? merge(first, second) : second;

        if (!lookup) {
            const lookalike = indicator.type === "domain" || indicator.type === "url" ? lookalikeOf(indicator.value) : null;
            results.push({ indicator: indicator.value, type: indicator.type, tier: "unchecked", statement: "Not checked.", records: [], ...(lookalike ? { lookalike: lookalike.statement } : {}) });
            return;
        }

        lookups.push(lookup);
        results.push({
            indicator: lookup.indicator,
            type: lookup.type,
            tier: tierOf(lookup),
            statement: clipStatement(lookup.summary.statement),
            ...(lookup.network?.fields.length ? { network: lookup.network.fields } : {}),
            records: lookup.sources
                .filter((s) => s.status === "success" && s.reference)
                .map((s) => ({ source: SOURCE_NAMES[s.source], url: s.reference as string })),
            // Only worth the room when there is something to say.
            ...(lookup.history && (lookup.history.previousLookups > 0 || lookup.history.feed.length > 0 || lookup.history.feedback) ? { seenBefore: lookup.history.statement.slice(0, 300) } : {}),
            ...(lookup.lookalike ? { lookalike: lookup.lookalike.statement } : {}),
        });
    });

    const flaggedBy = (entry: TriageEntry) => lookups.find((l) => l.indicator === entry.indicator)?.summary.threatReports.length ?? 0;

    results.sort((a, b) => TIER_ORDER[a.tier] - TIER_ORDER[b.tier] || flaggedBy(b) - flaggedBy(a));

    return {
        payload: {
            kind: "triage",
            found: {
                checked: extraction.indicators.length,
                internal: extraction.internal,
                notPublic: extraction.notPublic.slice(0, 30),
                skippedInfrastructure: extraction.infrastructure,
                overCap: extraction.overCap.slice(0, 20),
                ...(extraction.lookalikes.length ? { lookalikes: extraction.lookalikes } : {}),
            },
            lookFirst: results.filter((r) => r.tier === "flagged").map((r) => r.indicator),
            results,
            notes: [
                ...NOTES,
                ...(unread.length ? [`Not indicators: ${unread.join("; ")}.`] : []),
                ...(results.some((r) => r.lookalike) || extraction.lookalikes.length ? [`Look-alike names (inferred from the name alone, not reported by any source): ${[...results.filter((r) => r.lookalike).map((r) => r.indicator), ...extraction.lookalikes.map((s) => s.split(" ")[0])].join(", ")}.`] : []),
                ...extraction.lookalikes.map((statement) => `Internal or reserved name, not checked: ${statement}`),
                ...(extraction.overCap.length ? [`${extraction.overCap.length} more indicators were found than the ${settings.maxIndicators} checked; paste them separately to check them.`] : []),
            ],
        },
        lookups,
    };
}
