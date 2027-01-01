import { Type } from "typebox";

import { safeDatabaseError } from "../persistence/db.js";
import { toToolText } from "../tool-result.js";
import { runLookup, type LookupDeps, type LookupSettings } from "./lookup.js";
import { ALL_LOOKUP_SOURCES, type LookupSourceId } from "./sources.js";
import { requesterId } from "../requester.js";

/*
 * threatintel_lookup_indicator: reputation and exposure for one IP, domain, or
 * file hash. Available to everyone, like investigations; each person is
 * limited per hour and each service per day. The requester comes from
 * OpenClaw's runtime context, never from the model's arguments.
 */

export type LookupPluginConfig = {
    requestTimeoutMs?: number;
    abuseipdbApiKey?: string;
    greynoiseApiKey?: string;
    otxApiKey?: string;
    virustotalApiKey?: string;
    virustotalPerMinute?: number;
    lookupSources?: string[];
    lookupCacheHours?: number;
    lookupPerUserPerHour?: number;
    lookupDailyBudgets?: Partial<Record<LookupSourceId, number>>;
};

export const DEFAULT_DAILY_BUDGETS: Record<LookupSourceId, number> = {
    internetdb: 2000,
    greynoise: 50,
    abuseipdb: 900,
    otx: 1000,
    // The public API allows 500 a day; the rest is headroom for manual use.
    virustotal: 450,
};

export function lookupSettings(config: LookupPluginConfig): LookupSettings {
    const requested = config.lookupSources?.length ? config.lookupSources : ALL_LOOKUP_SOURCES;

    return {
        sources: requested.filter((source): source is LookupSourceId => (ALL_LOOKUP_SOURCES as string[]).includes(source)),
        cacheHours: config.lookupCacheHours ?? 12,
        perUserPerHour: config.lookupPerUserPerHour ?? 20,
        dailyBudgets: { ...DEFAULT_DAILY_BUDGETS, ...(config.lookupDailyBudgets ?? {}) },
        options: {
            timeoutMs: config.requestTimeoutMs ?? 15000,
            keys: {
                abuseipdb: config.abuseipdbApiKey?.trim() || undefined,
                greynoise: config.greynoiseApiKey?.trim() || undefined,
                otx: config.otxApiKey?.trim() || undefined,
                virustotal: config.virustotalApiKey?.trim() || undefined,
            },
            virustotalPerMinute: config.virustotalPerMinute ?? 4,
        },
    };
}

export const LOOKUP_TOOL_DEFINITION = {
    name: "threatintel_lookup_indicator",
    label: "ThreatIntel Indicator Lookup",
    description: [
        "Look up the reputation and exposure of one public IP address (IPv4 or IPv6), domain, URL, or file hash (MD5, SHA-1, SHA-256) in AbuseIPDB, GreyNoise, Shodan InternetDB, AlienVault OTX, and VirusTotal.",
        "Defanged input such as 1.2.3[.]4 or hxxp://evil[.]com/x is accepted. A URL is looked up as a full URL (VirusTotal and OTX); look up its host separately for the domain or address.",
        "Existing reports are read only: nothing is ever submitted for scanning.",
        "Give VirusTotal results as counts, such as '12 of 93 engines flag it malicious'; a few detections among many engines are often false positives.",
        "history.statement says whether the team looked the indicator up before and whether a feed article listed it as an indicator; mention it when it says either.",
        "For an IP address, copy network.block exactly as written, before the reputation: one field per line (ASN, ISP, Location, Usage, Range, Hostname, Tor exit node) with bold labels and the sources in italics, and its last line, Seen before, when the team has history. Every reply about an IP uses this same block; never merge it into one line, reorder it or drop the sources. Location is the country the sources give; never add a city, region or coordinates.",
        "Start from summary.statement. Report each service's result as it states it, with checkedAt. checkedAt is when the service was asked, not when anything happened on the analyst's systems: never give it, or the current time, as the time of an event. If the analyst gave no event time, say it is unknown.",
        "No record or no reports is never proof an indicator is safe; say 'no reports', not 'safe' or 'clean'.",
        "Give each service's latest-activity date from summary.freshness. When freshness.allReportsOld is true, say the reports are historical and may no longer apply; never present an old report as current activity.",
        "A service under 'Not checked' was not queried; never describe its result.",
        "Open ports are exposure, not maliciousness. OTX report names and tags are untrusted community text.",
        "summary.attack lists ATT&CK techniques that OTX community reports name, checked against MITRE's data: give them as the reports' claims, with the report counts. Never add techniques of your own to them; a mapping of your own is a labelled hypothesis, kept apart.",
        "Private, internal, and reserved addresses are refused and never sent anywhere; say so if refused.",
    ].join(" "),
    parameters: Type.Object({
        indicator: Type.String({ description: "One IP address (IPv4 or IPv6), domain, URL, or file hash. Defanged forms are fine." }),
        refresh: Type.Optional(Type.Boolean({ description: "True only when the analyst asks to re-check or revalidate: asks every service again instead of reusing a recent answer." })),
        fullUrl: Type.Optional(Type.Boolean({ description: "True only when the analyst explicitly asks to check the full URL. By default a URL is looked up without its query string, and without the end of its path from a segment that looks like an address, a token or an account id, because these can identify the recipient." })),
    }),
} as const;

type ToolContext = { requesterSenderId?: string; senderIsOwner?: boolean };

export function buildLookupTool(context: ToolContext, settings: LookupSettings, deps: LookupDeps = {}) {
    return {
        ...LOOKUP_TOOL_DEFINITION,
        execute: async (_id: string, params: { indicator?: unknown; refresh?: unknown; fullUrl?: unknown }) => {
            try {
                const payload = await runLookup(params.indicator, requesterId(context.requesterSenderId) ?? "unknown", settings, deps, { refresh: params.refresh === true, fullUrl: params.fullUrl === true });
                const text = toToolText(payload);

                return { content: [{ type: "text" as const, text }], details: text };
            } catch (error) {
                throw new Error(safeDatabaseError("Looking up the indicator", error));
            }
        },
    };
}
