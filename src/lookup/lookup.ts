import { randomUUID } from "node:crypto";

import { publicPath } from "./url-privacy.js";
import { parseIndicator, refang, type Indicator, type IndicatorRejection } from "./indicator.js";
import { lookalikeOf, type Lookalike } from "./lookalike.js";
import {
    COVERS,
    lookupSource,
    SOURCE_NAMES,
    UNREADABLE_ANSWER,
    type LookupOptions,
    type LookupSourceId,
    type SourceResult,
} from "./sources.js";
import * as store from "./store.js";
import { teamHistory, type TeamHistory } from "../memory/history.js";
import { freshness, STALE_DAYS, type Freshness } from "./freshness.js";
import { networkContext, type NetworkContext } from "./network.js";
import { technique } from "../attack/attack.js";
import { relatedCves, relatedCvesStatement, type RelatedCve } from "../correlation/team-context.js";

/*
 * One indicator lookup: validate, enforce limits, reuse recent answers, query
 * the services in parallel, record everything, and summarise without judging
 * beyond what the services said.
 */

export type LookupSettings = {
    sources: LookupSourceId[];
    cacheHours: number;
    dailyBudgets: Record<LookupSourceId, number>;
    perUserPerHour: number;
    options: LookupOptions;
};

export type LookupDeps = {
    fetchSource?: typeof lookupSource;
    store?: Pick<typeof store, "cachedResult" | "reserveLookup" | "releaseLookup" | "recordLookup">;
    /** What the team and the feed already know; defaults to the database when the real store is used. */
    history?: (indicator: Indicator, lookupId: string) => Promise<TeamHistory | null>;
    /** The team's records for the CVEs a service associates with the host; defaults to the database with the real store. */
    related?: (cves: string[]) => Promise<RelatedCve[]>;
};

export type LookupSummary = {
    /** Services that report the indicator as malicious or abusive. */
    threatReports: string[];
    /** Weak signals: AbuseIPDB reports it rates at 0%, or one or two VirusTotal detections among many engines. */
    lowConfidence: string[];
    /** Services that describe it as a known benign service. */
    knownBenign: string[];
    /** Services with exposure data (open ports, hostnames), which is not a verdict. */
    exposure: string[];
    /** Services that scanned it and found nothing: not proof of safety. */
    noDetections: string[];
    /** Malware and adversary names community reports attach to it: claims, kept only when corroborated. */
    communityContext: string[];
    /** Services that answered with no record. */
    noRecord: string[];
    /** Services that could not be checked, with the reason. */
    notChecked: string[];
    /** Each service's date for its latest activity, and whether reports are old. */
    freshness: Freshness;
    /** ATT&CK techniques OTX reports name, checked against MITRE's data, with how many reports name each. */
    attack: Array<{ id: string; name: string; reports: number }>;
    statement: string;
};

export type LookupPayload = {
    indicator: string;
    type: Indicator["type"];
    note?: string;
    summary: LookupSummary;
    /** For an IP address: ASN, organisation, ISP, country, usage, range and hostnames, each with its source. */
    network?: NetworkContext;
    /** What the team and the feed already know about the indicator. */
    history?: TeamHistory;
    /** CVEs Shodan InternetDB lists for the host that are in KEV, watched or posted by the feed. */
    relatedCves?: RelatedCve[];
    /** For a domain or URL: the brand its name imitates, inferred from the name alone. */
    lookalike?: Lookalike;
    sources: SourceResult[];
    notes: string[];
};

const NOT_CHECKED_REASON: Partial<Record<SourceResult["status"], string>> = {
    not_configured: "no API key",
    budget_exhausted: "today's request budget is used",
    rate_limited: "rate limited",
    timeout: "timed out",
    error: "unavailable",
};

/** Fewer VirusTotal detections than this are a low-confidence signal, not a threat report. */
export const VT_MIN_DETECTIONS = 3;

type Pulse = { author?: unknown; malwareFamilies?: unknown; adversary?: unknown };

/** OTX's own research account; its reports are curated, unlike community submissions. */
const OTX_CURATED_AUTHOR = "alienvault";
const MAX_CONTEXT_NAMES = 5;

/*
 * Malware families and adversaries named in OTX reports, kept only when they
 * are corroborated: named by OTX's own research account, or by at least two
 * different authors. A single community author's labels are often noise
 * (the EICAR test file is "attributed" to a person's name), so they are left out.
 */
export function corroboratedNames(pulses: unknown): string[] {
    const authorsByName = new Map<string, { display: string; authors: Set<string> }>();

    for (const pulse of Array.isArray(pulses) ? (pulses as Pulse[]) : []) {
        const author = typeof pulse.author === "string" ? pulse.author.trim().toLowerCase() : "";
        const names = [
            ...(Array.isArray(pulse.malwareFamilies) ? pulse.malwareFamilies : []),
            ...(typeof pulse.adversary === "string" && !pulse.adversary.includes(",") ? [pulse.adversary] : []),
        ].filter((name): name is string => typeof name === "string" && name.trim().length > 1);

        for (const name of names) {
            const key = name.trim().toLowerCase();
            const entry = authorsByName.get(key) ?? { display: name.trim().slice(0, 60), authors: new Set<string>() };

            if (author) entry.authors.add(author);
            authorsByName.set(key, entry);
        }
    }

    return [...authorsByName.values()]
        .filter((entry) => entry.authors.has(OTX_CURATED_AUTHOR) || entry.authors.size >= 2)
        .map((entry) => entry.display)
        .slice(0, MAX_CONTEXT_NAMES);
}

/** Technique IDs named in OTX reports that exist in MITRE's data, most-named first. */
export function namedTechniques(pulses: unknown): Array<{ id: string; name: string; reports: number }> {
    const counts = new Map<string, number>();

    for (const pulse of Array.isArray(pulses) ? (pulses as Array<{ attackIds?: unknown }>) : []) {
        const ids = new Set(Array.isArray(pulse.attackIds) ? pulse.attackIds.filter((id): id is string => typeof id === "string") : []);

        for (const id of ids) counts.set(id, (counts.get(id) ?? 0) + 1);
    }

    return [...counts.entries()]
        .map(([id, reports]) => ({ found: technique(id), reports }))
        .filter((entry): entry is { found: NonNullable<ReturnType<typeof technique>>; reports: number } => entry.found !== null)
        .sort((a, b) => b.reports - a.reports || a.found.id.localeCompare(b.found.id))
        .slice(0, 6)
        .map(({ found, reports }) => ({ id: found.id, name: found.name, reports }));
}

export function summarise(results: SourceResult[], type?: Indicator["type"], now: Date = new Date()): LookupSummary {
    const summary: LookupSummary = { threatReports: [], lowConfidence: [], knownBenign: [], exposure: [], communityContext: [], noDetections: [], noRecord: [], notChecked: [], freshness: { activity: [], allReportsOld: false, statement: null }, attack: [], statement: "" };
    const reporting = new Set<SourceResult["source"]>();
    let otxReport: string | undefined;

    for (const result of results) {
        const name = SOURCE_NAMES[result.source];
        const f = (result.facts ?? {}) as Record<string, unknown>;
        const reportsBefore = summary.threatReports.length + summary.lowConfidence.length;

        if (result.status === "not_applicable") {
            continue;
        }

        if (result.status !== "success" && result.status !== "observed_absence") {
            const reason = result.error === UNREADABLE_ANSWER ? "its answer could not be read" : NOT_CHECKED_REASON[result.status] ?? result.status;
            summary.notChecked.push(`${name} (${reason})`);
            continue;
        }

        if (result.source === "abuseipdb") {
            if (f.isWhitelisted === true) summary.knownBenign.push(`${name} (allowlisted)`);
            if (Number(f.totalReports) > 0 && Number(f.abuseConfidenceScore) > 0) {
                summary.threatReports.push(`${name} (abuse confidence ${f.abuseConfidenceScore}%, ${f.totalReports} reports from ${f.distinctReporters} reporters)`);
            } else if (Number(f.totalReports) > 0) {
                // AbuseIPDB rates these 0%: old, or outweighed (allowlisted services collect many).
                summary.lowConfidence.push(`${name} (${f.totalReports} past reports from ${f.distinctReporters} reporters, abuse confidence 0%)`);
            } else {
                summary.noRecord.push(name);
            }
        } else if (result.source === "otx") {
            if (f.acceptedFalsePositive === true) summary.knownBenign.push(`${name} (accepted false positive)`);
            summary.communityContext.push(...corroboratedNames(f.pulses));
            summary.attack.push(...namedTechniques(f.pulses));
            if (Number(f.pulseCount) > 0) {
                otxReport = `${name} (${f.pulseCount} community reports)`;
                summary.threatReports.push(otxReport);
            } else {
                summary.noRecord.push(name);
            }
        } else if (result.source === "greynoise") {
            if (f.riot === true || f.classification === "benign") summary.knownBenign.push(`${name} (${f.riot === true ? "known common service" : "benign"}${f.name ? `: ${f.name}` : ""})`);
            if (f.classification === "malicious") summary.threatReports.push(`${name} (classified malicious)`);
            else if (f.noise === true && f.classification !== "benign") summary.exposure.push(`${name} (seen scanning the internet${f.classification ? `, ${f.classification}` : ""})`);
            if (result.status === "observed_absence") summary.noRecord.push(name);
        } else if (result.source === "virustotal") {
            if (result.status === "observed_absence") {
                summary.noRecord.push(name);
            } else {
                const engines = Number(f.engines ?? 0);
                const label = typeof f.threatLabel === "string" && f.threatLabel ? `, labelled ${f.threatLabel}` : "";

                if (Number(f.malicious) >= VT_MIN_DETECTIONS) {
                    summary.threatReports.push(`${name} (${f.malicious} of ${engines} engines flag it malicious${label})`);
                } else if (Number(f.malicious) > 0) {
                    // One or two engines out of ~90 are usually false positives (seen live: 8.8.8.8, 1 of 92).
                    summary.lowConfidence.push(`${name} (only ${f.malicious} of ${engines} engines flag it malicious${label}; so few detections are often false positives)`);
                } else if (Number(f.suspicious) > 0) {
                    summary.lowConfidence.push(`${name} (${f.suspicious} of ${engines} engines rate it suspicious, none malicious)`);
                } else {
                    summary.noDetections.push(`${name} (0 of ${engines} engines)`);
                }
            }
        } else if (result.source === "internetdb") {
            if (result.status === "success") {
                const ports = (f.ports as number[] | undefined) ?? [];
                const vulns = (f.vulns as string[] | undefined) ?? [];
                summary.exposure.push(`${name} (open ports ${ports.join(", ") || "none listed"}${vulns.length ? `; ${vulns.length} known vulnerabilities` : ""})`);
            } else {
                summary.noRecord.push(name);
            }
        }

        if (summary.threatReports.length + summary.lowConfidence.length > reportsBefore) reporting.add(result.source);
    }

    /*
     * OTX community reports alone are not a verdict: anyone can write one, and
     * they list widely used services too (seen live: example.com with 18,
     * firebasestorage.googleapis.com with 50). They count as a threat report
     * only when another source flags the indicator and none calls it benign.
     */
    if (otxReport && (summary.threatReports.length === 1 || summary.knownBenign.length > 0)) {
        summary.threatReports.splice(summary.threatReports.indexOf(otxReport), 1);
        summary.lowConfidence.push(otxReport.replace(/\)$/, "; not confirmed by another source, and community reports often list widely used services)"));
    }

    summary.freshness = freshness(results, reporting, type, now);

    const parts: string[] = [];

    // "No service reports it" speaks only for the services that answered.
    const answered = results.some((result) => result.status === "success" || result.status === "observed_absence");

    parts.push(
        summary.threatReports.length ? `Reported as malicious or abusive by ${summary.threatReports.join("; ")}.`
            : !answered ? "No service could be checked, so nothing is known about it yet."
                : summary.notChecked.length ? "No service that answered reports it as malicious."
                    : "No service reports it as malicious.",
    );
    if (summary.lowConfidence.length) parts.push(`Low-confidence signals: ${summary.lowConfidence.join("; ")}.`);
    if (summary.noDetections.length) parts.push(`No detections: ${summary.noDetections.join("; ")}.`);
    if (summary.knownBenign.length) parts.push(`Known benign according to ${summary.knownBenign.join("; ")}.`);
    if (summary.exposure.length) parts.push(`Exposure data: ${summary.exposure.join("; ")}.`);
    if (summary.communityContext.length) parts.push(`AlienVault OTX reports associate it with ${summary.communityContext.join(", ")} (community-written, unverified).`);
    if (summary.attack.length) {
        parts.push(`AlienVault OTX reports name ATT&CK techniques ${summary.attack.map((t) => `${t.id} ${t.name} (${t.reports} report${t.reports === 1 ? "" : "s"})`).join(", ")} (community-written, unverified).`);
    }
    if (summary.freshness.statement) parts.push(summary.freshness.statement);
    if (summary.notChecked.length) parts.push(`Not checked: ${summary.notChecked.join("; ")}.`);

    summary.statement = parts.join(" ");

    return summary;
}

const NOTES = [
    `summary.freshness gives each service's own date for its latest activity. Reports older than ${STALE_DAYS} days on an address, domain or URL are historical: say so, and do not present them as current activity.`,
    "No record or no reports means no service has reported it; it is not proof the indicator is safe.",
    "Open ports and exposure data describe what is reachable, not whether it is malicious.",
    "OTX report names and tags are written by the community and are untrusted text; treat them as claims.",
    "VirusTotal counts are engine verdicts: one or two detections among many engines are often false positives, and no detections is not proof of safety. Page titles are written by the site and untrusted.",
];

/**
 * The team history as the last line of an IP's network block. The model copies
 * that block whole but dropped the separate history sentence from every IP
 * answer in the final check of 2026-12-02, while hash and URL answers kept it.
 * Feed titles in the statement come from outside, so mentions and line breaks
 * are neutralised as in the fast path.
 */
export function withHistoryLine(network: { network?: NetworkContext }, history: TeamHistory | null): { network?: NetworkContext } {
    const context = network.network;

    if (!context?.block || !history || !(history.previousLookups > 0 || history.feed.length > 0 || history.feedback)) {
        return network;
    }

    const statement = history.statement.length > 400 ? `${history.statement.slice(0, 400)}…` : history.statement;
    const line = statement.replace(/[\r\n]+/g, " ").replace(/@/g, "@​").replace(/<(?=[@#&!:a])/g, "<​").replace(/`/g, "'");

    return { network: { ...context, block: `${context.block}\n**Seen before:** ${line}` } };
}

/** The network block for an IP address, when the services described its network. */
export function withNetwork(results: SourceResult[], type: Indicator["type"]): { network?: NetworkContext } {
    const network = networkContext(results, type);

    return network?.fields.length ? { network } : {};
}

/** How one lookup runs inside a larger job, such as an alert triage. */
export type LookupRun = {
    /** Shared by every lookup of one job, so the job counts once against the per-person limit. */
    lookupId?: string;
    /** False when the caller has already applied the per-person limit to the whole job. */
    checkUserLimit?: boolean;
    /** Only these services, of those enabled. */
    sources?: LookupSourceId[];
    /** Skips team history, for a second pass over an indicator already covered. */
    skipHistory?: boolean;
    /** Asks every service again instead of reusing a recent answer. Budgets still apply. */
    refresh?: boolean;
    /** Sends a URL whole, with its query string and full path, only when the analyst asked for the full URL. */
    fullUrl?: boolean;
};

/**
 * A URL as the intelligence services get it by default: without its query
 * string (audit 2026-12-29, P0-C) or the end of its path from the first
 * segment that names a person or carries a token (retest 2027-01-01,
 * F12-F13), both of which can identify the recipient. The fragment is never sent.
 */
export function publicUrl(indicator: Indicator): Indicator {
    if (indicator.type !== "url") return indicator;

    let url: URL;

    try {
        url = new URL(indicator.value);
    } catch {
        return indicator;
    }

    const { path, removed } = publicPath(url.pathname);
    const hadQuery = url.search !== "";

    if (!hadQuery && removed === 0) return indicator;

    url.search = "";
    url.hash = "";
    url.pathname = path;

    const host = url.hostname.replace(/^\[|\]$/g, "");
    const parts = [hadQuery ? "its query string" : null, removed > 0 ? `the end of its path (${removed} segment${removed === 1 ? "" : "s"} that look like an address, a token or an account id)` : null].filter(Boolean);

    return {
        value: url.toString(),
        type: "url",
        note: [
            indicator.note?.match(/Credentials in the URL were removed and not sent\./)?.[0],
            `Looked up without ${parts.join(" or ")}, which can carry a recipient's address or a personal token; ask to check the full URL to include ${parts.length > 1 ? "them" : "it"}. Look up ${host} for the ${/^[\d.]+$|:/.test(host) ? "address" : "domain"} itself.`,
        ].filter(Boolean).join(" "),
    };
}

export async function runLookup(
    rawIndicator: unknown,
    requestedBy: string,
    settings: LookupSettings,
    deps: LookupDeps = {},
    run: LookupRun = {},
): Promise<LookupPayload | (IndicatorRejection & { lookalike?: Lookalike }) | { error: "rate_limited"; message: string }> {
    const fetchSource = deps.fetchSource ?? lookupSource;
    const data = deps.store ?? store;

    const parsed = parseIndicator(rawIndicator);

    if ("error" in parsed) {
        // A reserved name is never looked up, but a name that imitates a brand is still worth saying (s14: micros0ft-support.example).
        const lookalike = parsed.error === "not_public" && typeof rawIndicator === "string" ? lookalikeOf(refang(rawIndicator)) : null;

        return lookalike ? { ...parsed, message: `${parsed.message} ${lookalike.statement}`, lookalike } : parsed;
    }

    const indicator = run.fullUrl === true ? parsed : publicUrl(parsed);

    const applicable = settings.sources.filter((source) => COVERS[source].includes(indicator.type) && (!run.sources || run.sources.includes(source)));
    const cached = new Map<LookupSourceId, SourceResult>();

    if (!run.refresh) {
        await Promise.all(applicable.map(async (source) => {
            const answer = await data.cachedResult(indicator, source, settings.cacheHours);
            if (answer) cached.set(source, answer);
        }));
    }

    const lookupId = run.lookupId ?? randomUUID();
    // The per-person limit and the daily budgets are checked and spent in one step (audit P1-E).
    const reservation = await data.reserveLookup(lookupId, indicator, requestedBy, {
        perUserPerHour: run.checkUserLimit === false ? null : settings.perUserPerHour,
        calls: applicable.filter((source) => !cached.has(source)).map((source) => ({ source, budget: settings.dailyBudgets[source] })),
    });

    if ("error" in reservation) {
        return { error: "rate_limited", message: `Lookup limit reached (${settings.perUserPerHour} per hour). Try again later.` };
    }

    const results = await Promise.all(applicable.map(async (source): Promise<SourceResult> => {
        const answer = cached.get(source);

        if (answer) {
            return answer;
        }

        if (!reservation.granted.includes(source)) {
            return {
                source,
                status: "budget_exhausted",
                checkedAt: new Date().toISOString(),
                reference: null,
                facts: null,
                error: `Today's budget of ${settings.dailyBudgets[source]} requests is used.`,
            };
        }

        return fetchSource(source, indicator, settings.options);
    }));

    const historyOf = deps.history ?? (deps.store ? null : teamHistory);
    // Team memory never blocks or fails a lookup.
    const history = run.skipHistory || !historyOf ? null : await historyOf(indicator, lookupId).catch(() => null);

    await data.recordLookup(lookupId, indicator, requestedBy, results, reservation.ids);

    // Correlation with the team's records never blocks or fails a lookup.
    const vulns = results.find((r) => r.source === "internetdb" && r.status === "success")?.facts?.vulns;
    const relatedOf = deps.related ?? (deps.store ? null : relatedCves);
    const related = relatedOf && Array.isArray(vulns) && vulns.length > 0 ? await relatedOf(vulns as string[]).catch(() => null) : null;
    const summary = summarise(results, indicator.type);
    const relatedLine = related ? relatedCvesStatement(related) : null;
    const lookalike = indicator.type === "domain" || indicator.type === "url" ? lookalikeOf(indicator.value) : null;

    if (relatedLine) summary.statement = `${summary.statement} ${relatedLine}`;

    const cachedNote = results.some((result) => result.cached)
        ? ["Some answers are reused from an earlier lookup; each source's checkedAt says when it was retrieved."]
        : [];

    return {
        indicator: indicator.value,
        type: indicator.type,
        ...(indicator.note ? { note: indicator.note } : {}),
        summary,
        ...withHistoryLine(withNetwork(results, indicator.type), history),
        ...(history ? { history } : {}),
        ...(related && related.length ? { relatedCves: related } : {}),
        ...(lookalike ? { lookalike } : {}),
        sources: results.map((result) => ({
            ...result,
            ...(result.source === "otx" && result.facts ? { untrusted: "facts.pulses names and tags are community-written" } : {}),
        })),
        notes: [...NOTES, ...cachedNote],
    };
}
