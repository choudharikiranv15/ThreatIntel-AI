import { readJsonLimited } from "../sources/request-signal.js";
import { createHash } from "node:crypto";

import { Semaphore } from "../limits.js";
import { fetchWithRetry, INTERACTIVE_RETRY, type RetryPolicy } from "../sources/request-signal.js";
import type { Indicator, IndicatorType } from "./indicator.js";

/*
 * One adapter per intelligence service. Each keeps only the facts an analyst
 * needs, never the raw response, and reports a status that keeps "no record"
 * apart from "not checked". API keys travel only in request headers.
 */

export type LookupSourceId = "internetdb" | "greynoise" | "abuseipdb" | "otx" | "virustotal";

export const ALL_LOOKUP_SOURCES: LookupSourceId[] = ["internetdb", "greynoise", "abuseipdb", "otx", "virustotal"];

export const SOURCE_NAMES: Record<LookupSourceId, string> = {
    internetdb: "Shodan InternetDB",
    greynoise: "GreyNoise",
    abuseipdb: "AbuseIPDB",
    otx: "AlienVault OTX",
    virustotal: "VirusTotal",
};

/**
 * success: the service has a record. observed_absence: it answered and has none,
 * which is not proof of safety. not_configured: needs an API key that is not set.
 * not_applicable: does not cover this indicator type. budget_exhausted: today's
 * request budget is used. rate_limited, timeout, error: it could not be checked.
 */
export type LookupStatus =
    | "success"
    | "observed_absence"
    | "not_configured"
    | "not_applicable"
    | "budget_exhausted"
    | "rate_limited"
    | "timeout"
    | "error";

export type SourceResult = {
    source: LookupSourceId;
    status: LookupStatus;
    checkedAt: string;
    /** Where an analyst can see the record. */
    reference: string | null;
    facts: Record<string, unknown> | null;
    error: string | null;
    cached?: boolean;
};

export const COVERS: Record<LookupSourceId, IndicatorType[]> = {
    internetdb: ["ipv4"],
    greynoise: ["ipv4"],
    // Shodan InternetDB and GreyNoise Community answer for IPv4 only.
    abuseipdb: ["ipv4", "ipv6"],
    otx: ["ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256"],
    virustotal: ["ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256"],
};

export type LookupKeys = { abuseipdb?: string; greynoise?: string; otx?: string; virustotal?: string };

export type LookupOptions = {
    timeoutMs: number;
    retry?: RetryPolicy;
    keys: LookupKeys;
    /** VirusTotal's public API allows 4 requests a minute. */
    virustotalPerMinute?: number;
};

const MAX_LIST = 10;

const str = (value: unknown, limit = 120): string | null =>
    typeof value === "string" && value.trim() ? value.trim().slice(0, limit) : null;

const list = (value: unknown, limit = MAX_LIST): string[] =>
    Array.isArray(value) ? value.filter((item): item is string | number => typeof item === "string" || typeof item === "number").map(String).slice(0, limit) : [];

/* --------------------------------- Parsers -------------------------------- */
/*
 * Pure: tested against recorded responses. Each checks the answer has the shape
 * the service documents before reading it: a wrong-shaped answer is "could not
 * be read", never "no record" or a clean result.
 */

type Parsed = Pick<SourceResult, "status" | "facts"> & { error?: string };

export const UNREADABLE_ANSWER = "The service's answer was not in the expected form, so it could not be read.";

const unreadable = (): Parsed => ({ status: "error", facts: null, error: UNREADABLE_ANSWER });

const isRecord = (value: unknown): value is Record<string, unknown> =>
    typeof value === "object" && value !== null && !Array.isArray(value);

const isCount = (value: unknown): value is number => typeof value === "number" && Number.isInteger(value) && value >= 0;

const listOrAbsent = (value: unknown) => value === undefined || value === null || Array.isArray(value);

const textOrAbsent = (value: unknown) => value === undefined || value === null || typeof value === "string";

export function parseInternetDb(status: number, body: unknown): Parsed {
    if (status === 404) {
        return { status: "observed_absence", facts: null };
    }

    if (!isRecord(body) || !Array.isArray(body.ports) || !body.ports.every((port) => isCount(port) && port <= 65535)
        || ![body.hostnames, body.tags, body.vulns, body.cpes].every(listOrAbsent)) {
        return unreadable();
    }

    const o = body;

    return {
        status: "success",
        facts: {
            ports: list(o.ports, 30).map(Number),
            hostnames: list(o.hostnames),
            tags: list(o.tags),
            vulns: list(o.vulns, 20),
            cpes: list(o.cpes),
        },
    };
}

export function parseGreyNoise(status: number, body: unknown): Parsed {
    if (status === 404) {
        return { status: "observed_absence", facts: { noise: false, riot: false } };
    }

    if (!isRecord(body) || typeof body.noise !== "boolean" || typeof body.riot !== "boolean" || !textOrAbsent(body.classification)) {
        return unreadable();
    }

    const o = body;
    const facts = {
        noise: o.noise === true,
        riot: o.riot === true,
        classification: str(o.classification, 20),
        name: str(o.name),
        lastSeen: str(o.last_seen, 30),
    };

    // GreyNoise answers noise and riot false when it has not seen the address.
    if (!facts.noise && !facts.riot && !facts.classification) {
        return { status: "observed_absence", facts: { noise: false, riot: false } };
    }

    return { status: "success", facts };
}

export function parseAbuseIpDb(body: unknown): Parsed {
    const d = isRecord(body) ? body.data : undefined;

    if (!isRecord(d) || !isCount(d.totalReports) || typeof d.abuseConfidenceScore !== "number" || !(d.abuseConfidenceScore >= 0 && d.abuseConfidenceScore <= 100)
        || !(d.numDistinctUsers === undefined || isCount(d.numDistinctUsers))) {
        return unreadable();
    }

    const totalReports = d.totalReports;

    return {
        status: totalReports > 0 ? "success" : "observed_absence",
        facts: {
            abuseConfidenceScore: d.abuseConfidenceScore,
            totalReports,
            distinctReporters: Number(d.numDistinctUsers ?? 0),
            lastReportedAt: str(d.lastReportedAt, 30),
            isWhitelisted: d.isWhitelisted === true,
            isTor: d.isTor === true,
            usageType: str(d.usageType, 60),
            isp: str(d.isp, 80),
            countryCode: str(d.countryCode, 4),
        },
    };
}

export function parseOtx(body: unknown): Parsed {
    const info = isRecord(body) ? body.pulse_info : undefined;

    // A report count that disagrees with the reports listed is not an answer either.
    if (!isRecord(body) || !isRecord(info) || !Array.isArray(info.pulses) || !info.pulses.every(isRecord)
        || !(info.count === undefined || isCount(info.count)) || (isCount(info.count) && info.count < info.pulses.length)
        || !listOrAbsent(body.false_positive) || !listOrAbsent(body.validation)) {
        return unreadable();
    }

    const o = body;
    const pulses = info.pulses as Record<string, unknown>[];
    const total = isCount(info.count) ? info.count : pulses.length;
    const falsePositive = Array.isArray(o.false_positive)
        ? (o.false_positive as unknown[]).filter((entry) => isRecord(entry) && entry.assessment === "accepted").length
        : 0;
    const validation = Array.isArray(o.validation)
        ? (o.validation as unknown[]).filter(isRecord).map((entry) => str(entry.name ?? entry.source, 60)).filter(Boolean)
        : [];

    const facts = {
        pulseCount: total,
        // Community-written text: untrusted, kept short.
        pulses: pulses.slice(0, 5).map((pulse) => ({
            name: str(pulse.name, 140),
            modified: str(pulse.modified, 30),
            author: str((pulse.author as Record<string, unknown> | undefined)?.username, 40),
            tags: list(pulse.tags, 6).map((tag) => tag.slice(0, 40)),
            malwareFamilies: Array.isArray(pulse.malware_families)
                ? (pulse.malware_families as Record<string, unknown>[]).map((family) => str(family.display_name, 60)).filter(Boolean).slice(0, 3)
                : [],
            adversary: str(pulse.adversary, 60),
            // ATT&CK technique IDs the report names; checked against MITRE's data when summarised.
            attackIds: (Array.isArray(pulse.attack_ids) ? (pulse.attack_ids as unknown[]) : [])
                .map((entry) => str(typeof entry === "string" ? entry : (entry as Record<string, unknown> | null)?.id, 12))
                .filter((id): id is string => typeof id === "string" && /^T\d{4}(?:\.\d{3})?$/.test(id))
                .slice(0, 12),
        })),
        acceptedFalsePositive: falsePositive > 0,
        validation,
        reputation: typeof o.reputation === "number" ? o.reputation : null,
        asn: str(o.asn, 80),
        country: str(o.country_code, 4),
    };

    return { status: total > 0 ? "success" : "observed_absence", facts };
}

type EngineResult = { category?: unknown; result?: unknown; engine_name?: unknown };

/** VirusTotal: engine verdict counts and the engines that flagged it. Never the raw report. */
export function parseVirusTotal(status: number, body: unknown, type: IndicatorType): Parsed {
    if (status === 404) {
        return { status: "observed_absence", facts: null };
    }

    const data = isRecord(body) ? body.data : undefined;
    const a = isRecord(data) ? data.attributes : undefined;
    const stats = isRecord(a) ? a.last_analysis_stats : undefined;
    const verdicts = ["malicious", "suspicious", "harmless", "undetected"];

    // Without verdict counts, "0 engines flagged it" would be a reading of nothing.
    if (!isRecord(a) || !isRecord(stats) || !isCount(stats.malicious) || !verdicts.every((key) => stats[key] === undefined || isCount(stats[key]))
        || !(a.last_analysis_results === undefined || isRecord(a.last_analysis_results))) {
        return unreadable();
    }

    const count = (key: string) => (typeof stats[key] === "number" ? (stats[key] as number) : 0);
    const malicious = count("malicious");
    const suspicious = count("suspicious");
    const results = Object.entries((a.last_analysis_results ?? {}) as Record<string, EngineResult>);
    const flagged = (category: string) =>
        results
            .filter(([, r]) => r?.category === category)
            .slice(0, 8)
            .map(([engine, r]) => ({ engine: engine.slice(0, 40), label: str(r.result, 60) }));
    const time = (value: unknown) => (typeof value === "number" && value > 0 ? new Date(value * 1000).toISOString() : null);
    const votes = (a.total_votes ?? {}) as Record<string, unknown>;
    const categories = a.categories && typeof a.categories === "object" ? [...new Set(Object.values(a.categories as Record<string, unknown>).map((c) => str(c, 40)).filter(Boolean))].slice(0, 5) : [];
    const threat = (a.popular_threat_classification ?? {}) as Record<string, unknown>;

    const facts: Record<string, unknown> = {
        malicious,
        suspicious,
        harmless: count("harmless"),
        undetected: count("undetected"),
        // Engines that gave a verdict; unsupported types and timeouts are not counted.
        engines: malicious + suspicious + count("harmless") + count("undetected"),
        lastAnalysisAt: time(a.last_analysis_date),
        flaggedMalicious: flagged("malicious"),
        flaggedSuspicious: flagged("suspicious"),
        reputation: typeof a.reputation === "number" ? a.reputation : null,
        votes: { harmless: Number(votes.harmless ?? 0), malicious: Number(votes.malicious ?? 0) },
        categories,
        tags: list(a.tags, 8),
    };

    if (type === "ipv4" || type === "ipv6") {
        Object.assign(facts, { asOwner: str(a.as_owner, 80), asn: typeof a.asn === "number" ? a.asn : null, country: str(a.country, 4), network: str(a.network, 40) });
    } else if (type === "domain") {
        Object.assign(facts, { registrar: str(a.registrar, 80), createdAt: time(a.creation_date) });
    } else if (type === "url") {
        // Page titles are written by whoever runs the site: untrusted.
        Object.assign(facts, { finalUrl: str(a.last_final_url, 300), title: str(a.title, 120), threatNames: list(a.threat_names, 5), httpStatus: typeof a.last_http_response_code === "number" ? a.last_http_response_code : null });
    } else {
        Object.assign(facts, {
            threatLabel: str(threat.suggested_threat_label, 80),
            fileType: str(a.type_description, 60),
            name: str(a.meaningful_name, 120),
            size: typeof a.size === "number" ? a.size : null,
            sha256: str(a.sha256, 64),
            firstSubmittedAt: time(a.first_submission_date),
        });
    }

    return { status: "success", facts };
}

/* --------------------------------- Fetching ------------------------------- */

/** VirusTotal identifies a URL by the unpadded base64url of the URL itself. */
export function virusTotalUrlId(url: string): string {
    return Buffer.from(url).toString("base64url");
}

function virusTotalPath(indicator: Indicator): string {
    switch (indicator.type) {
        case "ipv4":
        case "ipv6":
            return `ip_addresses/${indicator.value}`;
        case "domain":
            return `domains/${indicator.value}`;
        case "url":
            return `urls/${virusTotalUrlId(indicator.value)}`;
        default:
            return `files/${indicator.value}`;
    }
}

function virusTotalReference(indicator: Indicator): string {
    switch (indicator.type) {
        case "ipv4":
        case "ipv6":
            return `https://www.virustotal.com/gui/ip-address/${indicator.value}`;
        case "domain":
            return `https://www.virustotal.com/gui/domain/${indicator.value}`;
        case "url":
            return `https://www.virustotal.com/gui/url/${createHash("sha256").update(indicator.value).digest("hex")}`;
        default:
            return `https://www.virustotal.com/gui/file/${indicator.value}`;
    }
}

/* Calls made to VirusTotal in the last minute, by this gateway process. */
const virusTotalCalls: number[] = [];

/** Reserves a VirusTotal call within the per-minute limit; false when the minute is used up. */
export function reserveVirusTotalCall(perMinute: number, now = Date.now()): boolean {
    while (virusTotalCalls.length > 0 && now - virusTotalCalls[0] >= 60_000) {
        virusTotalCalls.shift();
    }

    if (virusTotalCalls.length >= perMinute) {
        return false;
    }

    virusTotalCalls.push(now);
    return true;
}

export function resetVirusTotalCallsForTesting(): void {
    virusTotalCalls.length = 0;
}

const REFERENCES: Record<LookupSourceId, (i: Indicator) => string> = {
    internetdb: (i) => `https://www.shodan.io/host/${i.value}`,
    greynoise: (i) => `https://viz.greynoise.io/ip/${i.value}`,
    abuseipdb: (i) => `https://www.abuseipdb.com/check/${i.value}`,
    otx: (i) => `https://otx.alienvault.com/indicator/${otxType(i)}/${encodeURIComponent(i.value)}`,
    virustotal: virusTotalReference,
};

function otxType(indicator: Indicator): string {
    if (indicator.type === "ipv4") return "IPv4";
    if (indicator.type === "ipv6") return "IPv6";
    if (indicator.type === "url") return "url";
    if (indicator.type === "domain") return indicator.value.split(".").length > 2 ? "hostname" : "domain";
    return "file";
}

function failure(error: unknown): Pick<SourceResult, "status" | "error"> {
    if (error instanceof DOMException && (error.name === "TimeoutError" || error.name === "AbortError")) {
        return { status: "timeout", error: "The service did not answer in time." };
    }

    // Never echo request details: a URL or header could carry a key.
    return { status: "error", error: "The service could not be reached." };
}

async function request(url: string, headers: Record<string, string>, options: LookupOptions) {
    return fetchWithRetry(
        url,
        { method: "GET", headers: { Accept: "application/json", "User-Agent": "ThreatIntel-AI indicator lookup", ...headers } },
        { timeoutMs: options.timeoutMs, retry: options.retry ?? INTERACTIVE_RETRY },
    );
}

/*
 * Calls in flight per service. Under a burst (many analysts, or one large
 * triage) calls queue in arrival order instead of all hitting a service at
 * once; a call that cannot start within the wait is reported as rate limited,
 * never silently dropped.
 */
export const SERVICE_SLOTS: Record<LookupSourceId, Semaphore> = {
    internetdb: new Semaphore(4),
    greynoise: new Semaphore(2),
    abuseipdb: new Semaphore(3),
    otx: new Semaphore(3),
    virustotal: new Semaphore(2),
};

const SLOT_WAIT_MS = 30_000;

/** No reputation answer needs more; larger bodies are refused while downloading. */
export const LOOKUP_MAX_BYTES = 5_000_000;

export async function lookupSource(
    source: LookupSourceId,
    indicator: Indicator,
    options: LookupOptions & { slotWaitMs?: number },
): Promise<SourceResult> {
    const result = await SERVICE_SLOTS[source].run(options.slotWaitMs ?? SLOT_WAIT_MS, () => fetchFromSource(source, indicator, options));

    return result ?? {
        source,
        status: "rate_limited",
        checkedAt: new Date().toISOString(),
        reference: null,
        facts: null,
        error: "Too many lookups are running right now; try again shortly.",
    };
}

async function fetchFromSource(
    source: LookupSourceId,
    indicator: Indicator,
    options: LookupOptions,
): Promise<SourceResult> {
    const base = { source, checkedAt: new Date().toISOString(), reference: REFERENCES[source](indicator), facts: null, error: null };

    if (!COVERS[source].includes(indicator.type)) {
        return { ...base, reference: null, status: "not_applicable" };
    }

    if (source === "abuseipdb" && !options.keys.abuseipdb) {
        return { ...base, status: "not_configured", error: "No AbuseIPDB API key is configured on the server." };
    }

    if (source === "virustotal" && !options.keys.virustotal) {
        return { ...base, status: "not_configured", error: "No VirusTotal API key is configured on the server." };
    }

    if (source === "virustotal" && !reserveVirusTotalCall(options.virustotalPerMinute ?? 4)) {
        return { ...base, status: "rate_limited", error: "VirusTotal allows only a few requests a minute; try again shortly." };
    }

    try {
        let response: Response;

        switch (source) {
            case "internetdb":
                response = await request(`https://internetdb.shodan.io/${indicator.value}`, {}, options);
                break;
            case "greynoise":
                response = await request(
                    `https://api.greynoise.io/v3/community/${indicator.value}`,
                    options.keys.greynoise ? { key: options.keys.greynoise } : {},
                    options,
                );
                break;
            case "abuseipdb":
                response = await request(
                    `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(indicator.value)}&maxAgeInDays=90`,
                    { Key: options.keys.abuseipdb as string },
                    options,
                );
                break;
            case "otx":
                response = await request(
                    `https://otx.alienvault.com/api/v1/indicators/${otxType(indicator)}/${encodeURIComponent(indicator.value)}/general`,
                    options.keys.otx ? { "X-OTX-API-KEY": options.keys.otx } : {},
                    options,
                );
                break;
            case "virustotal":
                // A report lookup only: nothing is ever submitted for scanning.
                response = await request(
                    `https://www.virustotal.com/api/v3/${virusTotalPath(indicator)}`,
                    { "x-apikey": options.keys.virustotal as string },
                    options,
                );
                break;
        }

        if (response.status === 429) {
            return { ...base, status: "rate_limited", error: "The service's rate limit was reached; try again later." };
        }

        if (response.status === 401 || response.status === 403) {
            return { ...base, status: "error", error: "The service refused the request; check the API key." };
        }

        const absentOk = (source === "internetdb" || source === "greynoise" || source === "virustotal") && response.status === 404;

        if (!response.ok && !absentOk) {
            return { ...base, status: "error", error: `The service answered HTTP ${response.status}.` };
        }

        // Capped: a service's answer is never read past LOOKUP_MAX_BYTES.
        const { body, tooLarge } = await readJsonLimited(response, LOOKUP_MAX_BYTES);

        if (tooLarge) {
            return { ...base, status: "error", error: `The service's answer was larger than ${LOOKUP_MAX_BYTES / 1_000_000} MB and was not read.` };
        }

        if (body === null && !absentOk) {
            return { ...base, status: "error", error: "The service returned an unreadable answer." };
        }

        const parsed =
            source === "internetdb" ? parseInternetDb(response.status, body)
                : source === "greynoise" ? parseGreyNoise(response.status, body)
                    : source === "abuseipdb" ? parseAbuseIpDb(body)
                        : source === "virustotal" ? parseVirusTotal(response.status, body, indicator.type)
                            : parseOtx(body);

        return { ...base, ...parsed };
    } catch (error) {
        return { ...base, ...failure(error) };
    }
}
