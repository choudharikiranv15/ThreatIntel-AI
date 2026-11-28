import type { IndicatorType } from "./indicator.js";
import { SOURCE_NAMES, type SourceResult } from "./sources.js";

/*
 * IOC freshness. Each service's own date for its latest activity on the
 * indicator, and whether that is older than STALE_DAYS. Addresses, domains and
 * URLs are reassigned and cleaned up, so an old report says less about today;
 * a file hash does not change, so its reports are dated but never called old.
 */

export const STALE_DAYS = 90;

export type SourceActivity = {
    source: SourceResult["source"];
    /** What the date means for this service. */
    label: "last seen" | "last report" | "newest report" | "last analysed";
    date: string;
    ageDays: number;
    /** Older than STALE_DAYS, for an indicator that can change hands. */
    old: boolean;
};

export type Freshness = {
    activity: SourceActivity[];
    /** Every service that reported the indicator last did so more than STALE_DAYS ago. */
    allReportsOld: boolean;
    statement: string | null;
};

const CHANGES_HANDS = new Set<IndicatorType>(["ipv4", "ipv6", "domain", "url"]);

function validDate(value: unknown): Date | null {
    if (typeof value !== "string" || !value.trim()) return null;

    const text = value.trim().replace(" ", "T");
    // OTX writes times without a zone; they are UTC. A bare date already parses as UTC.
    const zoned = /(?:Z|[+-]\d\d:?\d\d)$/i.test(text) || /^\d{4}-\d\d-\d\d$/.test(text) ? text : `${text}Z`;
    const date = new Date(zoned);

    return Number.isNaN(date.getTime()) ? null : date;
}

function newest(values: unknown[]): Date | null {
    return values.map(validDate).filter((d): d is Date => d !== null).sort((a, b) => b.getTime() - a.getTime())[0] ?? null;
}

/** The service's date for its latest activity, when it gives one. */
function activityOf(result: SourceResult): { label: SourceActivity["label"]; date: Date } | null {
    const f = (result.facts ?? {}) as Record<string, unknown>;

    switch (result.source) {
        case "greynoise": {
            const date = validDate(f.lastSeen);
            return date ? { label: "last seen", date } : null;
        }
        case "abuseipdb": {
            const date = Number(f.totalReports) > 0 ? validDate(f.lastReportedAt) : null;
            return date ? { label: "last report", date } : null;
        }
        case "otx": {
            const pulses = Array.isArray(f.pulses) ? (f.pulses as Array<{ modified?: unknown }>) : [];
            const date = newest(pulses.map((p) => p.modified));
            return date ? { label: "newest report", date } : null;
        }
        case "virustotal": {
            const date = validDate(f.lastAnalysisAt);
            return date ? { label: "last analysed", date } : null;
        }
        default:
            return null;
    }
}

const day = (date: string) => date.slice(0, 10);

/**
 * Freshness of what the services report. `reporting` names the services whose
 * results count as reports of malicious or suspicious activity.
 */
export function freshness(
    results: SourceResult[],
    reporting: ReadonlySet<SourceResult["source"]>,
    type: IndicatorType | undefined,
    now: Date = new Date(),
): Freshness {
    const changes = type === undefined || CHANGES_HANDS.has(type);
    const activity: SourceActivity[] = [];

    for (const result of results) {
        if (result.status !== "success") continue;

        const found = activityOf(result);

        if (!found) continue;

        const ageDays = Math.max(0, Math.floor((now.getTime() - found.date.getTime()) / 86_400_000));

        activity.push({ source: result.source, label: found.label, date: found.date.toISOString(), ageDays, old: changes && ageDays > STALE_DAYS });
    }

    const reports = activity.filter((a) => reporting.has(a.source) && a.label !== "last analysed");
    const allReportsOld = reports.length > 0 && reports.every((a) => a.old);

    if (activity.length === 0) {
        return { activity, allReportsOld, statement: null };
    }

    const parts = activity.map((a) => `${SOURCE_NAMES[a.source]} ${a.label} ${day(a.date)}${a.old ? ` (over ${STALE_DAYS} days ago)` : ""}`);
    const warning = allReportsOld
        ? ` Every report is over ${STALE_DAYS} days old; addresses and domains are often reassigned or cleaned, so it may no longer be malicious. Treat it as historical unless newer evidence exists.`
        : "";

    return { activity, allReportsOld, statement: `Latest activity: ${parts.join("; ")}.${warning}` };
}
