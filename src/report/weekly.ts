import { Type } from "typebox";

import { db, safeDatabaseError } from "../persistence/db.js";
import { toToolText } from "../tool-result.js";

/*
 * The activity report: what the threat feed, watchlist, investigations and
 * lookups did over a period, written from the database without AI. Every
 * number is a count from one query, and every listed item links to its source
 * record. Who did what is never shown. Accuracy and health figures are
 * included for the owner only.
 */

type Q = <T>(text: string, values: unknown[]) => Promise<{ rows: T[] }>;
const defaultQuery: Q = (text, values) => db.query(text, values) as never;

const WINDOW = (column: string) => `${column} > now() - make_interval(days => $1::int)`;
const NUM = (key: string) => `CASE WHEN jsonb_typeof(facts->'${key}') = 'number' THEN (facts->>'${key}')::numeric ELSE 0 END`;
const DIGEST = "listed in the CISA KEV digest";

/** An indicator counts as reported when a service's own record says so, by the lookup summary's rules. */
export const REPORTED_SQL = `status = 'success' AND (
    (source = 'abuseipdb' AND ${NUM("abuseConfidenceScore")} > 0 AND ${NUM("totalReports")} > 0)
 OR (source = 'greynoise' AND facts->>'classification' = 'malicious')
 OR (source = 'virustotal' AND ${NUM("malicious")} >= 3)
 OR (source = 'otx' AND ${NUM("pulseCount")} > 0))`;

export type ActivityReport = {
    period: { days: number; from: string; to: string };
    feed: { posts: number; byPriority: Record<string, number>; kevDigestItems: number; highlights: Array<{ priority: string; title: string; url: string; cves: string[] }> };
    watchlist: { watched: number; changeAlerts: number; changedCves: string[] };
    investigations: { total: number; distinctTargets: number; mostInvestigated: Array<{ target: string; investigations: number; link: string }> };
    lookups: { lookups: number; distinctIndicators: number; reportedIndicators: number };
    feedback: { falsePositive: number; confirmed: number } | null;
    accuracy?: { answersChecked: number; revisionsRequested: number; deliveredWithWarning: number } | null;
    health?: { answers: number; failed: number; withinTarget: number; targetSeconds: number } | null;
    text: string;
    notes: string[];
};

const nvd = (cve: string) => `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cve)}`;
const n = (value: unknown) => Number(value ?? 0);

async function optional<T>(run: () => Promise<T>): Promise<T | null> {
    try {
        return await run();
    } catch {
        // A table from a later migration may not exist yet: that section is left out, never shown as zero.
        return null;
    }
}

export async function activityReport(days: number, forOwner: boolean, query: Q = defaultQuery, now: Date = new Date()): Promise<ActivityReport> {
    const period = Math.min(31, Math.max(1, Math.trunc(days) || 7));
    const p = [period];

    const [byPriority, digest, highlights, watched, changes, investigations, top, lookups] = await Promise.all([
        query<{ priority: string; n: number }>(`SELECT priority, count(*)::int AS n FROM public.feed_items WHERE ${WINDOW("last_published_at")} AND state_reason IS DISTINCT FROM '${DIGEST}' GROUP BY priority`, p),
        query<{ n: number }>(`SELECT count(*)::int AS n FROM public.feed_items WHERE ${WINDOW("last_published_at")} AND state_reason = '${DIGEST}'`, p),
        query<{ priority: string; title: string; url: string; cves: string[] }>(
            `SELECT priority, title, url, cves FROM public.feed_items
             WHERE ${WINDOW("last_published_at")} AND state_reason IS DISTINCT FROM '${DIGEST}' AND priority IN ('P1', 'P2')
             ORDER BY priority, last_published_at DESC LIMIT 5`, p),
        query<{ n: number }>("SELECT count(*)::int AS n FROM public.watchlist WHERE enabled", []),
        query<{ n: number; targets: string[] | null }>(
            `SELECT count(*)::int AS n, (array_agg(DISTINCT target))[1:8] AS targets FROM public.watch_events
             WHERE channel = 'watch' AND kind = 'intelligence_change' AND ${WINDOW("observed_at")}`, p),
        query<{ total: number; targets: number }>(`SELECT count(*)::int AS total, count(DISTINCT target)::int AS targets FROM public.investigations WHERE ${WINDOW("created_at")}`, p),
        query<{ target: string; n: number }>(
            `SELECT target, count(*)::int AS n FROM public.investigations WHERE ${WINDOW("created_at")}
             GROUP BY target ORDER BY n DESC, target LIMIT 5`, p),
        query<{ lookups: number; indicators: number; reported: number }>(
            `SELECT count(DISTINCT lookup_id)::int AS lookups, count(DISTINCT indicator)::int AS indicators,
                    count(DISTINCT indicator) FILTER (WHERE ${REPORTED_SQL})::int AS reported
             FROM public.indicator_lookups WHERE ${WINDOW("checked_at")}`, p),
    ]);

    const feedback = await optional(async () => {
        const { rows: [row] } = await query<{ fp: number; confirmed: number }>(
            `SELECT count(*) FILTER (WHERE verdict = 'false_positive')::int AS fp, count(*) FILTER (WHERE verdict = 'confirmed')::int AS confirmed
             FROM public.analyst_feedback WHERE ${WINDOW("created_at")} AND withdrawn_at IS NULL`, p);
        return { falsePositive: n(row?.fp), confirmed: n(row?.confirmed) };
    });

    const accuracy = forOwner ? await optional(async () => {
        const { rows } = await query<{ outcome: string; n: number }>(`SELECT outcome, count(*)::int AS n FROM public.answer_checks WHERE ${WINDOW("checked_at")} GROUP BY outcome`, p);
        const count = (o: string) => n(rows.find((r) => r.outcome === o)?.n);
        return { answersChecked: count("clean") + count("revision_requested"), revisionsRequested: count("revision_requested"), deliveredWithWarning: count("delivered_with_warning") };
    }) : undefined;

    const health = forOwner ? await optional(async () => {
        const { rows: [row] } = await query<{ total: number; failed: number; within: number }>(
            `SELECT count(*)::int AS total, count(*) FILTER (WHERE outcome = 'failed')::int AS failed,
                    count(*) FILTER (WHERE outcome = 'answered' AND duration_ms <= 90000)::int AS within
             FROM public.service_events WHERE kind = 'answer' AND ${WINDOW("at")}`, p);
        return { answers: n(row?.total), failed: n(row?.failed), withinTarget: n(row?.within), targetSeconds: 90 };
    }) : undefined;

    const priorities = Object.fromEntries(byPriority.rows.map((r) => [r.priority, n(r.n)]));
    const report: Omit<ActivityReport, "text"> = {
        period: { days: period, from: new Date(now.getTime() - period * 86_400_000).toISOString(), to: now.toISOString() },
        feed: {
            posts: byPriority.rows.reduce((sum, r) => sum + n(r.n), 0),
            byPriority: priorities,
            kevDigestItems: n(digest.rows[0]?.n),
            highlights: highlights.rows.map((r) => ({ priority: r.priority, title: r.title.slice(0, 160), url: r.url, cves: (r.cves ?? []).slice(0, 3) })),
        },
        watchlist: { watched: n(watched.rows[0]?.n), changeAlerts: n(changes.rows[0]?.n), changedCves: changes.rows[0]?.targets ?? [] },
        investigations: {
            total: n(investigations.rows[0]?.total),
            distinctTargets: n(investigations.rows[0]?.targets),
            mostInvestigated: top.rows.map((r) => ({ target: r.target, investigations: n(r.n), link: nvd(r.target) })),
        },
        lookups: { lookups: n(lookups.rows[0]?.lookups), distinctIndicators: n(lookups.rows[0]?.indicators), reportedIndicators: n(lookups.rows[0]?.reported) },
        feedback,
        ...(forOwner ? { accuracy, health } : {}),
        notes: [
            "Written from the database without AI; each number is a count of stored records for the period.",
            "Who looked something up, investigated it or marked it is never shown.",
            "A reported indicator is one at least one service reported as malicious or abusive when it was looked up; it is not a verdict.",
        ],
    };

    return { ...report, text: renderReport(report) };
}

const day = (iso: string) => iso.slice(0, 10);
const link = (title: string, url: string) => (/^https:\/\/[^\s<>()]+$/.test(url) ? `[${title.replace(/[[\]]/g, "")}](<${url}>)` : title);

/** The report as a Discord message, deterministic for the same records. */
export function renderReport(r: Omit<ActivityReport, "text">): string {
    const lines = [
        `**ThreatIntel activity report, ${day(r.period.from)} to ${day(r.period.to)}** (${r.period.days} days)`,
        "",
        `**Threat feed:** ${r.feed.posts} posts (P1 ${r.feed.byPriority.P1 ?? 0}, P2 ${r.feed.byPriority.P2 ?? 0}, P3 ${r.feed.byPriority.P3 ?? 0}), plus ${r.feed.kevDigestItems} exploited vulnerabilities outside our scope in the KEV digest.`,
        ...r.feed.highlights.map((h) => `- ${h.priority} ${link(h.title, h.url)}${h.cves.length ? ` (${h.cves.join(", ")})` : ""}`),
        `**Watchlist:** ${r.watchlist.watched} CVEs watched; ${r.watchlist.changeAlerts} change alerts${r.watchlist.changedCves.length ? ` (${r.watchlist.changedCves.join(", ")})` : ""}.`,
        `**Investigations:** ${r.investigations.total} CVE investigations of ${r.investigations.distinctTargets} CVEs${r.investigations.mostInvestigated.length ? `; most investigated: ${r.investigations.mostInvestigated.map((m) => `${link(m.target, m.link)} (${m.investigations})`).join(", ")}` : ""}.`,
        `**Indicator lookups:** ${r.lookups.lookups} lookups of ${r.lookups.distinctIndicators} indicators; ${r.lookups.reportedIndicators} were reported as malicious or abusive by at least one service.`,
        ...(r.feedback ? [`**Analyst feedback:** ${r.feedback.falsePositive} false-positive marks, ${r.feedback.confirmed} confirmations.`] : []),
        ...(r.accuracy ? [`**Answer accuracy:** ${r.accuracy.answersChecked} answers checked against evidence; ${r.accuracy.revisionsRequested} drafts needed correcting, ${r.accuracy.deliveredWithWarning} sent with a correction note or warning.`] : []),
        ...(r.health ? [`**Service health:** ${r.health.answers} AI answers, ${r.health.failed} failed, ${r.health.withinTarget} within ${r.health.targetSeconds} seconds.`] : []),
        "-# Written from stored records without AI. No reports is not proof of safety.",
    ];

    return lines.join("\n");
}

export const REPORT_TOOL_DEFINITION = {
    name: "threatintel_activity_report",
    label: "ThreatIntel Activity Report",
    description: [
        "Write the activity report for a period (default the last 7 days, at most 31): threat feed posts by priority with the main P1 and P2 items, KEV digest items, watchlist change alerts, CVE investigations, indicator lookups, and analyst feedback; for the administrator also answer accuracy and service health.",
        "Use it when someone asks for a weekly, executive, management or activity report or summary.",
        "Post the returned text exactly as it is: it is written from stored records, and the same records must always give the same report. Do not add analysis or numbers of your own.",
    ].join(" "),
    parameters: Type.Object({
        days: Type.Optional(Type.Integer({ minimum: 1, maximum: 31, description: "How many days back. Default 7." })),
    }),
} as const;

export function buildReportTool(context: { senderIsOwner?: boolean }, query?: Q) {
    return {
        ...REPORT_TOOL_DEFINITION,
        execute: async (_id: string, params: { days?: unknown }) => {
            try {
                const report = await activityReport(typeof params.days === "number" ? params.days : 7, context.senderIsOwner === true, query);
                const text = toToolText(report);

                return { content: [{ type: "text" as const, text }], details: text };
            } catch (error) {
                throw new Error(safeDatabaseError("Writing the activity report", error));
            }
        },
    };
}
