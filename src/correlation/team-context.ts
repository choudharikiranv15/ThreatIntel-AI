import { parseIndicator } from "../lookup/indicator.js";
import { db } from "../persistence/db.js";

/*
 * Correlation across the team's own records: threat feed articles, the
 * indicators they listed, the watchlist, earlier investigations and lookups.
 * Each link is a stored record with its date and source; nothing is inferred.
 * People and hosts are not correlated: the bot has no telemetry, and doing so
 * would mean storing personal data.
 */

type Q = <T>(text: string, values: unknown[]) => Promise<{ rows: T[] }>;
const defaultQuery: Q = (text, values) => db.query(text, values) as never;

const CVE = /^CVE-\d{4}-\d{4,7}$/;
const RECENT_LOOKUP_DAYS = 90;
const day = (d: Date | string | null) => (d ? new Date(d).toISOString().slice(0, 10) : "an unknown date");

export type CveTeamContext = {
    feedArticles: Array<{ title: string; source: string; url: string; date: string | null; posted: boolean; indicators: number }>;
    /** Indicators those articles listed that the team looked up in the last 90 days. */
    indicatorsLookedUp: string[];
    watchlist: { watched: boolean; since: string | null; changeAlerts: number; lastAlertAt: string | null } | null;
    previousInvestigations: { count: number; firstAt: string | null };
    statement: string;
};

export async function cveTeamContext(
    target: string,
    options: { excludeInvestigationId?: string | null; query?: Q } = {},
): Promise<CveTeamContext | null> {
    const query = options.query ?? defaultQuery;
    const cve = target.trim().toUpperCase();

    if (!CVE.test(cve)) return null;

    const [articles, watch, alerts, investigations] = await Promise.all([
        query<{ title: string; source: string; url: string; d: Date | null; posted: boolean; iocs: Array<{ value?: unknown; type?: unknown }> }>(
            `SELECT title, source, url, coalesce(published_at, first_seen_at) AS d, last_published_at IS NOT NULL AS posted, iocs
             FROM public.feed_items WHERE $1 = ANY(cves) ORDER BY d DESC NULLS LAST LIMIT 5`,
            [cve],
        ),
        query<{ enabled: boolean; created_at: Date }>("SELECT enabled, created_at FROM public.watchlist WHERE target = $1", [cve]),
        query<{ n: number; last: Date | null }>(
            "SELECT count(*)::int AS n, max(observed_at) AS last FROM public.watch_events WHERE target = $1 AND kind = 'intelligence_change'",
            [cve],
        ),
        // The investigation being shown is not one of the earlier ones.
        query<{ n: number; first: Date | null }>(
            "SELECT count(*)::int AS n, min(created_at) AS first FROM public.investigations WHERE target = $1 AND id IS DISTINCT FROM $2::uuid",
            [cve, options.excludeInvestigationId ?? null],
        ),
    ]);

    // Article indicators, as lookups store them, then the ones the team checked recently.
    const listed = new Set<string>();

    for (const article of articles.rows) {
        for (const ioc of Array.isArray(article.iocs) ? article.iocs : []) {
            if (ioc.type === "filename") continue;
            const parsed = parseIndicator(ioc.value);
            if (!("error" in parsed)) listed.add(parsed.value);
        }
    }

    const looked = listed.size
        ? await query<{ indicator: string }>(
            `SELECT DISTINCT indicator FROM public.indicator_lookups
             WHERE indicator = ANY($1::text[]) AND checked_at > now() - make_interval(days => $2::int) ORDER BY indicator LIMIT 10`,
            [[...listed].slice(0, 500), RECENT_LOOKUP_DAYS],
        )
        : { rows: [] };

    const watched = watch.rows[0];
    const context: Omit<CveTeamContext, "statement"> = {
        feedArticles: articles.rows.map((a) => ({
            title: a.title.slice(0, 160),
            source: a.source,
            url: a.url,
            date: a.d ? a.d.toISOString() : null,
            posted: a.posted,
            indicators: Array.isArray(a.iocs) ? a.iocs.length : 0,
        })),
        indicatorsLookedUp: looked.rows.map((r) => r.indicator),
        watchlist: watched
            ? { watched: watched.enabled, since: watched.created_at.toISOString(), changeAlerts: alerts.rows[0]?.n ?? 0, lastAlertAt: alerts.rows[0]?.last ? alerts.rows[0].last.toISOString() : null }
            : null,
        previousInvestigations: { count: investigations.rows[0]?.n ?? 0, firstAt: investigations.rows[0]?.first ? investigations.rows[0].first.toISOString() : null },
    };

    return { ...context, statement: cveContextStatement(context) };
}

export function cveContextStatement(c: Omit<CveTeamContext, "statement">): string {
    const parts: string[] = [];

    for (const a of c.feedArticles.slice(0, 3)) {
        parts.push(`${a.posted ? "The threat feed posted" : "The threat feed collected"} "${a.title}" (${a.source}, ${day(a.date)})${a.indicators ? `, which lists ${a.indicators} indicator${a.indicators === 1 ? "" : "s"}` : ""}.`);
    }

    if (c.indicatorsLookedUp.length) {
        parts.push(`${c.indicatorsLookedUp.length} of the indicators those articles list ${c.indicatorsLookedUp.length === 1 ? "was" : "were"} looked up by the team in the last ${RECENT_LOOKUP_DAYS} days: ${c.indicatorsLookedUp.slice(0, 5).join(", ")}.`);
    }

    if (c.watchlist) {
        parts.push(`${c.watchlist.watched ? "On the watchlist" : "On the watchlist, paused,"} since ${day(c.watchlist.since)}${c.watchlist.changeAlerts ? `, with ${c.watchlist.changeAlerts} change alert${c.watchlist.changeAlerts === 1 ? "" : "s"} (last ${day(c.watchlist.lastAlertAt)})` : ", with no change alerts"}.`);
    }

    if (c.previousInvestigations.count > 0) {
        parts.push(`Investigated ${c.previousInvestigations.count} time${c.previousInvestigations.count === 1 ? "" : "s"} before (first ${day(c.previousInvestigations.firstAt)}).`);
    }

    return parts.length ? parts.join(" ") : "The team's records have no feed article, watchlist entry or earlier investigation for it.";
}

/* ------------------------- An indicator's listed CVEs ------------------------- */

export type RelatedCve = { cve: string; inKev: boolean; watched: boolean; postedInFeed: boolean };

/**
 * The CVEs Shodan InternetDB associates with a host, cross-checked with the
 * team's records: KEV entries the feed collected, the watchlist, and feed
 * posts. Only CVEs with at least one link are returned.
 */
export async function relatedCves(cves: string[], query: Q = defaultQuery): Promise<RelatedCve[]> {
    const list = [...new Set(cves.map((c) => String(c).trim().toUpperCase()).filter((c) => CVE.test(c)))].slice(0, 200);

    if (list.length === 0) return [];

    const [feed, watch] = await Promise.all([
        query<{ cve: string; kev: boolean; posted: boolean }>(
            `SELECT c AS cve, bool_or(f.source = 'cisa-kev') AS kev, bool_or(f.last_published_at IS NOT NULL) AS posted
             FROM public.feed_items f, unnest(f.cves) AS c WHERE c = ANY($1::text[]) GROUP BY c`,
            [list],
        ),
        query<{ target: string }>("SELECT target FROM public.watchlist WHERE target = ANY($1::text[])", [list]),
    ]);

    const watched = new Set(watch.rows.map((r) => r.target));

    return list
        .map((cve) => {
            const f = feed.rows.find((r) => r.cve === cve);
            return { cve, inKev: f?.kev === true, watched: watched.has(cve), postedInFeed: f?.posted === true };
        })
        .filter((r) => r.inKev || r.watched || r.postedInFeed)
        .slice(0, 10);
}

export function relatedCvesStatement(related: RelatedCve[]): string | null {
    if (related.length === 0) return null;

    const each = related.map((r) => {
        const links = [r.inKev ? "in CISA KEV" : null, r.watched ? "on our watchlist" : null, r.postedInFeed ? "posted to the threat feed" : null].filter(Boolean);
        return `${r.cve} (${links.join(", ")})`;
    });

    return `Shodan InternetDB associates this host with ${each.join("; ")}. InternetDB infers CVEs from software versions it sees, so this is unconfirmed.`;
}
