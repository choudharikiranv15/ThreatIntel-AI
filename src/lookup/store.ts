import { db, withLocks } from "../persistence/db.js";
import type { Indicator } from "./indicator.js";
import type { LookupSourceId, SourceResult } from "./sources.js";

/*
 * Lookup persistence: cache, daily budgets, per-person limits, and the record
 * of what was sent to which service.
 */

/** Answers worth reusing. Failures are always retried. */
const CACHEABLE = ["success", "observed_absence"];

export async function cachedResult(
    indicator: Indicator,
    source: LookupSourceId,
    maxAgeHours: number,
): Promise<SourceResult | null> {
    const { rows } = await db.query(
        `SELECT source, status, facts, error, reference, checked_at
         FROM public.indicator_lookups
         WHERE indicator = $1 AND source = $2 AND status = ANY($3::text[])
           AND checked_at > now() - make_interval(hours => $4::int)
         ORDER BY checked_at DESC LIMIT 1`,
        [indicator.value, source, CACHEABLE, maxAgeHours],
    );

    const row = rows[0];

    return row
        ? {
            source: row.source,
            status: row.status,
            facts: row.facts,
            error: row.error,
            reference: row.reference,
            checkedAt: row.checked_at.toISOString(),
            cached: true,
        }
        : null;
}

/** Calls made to a service today (UTC), not counting answers served from the cache. */
export async function callsToday(source: LookupSourceId): Promise<number> {
    const { rows } = await db.query<{ n: string }>(
        `SELECT count(*) AS n FROM public.indicator_lookups
         WHERE source = $1 AND NOT cached
           AND status NOT IN ('not_configured', 'not_applicable', 'budget_exhausted')
           AND checked_at >= date_trunc('day', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'`,
        [source],
    );

    return Number(rows[0].n);
}

/** Lookups one person started in the last hour. */
export async function lookupsLastHour(requestedBy: string): Promise<number> {
    const { rows } = await db.query<{ n: string }>(
        `SELECT count(DISTINCT lookup_id) AS n FROM public.indicator_lookups
         WHERE requested_by = $1 AND checked_at > now() - interval '1 hour'`,
        [requestedBy],
    );

    return Number(rows[0].n);
}

/** Statuses that did not use a service's daily budget. */
const NOT_A_CALL = ["not_configured", "not_applicable", "budget_exhausted"];

/** Written when a service's call is reserved; replaced by the answer when it is recorded. */
export const RESERVED_CALL_NOTE = "Counted against today's budget before the request was sent; no answer was recorded.";
const RESERVED_SLOT_NOTE = "Lookup in progress.";

export type LookupReservation =
    | { error: "rate_limited" }
    | { ids: string[]; granted: LookupSourceId[]; exhausted: LookupSourceId[] };

/**
 * Checks the per-person hourly limit and each service's daily budget and
 * counts this lookup against them in one locked transaction (audit P1-E):
 * concurrent lookups cannot all read a count under the limit and all go
 * ahead. Each granted call is written at once as a placeholder row that
 * counts against the budget; recordLookup replaces the placeholders with the
 * answers. A lookup that never finishes leaves its placeholders, so the
 * budget stays spent rather than being handed out again.
 *
 * perUserPerHour is null when the caller has already counted the person
 * (one alert triage is one lookup).
 */
export async function reserveLookup(
    lookupId: string,
    indicator: Indicator,
    requestedBy: string,
    request: { perUserPerHour: number | null; calls: { source: LookupSourceId; budget: number }[] },
): Promise<LookupReservation> {
    const who = requestedBy.slice(0, 120);
    const keys = [
        ...(request.perUserPerHour === null ? [] : [`threatintel:lookup:person:${who}`]),
        ...request.calls.map((call) => `threatintel:lookup:source:${call.source}`),
    ];

    return withLocks(keys, async (client) => {
        const { rows: [counts] } = await client.query<{ person: number; calls: Record<string, number> | null }>(
            `SELECT
                 (SELECT count(DISTINCT lookup_id)::int FROM public.indicator_lookups
                  WHERE requested_by = $1 AND checked_at > now() - interval '1 hour') AS person,
                 (SELECT jsonb_object_agg(source, n) FROM (
                      SELECT source, count(*)::int AS n FROM public.indicator_lookups
                      WHERE source = ANY($2::text[]) AND NOT cached AND status <> ALL($3::text[])
                        AND checked_at >= date_trunc('day', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'
                      GROUP BY source) used) AS calls`,
            [who, request.calls.map((call) => call.source), NOT_A_CALL],
        );

        if (request.perUserPerHour !== null && (counts?.person ?? 0) >= request.perUserPerHour) {
            return { error: "rate_limited" as const };
        }

        const granted: LookupSourceId[] = [];
        const exhausted: LookupSourceId[] = [];

        for (const call of request.calls) {
            ((counts?.calls?.[call.source] ?? 0) < call.budget ? granted : exhausted).push(call.source);
        }

        // One row per granted call counts the budget; a person's lookup with no call still needs a row to count it.
        const placeholders = granted.map((source) => ({ source, status: "error", cached: false, error: RESERVED_CALL_NOTE }));

        if (placeholders.length === 0 && request.perUserPerHour !== null) {
            placeholders.push({ source: "internetdb", status: "not_applicable", cached: true, error: RESERVED_SLOT_NOTE });
        }

        if (placeholders.length === 0) {
            return { ids: [], granted, exhausted };
        }

        const { rows } = await client.query<{ id: string }>(
            `INSERT INTO public.indicator_lookups (lookup_id, indicator, indicator_type, source, status, error, cached, requested_by)
             SELECT $1, $2, $3, r.source, r.status, r.error, r.cached, $4
             FROM jsonb_to_recordset($5::jsonb) AS r(source text, status text, error text, cached boolean)
             RETURNING id`,
            [lookupId, indicator.value, indicator.type, who, JSON.stringify(placeholders)],
        );

        return { ids: rows.map((row) => row.id), granted, exhausted };
    });
}

/** Removes placeholders that no answer will replace, such as a triage's own slot. */
export async function releaseLookup(ids: string[]): Promise<void> {
    if (ids.length === 0) return;

    await db.query("DELETE FROM public.indicator_lookups WHERE id = ANY($1::uuid[])", [ids]);
}

/** Records the answers and removes this lookup's placeholders, together. */
export async function recordLookup(
    lookupId: string,
    indicator: Indicator,
    requestedBy: string,
    results: SourceResult[],
    reservationIds: string[] = [],
): Promise<void> {
    if (results.length === 0) {
        await releaseLookup(reservationIds);
        return;
    }

    // One statement, so the answers and the removal of the placeholders are committed together.
    await db.query(
        `WITH reserved AS (
             DELETE FROM public.indicator_lookups WHERE id = ANY($6::uuid[])
         )
         INSERT INTO public.indicator_lookups
             (lookup_id, indicator, indicator_type, source, status, facts, error, reference, cached, requested_by, checked_at)
         SELECT $1, $2, $3, r.source, r.status, r.facts, r.error, r.reference, r.cached, $4, r.checked_at
         FROM jsonb_to_recordset($5::jsonb) AS r(
             source text, status text, facts jsonb, error text, reference text, cached boolean, checked_at timestamptz
         )`,
        [
            lookupId,
            indicator.value,
            indicator.type,
            requestedBy.slice(0, 120),
            JSON.stringify(results.map((result) => ({
                source: result.source,
                status: result.status,
                facts: result.facts,
                error: result.error,
                reference: result.reference,
                cached: result.cached === true,
                checked_at: result.checkedAt,
            }))),
            reservationIds,
        ],
    );
}

/** Lookup history is kept for 90 days. */
export async function pruneLookups(): Promise<void> {
    await db.query("DELETE FROM public.indicator_lookups WHERE checked_at < now() - interval '90 days'");
}
