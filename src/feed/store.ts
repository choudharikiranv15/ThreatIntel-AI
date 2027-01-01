import { createHash, randomUUID } from "node:crypto";

import { db } from "../persistence/db.js";
import type { Decision, PublishedState, RecentCve, RecentPost } from "./select.js";
import type { EvaluatedItem, Exploitation, Ioc, Priority, ProviderOutcome, Severity } from "./types.js";

/*
 * Feed persistence. The feed_state row is the schedule and the lock, leased the
 * same way as watchlist rows. Selected posts go into the watch_events outbox
 * (channel 'feed'), so delivery, retries, and duplicate labelling are shared
 * with watch alerts.
 */

/** Raised when the feed lease passed to another worker before this cycle's posts were queued. */
export class FeedLeaseLost extends Error {
    constructor() {
        super("the feed lease was lost before this cycle's posts were queued");
        this.name = "FeedLeaseLost";
    }
}

/** True while `owner` holds the feed lease; $N is the owner parameter. */
const LEASE_HELD = (n: number) => `EXISTS (SELECT 1 FROM public.feed_state WHERE id = 1 AND lease_owner = $${n})`;

export type FeedState = {
    nextRunAt: string;
    lastRunAt: string | null;
    lastSuccessAt: string | null;
    lastPublishedAt: string | null;
    consecutiveFailures: number;
    lastError: string | null;
    leaseOwner: string | null;
    leaseExpiresAt: string | null;
};

type StateRow = {
    next_run_at: Date;
    last_run_at: Date | null;
    last_success_at: Date | null;
    last_published_at: Date | null;
    consecutive_failures: number;
    last_error: string | null;
    lease_owner: string | null;
    lease_expires_at: Date | null;
};

const iso = (value: Date | null): string | null => (value ? value.toISOString() : null);

function toState(row: StateRow): FeedState {
    return {
        nextRunAt: row.next_run_at.toISOString(),
        lastRunAt: iso(row.last_run_at),
        lastSuccessAt: iso(row.last_success_at),
        lastPublishedAt: iso(row.last_published_at),
        consecutiveFailures: row.consecutive_failures,
        lastError: row.last_error,
        leaseOwner: row.lease_owner,
        leaseExpiresAt: iso(row.lease_expires_at),
    };
}

/** Takes the feed lease when a run is due and no live lease is held. One atomic update. */
export async function claimFeedRun(owner: string, leaseSeconds: number): Promise<FeedState | null> {
    const { rows } = await db.query<StateRow>(
        `UPDATE public.feed_state
         SET lease_owner = $1,
             lease_expires_at = now() + make_interval(secs => $2::int),
             last_run_at = now()
         WHERE id = 1
           AND next_run_at <= now()
           AND (lease_expires_at IS NULL OR lease_expires_at < now())
         RETURNING *`,
        [owner, leaseSeconds],
    );

    return rows[0] ? toState(rows[0]) : null;
}

export async function getFeedState(): Promise<FeedState | null> {
    const { rows } = await db.query<StateRow>("SELECT * FROM public.feed_state WHERE id = 1");

    return rows[0] ? toState(rows[0]) : null;
}

/** Makes the next cycle due now. The running scheduler picks it up. */
export async function requestRunNow(): Promise<void> {
    await db.query("UPDATE public.feed_state SET next_run_at = now() WHERE id = 1");
}

export async function startRun(): Promise<string> {
    const { rows } = await db.query<{ id: string }>("INSERT INTO public.feed_runs DEFAULT VALUES RETURNING id");

    return rows[0].id;
}

export type RunCounts = {
    discovered: number;
    newItems: number;
    updatedItems: number;
    filtered: number;
    duplicatesSuppressed: number;
    selected: number;
    deferred: number;
};

export const EMPTY_COUNTS: RunCounts = {
    discovered: 0,
    newItems: 0,
    updatedItems: 0,
    filtered: 0,
    duplicatesSuppressed: 0,
    selected: 0,
    deferred: 0,
};

const LEASE_LOST_NOTE = "The feed lease passed to another worker before this run finished; the schedule was left to it.";

/**
 * Records the run and releases the lease. A failed run retries sooner, backing
 * off from 30 minutes, never later than the normal interval. Only the lease
 * holder can reschedule; returns false when the lease was lost, and the run's
 * row then says so.
 */
export async function finishRun(
    runId: string,
    owner: string,
    result: {
        status: "success" | "partial" | "failed";
        counts: RunCounts;
        providers: ProviderOutcome[];
        error: string | null;
        durationMs: number;
        published: boolean;
    },
    intervalHours: number,
): Promise<boolean> {
    const client = await db.connect();

    try {
        await client.query("BEGIN");

        const failed = result.status === "failed";

        const { rowCount } = await client.query(
            `UPDATE public.feed_state
             SET last_success_at = CASE WHEN $3 THEN last_success_at ELSE now() END,
                 last_published_at = CASE WHEN $5 THEN now() ELSE last_published_at END,
                 consecutive_failures = CASE WHEN $3 THEN consecutive_failures + 1 ELSE 0 END,
                 last_error = $4,
                 next_run_at = now() + CASE
                     WHEN $3 THEN LEAST(
                         make_interval(hours => $2::int),
                         make_interval(mins => (30 * power(2, LEAST(consecutive_failures, 8)))::int)
                     )
                     ELSE make_interval(hours => $2::int)
                 END,
                 lease_owner = NULL,
                 lease_expires_at = NULL
             WHERE id = 1 AND lease_owner = $1`,
            [owner, intervalHours, failed, result.error?.slice(0, 500) ?? null, result.published],
        );

        // Only the lease holder reschedules the feed (audit P1-G); the run's own row is recorded either way.
        const held = (rowCount ?? 0) > 0;

        await client.query(
            `UPDATE public.feed_runs
             SET finished_at = now(), status = $2, duration_ms = $3,
                 discovered = $4, new_items = $5, updated_items = $6, filtered = $7,
                 duplicates_suppressed = $8, selected = $9, deferred = $10,
                 providers = $11, error = $12
             WHERE id = $1`,
            [
                runId,
                result.status,
                result.durationMs,
                result.counts.discovered,
                result.counts.newItems,
                result.counts.updatedItems,
                result.counts.filtered,
                result.counts.duplicatesSuppressed,
                result.counts.selected,
                result.counts.deferred,
                JSON.stringify(result.providers),
                [result.error, held ? null : LEASE_LOST_NOTE].filter(Boolean).join(" ").slice(0, 500) || null,
            ],
        );

        await client.query("COMMIT");

        return held;
    } catch (error) {
        await client.query("ROLLBACK").catch(() => undefined);
        throw error;
    } finally {
        client.release();
    }
}

/* --------------------------------- Items --------------------------------- */

export type StoredItem = {
    itemKey: string;
    state: "queued" | "published" | "ignored" | "suppressed" | "expired";
    contentHash: string;
    published: PublishedState | null;
    item: EvaluatedItem;
};

type ItemRow = {
    item_key: string;
    source: string;
    title: string;
    url: string;
    published_at: Date | null;
    cves: string[];
    products: string[];
    platforms: string[];
    iocs: Ioc[];
    attack_techniques?: string[] | null;
    severity: Severity;
    exploitation: Exploitation;
    priority: Priority;
    confidence: EvaluatedItem["confidence"];
    reasons: string[];
    content_hash: string;
    state: StoredItem["state"];
    last_published_at: Date | null;
    published_exploitation: Exploitation | null;
    published_ioc_count: number | null;
};

function toStored(row: ItemRow): StoredItem {
    return {
        itemKey: row.item_key,
        state: row.state,
        contentHash: row.content_hash,
        published: row.last_published_at
            ? {
                lastPublishedAt: row.last_published_at.toISOString(),
                exploitation: row.published_exploitation ?? "none",
                iocCount: row.published_ioc_count ?? 0,
            }
            : null,
        // Enough to rank and format a queued item again; matching text is not kept.
        item: {
            source: row.source as EvaluatedItem["source"],
            itemKey: row.item_key,
            title: row.title,
            url: row.url,
            publishedAt: iso(row.published_at),
            text: "",
            cves: row.cves,
            severity: row.severity,
            exploitationClaim: null,
            products: row.products,
            platforms: row.platforms,
            sectors: [],
            iocs: row.iocs,
            attack: row.attack_techniques ?? [],
            kevListed: false,
            priority: row.priority,
            confidence: row.confidence,
            exploitation: row.exploitation,
            reasons: row.reasons,
            matchedBioPharma: [],
            matchedSecurityProducts: [],
            matchedLogSources: [],
        },
    };
}

/** The fields whose change makes an item worth deciding again. */
export function contentHash(item: EvaluatedItem): string {
    return createHash("sha256")
        .update(
            JSON.stringify([
                item.title,
                item.url,
                [...item.cves].sort(),
                item.severity,
                item.exploitation,
                item.priority,
                item.iocs.map((ioc) => `${ioc.type}:${ioc.value}`).sort(),
                [...item.products].sort(),
                [...item.platforms].sort(),
            ]),
        )
        .digest("hex");
}

export async function loadItems(keys: string[]): Promise<Map<string, StoredItem>> {
    if (keys.length === 0) {
        return new Map();
    }

    const { rows } = await db.query<ItemRow>("SELECT * FROM public.feed_items WHERE item_key = ANY($1::text[])", [keys]);

    return new Map(rows.map((row) => [row.item_key, toStored(row)]));
}

/** Items waiting from earlier cycles. */
export async function loadQueued(): Promise<StoredItem[]> {
    const { rows } = await db.query<ItemRow>("SELECT * FROM public.feed_items WHERE state = 'queued'");

    return rows.map(toStored);
}

/** Saves what was seen this cycle. New items start queued; existing items keep their state. */
export async function upsertItems(items: Array<EvaluatedItem & { contentHash: string }>, maxAgeDays: number): Promise<void> {
    if (items.length === 0) {
        return;
    }

    await db.query(
        `INSERT INTO public.feed_items AS f (
             item_key, source, title, url, published_at, cves, products, platforms, iocs, attack_techniques,
             severity, exploitation, priority, confidence, reasons, content_hash, state, expires_at
         )
         SELECT r.item_key, r.source, r.title, r.url, r.published_at, r.cves, r.products, r.platforms, r.iocs,
                COALESCE(r.attack_techniques, '{}'),
                r.severity, r.exploitation, r.priority, r.confidence, r.reasons, r.content_hash, 'queued',
                COALESCE(r.published_at, now()) + make_interval(days => $2::int)
         FROM jsonb_to_recordset($1::jsonb) AS r(
             item_key text, source text, title text, url text, published_at timestamptz,
             cves text[], products text[], platforms text[], iocs jsonb, attack_techniques text[],
             severity text, exploitation text, priority text, confidence text, reasons jsonb, content_hash text
         )
         ON CONFLICT (item_key) DO UPDATE SET
             title = EXCLUDED.title,
             url = EXCLUDED.url,
             published_at = COALESCE(EXCLUDED.published_at, f.published_at),
             cves = EXCLUDED.cves,
             products = EXCLUDED.products,
             platforms = EXCLUDED.platforms,
             iocs = EXCLUDED.iocs,
             attack_techniques = EXCLUDED.attack_techniques,
             severity = EXCLUDED.severity,
             exploitation = EXCLUDED.exploitation,
             priority = EXCLUDED.priority,
             confidence = EXCLUDED.confidence,
             reasons = EXCLUDED.reasons,
             content_hash = EXCLUDED.content_hash,
             last_seen_at = now(),
             retrieved_at = now()`,
        [
            JSON.stringify(
                items.map((item) => ({
                    item_key: item.itemKey,
                    source: item.source,
                    title: item.title,
                    url: item.url,
                    published_at: item.publishedAt,
                    cves: item.cves,
                    products: item.products,
                    platforms: item.platforms,
                    iocs: item.iocs,
                    attack_techniques: (item.attack ?? []).slice(0, 12),
                    severity: item.severity,
                    exploitation: item.exploitation,
                    priority: item.priority,
                    confidence: item.confidence,
                    reasons: item.reasons,
                    content_hash: item.contentHash,
                })),
            ),
            maxAgeDays,
        ],
    );
}

/** The latest post of each CVE within the window, from any feed item. */
export async function recentCves(days: number): Promise<Map<string, RecentCve>> {
    const { rows } = await db.query<{
        cve: string;
        item_key: string;
        last_published_at: Date;
        published_exploitation: Exploitation | null;
        published_ioc_count: number | null;
    }>(
        `SELECT DISTINCT ON (cve) cve, item_key, last_published_at, published_exploitation, published_ioc_count
         FROM public.feed_items, unnest(cves) AS cve
         WHERE last_published_at > now() - make_interval(days => $1::int)
         ORDER BY cve, last_published_at DESC`,
        [days],
    );

    return new Map(
        rows.map((row) => [
            row.cve,
            {
                itemKey: row.item_key,
                publishedAt: row.last_published_at.toISOString(),
                exploitation: row.published_exploitation ?? "none",
                iocCount: row.published_ioc_count ?? 0,
            },
        ]),
    );
}

/** Items posted within the window, with their indicators, for same-threat detection. */
export async function recentPostedItems(days: number): Promise<RecentPost[]> {
    const { rows } = await db.query<{ item_key: string; title: string; last_published_at: Date; iocs: Ioc[]; cves: string[] | null }>(
        `SELECT item_key, title, last_published_at, iocs, cves
         FROM public.feed_items
         WHERE last_published_at > now() - make_interval(days => $1::int)`,
        [days],
    );

    return rows.map((row) => ({
        itemKey: row.item_key,
        title: row.title,
        publishedAt: row.last_published_at.toISOString(),
        iocValues: new Set((row.iocs ?? []).map((ioc) => String(ioc.value).toLowerCase())),
        cves: row.cves ?? [],
    }));
}

const STATE_FOR: Record<Exclude<Decision["kind"], "publish" | "keep">, StoredItem["state"]> = {
    defer: "queued",
    suppress: "suppressed",
    ignore: "ignored",
    expire: "expired",
};

/**
 * Applies a cycle's decisions in one transaction. A published item's post is
 * inserted into the outbox in the same transaction that marks it published,
 * so a crash can neither lose a post nor post an item twice.
 */
/** One post that lists several items: the cycle's CISA KEV digest. */
export type DigestPost = { runId: string; message: string; itemKeys: string[] };

export async function applyDecisions(
    owner: string,
    decisions: Map<string, Decision>,
    items: Map<string, EvaluatedItem & { contentHash: string }>,
    messages: Map<string, string>,
    digest?: DigestPost,
    /** Hunting queries to send after each post, in order. */
    hunts: Map<string, string[]> = new Map(),
): Promise<void> {
    const inDigestPost = new Set(digest?.itemKeys ?? []);

    const client = await db.connect();

    try {
        await client.query("BEGIN");

        // The lease row is locked for the transaction: the posts are queued only by the lease holder, and the lease cannot pass mid-way (audit P1-G).
        const held = await client.query(`SELECT 1 FROM public.feed_state WHERE id = 1 AND lease_owner = $1 FOR UPDATE`, [owner]);

        if (held.rows.length === 0) throw new FeedLeaseLost();

        for (const [itemKey, decision] of decisions) {
            const item = items.get(itemKey);

            if (!item) {
                continue;
            }

            if (decision.kind === "keep") {
                await client.query(
                    "UPDATE public.feed_items SET state = 'published', state_reason = $2 WHERE item_key = $1",
                    [itemKey, decision.reason],
                );
                continue;
            }

            if (decision.kind !== "publish") {
                await client.query(
                    "UPDATE public.feed_items SET state = $2, state_reason = $3 WHERE item_key = $1",
                    [itemKey, STATE_FOR[decision.kind], decision.reason],
                );
                continue;
            }

            // Listed in the digest: published like any post, so later duplicates are recognised, without a post of its own.
            if (inDigestPost.has(itemKey)) {
                await client.query(
                    `UPDATE public.feed_items
                     SET state = 'published', state_reason = 'listed in the CISA KEV digest', last_published_at = now(),
                         published_hash = content_hash, published_exploitation = exploitation,
                         published_ioc_count = jsonb_array_length(iocs)
                     WHERE item_key = $1`,
                    [itemKey],
                );
                continue;
            }

            const message = messages.get(itemKey);

            if (!message) {
                continue;
            }

            await client.query(
                `INSERT INTO public.watch_events (
                     target, check_id, kind, fingerprint, field, scope, before_value, after_value,
                     explanation, sources, deliverable, delivery_status, next_attempt_at, channel, message
                 )
                 VALUES ($1, $2, 'threat_feed', $3, 'feed', $4, NULL, $5, $6, $7, true, 'pending', now(), 'feed', $8)
                 ON CONFLICT (fingerprint) DO NOTHING`,
                [
                    itemKey,
                    randomUUID(),
                    `feed:${itemKey}:${item.contentHash}`,
                    item.priority,
                    JSON.stringify({ priority: item.priority, exploitation: item.exploitation, updated: decision.updated }),
                    `${item.priority} ${decision.updated ? "update" : "post"}: ${item.reasons.join("; ")}`.slice(0, 1000),
                    JSON.stringify([item.url]),
                    message,
                ],
            );

            // After the post: now() is the transaction's start, clock_timestamp() is later, so these are delivered after every post of the cycle.
            for (const [index, hunt] of (hunts.get(itemKey) ?? []).entries()) {
                await client.query(
                    `INSERT INTO public.watch_events (
                         target, check_id, kind, fingerprint, field, scope, explanation, deliverable, delivery_status,
                         observed_at, next_attempt_at, channel, message
                     )
                     VALUES ($1, $2, 'threat_feed', $3, 'feed_hunt', $4, $5, true, 'pending', clock_timestamp(), now(), 'feed', $6)
                     ON CONFLICT (fingerprint) DO NOTHING`,
                    [itemKey, randomUUID(), `hunt:${itemKey}:${item.contentHash}:${index}`, item.priority, `Hunting queries for ${itemKey}`, hunt],
                );
            }

            await client.query(
                `UPDATE public.feed_items
                 SET state = 'published', state_reason = $2, last_published_at = now(),
                     published_hash = content_hash, published_exploitation = exploitation,
                     published_ioc_count = jsonb_array_length(iocs)
                 WHERE item_key = $1`,
                [itemKey, decision.urgent ? "posted as urgent, above the per-cycle limit" : decision.updated ? "posted as an update" : "posted"],
            );
        }

        if (digest && digest.itemKeys.length > 0) {
            await client.query(
                `INSERT INTO public.watch_events (
                     target, check_id, kind, fingerprint, field, explanation, deliverable, delivery_status,
                     next_attempt_at, channel, message
                 )
                 VALUES ('feed:kev-digest', $1, 'threat_feed', $2, 'kev_digest', $3, true, 'pending', now(), 'feed', $4)
                 ON CONFLICT (fingerprint) DO NOTHING`,
                [digest.runId, `feed-digest:${digest.runId}`, `CISA KEV digest: ${digest.itemKeys.length} item(s) outside our scope.`, digest.message],
            );
        }

        await client.query("COMMIT");
    } catch (error) {
        await client.query("ROLLBACK").catch(() => undefined);
        throw error;
    } finally {
        client.release();
    }
}

/** Keeps the table small: items never posted are dropped after 30 days. Posted ones stay as history. */
export async function pruneItems(): Promise<void> {
    await db.query(
        `DELETE FROM public.feed_items
         WHERE last_published_at IS NULL AND state IN ('ignored', 'expired', 'suppressed')
           AND last_seen_at < now() - interval '30 days'`,
    );
}

/* -------------------------------- Status --------------------------------- */

/* -------------------------------- Search --------------------------------- */

export type SearchRow = {
    itemKey: string;
    source: string;
    title: string;
    url: string;
    publishedAt: string | null;
    firstSeenAt: string | null;
    cves: string[];
    products: string[];
    platforms: string[];
    iocs: Ioc[];
    attack: string[];
    severity: Severity;
    exploitation: Exploitation;
    priority: Priority;
    state: StoredItem["state"];
    lastPublishedAt: string | null;
};

export type StoredSearch = {
    rows: SearchRow[];
    /** Matches in the window, of which rows holds the newest. */
    total: number;
    /** Items the feed holds in the window, matched or not. */
    searched: number;
    earliest: string | null;
    latest: string | null;
};

/*
 * Every field the feed keeps, as one lowercased, refanged text. Article text
 * is not stored, so it is not searched. Kept in step with foldForSearch.
 */
const HAYSTACK = `replace(replace(replace(replace(lower(concat_ws(' ', f.title, f.source,
    array_to_string(f.cves, ' '), array_to_string(f.products, ' '), array_to_string(f.platforms, ' '),
    array_to_string(coalesce(f.attack_techniques, '{}'), ' '), f.iocs::text)),
    '[.]', '.'), '(.)', '.'), '[dot]', '.'), 'hxxp', 'http')`;

const ITEM_DATE = "coalesce(f.published_at, f.first_seen_at)";

/** Narrower stored searches: only these severities, or only items whose exploitation CISA KEV confirms. */
export type SearchFilters = {
    severities?: Severity[];
    kevOnly?: boolean;
    /** Terms with other names ("fortigate" or "fortios"): each list needs one of its LIKE patterns to match. */
    alternatives?: string[][];
    /**
     * A product searched by several names (Azure AD, Microsoft Entra ID): an item matches when every
     * term of any one name matches, a term by any of its patterns. Used instead of the plain patterns.
     */
    names?: string[][][];
};

/* Separates a name's terms; a LIKE pattern from likePattern never holds it either. */
const TERM_SEPARATOR = "\u001e";

/*
 * A pattern from termPattern: a LIKE pattern, or a short word (chr(2) and up to three letters or
 * digits) matched as a whole word, so "ad" in "Azure AD" does not match "advisory" or "read".
 */
const WORD_MARK = "\u0002";
const matchesPattern = (pattern: string) =>
    `(CASE WHEN left(${pattern}, 1) = chr(2) THEN ${HAYSTACK} ~ ('(^|[^a-z0-9])' || substr(${pattern}, 2) || '([^a-z0-9]|$)') ELSE ${HAYSTACK} LIKE ${pattern} END)`;

/** Only letters and digits follow the mark, so a word is never read as a regular expression. */
const safePattern = (pattern: string) => (pattern.startsWith(WORD_MARK) && !/^\u0002[a-z0-9]{1,3}$/.test(pattern) ? pattern.slice(1) : pattern);

/* Joins a term's patterns into one array element; a LIKE pattern from likePattern never holds it. */
const ALTERNATIVE_SEPARATOR = "\u001f";

/** Items in the window whose fields contain every pattern (LIKE patterns, already escaped). */
export async function searchItems(patterns: string[], days: number, limit: number, filters: SearchFilters = {}): Promise<StoredSearch> {
    const [matches, coverage] = await Promise.all([
        db.query<ItemRow & { first_seen_at: Date; total: string }>(
            `SELECT f.*, count(*) OVER () AS total
             FROM public.feed_items f
             WHERE ${ITEM_DATE} >= now() - make_interval(days => $2::int)
               AND NOT EXISTS (SELECT 1 FROM unnest($1::text[]) AS plain(pattern) WHERE NOT ${matchesPattern("plain.pattern")})
               AND ($4::text[] IS NULL OR f.severity = ANY ($4::text[]))
               AND (NOT $5::boolean OR f.exploitation = 'confirmed')
               AND NOT EXISTS (
                   SELECT 1 FROM unnest(coalesce($6::text[], '{}')) AS term(alternatives)
                   WHERE NOT EXISTS (
                       SELECT 1 FROM unnest(string_to_array(term.alternatives, chr(31))) AS one(pattern)
                       WHERE ${matchesPattern("one.pattern")}))
               AND ($7::text[] IS NULL OR EXISTS (
                   SELECT 1 FROM unnest($7::text[]) AS name(terms)
                   WHERE NOT EXISTS (
                       SELECT 1 FROM unnest(string_to_array(name.terms, chr(30))) AS term(alternatives)
                       WHERE NOT EXISTS (
                           SELECT 1 FROM unnest(string_to_array(term.alternatives, chr(31))) AS one(pattern)
                           WHERE ${matchesPattern("one.pattern")}))))
             ORDER BY ${ITEM_DATE} DESC, f.item_key
             LIMIT $3`,
            [
                patterns.map(safePattern),
                days,
                limit,
                filters.severities && filters.severities.length > 0 ? filters.severities : null,
                filters.kevOnly === true,
                filters.alternatives && filters.alternatives.length > 0
                    ? filters.alternatives.map((list) => list.filter((p) => !p.includes(ALTERNATIVE_SEPARATOR)).map(safePattern).join(ALTERNATIVE_SEPARATOR))
                    : null,
                filters.names && filters.names.length > 0
                    ? filters.names.map((terms) =>
                        terms.map((list) => list.filter((p) => !p.includes(ALTERNATIVE_SEPARATOR) && !p.includes(TERM_SEPARATOR)).map(safePattern).join(ALTERNATIVE_SEPARATOR)).join(TERM_SEPARATOR))
                    : null,
            ],
        ),
        db.query<{ searched: string; earliest: Date | null; latest: Date | null }>(
            `SELECT count(*) AS searched, min(${ITEM_DATE}) AS earliest, max(${ITEM_DATE}) AS latest
             FROM public.feed_items f
             WHERE ${ITEM_DATE} >= now() - make_interval(days => $1::int)`,
            [days],
        ),
    ]);

    return {
        rows: matches.rows.map((row) => ({
            itemKey: row.item_key,
            source: row.source,
            title: row.title,
            url: row.url,
            publishedAt: iso(row.published_at),
            firstSeenAt: iso(row.first_seen_at),
            cves: row.cves,
            products: row.products,
            platforms: row.platforms,
            iocs: row.iocs,
            attack: row.attack_techniques ?? [],
            severity: row.severity,
            exploitation: row.exploitation,
            priority: row.priority,
            state: row.state,
            lastPublishedAt: iso(row.last_published_at),
        })),
        total: Number(matches.rows[0]?.total ?? 0),
        searched: Number(coverage.rows[0]?.searched ?? 0),
        earliest: iso(coverage.rows[0]?.earliest ?? null),
        latest: iso(coverage.rows[0]?.latest ?? null),
    };
}

/** Which of these items the feed has stored. */
export async function storedKeys(keys: string[]): Promise<Set<string>> {
    if (keys.length === 0) {
        return new Set();
    }

    const { rows } = await db.query<{ item_key: string }>("SELECT item_key FROM public.feed_items WHERE item_key = ANY($1::text[])", [keys]);

    return new Set(rows.map((row) => row.item_key));
}

export async function recentRuns(limit: number) {
    const { rows } = await db.query(
        `SELECT id, started_at, finished_at, status, duration_ms, discovered, new_items, updated_items,
                filtered, duplicates_suppressed, selected, deferred, providers, error
         FROM public.feed_runs ORDER BY started_at DESC LIMIT $1`,
        [limit],
    );

    return rows.map((row) => ({
        id: row.id,
        startedAt: iso(row.started_at),
        finishedAt: iso(row.finished_at),
        status: row.status,
        durationMs: row.duration_ms,
        discovered: row.discovered,
        newItems: row.new_items,
        updatedItems: row.updated_items,
        filtered: row.filtered,
        duplicatesSuppressed: row.duplicates_suppressed,
        selected: row.selected,
        deferred: row.deferred,
        providers: row.providers,
        error: row.error,
    }));
}

export async function itemCounts(): Promise<Record<string, number>> {
    const { rows } = await db.query<{ state: string; priority: string; count: string }>(
        "SELECT state, priority, count(*) FROM public.feed_items GROUP BY state, priority",
    );

    return Object.fromEntries(rows.map((row) => [`${row.state}:${row.priority}`, Number(row.count)]));
}

export async function feedDeliveryCounts(): Promise<Record<string, number>> {
    const { rows } = await db.query<{ delivery_status: string; count: string }>(
        "SELECT delivery_status, count(*) FROM public.watch_events WHERE channel = 'feed' AND field = 'feed' GROUP BY delivery_status",
    );

    return Object.fromEntries(rows.map((row) => [row.delivery_status, Number(row.count)]));
}

export async function recentPosts(limit: number) {
    const { rows } = await db.query(
        `SELECT e.target, e.scope, e.observed_at, e.delivery_status, e.attempts, e.last_error, e.message_ids,
                e.possible_duplicate, i.title
         FROM public.watch_events e
         LEFT JOIN public.feed_items i ON i.item_key = e.target
         WHERE e.channel = 'feed' AND e.field = 'feed' ORDER BY e.observed_at DESC LIMIT $1`,
        [limit],
    );

    return rows.map((row) => ({
        title: row.title ?? row.target,
        item: row.target,
        priority: row.scope,
        selectedAt: iso(row.observed_at),
        deliveryStatus: row.delivery_status,
        attempts: row.attempts,
        lastError: row.last_error,
        messageIds: row.message_ids,
        possibleDuplicate: row.possible_duplicate,
    }));
}

/* ----------------------------- Quiet notices ----------------------------- */

const QUIET_FIELD = "quiet_notice";

/**
 * A notice that was not delivered before the next cycle is dropped: "nothing
 * in the last 3 hours" must never arrive hours late.
 */
export async function cancelStaleQuietNotices(): Promise<void> {
    await db.query(
        `UPDATE public.watch_events
         SET delivery_status = 'not_deliverable', next_attempt_at = NULL,
             last_error = 'superseded by a newer cycle'
         WHERE channel = 'feed' AND field = $1 AND delivery_status IN ('pending', 'failed')`,
        [QUIET_FIELD],
    );
}

/** How many notices have been created, which picks the next concept in order. */
export async function quietNoticeCount(): Promise<number> {
    const { rows } = await db.query<{ n: string }>(
        "SELECT count(*) AS n FROM public.watch_events WHERE channel = 'feed' AND field = $1",
        [QUIET_FIELD],
    );

    return Number(rows[0].n);
}

/** Saves a retro-hunt alert in the outbox, once per article and indicator, while `owner` holds the feed lease. */
export async function insertRetroAlert(runId: string, itemKey: string, indicator: string, message: string, owner: string): Promise<boolean> {
    const { rowCount } = await db.query(
        `INSERT INTO public.watch_events (
             target, check_id, kind, fingerprint, field, explanation, deliverable, delivery_status,
             next_attempt_at, channel, message
         )
         SELECT 'feed:retro', $1, 'threat_feed', $2, 'retro_hunt', 'An indicator the team looked up is now listed in an article.', true, 'pending', now(), 'feed', $3
         WHERE ${LEASE_HELD(4)}
         ON CONFLICT (fingerprint) DO NOTHING`,
        [runId, `retro:${itemKey}:${indicator}`, message, owner],
    );

    return (rowCount ?? 0) > 0;
}

/** Saves a quiet notice in the outbox, once per run, while `owner` holds the feed lease. */
export async function insertQuietNotice(runId: string, message: string, owner: string): Promise<void> {
    await db.query(
        `INSERT INTO public.watch_events (
             target, check_id, kind, fingerprint, field, explanation, deliverable, delivery_status,
             next_attempt_at, channel, message
         )
         SELECT 'feed:quiet', $1, 'threat_feed', $2, $3, 'No new feed items this cycle.', true, 'pending', now(), 'feed', $4
         WHERE ${LEASE_HELD(5)}
         ON CONFLICT (fingerprint) DO NOTHING`,
        [runId, `feed-quiet:${runId}`, QUIET_FIELD, message, owner],
    );
}

export async function quietNoticeCounts(): Promise<Record<string, number>> {
    const { rows } = await db.query<{ delivery_status: string; count: string }>(
        "SELECT delivery_status, count(*) FROM public.watch_events WHERE channel = 'feed' AND field = $1 GROUP BY delivery_status",
        [QUIET_FIELD],
    );

    return Object.fromEntries(rows.map((row) => [row.delivery_status, Number(row.count)]));
}
