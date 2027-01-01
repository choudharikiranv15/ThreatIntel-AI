import type { InventoryEntry } from "./inventory.js";
import { statedTechniques } from "../attack/attack.js";
import { evaluate, type ScopeConfig } from "./classify.js";
import { huntingMessages, type HuntPlatforms } from "./hunt.js";
import { withInventory } from "./inventory.js";
import { CONCEPTS } from "./concepts.js";
import { retroHuntMatches, RETRO_DAYS, type RetroMatch } from "../memory/history.js";
import { formatFeedPost, formatKevDigest, formatQuietNotice, formatRetroHuntAlert, type FeedEpss } from "./format.js";
import type { EpssScore } from "../sources/epss.js";
import { selectForPublication, type Candidate, type SelectionConfig } from "./select.js";
import type { SourceFetcher } from "./sources.js";
import * as store from "./store.js";
import { SOURCE_LABELS, type EvaluatedItem, type FeedSourceId, type ProviderOutcome, type RawItem } from "./types.js";

/*
 * One collection cycle: collect, evaluate, deduplicate, select, and hand the
 * selected posts to the outbox. Sending happens in the shared delivery step.
 */

export const FEED_LEASE_SECONDS = 30 * 60;

export type FeedCycleDeps = {
    owner: string;
    sources: FeedSourceId[];
    fetchSource: SourceFetcher;
    /** CVEs in the CISA KEV catalog, or null when the catalog could not be read. */
    kevCves: () => Promise<ReadonlySet<string> | null>;
    /** FIRST EPSS scores for the CVEs of the posts, or null when the request failed; posts carry no EPSS unless set. */
    epssScores?: (cves: string[]) => Promise<ReadonlyMap<string, EpssScore> | null>;
    scope: ScopeConfig;
    /** The team's products and versions, named on posts that mention them. */
    inventory?: InventoryEntry[];
    selection: SelectionConfig;
    intervalHours: number;
    /** Post a short notice, with a security concept, when a cycle has nothing to post. */
    quietNotice?: boolean;
    /** Ready KQL queries after each P1/P2 post; off unless set. */
    hunting?: HuntPlatforms;
    log?: (message: string) => void;
    /** Indicators in new articles that the team looked up recently; defaults to the database. */
    retroHunt?: (items: Array<{ itemKey: string; iocs: Array<{ value: string; type?: string }> }>) => Promise<RetroMatch[]>;
};

export type FeedCycleResult = {
    runId: string;
    status: "success" | "partial" | "failed";
    counts: store.RunCounts;
    providers: ProviderOutcome[];
};

/** Runs a cycle if one is due and no other worker holds the feed lease. */
export async function runFeedCycleIfDue(deps: FeedCycleDeps): Promise<FeedCycleResult | null> {
    const claimed = await store.claimFeedRun(deps.owner, FEED_LEASE_SECONDS);

    if (!claimed) {
        return null;
    }

    const started = Date.now();
    const runId = await store.startRun();

    // An undelivered notice from the previous cycle is out of date now.
    await store.cancelStaleQuietNotices();
    let providers: ProviderOutcome[] = [];

    try {
        /* 1. Collect: every source on its own, so one failure blocks nothing. */
        const settled = await Promise.all(
            deps.sources.map(async (source): Promise<{ outcome: ProviderOutcome; items: RawItem[] }> => {
                const sourceStarted = Date.now();

                try {
                    const items = await deps.fetchSource(source);

                    return {
                        outcome: { source, status: "success", items: items.length, error: null, durationMs: Date.now() - sourceStarted },
                        items,
                    };
                } catch (error) {
                    return {
                        outcome: {
                            source,
                            status: "failed",
                            items: 0,
                            error: (error instanceof Error ? error.message : String(error)).slice(0, 300),
                            durationMs: Date.now() - sourceStarted,
                        },
                        items: [],
                    };
                }
            }),
        );

        providers = settled.map((entry) => entry.outcome);

        const failed = providers.filter((outcome) => outcome.status === "failed");

        for (const outcome of failed) {
            deps.log?.(`threat feed: ${outcome.source} failed: ${outcome.error}`);
        }

        if (deps.sources.length === 0 || failed.length === deps.sources.length) {
            // Nothing was collected: a failure, never an empty success.
            const error = deps.sources.length === 0 ? "no sources enabled" : "every source failed";

            if (!(await store.finishRun(
                runId,
                deps.owner,
                { status: "failed", counts: store.EMPTY_COUNTS, providers, error, durationMs: Date.now() - started, published: false },
                deps.intervalHours,
            ))) deps.log?.("threat feed: the lease passed to another worker before this run finished; the schedule was left to it");

            return { runId, status: "failed", counts: store.EMPTY_COUNTS, providers };
        }

        /* 2. Evaluate. One advisory can arrive through two feeds; keep it once. */
        const raw = new Map<string, RawItem>();

        for (const item of settled.flatMap((entry) => entry.items)) {
            if (!raw.has(item.itemKey)) {
                raw.set(item.itemKey, item);
            }
        }

        const kev = (await deps.kevCves().catch(() => null)) ?? new Set<string>();

        const evaluated = new Map<string, EvaluatedItem & { contentHash: string }>();

        // A product the team runs: never left to the digest, and its vendor's report of exploitation is posted.
        const ours = <T extends EvaluatedItem>(item: T): T => withInventory(item, deps.inventory ?? []);

        for (const item of raw.values()) {
            // Techniques only as the article states them, checked against MITRE's data.
            const attack = statedTechniques(`${item.title}
${item.text}`).known.map((t) => t.id);
            const result = ours({ ...item, attack, ...evaluate(item, deps.scope, kev) });

            evaluated.set(item.itemKey, { ...result, contentHash: store.contentHash(result) });
        }

        /* 3. Compare with what is stored. */
        const existing = await store.loadItems([...evaluated.keys()]);
        const counts: store.RunCounts = { ...store.EMPTY_COUNTS, discovered: raw.size };
        const candidates: Candidate[] = [];

        for (const item of evaluated.values()) {
            const previous = existing.get(item.itemKey);

            if (!previous) {
                counts.newItems += 1;
                candidates.push({ item, published: null });
                continue;
            }

            if (previous.contentHash !== item.contentHash) {
                counts.updatedItems += 1;
                candidates.push({ item, published: previous.published });
                continue;
            }

            // Unchanged: only items still waiting for a slot are decided again.
            if (previous.state === "queued") {
                candidates.push({ item, published: previous.published });
            }
        }

        await store.upsertItems([...evaluated.values()], deps.selection.maxAgeDays);

        /* Retro-hunt: indicators in new articles that the team looked up recently. Never blocks the cycle. */
        const fresh = [...evaluated.values()].filter((item) => !existing.has(item.itemKey) && item.iocs.length > 0);

        if (fresh.length > 0) {
            try {
                const matches = await (deps.retroHunt ?? retroHuntMatches)(fresh);
                let queued = 0;

                for (const match of matches) {
                    const item = evaluated.get(match.itemKey)!;
                    const message = formatRetroHuntAlert({
                        published: match.published,
                        title: item.title,
                        source: SOURCE_LABELS[item.source] ?? item.source,
                        url: item.url,
                        lookups: match.lookups,
                        lastAt: match.lastAt,
                        days: RETRO_DAYS,
                    });

                    if (await store.insertRetroAlert(runId, match.itemKey, match.indicator, message, deps.owner)) queued += 1;
                }

                if (queued > 0) deps.log?.(`threat feed: ${queued} retro-hunt match(es) queued`);
            } catch (error) {
                deps.log?.(`threat feed: retro-hunt check failed: ${error instanceof Error ? error.message : String(error)}`);
            }
        }

        /* Items deferred earlier that the feeds no longer list still compete. */
        for (const queued of await store.loadQueued()) {
            if (!evaluated.has(queued.itemKey)) {
                const item = ours(queued.item);

                candidates.push({ item, published: queued.published });
                evaluated.set(queued.itemKey, { ...item, contentHash: queued.contentHash });
            }
        }

        /* 4. Select and hand over to the outbox. */
        const decisions = selectForPublication(
            candidates,
            await store.recentCves(deps.selection.dedupeDays),
            deps.selection,
            new Date(),
            await store.recentPostedItems(deps.selection.dedupeDays),
            [...evaluated.values()].map((item) => item.title),
        );

        const messages = new Map<string, string>();
        const hunts = new Map<string, string[]>();
        const digested: EvaluatedItem[] = [];

        // EPSS for the CVEs about to be posted, in one request; it never decides what is posted.
        const postedCves = [...decisions].flatMap(([itemKey, decision]) => (decision.kind === "publish" ? evaluated.get(itemKey)?.cves ?? [] : []));
        let epss: FeedEpss;
        if (deps.epssScores && postedCves.length > 0) {
            epss = await deps.epssScores(postedCves).catch(() => null);
            if (epss === null) deps.log?.("threat feed: EPSS could not be checked for this cycle's posts");
        }

        for (const [itemKey, decision] of decisions) {
            const item = evaluated.get(itemKey);

            if (item && decision.kind === "publish" && decision.digest) {
                digested.push(item);
                counts.selected += 1;
            } else if (item && decision.kind === "publish") {
                messages.set(itemKey, formatFeedPost(item, { updated: decision.updated, inventory: deps.inventory, epss }));
                hunts.set(itemKey, huntingMessages(item, deps.hunting ?? "off"));
                counts.selected += 1;
            } else if (decision.kind === "ignore" || decision.kind === "expire") {
                counts.filtered += 1;
            } else if (decision.kind === "suppress") {
                counts.duplicatesSuppressed += 1;
            } else if (decision.kind === "defer") {
                counts.deferred += 1;
            }
        }

        await store.applyDecisions(
            deps.owner,
            decisions,
            evaluated,
            messages,
            digested.length > 0 ? { runId, message: formatKevDigest(digested, epss), itemKeys: digested.map((item) => item.itemKey) } : undefined,
            hunts,
        );
        await store.pruneItems();

        const status = failed.length > 0 ? "partial" : "success";

        if (deps.quietNotice && counts.selected === 0) {
            const concept = CONCEPTS[(await store.quietNoticeCount()) % CONCEPTS.length];

            await store.insertQuietNotice(
                runId,
                formatQuietNotice(deps.intervalHours, concept, { failed: failed.length, total: deps.sources.length }),
                deps.owner,
            );
        }

        const stillHeld = await store.finishRun(
            runId,
            deps.owner,
            {
                status,
                counts,
                providers,
                error: failed.length > 0 ? `${failed.length} of ${deps.sources.length} sources failed` : null,
                durationMs: Date.now() - started,
                published: counts.selected > 0,
            },
            deps.intervalHours,
        );

        if (!stillHeld) deps.log?.("threat feed: the lease passed to another worker before this run finished; the schedule was left to it");

        deps.log?.(
            `threat feed: ${status}; ${counts.discovered} found, ${counts.selected} selected, ${counts.duplicatesSuppressed} duplicates, ${counts.deferred} deferred, ${counts.filtered} filtered`,
        );

        return { runId, status, counts, providers };
    } catch (error) {
        const message = error instanceof Error ? error.message : String(error);

        await store
            .finishRun(
                runId,
                deps.owner,
                { status: "failed", counts: store.EMPTY_COUNTS, providers, error: message, durationMs: Date.now() - started, published: false },
                deps.intervalHours,
            )
            .catch(() => undefined);

        throw error;
    }
}
