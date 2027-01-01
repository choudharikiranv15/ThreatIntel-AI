/*
 * Indicator lookups against real PostgreSQL: the cache, daily budgets, the
 * per-person hourly limit, recording, and pruning.
 */
import "./test-database-guard.js";
import { randomUUID } from "node:crypto";

import type { Indicator } from "../../src/lookup/indicator.js";
import { runLookup } from "../../src/lookup/lookup.js";
import type { LookupSourceId, SourceResult } from "../../src/lookup/sources.js";
import * as store from "../../src/lookup/store.js";
import { lookupSettings } from "../../src/lookup/tool.js";
import { db } from "../../src/persistence/db.js";

function assert(condition: unknown, message: string): asserts condition {
    if (!condition) {
        throw new Error(`Assertion failed: ${message}`);
    }
}

const RUN = `t${Date.now() % 1_000_000}`;
const ip: Indicator = { value: `198.51.${Date.now() % 200}.9`.replace("198.51.", "45.33."), type: "ipv4" };
const who = `discord:${RUN}`;

const make = (source: LookupSourceId, status: SourceResult["status"], extra: Partial<SourceResult> = {}): SourceResult => ({
    source,
    status,
    checkedAt: new Date().toISOString(),
    reference: null,
    facts: status === "success" ? { pulseCount: 3 } : null,
    error: null,
    ...extra,
});

async function main(): Promise<void> {
    try {
        /* Recording and the cache. */
        await store.recordLookup(randomUUID(), ip, who, [make("otx", "success"), make("greynoise", "error"), make("abuseipdb", "not_configured")]);

        const cached = await store.cachedResult(ip, "otx", 12);

        assert(cached?.cached === true && cached.status === "success" && (cached.facts as { pulseCount: number }).pulseCount === 3, "a recent answer is served from the cache");
        assert((await store.cachedResult(ip, "greynoise", 12)) === null, "a failure is never cached");
        assert((await store.cachedResult(ip, "otx", 0)) === null, "an answer older than the cache window is not reused");

        /* Budgets count real calls only. */
        const before = await store.callsToday("abuseipdb");

        await store.recordLookup(randomUUID(), ip, who, [make("abuseipdb", "not_configured"), make("otx", "success", { cached: true })]);
        assert((await store.callsToday("abuseipdb")) === before, "an unconfigured service does not use budget");

        const otxBefore = await store.callsToday("otx");

        await store.recordLookup(randomUUID(), ip, who, [make("otx", "success", { cached: true })]);
        assert((await store.callsToday("otx")) === otxBefore, "a cached answer does not use budget");

        await store.recordLookup(randomUUID(), ip, who, [make("otx", "observed_absence")]);
        assert((await store.callsToday("otx")) === otxBefore + 1, "a real call uses budget");

        /* Per-person limit counts lookups, not rows. */
        assert((await store.lookupsLastHour(who)) === 4, `four lookups by this person in the last hour: ${await store.lookupsLastHour(who)}`);
        assert((await store.lookupsLastHour(`${who}-other`)) === 0, "another person's lookups are not counted");

        /* End to end, with the real store and a fake network. */
        const settings = { ...lookupSettings({}), perUserPerHour: 5 };
        let calls = 0;
        const fetchSource = async (source: LookupSourceId) => (calls += 1, make(source, "observed_absence"));

        const first = await runLookup(ip.value, who, settings, { fetchSource });

        assert(!("error" in first) && first.sources.length === 5, "the lookup runs and is recorded");

        const otxCallsBefore = calls;
        const second = await runLookup(ip.value, who, settings, { fetchSource });

        assert("error" in second && second.error === "rate_limited", "the sixth lookup within the hour is refused");
        assert(calls === otxCallsBefore, "a refused lookup calls no service");

        const reused = await runLookup(ip.value, `${who}-b`, settings, { fetchSource });

        assert(!("error" in reused) && reused.sources.every((source) => source.cached) && calls === otxCallsBefore, "another person's identical lookup is served from the cache");

        /* Budget exhaustion through the real ledger. */
        const tight = { ...settings, cacheHours: 0, dailyBudgets: { internetdb: 0, greynoise: 0, abuseipdb: 0, otx: 0, virustotal: 0 } };
        const spent = await runLookup("opmanager.pro", `${who}-c`, tight, { fetchSource });

        assert(!("error" in spent) && spent.sources.every((source) => source.status === "budget_exhausted"), "an exhausted budget is enforced from the database");

        /* Concurrent lookups cannot pass the per-person limit or a budget together (audit P1-E). */
        const slow = async (source: LookupSourceId) => {
            await new Promise((resolve) => setTimeout(resolve, 50));
            return make(source, "observed_absence");
        };
        const uncached = { ...settings, cacheHours: 0, perUserPerHour: 3 };
        const racedPerson = await Promise.all(Array.from({ length: 8 }, () => runLookup(`race-${RUN}.opmanager.pro`, `${who}-race`, uncached, { fetchSource: slow })));
        assert(racedPerson.filter((r) => !("error" in r)).length === 3, `three of eight concurrent lookups by one person run: ${racedPerson.filter((r) => !("error" in r)).length}`);

        let otxCalls = 0;
        const counting = async (source: LookupSourceId) => {
            if (source === "otx") otxCalls += 1;
            return slow(source);
        };
        const otxNow = await store.callsToday("otx");
        const budgeted = { ...settings, cacheHours: 0, perUserPerHour: 100, dailyBudgets: { internetdb: 0, greynoise: 0, abuseipdb: 0, otx: otxNow + 2, virustotal: 0 } };
        const racedBudget = await Promise.all(Array.from({ length: 6 }, (_, i) => runLookup(`budget-${RUN}.opmanager.pro`, `${who}-budget${i}`, budgeted, { fetchSource: counting })));
        assert(otxCalls === 2 && racedBudget.every((r) => !("error" in r)), `two of six concurrent lookups spend the last of the budget: ${otxCalls}`);

        const { rows: leftover } = await db.query("SELECT count(*)::int AS n FROM public.indicator_lookups WHERE requested_by LIKE $1 AND error = ANY($2::text[])", [`${who}%`, [store.RESERVED_CALL_NOTE, "Lookup in progress."]]);
        assert(leftover[0].n === 0, `finished lookups leave no placeholder rows: ${leftover[0].n}`);

        /* IPv6 lookups are recorded and reused like any other. */
        const v6 = `2a0d:5600:24:${(Date.now() % 0xffff).toString(16)}::2`;
        const v6First = await runLookup(v6, `${who}-d`, settings, { fetchSource });
        const v6Calls = calls;
        const v6Again = await runLookup(v6, `${who}-e`, settings, { fetchSource });

        assert(!("error" in v6First) && v6First.type === "ipv6" && v6First.sources.filter((s) => s.status !== "not_applicable").length === 3, "an IPv6 lookup asks the three services that support it, and is recorded");
        assert(!("error" in v6Again) && calls === v6Calls && v6Again.sources.filter((s) => s.status !== "not_applicable").every((s) => s.cached), "an identical IPv6 lookup is served from the cache");

        /* Pruning keeps recent history. */
        await store.pruneLookups();
        assert((await store.lookupsLastHour(who)) >= 4, "pruning keeps recent lookups");

        console.log("✓ Lookups are cached, budgeted, limited per person, and recorded");
        console.log("Indicator lookup database tests PASSED");
    } finally {
        await db.query("DELETE FROM public.indicator_lookups WHERE requested_by LIKE $1", [`${who}%`]).catch(() => undefined);
        await db.end();
    }
}

main().catch((error) => {
    console.error("Indicator lookup database tests FAILED");
    console.error(error);
    process.exitCode = 1;
});
