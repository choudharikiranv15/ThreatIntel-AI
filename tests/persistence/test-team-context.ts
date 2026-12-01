/*
 * Correlation against real PostgreSQL: the queries read the team's records
 * for a CVE and for a host's listed CVEs, and count exactly what was written.
 */
import "./test-database-guard.js";
import { randomUUID } from "node:crypto";

import { cveTeamContext, relatedCves } from "../../src/correlation/team-context.js";
import { db } from "../../src/persistence/db.js";

function assert(condition: unknown, message: string): asserts condition {
    if (!condition) {
        throw new Error(`Assertion failed: ${message}`);
    }
}

const CVE = "CVE-2099-0101";
const OTHER = "CVE-2099-0102";
const MARK = `context-test-${Date.now()}`;
const lookupId = randomUUID();

async function main(): Promise<void> {
    try {
        await db.query(
            `INSERT INTO public.feed_items (item_key, source, title, url, published_at, cves, iocs, priority, confidence, content_hash, state, last_published_at, expires_at)
             VALUES ($1, 'cisa-kev', 'KEV: test product', 'https://example.org/kev', now() - interval '2 days', $2, '[]', 'P1', 'high', 'h', 'published', now(), now() + interval '30 days'),
                    ($3, 'unit42', 'Research naming it', 'https://example.org/r', now() - interval '1 day', $2, $4::jsonb, 'P2', 'medium', 'h', 'queued', null, now() + interval '30 days')`,
            [`${MARK}-kev`, [CVE], `${MARK}-research`, JSON.stringify([{ type: "ipv4", value: "185.220.101[.]249" }, { type: "domain", value: "never-looked.xyz" }])],
        );
        await db.query("INSERT INTO public.watchlist (target) VALUES ($1)", [CVE]);
        const { rows: [shown] } = await db.query<{ id: string }>(
            "INSERT INTO public.investigations (target, target_type, investigation_type, status) VALUES ($1, 'cve', 'vulnerability', 'confirmed'), ($1, 'cve', 'vulnerability', 'confirmed') RETURNING id",
            [CVE],
        );
        await db.query(
            "INSERT INTO public.indicator_lookups (lookup_id, indicator, indicator_type, source, status, requested_by) VALUES ($1, '185.220.101.249', 'ipv4', 'otx', 'observed_absence', $2)",
            [lookupId, MARK],
        );

        const context = await cveTeamContext(CVE, { excludeInvestigationId: shown!.id });
        assert(context !== null && context.feedArticles.length === 2, `two articles: ${JSON.stringify(context)}`);
        assert(context.feedArticles[0]!.title === "Research naming it" && context.feedArticles[0]!.posted === false && context.feedArticles[0]!.indicators === 2, "newest first, with its indicators");
        assert(context.feedArticles[1]!.posted === true, "the posted KEV item");
        assert(context.indicatorsLookedUp.join(",") === "185.220.101.249", `only the looked-up indicator: ${context.indicatorsLookedUp}`);
        assert(context.watchlist?.watched === true && context.watchlist.changeAlerts === 0, "watched, no alerts");
        assert(context.previousInvestigations.count === 1, `the shown investigation is not counted: ${context.previousInvestigations.count}`);

        const related = await relatedCves([CVE, OTHER, "not-a-cve"]);
        assert(related.length === 1 && related[0]!.cve === CVE && related[0]!.inKev && related[0]!.watched && related[0]!.postedInFeed, `related: ${JSON.stringify(related)}`);
        assert((await relatedCves([])).length === 0, "nothing to check");
        console.log("✓ a CVE's and a host's records are read and counted exactly");
    } finally {
        await db.query("DELETE FROM public.feed_items WHERE item_key LIKE $1", [`${MARK}%`]);
        await db.query("DELETE FROM public.watchlist WHERE target = $1", [CVE]);
        await db.query("DELETE FROM public.investigations WHERE target = $1", [CVE]);
        await db.query("DELETE FROM public.indicator_lookups WHERE lookup_id = $1", [lookupId]);
    }

    console.log("Correlation database tests PASSED");
}

main()
    .catch((error) => {
        console.error("Correlation database tests FAILED");
        console.error(error);
        process.exitCode = 1;
    })
    .finally(() => db.end());
