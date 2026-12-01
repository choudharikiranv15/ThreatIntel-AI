/*
 * The activity report against real PostgreSQL: every number in it changes by
 * exactly the records written, and owner-only sections stay with the owner.
 */
import "./test-database-guard.js";
import { randomUUID } from "node:crypto";

import { activityReport, type ActivityReport } from "../../src/report/weekly.js";
import { db } from "../../src/persistence/db.js";

function assert(condition: unknown, message: string): asserts condition {
    if (!condition) {
        throw new Error(`Assertion failed: ${message}`);
    }
}

const MARK = `report-test-${Date.now()}`;
const CVE_A = "CVE-2099-0001";
const CVE_B = "CVE-2099-0002";
const lookupA = randomUUID();
const lookupB = randomUUID();

async function feedItem(key: string, priority: string, stateReason: string | null): Promise<void> {
    await db.query(
        `INSERT INTO public.feed_items (item_key, source, title, url, cves, priority, confidence, content_hash, state, state_reason, last_published_at, expires_at)
         VALUES ($1, 'cisa-kev', $2, $3, $4, $5, 'high', 'h', 'published', $6, now(), now() + interval '30 days')`,
        [key, `${MARK} ${key}`, `https://example.org/${key}`, [CVE_A], priority, stateReason],
    );
}

async function main(): Promise<void> {
    const before = await activityReport(7, true);

    try {
        await feedItem(`${MARK}-p1`, "P1", null);
        await feedItem(`${MARK}-p2`, "P2", null);
        await feedItem(`${MARK}-p3`, "P3", null);
        await feedItem(`${MARK}-kev1`, "P3", "listed in the CISA KEV digest");
        await feedItem(`${MARK}-kev2`, "P3", "listed in the CISA KEV digest");

        for (const target of [CVE_A, CVE_A, CVE_B]) {
            await db.query("INSERT INTO public.investigations (target, target_type, investigation_type, status) VALUES ($1, 'cve', 'vulnerability', 'confirmed')", [target]);
        }

        // Two lookups of two indicators; only the AbuseIPDB-reported one counts as reported.
        const row = (lookup: string, indicator: string, source: string, facts: unknown) =>
            db.query(
                "INSERT INTO public.indicator_lookups (lookup_id, indicator, indicator_type, source, status, facts, requested_by) VALUES ($1, $2, 'ipv4', $3, 'success', $4, $5)",
                [lookup, indicator, source, JSON.stringify(facts), MARK],
            );
        await row(lookupA, "185.220.101.250", "abuseipdb", { abuseConfidenceScore: 100, totalReports: 5 });
        await row(lookupA, "185.220.101.250", "greynoise", { classification: "unknown" });
        await row(lookupB, "185.220.101.251", "abuseipdb", { abuseConfidenceScore: 0, totalReports: 3 });
        await row(lookupB, "185.220.101.251", "virustotal", { malicious: "many" });

        await db.query("INSERT INTO public.analyst_feedback (about, target, verdict, reason, marked_by) VALUES ('indicator', '185.220.101.250', 'confirmed', null, $1)", [MARK]);
        await db.query("INSERT INTO public.service_events (kind, outcome, duration_ms) VALUES ('answer', 'answered', 30000), ('answer', 'answered', 200000), ('answer', 'failed', 1000)");

        const after = await activityReport(7, true);
        const delta = (pick: (r: ActivityReport) => number) => pick(after) - pick(before);

        assert(delta((r) => r.feed.posts) === 3, `three posts: ${delta((r) => r.feed.posts)}`);
        assert(delta((r) => r.feed.byPriority.P1 ?? 0) === 1 && delta((r) => r.feed.byPriority.P2 ?? 0) === 1 && delta((r) => r.feed.byPriority.P3 ?? 0) === 1, "one post of each priority");
        assert(delta((r) => r.feed.kevDigestItems) === 2, "digest items are counted apart from posts");
        assert(after.feed.highlights.some((h) => h.title.endsWith("-p1") && h.cves.includes(CVE_A) && h.url.endsWith("-p1")), "P1 and P2 posts are listed with their links");
        assert(!after.feed.highlights.some((h) => h.title.includes("-kev") || h.title.endsWith("-p3")), "digest items and P3 posts are not highlighted");
        assert(delta((r) => r.investigations.total) === 3 && delta((r) => r.investigations.distinctTargets) === 2, "investigations and distinct CVEs");
        assert(after.investigations.mostInvestigated.some((m) => m.target === CVE_A && m.link === `https://nvd.nist.gov/vuln/detail/${CVE_A}`), "investigated CVEs link to NVD");
        assert(delta((r) => r.lookups.lookups) === 2 && delta((r) => r.lookups.distinctIndicators) === 2, "lookups and indicators");
        assert(delta((r) => r.lookups.reportedIndicators) === 1, "only the reported indicator counts, and a non-numeric value never breaks the count");
        assert(delta((r) => r.feedback?.confirmed ?? 0) === 1, "feedback");
        assert(delta((r) => r.health?.answers ?? 0) === 3 && delta((r) => r.health?.failed ?? 0) === 1 && delta((r) => r.health?.withinTarget ?? 0) === 1, "health for the owner");
        assert(after.text.includes("**Threat feed:**") && !after.text.includes(MARK.slice(0, 6) + "x"), "the text is rendered");
        console.log("✓ every number in the report changes by exactly the records written");

        const analyst = await activityReport(7, false);
        assert(analyst.accuracy === undefined && analyst.health === undefined && !analyst.text.includes("Service health"), "accuracy and health are for the owner only");
        assert(!JSON.stringify(after).includes(MARK + "\"") && !JSON.stringify(after).includes("requested_by"), "who did what is never in the report");
        console.log("✓ owner-only sections stay with the owner, and no person is named");
    } finally {
        await db.query("DELETE FROM public.feed_items WHERE item_key LIKE $1", [`${MARK}%`]);
        await db.query("DELETE FROM public.investigations WHERE target = ANY($1)", [[CVE_A, CVE_B]]);
        await db.query("DELETE FROM public.indicator_lookups WHERE lookup_id = ANY($1::uuid[])", [[lookupA, lookupB]]);
        await db.query("DELETE FROM public.analyst_feedback WHERE marked_by = $1", [MARK]);
        await db.query("DELETE FROM public.service_events WHERE kind = 'answer' AND duration_ms IN (30000, 200000, 1000) AND at > now() - interval '1 hour'");
    }

    console.log("Activity report database tests PASSED");
}

main()
    .catch((error) => {
        console.error("Activity report database tests FAILED");
        console.error(error);
        process.exitCode = 1;
    })
    .finally(() => db.end());
