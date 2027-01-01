/*
 * Analyst feedback against real PostgreSQL: one active mark per analyst per
 * target, withdrawal, counts for team memory, and the owner's review.
 */
import "./test-database-guard.js";
import { databaseFeedbackStore as store, feedbackCounts, MARKS_PER_HOUR } from "../../src/feedback/feedback.js";
import { db } from "../../src/persistence/db.js";

function assert(condition: unknown, message: string): asserts condition {
    if (!condition) {
        throw new Error(`Assertion failed: ${message}`);
    }
}

const TARGET = `203.0.113.${Date.now() % 200}`;
const BY = `feedback-test-${Date.now()}`;

async function main(): Promise<void> {
    try {
        await store.upsert({ about: "indicator", target: TARGET, verdict: "false_positive", reason: "test scanner", markedBy: `${BY}-1` }, MARKS_PER_HOUR);
        await store.upsert({ about: "indicator", target: TARGET, verdict: "confirmed", reason: null, markedBy: `${BY}-1` }, MARKS_PER_HOUR);
        await store.upsert({ about: "indicator", target: TARGET, verdict: "false_positive", reason: "allowlisted", markedBy: `${BY}-2` }, MARKS_PER_HOUR);

        const counts = await feedbackCounts("indicator", TARGET);
        assert(counts.falsePositive === 1 && counts.confirmed === 1 && counts.lastAt !== null, `one active mark per analyst: ${JSON.stringify(counts)}`);
        assert((await store.marksLastHour(`${BY}-1`)) === 2, "both of an analyst's marks count against the hourly limit");

        // Concurrent marks by one analyst cannot pass the hourly limit together (audit P1-E).
        const racer = `${BY}-race`;
        const raced = await Promise.all(Array.from({ length: 6 }, (_, i) =>
            store.upsert({ about: "indicator", target: `198.51.100.${i + 1}`, verdict: "confirmed", reason: null, markedBy: racer }, 3)));
        assert(raced.filter((r) => r === "recorded").length === 3 && (await store.marksLastHour(racer)) === 3, `three of six concurrent marks are recorded: ${raced.join(",")}`);

        // The database itself refuses a second active mark.
        const duplicate = await db.query(
            "INSERT INTO public.analyst_feedback (about, target, verdict, marked_by) VALUES ('indicator', $1, 'confirmed', $2)",
            [TARGET, `${BY}-2`],
        ).then(() => false, () => true);
        assert(duplicate, "a second active mark by the same analyst is refused");

        assert((await store.withdraw("indicator", TARGET, `${BY}-2`)) === 1 && (await store.withdraw("indicator", TARGET, `${BY}-2`)) === 0, "withdraw once");
        const after = await feedbackCounts("indicator", TARGET);
        assert(after.falsePositive === 0 && after.confirmed === 1, `withdrawn marks no longer count: ${JSON.stringify(after)}`);

        const recent = (await store.recent(1)).filter((m) => m.target === TARGET);
        assert(recent.length === 3 && recent.some((m) => m.reason === "allowlisted" && m.withdrawn), `review lists marks with reasons: ${JSON.stringify(recent)}`);
        assert(!JSON.stringify(recent).includes(BY), "the review never says who marked");

        assert((await store.feedItemByUrl("https://never-posted.example/x")) === null, "an unknown article is not a feed post");

        for (const [label, sql] of [
            ["unknown verdict", `INSERT INTO public.analyst_feedback (about, target, verdict, marked_by) VALUES ('indicator', '${TARGET}', 'benign', 'x')`],
            ["unknown subject", `INSERT INTO public.analyst_feedback (about, target, verdict, marked_by) VALUES ('host', '${TARGET}', 'confirmed', 'x')`],
            ["long reason", `INSERT INTO public.analyst_feedback (about, target, verdict, reason, marked_by) VALUES ('indicator', '${TARGET}', 'confirmed', '${"r".repeat(400)}', 'x')`],
        ] as const) {
            assert(await db.query(sql).then(() => false, () => true), `the table refuses ${label}`);
        }

        console.log("✓ one active mark per analyst, withdrawal, counts and review work against PostgreSQL");
    } finally {
        await db.query("DELETE FROM public.analyst_feedback WHERE target = $1 OR marked_by = $2", [TARGET, `${BY}-race`]);
    }

    console.log("Analyst feedback database tests PASSED");
}

main()
    .catch((error) => {
        console.error("Analyst feedback database tests FAILED");
        console.error(error);
        process.exitCode = 1;
    })
    .finally(() => db.end());
