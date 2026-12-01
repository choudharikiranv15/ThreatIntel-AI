/*
 * The accuracy log against real PostgreSQL: checks are recorded in the
 * background, the constraints hold, and the owner's report counts them.
 */
import "./test-database-guard.js";
import { accuracyReport, databaseRecorder } from "../../src/verification/accuracy-log.js";
import { db } from "../../src/persistence/db.js";

function assert(condition: unknown, message: string): asserts condition {
    if (!condition) {
        throw new Error(`Assertion failed: ${message}`);
    }
}

const MARK = `accuracy-test-${Date.now()}`;

async function settle(): Promise<void> {
    await new Promise((resolve) => setTimeout(resolve, 300));
}

async function main(): Promise<void> {
    const warnings: string[] = [];
    const { rows: [{ last }] } = await db.query<{ last: string }>("SELECT coalesce(max(id), 0)::text AS last FROM public.answer_checks");

    try {
        const before = await accuracyReport(30);
        const record = databaseRecorder({ warn: (m) => warnings.push(m) });

        record({ stage: "finalize", outcome: "clean", findings: [] });
        record({ stage: "finalize", outcome: "clean", findings: [] });
        record({ stage: "finalize", outcome: "revision_requested", findings: [{ category: "vulnerability", text: `${MARK} CVSS base score 9.8 is not in the evidence.` }] });
        record({ stage: "finalize", outcome: "revision_requested", findings: [{ category: "indicator", text: `${MARK} 185.220.101.47 is called clean.` }, { category: "email", text: `${MARK} DMARC pass is wrong.` }] });

        // Background writes can land in any order; the warning is written last on purpose.
        await settle();

        const warned = { stage: "delivery" as const, outcome: "delivered_with_warning" as const, findings: [{ category: "indicator" as const, text: `${MARK} still wrong.` }] };

        // The same warning through both delivery hooks is one row.
        record(warned);
        record(warned);
        await settle();

        assert(warnings.length === 0, `recording succeeded: ${warnings.join(" ")}`);

        const after = await accuracyReport(30);

        assert(after.answersChecked - before.answersChecked === 4, `four answers checked: ${after.answersChecked - before.answersChecked}`);
        assert(after.revisionsRequested - before.revisionsRequested === 2, "two revisions requested");
        assert(after.deliveredWithWarning - before.deliveredWithWarning === 1, "a warning sent through two hooks is counted once");
        assert((after.byCategory.indicator ?? 0) - (before.byCategory.indicator ?? 0) === 2 && (after.byCategory.email ?? 0) - (before.byCategory.email ?? 0) === 1, `areas are counted: ${JSON.stringify(after.byCategory)}`);
        assert(after.recent[0].outcome === "delivered_with_warning" && after.recent[0].findings[0].includes(MARK), "the most recent findings come first");
        assert(after.revisionRate !== null && after.revisionRate > 0, "a rate is given once answers were checked");

        /* The constraints refuse what the log must never hold. */
        const refused = async (sql: string) => db.query(sql).then(() => false, () => true);

        assert(await refused("INSERT INTO public.answer_checks (stage, outcome) VALUES ('finalize', 'fine')"), "an unknown outcome is refused");
        assert(await refused("INSERT INTO public.answer_checks (stage, outcome, categories) VALUES ('finalize', 'clean', ARRAY['secrets'])"), "an unknown area is refused");
        assert(await refused("INSERT INTO public.answer_checks (stage, outcome, findings) VALUES ('finalize', 'clean', ARRAY['1','2','3','4','5','6'])"), "more than five findings are refused");

        const { rows: columns } = await db.query<{ column_name: string }>(
            "SELECT column_name FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'answer_checks' ORDER BY column_name",
        );

        assert(columns.map((c) => c.column_name).join() === "categories,checked_at,findings,id,outcome,stage", "the table has no place for a requester or message text");

        console.log("✓ Evidence checks are recorded in the background and reported to the owner");
        console.log("Accuracy log database tests PASSED");
    } finally {
        // Only this test's rows: the marked ones and its two clean checks.
        await db.query("DELETE FROM public.answer_checks WHERE id > $1::bigint AND array_to_string(findings, ' ') LIKE $2", [last, `%${MARK}%`]).catch(() => undefined);
        await db.query(
            "DELETE FROM public.answer_checks WHERE id IN (SELECT id FROM public.answer_checks WHERE id > $1::bigint AND outcome = 'clean' AND cardinality(findings) = 0 ORDER BY id LIMIT 2)",
            [last],
        ).catch(() => undefined);
        await db.end();
    }
}

main().catch((error) => {
    console.error("Accuracy log database tests FAILED");
    console.error(error);
    process.exitCode = 1;
});
