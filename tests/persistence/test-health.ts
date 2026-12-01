/*
 * Service health against real PostgreSQL: events are recorded in the
 * background, the constraints hold, and every number in the owner's report
 * matches the rows written.
 */
import "./test-database-guard.js";
import { databaseHealthRecorder, healthReport, setModelChain } from "../../src/health/health.js";
import { db } from "../../src/persistence/db.js";

function assert(condition: unknown, message: string): asserts condition {
    if (!condition) {
        throw new Error(`Assertion failed: ${message}`);
    }
}

const settle = () => new Promise((resolve) => setTimeout(resolve, 400));

async function main(): Promise<void> {
    const warnings: string[] = [];
    const { rows: [{ last }] } = await db.query<{ last: string }>("SELECT coalesce(max(id), 0)::text AS last FROM public.service_events");

    // Only this test's rows are counted, whatever else the table holds.
    const isolated = <T>(text: string, values: unknown[]) =>
        db.query(text.replaceAll("WHERE kind", `WHERE id > ${Number(last)} AND kind`), values) as unknown as Promise<{ rows: T[] }>;

    try {
        setModelChain(["test/primary-model-x1", "test/fallback-model-x2"]);
        const record = databaseHealthRecorder({ warn: (m) => warnings.push(m) });

        // Three answers: one clean in 10 s, one after a rate-limited call in 100 s, one failed after a timeout.
        record({ kind: "model_call", provider: "test", model: "primary-model-x1", outcome: "completed", errorCategory: null, durationMs: 4000 });
        record({ kind: "answer", provider: "test", model: "primary-model-x1", outcome: "answered", durationMs: 10_000, modelCalls: 1, fallback: false });
        record({ kind: "model_call", provider: "test", model: "primary-model-x1", outcome: "error", errorCategory: "rate_limit", durationMs: 300 });
        record({ kind: "model_call", provider: "test", model: "fallback-model-x2", outcome: "completed", errorCategory: null, durationMs: 6000 });
        record({ kind: "answer", provider: "test", model: "fallback-model-x2", outcome: "answered", durationMs: 100_000, modelCalls: 2, fallback: true });
        record({ kind: "model_call", provider: "test", model: "primary-model-x1", outcome: "error", errorCategory: "timeout", durationMs: 30_000 });
        record({ kind: "answer", provider: null, model: null, outcome: "failed", durationMs: 31_000, modelCalls: 1, fallback: false });
        await settle();

        assert(warnings.length === 0, `recording failed: ${warnings.join("; ")}`);

        const report = await healthReport(1, isolated);
        assert(report.answers.total === 3 && report.answers.failed === 1 && report.answers.withFallback === 1, `answers: ${JSON.stringify(report.answers)}`);
        assert(report.answers.withinTarget === 1 && report.answers.withinTargetRate === 33.3, `within target: ${JSON.stringify(report.answers)}`);
        assert(report.answers.fallbackRate === 50 && report.answers.failureRate === 33.3, "fallback is counted among answered, failure among all");
        assert(report.answers.medianSeconds === 31 && report.answers.slowestSeconds === 100, `times: ${report.answers.medianSeconds} ${report.answers.slowestSeconds}`);

        const primary = report.models.find((m) => m.model === "first-choice model");
        const fallback = report.models.find((m) => m.model === "fallback model 1");
        assert(primary?.calls === 3 && primary.errors === 2 && primary.errorRate === 66.7, `primary: ${JSON.stringify(primary)}`);
        assert(primary.errorsByCategory.rate_limit === 1 && primary.errorsByCategory.timeout === 1 && primary.medianSeconds === 4 && primary.answersFinishedHere === 1, `primary detail: ${JSON.stringify(primary)}`);
        assert(fallback?.calls === 1 && fallback.errors === 0 && fallback.answersFinishedHere === 1 && fallback.medianSeconds === 6, `fallback: ${JSON.stringify(fallback)}`);
        console.log("✓ every number in the report matches the rows written");

        // The table refuses what it is not meant to hold.
        for (const [label, sql] of [
            ["unknown kind", "INSERT INTO public.service_events (kind, outcome, duration_ms) VALUES ('prompt', 'answered', 1)"],
            ["unknown outcome", "INSERT INTO public.service_events (kind, outcome, duration_ms) VALUES ('answer', 'maybe', 1)"],
            ["negative time", "INSERT INTO public.service_events (kind, outcome, duration_ms) VALUES ('answer', 'answered', -1)"],
            ["long text", `INSERT INTO public.service_events (kind, outcome, duration_ms, model) VALUES ('model_call', 'completed', 1, '${"m".repeat(500)}')`],
        ] as const) {
            const refused = await db.query(sql).then(() => false, () => true);
            assert(refused, `the table refuses ${label}`);
        }
        console.log("✓ constraints refuse other kinds, outcomes, negative times and long text");
    } finally {
        await db.query("DELETE FROM public.service_events WHERE id > $1", [last]);
    }

    console.log("Service health database tests PASSED");
}

main()
    .catch((error) => {
        console.error("Service health database tests FAILED");
        console.error(error);
        process.exitCode = 1;
    })
    .finally(() => db.end());
