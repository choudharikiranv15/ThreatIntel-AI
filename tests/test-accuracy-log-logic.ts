/*
 * The accuracy log, offline: what a row holds, that recording never blocks or
 * fails a reply, that a warning sent through two hooks is one row, that old
 * rows are pruned daily, the report's arithmetic, and that only the owner
 * can read it.
 */
import { accuracyReport, buildAccuracyTool, databaseRecorder, toRow } from "../src/verification/accuracy-log.js";
import { registerAnswerGate } from "../src/verification/answer-gate.js";

function assert(condition: unknown, message: string): asserts condition {
    if (!condition) {
        throw new Error(`Assertion failed: ${message}`);
    }
}

const tick = () => new Promise((resolve) => setTimeout(resolve, 5));

async function testRecorder(): Promise<void> {
    /* A row: areas once each, findings short and at most ten. */
    const row = toRow({
        stage: "finalize",
        outcome: "revision_requested",
        findings: Array.from({ length: 12 }, (_, i) => ({ category: i % 2 ? "indicator" as const : "vulnerability" as const, text: `finding ${i}\n${"x".repeat(400)}` })),
    });

    assert(row.findings.length === 10 && row.findings.every((f) => f.length <= 300 && !f.includes("\n")), "findings are capped and flattened");
    assert(JSON.stringify(row.categories) === '["indicator","vulnerability"]', "areas are listed once each");

    /* Writes in the background; a failing database is logged, never thrown. */
    const queries: string[] = [];
    const warnings: string[] = [];
    let now = 1_000_000_000_000;
    let fail = false;
    const record = databaseRecorder(
        { warn: (m) => warnings.push(m) },
        async (text) => {
            queries.push(text);
            if (fail) throw new Error("connection refused at db.internal.example:5432 for user admin");
        },
        () => now,
    );

    record({ stage: "finalize", outcome: "clean", findings: [] });
    await tick();
    assert(queries.filter((q) => q.startsWith("INSERT")).length === 1 && queries.some((q) => q.startsWith("DELETE")), "the first write also prunes");

    record({ stage: "finalize", outcome: "clean", findings: [] });
    await tick();
    assert(queries.filter((q) => q.startsWith("DELETE")).length === 1, "pruning runs at most once a day");

    now += 25 * 60 * 60 * 1000;
    record({ stage: "finalize", outcome: "clean", findings: [] });
    await tick();
    assert(queries.filter((q) => q.startsWith("DELETE")).length === 2, "and again the next day");

    /* The same warning through both delivery hooks is one row; a different one is not. */
    const warned = { stage: "delivery" as const, outcome: "delivered_with_warning" as const, findings: [{ category: "indicator" as const, text: "x is called clean" }] };
    const inserts = () => queries.filter((q) => q.startsWith("INSERT")).length;
    const before = inserts();

    record(warned);
    record(warned);
    record({ ...warned, findings: [{ category: "email" as const, text: "other" }] });
    await tick();
    assert(inserts() - before === 2, "a warning delivered twice is recorded once");

    now += 3 * 60 * 1000;
    record(warned);
    await tick();
    assert(inserts() - before === 3, "the same warning later is a new answer");

    fail = true;
    // The expected database error is captured, so a passing run prints only results.
    const errorLines: string[] = [];
    const realError = console.error;
    console.error = (...args: unknown[]) => void errorLines.push(args.map(String).join(" "));
    try {
        record({ stage: "finalize", outcome: "clean", findings: [] });
        await tick();
    } finally {
        console.error = realError;
    }
    assert(warnings.length === 1 && !/db\.internal|admin|5432/.test(warnings[0]), `a failure is logged without connection details: ${warnings[0]}`);
    assert(errorLines.length === 1 && !/db\.internal|admin|5432/.test(errorLines[0]!), `the system log line has no connection details either: ${errorLines[0]}`);

    /* Through the gate: a throwing recorder never affects the answer. */
    const hooks = new Map<string, (event: unknown, context: unknown) => unknown>();

    registerAnswerGate(
        { logger: { warn: () => undefined }, on: (name: string, h: (e: unknown, c: unknown) => unknown) => hooks.set(name, h) } as never,
        { recordCheck: () => { throw new Error("boom"); } },
    );
    hooks.get("after_tool_call")!(
        { toolName: "threatintel_lookup_indicator", result: { details: { indicator: "185.220.101.47", type: "ipv4", sources: [{ source: "abuseipdb", status: "success", checkedAt: "2026-11-22T10:00:00.000Z", reference: null, facts: { abuseConfidenceScore: 100, totalReports: 3 }, error: null }], summary: { statement: "Reported.", threatReports: ["AbuseIPDB"], knownBenign: [], lowConfidence: [] }, notes: [] } } },
        { sessionKey: "s1" },
    );

    const decision = hooks.get("before_agent_finalize")!({ sessionKey: "s1", sessionId: "s1", stopHookActive: false, lastAssistantMessage: "Nothing about indicators here." }, { sessionKey: "s1" });

    assert(decision === undefined, "a recorder that throws does not change the gate's decision");

    console.log("✓ Checks are recorded in the background, once, briefly, and pruned; failures never reach a reply");
}

async function testReport(): Promise<void> {
    const seen: string[] = [];
    const query = async <T>(text: string, values: unknown[]): Promise<{ rows: T[] }> => {
        seen.push(`${text} ${JSON.stringify(values)}`);

        if (text.includes("GROUP BY outcome")) return { rows: [{ outcome: "clean", n: 45 }, { outcome: "revision_requested", n: 5 }, { outcome: "delivered_with_warning", n: 1 }] as T[] };
        if (text.includes("unnest")) return { rows: [{ category: "indicator", n: 4 }, { category: "vulnerability", n: 2 }] as T[] };
        return { rows: [{ checked_at: new Date("2026-11-22T09:00:00Z"), outcome: "delivered_with_warning", categories: ["indicator"], findings: ["x"] }] as T[] };
    };

    const report = await accuracyReport(30, query);

    assert(report.answersChecked === 50 && report.revisionRate === 10 && report.warningRate === 2, `rates are shares of answers checked: ${JSON.stringify(report)}`);
    assert(report.byCategory.indicator === 4 && report.recent[0].at === "2026-11-22T09:00:00.000Z", "areas and recent findings are reported");
    assert((await accuracyReport(5000, query)).periodDays === 90 && (await accuracyReport(-3, query)).periodDays === 1, "the period is bounded");
    assert(seen.every((q) => !/\$\{|'\s*\+/.test(q)) && seen.some((q) => q.endsWith("[30]")), "the period is passed as a parameter");

    const empty = await accuracyReport(7, async <T>() => ({ rows: [] as T[] }));

    assert(empty.answersChecked === 0 && empty.revisionRate === null, "with nothing checked, rates are null, not zero");

    /* Owner only. */
    const asAnalyst = JSON.parse((await buildAccuracyTool({ senderIsOwner: false }, query).execute("x", {})).content[0].text);
    const asOwner = JSON.parse((await buildAccuracyTool({ senderIsOwner: true }, query).execute("x", { days: 7 })).content[0].text);

    assert(asAnalyst.error === "owner_only" && !/ownerAllowFrom|config/i.test(asAnalyst.message), "analysts are refused without naming configuration");
    assert(asOwner.answersChecked === 50 && asOwner.periodDays === 7, "the owner gets the report");

    console.log("✓ The accuracy report is bounded, parameterised, and for the owner only");
}

async function main(): Promise<void> {
    await testRecorder();
    await testReport();
    console.log("Accuracy log logic tests PASSED");
}

main().catch((error) => {
    console.error("Accuracy log logic tests FAILED");
    console.error(error);
    process.exitCode = 1;
});
