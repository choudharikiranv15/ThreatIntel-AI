/**
 * Service health (roadmap phase 1): model calls and answers are recorded with
 * outcome and time only; the owner's report names models by their place in the
 * chain, so the disclosure guard never has to withhold it.
 */

import {
    buildHealthTool,
    databaseHealthRecorder,
    healthReport,
    modelChainFrom,
    modelLabel,
    registerHealthLog,
    setModelChain,
    TARGET_SECONDS,
    type HealthEvent,
} from "../src/health/health.js";
import { findDisclosures } from "../src/verification/disclosure-guard.js";

const failures: string[] = [];
const assert = (condition: boolean, message: string) => { if (!condition) failures.push(message); };

const CHAIN = ["openrouter/google/gemini-3.5-flash", "openrouter/google/gemini-3.5-flash-lite", "openrouter/nvidia/nemotron-ultra-253b"];

/* 1. Hooks: a rate-limited call followed by a good one is one answer with a fallback. */
{
    const handlers = new Map<string, (event: never, context: never) => unknown>();
    const events: HealthEvent[] = [];
    registerHealthLog({ on: (hook, handler) => void handlers.set(hook, handler) }, (event) => events.push(event));

    const call = handlers.get("model_call_ended")!;
    const end = handlers.get("agent_end")!;
    assert(handlers.has("model_call_ended") && handlers.has("agent_end"), "both hooks registered");

    call({ runId: "r1", provider: "openrouter", model: "google/gemini-3.5-flash", outcome: "error", errorCategory: "rate_limit", durationMs: 812, prompt: "secret question" } as never, { trigger: "user" } as never);
    call({ runId: "r1", provider: "openrouter", model: "google/gemini-3.5-flash-lite", outcome: "completed", durationMs: 4100.6 } as never, {} as never);
    end({ runId: "r1", success: true, durationMs: 61_250, messages: [{ role: "user", content: "who is jsmith" }] } as never, { runId: "r1", trigger: "user" } as never);

    const [first, second, answer] = events;
    assert(first?.kind === "model_call" && first.outcome === "error" && first.errorCategory === "rate_limit" && first.durationMs === 812, `failed call: ${JSON.stringify(first)}`);
    assert(second?.kind === "model_call" && second.outcome === "completed" && second.errorCategory === null && second.durationMs === 4101, `completed call: ${JSON.stringify(second)}`);
    assert(answer?.kind === "answer" && answer.outcome === "answered" && answer.fallback === true && answer.modelCalls === 2 && answer.model === "google/gemini-3.5-flash-lite", `answer: ${JSON.stringify(answer)}`);
    assert(!JSON.stringify(events).includes("secret question") && !JSON.stringify(events).includes("jsmith"), "no prompt or message text is recorded");

    // A clean answer has no fallback; a failed one is not a fallback either.
    call({ runId: "r2", provider: "openrouter", model: "google/gemini-3.5-flash", outcome: "completed", durationMs: 3000 } as never, {} as never);
    end({ runId: "r2", success: true, durationMs: 9000 } as never, { trigger: "user" } as never);
    call({ runId: "r3", provider: "openrouter", model: "google/gemini-3.5-flash", outcome: "error", errorCategory: "timeout", durationMs: 30000 } as never, {} as never);
    end({ runId: "r3", success: false, durationMs: 31000 } as never, { trigger: "user" } as never);
    const answers = events.filter((e) => e.kind === "answer");
    assert(answers[1]?.kind === "answer" && answers[1].fallback === false && answers[1].outcome === "answered", "clean answer, no fallback");
    assert(answers[2]?.kind === "answer" && answers[2].fallback === false && answers[2].outcome === "failed", "failed answer is a failure, not a fallback");

    // Heartbeats and scheduled jobs are not answers to anyone.
    const before = events.length;
    end({ runId: "r4", success: true, durationMs: 500 } as never, { trigger: "heartbeat" } as never);
    end({ runId: "r5", success: true, durationMs: 500 } as never, { trigger: "cron" } as never);
    assert(events.length === before, "background runs are not counted as answers");
    console.log("✓ model calls and answers are recorded with outcome and time only; fallbacks are detected per run");
}

/* 2. The recorder writes in the background, clips names, prunes daily, and never throws. */
{
    const queries: Array<{ text: string; values: unknown[] }> = [];
    const warnings: string[] = [];
    let clock = 100_000_000;
    const record = databaseHealthRecorder({ warn: (m) => warnings.push(m) }, async (text, values) => void queries.push({ text, values }), () => clock);

    record({ kind: "model_call", provider: "openrouter", model: "x".repeat(300) + "'; drop table", outcome: "error", errorCategory: "rate limit!", durationMs: -5 });
    clock += 60_000;
    record({ kind: "answer", provider: null, model: null, outcome: "answered", durationMs: 1234.4, modelCalls: 1, fallback: false });
    await new Promise((resolve) => setTimeout(resolve, 10));

    const inserts = queries.filter((q) => q.text.includes("INSERT"));
    const prunes = queries.filter((q) => q.text.includes("DELETE"));
    const [callRow, answerRow] = inserts.map((q) => q.values);
    assert(inserts.length === 2 && prunes.length === 1, `two inserts and one prune: ${queries.length}`);
    assert(typeof callRow?.[2] === "string" && (callRow[2] as string).length === 120 && !(callRow[2] as string).includes("'"), "model name clipped and stripped of quotes");
    assert(callRow?.[4] === "rate_limit_" && callRow?.[5] === 0, `category cleaned and negative time zeroed: ${JSON.stringify(callRow)}`);
    assert(answerRow?.[0] === "answer" && answerRow?.[5] === 1234 && answerRow?.[6] === 1 && answerRow?.[7] === false, `answer row: ${JSON.stringify(answerRow)}`);

    const failing = databaseHealthRecorder({ warn: (m) => warnings.push(m) }, async () => { throw new Error("password authentication failed for user admin at db.internal.example"); });
    // The expected database error is captured, so a passing run prints only results.
    const errorLines: string[] = [];
    const realError = console.error;
    console.error = (...args: unknown[]) => void errorLines.push(args.map(String).join(" "));
    try {
        failing({ kind: "answer", provider: null, model: null, outcome: "failed", durationMs: 1, modelCalls: 0, fallback: false });
        await new Promise((resolve) => setTimeout(resolve, 10));
    } finally {
        console.error = realError;
    }
    assert(errorLines.length === 1 && !errorLines[0]!.includes("db.internal.example") && !errorLines[0]!.includes("admin"), `the system log line has no connection details: ${errorLines[0]}`);
    assert(warnings.length === 1 && !warnings[0]!.includes("db.internal.example"), `failure is logged safely: ${warnings[0]}`);
    console.log("✓ the recorder clips names, prunes once a day, and logs failures without details");
}

/* 3. Model labels come from the configured chain, never the model's name. */
{
    const chain = modelChainFrom({ agents: { defaults: { model: { primary: CHAIN[0], fallbacks: CHAIN.slice(1) } } } });
    assert(JSON.stringify(chain) === JSON.stringify(CHAIN), `chain: ${chain}`);
    assert(modelChainFrom({ agents: { defaults: { model: "openrouter/a/b" } } }).length === 1 && modelChainFrom(undefined).length === 0, "string and missing chains");
    assert(modelLabel("openrouter", "google/gemini-3.5-flash", CHAIN) === "first-choice model", "primary label");
    assert(modelLabel("openrouter", "google/gemini-3.5-flash-lite", CHAIN) === "fallback model 1", "first fallback label");
    assert(modelLabel("openrouter", "nvidia/nemotron-ultra-253b", CHAIN) === "fallback model 2", "second fallback label");
    assert(modelLabel("mistral", "mistral-small", CHAIN) === "a model outside the configured chain", "unknown model label");
    console.log("✓ models are labelled by their place in the chain");
}

/* 4. The report: rates from the counts, labels instead of names, owner only. */
{
    setModelChain(CHAIN);
    const fake = async <T>(text: string, values: unknown[]): Promise<{ rows: T[] }> => {
        assert(values[0] === 7 || values[0] === 30, `period passed as a parameter: ${values[0]}`);

        if (text.includes("kind = 'answer' AND") && text.includes("percentile_disc")) {
            assert(values[1] === TARGET_SECONDS * 1000, "target passed in milliseconds");
            return { rows: [{ total: 16, failed: 1, fallback: 15, within: 6, p50: 104_000, p95: 230_400, max: 235_000 }] as T[] };
        }
        if (text.includes("GROUP BY provider, model ORDER BY")) {
            return { rows: [
                { provider: "openrouter", model: "google/gemini-3.5-flash", calls: 20, errors: 20, p50: null },
                { provider: "openrouter", model: "google/gemini-3.5-flash-lite", calls: 16, errors: 1, p50: 9_500 },
            ] as T[] };
        }
        if (text.includes("error_category AS category")) {
            return { rows: [
                { provider: "openrouter", model: "google/gemini-3.5-flash", category: "rate_limit", n: 19 },
                { provider: "openrouter", model: "google/gemini-3.5-flash", category: "timeout", n: 1 },
                { provider: "openrouter", model: "google/gemini-3.5-flash-lite", category: "timeout", n: 1 },
            ] as T[] };
        }
        return { rows: [{ provider: "openrouter", model: "google/gemini-3.5-flash-lite", n: 15 }] as T[] };
    };

    const report = await healthReport(7, fake);
    assert(report.answers.total === 16 && report.answers.failureRate === 6.3, `failure rate: ${report.answers.failureRate}`);
    assert(report.answers.fallbackRate === 100 && report.answers.withinTargetRate === 37.5, `fallback ${report.answers.fallbackRate}, within ${report.answers.withinTargetRate}`);
    assert(report.answers.medianSeconds === 104 && report.answers.p95Seconds === 230.4 && report.answers.slowestSeconds === 235, "seconds");
    const [primary, lite] = report.models;
    assert(primary?.model === "first-choice model" && primary.errorRate === 100 && primary.errorsByCategory.rate_limit === 19 && primary.medianSeconds === null, `primary: ${JSON.stringify(primary)}`);
    assert(lite?.model === "fallback model 1" && lite.answersFinishedHere === 15 && lite.medianSeconds === 9.5, `fallback: ${JSON.stringify(lite)}`);

    const text = JSON.stringify(report);
    const disclosed = findDisclosures(text, { secrets: [], names: [], models: [...CHAIN, "gemini-3.5-flash", "gemini-3.5-flash-lite"] });
    assert(!text.includes("gemini") && !text.includes("openrouter") && disclosed.length === 0, `report passes the disclosure guard: ${disclosed}`);

    const empty = await healthReport(99, async <T>() => ({ rows: [] as T[] }));
    assert(empty.periodDays === 30 && empty.answers.total === 0 && empty.answers.failureRate === null && empty.models.length === 0, "an empty period has null rates, capped at 30 days");

    const analyst = await buildHealthTool({ senderIsOwner: false }, fake).execute("t", { days: 7 });
    assert(analyst.details.includes("owner_only") && !analyst.details.includes("first-choice"), "analysts get owner_only");
    const owner = await buildHealthTool({ senderIsOwner: true }, fake).execute("t", { days: 7 });
    assert(owner.details.includes("fallback model 1"), "the owner gets the report");
    console.log("✓ the report gives rates from the counts, names no model, and is owner only");
}

if (failures.length > 0) {
    console.error("\n❌ Health logic tests FAILED\n");
    for (const failure of failures) console.error(`  - ${failure}`);
    process.exitCode = 1;
} else {
    console.log("\nHealth logic tests PASSED");
}
