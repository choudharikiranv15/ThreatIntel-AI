import { Type } from "typebox";

import { db, safeDatabaseError } from "../persistence/db.js";
import { toToolText } from "../tool-result.js";

/*
 * Service health. Every model call and every answer is recorded with its
 * outcome and time, so the owner can see how often a model failed or was
 * rate-limited, how often an answer needed a second model, and how long
 * answers take. No requester, conversation, prompt, or message text is stored.
 * Recording never delays or fails a reply.
 */

export type ModelCallEvent = {
    kind: "model_call";
    provider: string;
    model: string;
    outcome: "completed" | "error";
    errorCategory: string | null;
    durationMs: number;
};

export type AnswerEvent = {
    kind: "answer";
    provider: string | null;
    model: string | null;
    outcome: "answered" | "failed";
    durationMs: number;
    modelCalls: number;
    /** An earlier model call in the same answer failed, so another was tried. */
    fallback: boolean;
};

export type HealthEvent = ModelCallEvent | AnswerEvent;
export type HealthRecorder = (event: HealthEvent) => void;

const RETENTION_DAYS = 90;
const PRUNE_EVERY_MS = 24 * 60 * 60 * 1000;
/** Answers within this time meet the reliability target. */
export const TARGET_SECONDS = 90;

const clip = (value: unknown, max: number): string | null =>
    typeof value === "string" && value.trim() ? value.trim().replace(/[^\w./:@+-]/g, "_").slice(0, max) : null;

const millis = (value: unknown): number =>
    typeof value === "number" && Number.isFinite(value) && value >= 0 ? Math.min(Math.round(value), 2_147_000_000) : 0;

type Query = (text: string, values: unknown[]) => Promise<unknown>;

export function databaseHealthRecorder(
    logger: { warn: (message: string) => void },
    query: Query = (text, values) => db.query(text, values),
    now: () => number = Date.now,
): HealthRecorder {
    let lastPrune = 0;

    return (event) => {
        const at = now();
        const write = async () => {
            await query(
                `INSERT INTO public.service_events (kind, provider, model, outcome, error_category, duration_ms, model_calls, fallback)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
                event.kind === "model_call"
                    ? [event.kind, clip(event.provider, 80), clip(event.model, 120), event.outcome, clip(event.errorCategory, 60), millis(event.durationMs), null, null]
                    : [event.kind, clip(event.provider, 80), clip(event.model, 120), event.outcome, null, millis(event.durationMs), event.modelCalls, event.fallback],
            );

            if (at - lastPrune >= PRUNE_EVERY_MS) {
                lastPrune = at;
                await query(`DELETE FROM public.service_events WHERE at < now() - interval '${RETENTION_DAYS} days'`, []);
            }
        };

        write().catch((error) => logger.warn(`threatintel health log: ${safeDatabaseError("Recording service health", error)}`));
    };
}

type HookApi = {
    on: (hook: string, handler: (event: never, context: never) => unknown) => void;
};

type ModelCallEnded = { runId?: string; provider?: string; model?: string; durationMs?: number; outcome?: string; errorCategory?: string; failureKind?: string };
type AgentEnd = { runId?: string; success?: boolean; durationMs?: number; modelIterations?: number };
type AgentContext = { runId?: string; modelProviderId?: string; modelId?: string; trigger?: string; channel?: string };

/**
 * Hooks that record model calls and answers. Model calls are grouped by run,
 * so an answer knows whether it fell back to another model. Only runs that
 * answer a chat message are counted as answers; scheduled jobs are not.
 */
export function registerHealthLog(api: HookApi, record: HealthRecorder, now: () => number = Date.now): void {
    const runs = new Map<string, { errors: number; calls: number; last: { provider: string; model: string } | null; at: number }>();

    const forget = () => {
        const cutoff = now() - 30 * 60 * 1000;

        for (const [id, run] of runs) if (run.at < cutoff) runs.delete(id);
    };

    api.on("model_call_ended", ((event: ModelCallEnded, context: AgentContext) => {
        const outcome = event.outcome === "completed" ? "completed" : "error";
        const provider = event.provider ?? "unknown";
        const model = event.model ?? "unknown";

        record({
            kind: "model_call",
            provider,
            model,
            outcome,
            errorCategory: outcome === "error" ? (event.errorCategory ?? event.failureKind ?? "unknown") : null,
            durationMs: millis(event.durationMs),
        });

        const runId = event.runId ?? context?.runId;

        if (!runId) return;
        forget();

        const run = runs.get(runId) ?? { errors: 0, calls: 0, last: null, at: now() };
        run.calls += 1;
        if (outcome === "error") run.errors += 1;
        else run.last = { provider, model };
        runs.set(runId, run);
    }) as never);

    api.on("agent_end", ((event: AgentEnd, context: AgentContext) => {
        const runId = event.runId ?? context?.runId;
        const run = runId ? runs.get(runId) : undefined;

        if (runId) runs.delete(runId);

        // Heartbeats, cron jobs and other background runs are not answers to anyone.
        if (context?.trigger && context.trigger !== "user") return;

        const success = event.success === true;

        record({
            kind: "answer",
            provider: run?.last?.provider ?? context?.modelProviderId ?? null,
            model: run?.last?.model ?? context?.modelId ?? null,
            outcome: success ? "answered" : "failed",
            durationMs: millis(event.durationMs),
            modelCalls: run?.calls ?? (typeof event.modelIterations === "number" ? event.modelIterations : 0),
            fallback: success && (run?.errors ?? 0) > 0,
        });
    }) as never);
}

/* --------------------------------- Report --------------------------------- */

/*
 * Chat replies may not name the AI models (the disclosure guard withholds
 * them), so the report names each model by its place in the configured chain.
 * The stored rows keep the real names for the administrator's own queries.
 */
let modelChain: string[] = [];

export function modelChainFrom(config: unknown): string[] {
    const model = (config as { agents?: { defaults?: { model?: unknown } } } | undefined)?.agents?.defaults?.model;

    if (typeof model === "string") return [model];
    if (!model || typeof model !== "object") return [];

    const { primary, fallbacks } = model as { primary?: unknown; fallbacks?: unknown };

    return [primary, ...(Array.isArray(fallbacks) ? fallbacks : [])].filter((ref): ref is string => typeof ref === "string" && ref.length > 0);
}

export function setModelChain(chain: string[]): void {
    modelChain = [...chain];
}

export function modelLabel(provider: string | null, model: string | null, chain: string[] = modelChain): string {
    const ref = `${provider ?? ""}/${model ?? ""}`;
    const index = chain.findIndex((entry) => entry === ref || (model !== null && (entry === model || entry.endsWith(`/${model}`))));

    if (index === 0) return "first-choice model";
    if (index > 0) return `fallback model ${index}`;
    return "a model outside the configured chain";
}

export type HealthReport = {
    periodDays: number;
    answers: {
        total: number;
        failed: number;
        failureRate: number | null;
        /** Answers that needed another model after one failed or was rate-limited. */
        withFallback: number;
        fallbackRate: number | null;
        medianSeconds: number | null;
        p95Seconds: number | null;
        slowestSeconds: number | null;
        withinTarget: number;
        withinTargetRate: number | null;
        targetSeconds: number;
    };
    models: Array<{
        /** The model's place in the configured chain, never its name. */
        model: string;
        calls: number;
        errors: number;
        errorRate: number | null;
        medianSeconds: number | null;
        errorsByCategory: Record<string, number>;
        answersFinishedHere: number;
    }>;
    notes: string[];
};

type AnswerRow = { total: number; failed: number; fallback: number; within: number; p50: number | null; p95: number | null; max: number | null };
type ModelRow = { provider: string | null; model: string | null; calls: number; errors: number; p50: number | null };
type CategoryRow = { provider: string | null; model: string | null; category: string | null; n: number };
type FinishRow = { provider: string | null; model: string | null; n: number };

const percent = (n: number, of: number) => (of > 0 ? Math.round((n / of) * 1000) / 10 : null);
const seconds = (ms: number | null) => (ms === null || ms === undefined ? null : Math.round(Number(ms) / 100) / 10);

export async function healthReport(
    days: number,
    query: <T>(text: string, values: unknown[]) => Promise<{ rows: T[] }> = (text, values) => db.query(text, values) as never,
): Promise<HealthReport> {
    const period = Math.min(30, Math.max(1, Math.trunc(days) || 7));
    const since = "at > now() - make_interval(days => $1::int)";

    const { rows: [answers] } = await query<AnswerRow>(
        `SELECT count(*)::int AS total,
                count(*) FILTER (WHERE outcome = 'failed')::int AS failed,
                count(*) FILTER (WHERE fallback)::int AS fallback,
                count(*) FILTER (WHERE outcome = 'answered' AND duration_ms <= $2)::int AS within,
                percentile_disc(0.5) WITHIN GROUP (ORDER BY duration_ms) AS p50,
                percentile_disc(0.95) WITHIN GROUP (ORDER BY duration_ms) AS p95,
                max(duration_ms) AS max
           FROM public.service_events WHERE kind = 'answer' AND ${since}`,
        [period, TARGET_SECONDS * 1000],
    );
    const models = await query<ModelRow>(
        `SELECT provider, model, count(*)::int AS calls,
                count(*) FILTER (WHERE outcome = 'error')::int AS errors,
                percentile_disc(0.5) WITHIN GROUP (ORDER BY duration_ms) FILTER (WHERE outcome = 'completed') AS p50
           FROM public.service_events WHERE kind = 'model_call' AND ${since}
          GROUP BY provider, model ORDER BY calls DESC, provider, model LIMIT 12`,
        [period],
    );
    const categories = await query<CategoryRow>(
        `SELECT provider, model, error_category AS category, count(*)::int AS n
           FROM public.service_events WHERE kind = 'model_call' AND outcome = 'error' AND ${since}
          GROUP BY provider, model, error_category`,
        [period],
    );
    const finishes = await query<FinishRow>(
        `SELECT provider, model, count(*)::int AS n
           FROM public.service_events WHERE kind = 'answer' AND outcome = 'answered' AND ${since}
          GROUP BY provider, model`,
        [period],
    );

    const a = answers ?? { total: 0, failed: 0, fallback: 0, within: 0, p50: null, p95: null, max: null };
    const answered = a.total - a.failed;
    const same = (row: { provider: string | null; model: string | null }, m: ModelRow) => row.provider === m.provider && row.model === m.model;

    return {
        periodDays: period,
        answers: {
            total: a.total,
            failed: a.failed,
            failureRate: percent(a.failed, a.total),
            withFallback: a.fallback,
            fallbackRate: percent(a.fallback, answered),
            medianSeconds: seconds(a.p50),
            p95Seconds: seconds(a.p95),
            slowestSeconds: seconds(a.max),
            withinTarget: a.within,
            withinTargetRate: percent(a.within, a.total),
            targetSeconds: TARGET_SECONDS,
        },
        models: models.rows.map((m) => ({
            model: modelLabel(m.provider, m.model),
            calls: m.calls,
            errors: m.errors,
            errorRate: percent(m.errors, m.calls),
            medianSeconds: seconds(m.p50),
            errorsByCategory: Object.fromEntries(categories.rows.filter((c) => same(c, m)).map((c) => [c.category ?? "unknown", c.n])),
            answersFinishedHere: finishes.rows.find((f) => same(f, m))?.n ?? 0,
        })),
        notes: [
            "Answer time runs from the start of the agent's work to its reply; Discord delivery and queueing before the agent starts are not included.",
            "Answers given straight from the evidence, without an AI model, are not counted here.",
            "A fallback means a model call failed or was rate-limited and the answer came from another model.",
            "Models are named by their place in the configured chain: the first-choice model, then fallback model 1, 2 and so on.",
            "Only outcomes and times are kept, for 90 days; no requester, prompt or message text is stored.",
        ],
    };
}

export const HEALTH_TOOL_DEFINITION = {
    name: "threatintel_health_report",
    label: "ThreatIntel Health Report",
    description: [
        "Report the service's reliability over the last days (default 7, at most 30): how many answers there were, how many failed, how many needed another AI model after one failed or was rate-limited, answer times (median, 95th percentile, slowest, share within the target), and for each model its calls, error rate by category and median time.",
        "Administrator only. If the result says owner_only, say only the administrator can see this report.",
        "Give the numbers as returned; a rate is null when there was nothing to count. Refer to models only as the result labels them (first-choice model, fallback model 1); never name a model or provider.",
    ].join(" "),
    parameters: Type.Object({
        days: Type.Optional(Type.Integer({ minimum: 1, maximum: 30, description: "How many days back to report. Default 7." })),
    }),
} as const;

const OWNER_ONLY = { error: "owner_only", message: "Only the bot's administrator can see the health report." };

export function buildHealthTool(context: { senderIsOwner?: boolean }, query?: Parameters<typeof healthReport>[1]) {
    return {
        ...HEALTH_TOOL_DEFINITION,
        execute: async (_id: string, params: { days?: unknown }) => {
            const reply = (value: unknown) => {
                const text = toToolText(value);

                return { content: [{ type: "text" as const, text }], details: text };
            };

            if (context.senderIsOwner !== true) return reply(OWNER_ONLY);

            try {
                return reply(await healthReport(typeof params.days === "number" ? params.days : 7, query));
            } catch (error) {
                throw new Error(safeDatabaseError("Reading service health", error));
            }
        },
    };
}
