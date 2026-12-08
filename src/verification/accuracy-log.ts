import { createHash } from "node:crypto";

import { Type } from "typebox";

import { db, safeDatabaseError } from "../persistence/db.js";
import { toToolText } from "../tool-result.js";

/*
 * The accuracy log. Every answer checked against its evidence is recorded with
 * its outcome, so the owner can see how often answers needed correcting, in
 * which area, and what the conflicts were. No requester, conversation, or
 * message text is stored. Recording never delays or fails a reply.
 */

export type AccuracyCategory = "vulnerability" | "indicator" | "email" | "freshness" | "attack";

export type AccuracyEvent = {
    stage: "finalize" | "delivery";
    outcome: "clean" | "revision_requested" | "delivered_with_warning";
    findings: Array<{ category: AccuracyCategory; text: string }>;
};

export type AccuracyRecorder = (event: AccuracyEvent) => void;

// Enough for what a check found and every change the repair made (QA F1 audit trail).
const MAX_FINDINGS = 10;
const FINDING_CHARS = 300;
const RETENTION_DAYS = 180;
const PRUNE_EVERY_MS = 24 * 60 * 60 * 1000;

/** The row as stored: categories once each, findings short and few. */
export function toRow(event: AccuracyEvent): { stage: string; outcome: string; categories: string[]; findings: string[] } {
    return {
        stage: event.stage,
        outcome: event.outcome,
        categories: [...new Set(event.findings.map((f) => f.category))].sort(),
        findings: event.findings.slice(0, MAX_FINDINGS).map((f) => f.text.replace(/\s+/g, " ").trim().slice(0, FINDING_CHARS)),
    };
}

type Query = (text: string, values: unknown[]) => Promise<unknown>;

/**
 * A recorder that writes to the database in the background. The same warning
 * can be sent through two delivery hooks; it is recorded once.
 */
export function databaseRecorder(
    logger: { warn: (message: string) => void },
    query: Query = (text, values) => db.query(text, values),
    now: () => number = Date.now,
): AccuracyRecorder {
    const recent = new Map<string, number>();
    let lastPrune = 0;

    return (event) => {
        const row = toRow(event);
        const at = now();

        if (event.outcome === "delivered_with_warning") {
            const key = createHash("sha256").update(JSON.stringify(row)).digest("hex");

            for (const [k, t] of recent) if (at - t > 120_000) recent.delete(k);
            if (recent.has(key)) return;
            recent.set(key, at);
        }

        const write = async () => {
            await query(
                "INSERT INTO public.answer_checks (stage, outcome, categories, findings) VALUES ($1, $2, $3, $4)",
                [row.stage, row.outcome, row.categories, row.findings],
            );

            if (at - lastPrune >= PRUNE_EVERY_MS) {
                lastPrune = at;
                await query(`DELETE FROM public.answer_checks WHERE checked_at < now() - interval '${RETENTION_DAYS} days'`, []);
            }
        };

        write().catch((error) => logger.warn(`threatintel accuracy log: ${safeDatabaseError("Recording an answer check", error)}`));
    };
}

/* --------------------------------- Report --------------------------------- */

export type AccuracyReport = {
    periodDays: number;
    answersChecked: number;
    revisionsRequested: number;
    deliveredWithWarning: number;
    /** Share of checked answers that needed a revision, and that went out with a warning. */
    revisionRate: number | null;
    warningRate: number | null;
    byCategory: Partial<Record<AccuracyCategory, number>>;
    recent: Array<{ at: string; outcome: string; categories: string[]; findings: string[] }>;
    notes: string[];
};

type Row = { outcome: string; n: number };
type CategoryRow = { category: AccuracyCategory; n: number };
type RecentRow = { checked_at: Date; outcome: string; categories: string[]; findings: string[] };

export async function accuracyReport(days: number, query: <T>(text: string, values: unknown[]) => Promise<{ rows: T[] }> = (text, values) => db.query(text, values) as never): Promise<AccuracyReport> {
    const period = Math.min(90, Math.max(1, Math.trunc(days) || 30));
    const since = "checked_at > now() - make_interval(days => $1::int)";
    const totals = await query<Row>(`SELECT outcome, count(*)::int AS n FROM public.answer_checks WHERE ${since} GROUP BY outcome`, [period]);
    const categories = await query<CategoryRow>(
        `SELECT category, count(*)::int AS n FROM public.answer_checks, unnest(categories) AS category
         WHERE ${since} AND outcome <> 'clean' GROUP BY category`,
        [period],
    );
    const recent = await query<RecentRow>(
        `SELECT checked_at, outcome, categories, findings FROM public.answer_checks
         WHERE ${since} AND outcome <> 'clean' ORDER BY checked_at DESC, id DESC LIMIT 5`,
        [period],
    );

    const count = (outcome: string) => totals.rows.find((r) => r.outcome === outcome)?.n ?? 0;
    const clean = count("clean");
    const revisions = count("revision_requested");
    const warnings = count("delivered_with_warning");
    // Each answer is judged once before it is accepted; warnings are counted at delivery.
    const checked = clean + revisions;
    const rate = (n: number) => (checked > 0 ? Math.round((n / checked) * 1000) / 10 : null);

    return {
        periodDays: period,
        answersChecked: checked,
        revisionsRequested: revisions,
        deliveredWithWarning: warnings,
        revisionRate: rate(revisions),
        warningRate: rate(warnings),
        byCategory: Object.fromEntries(categories.rows.map((r) => [r.category, r.n])),
        recent: recent.rows.map((r) => ({ at: r.checked_at.toISOString(), outcome: r.outcome, categories: r.categories, findings: r.findings })),
        notes: [
            "Rates are percentages of answers checked against evidence; answers that used no tool are not checked.",
            "A revision means the answer conflicted with the evidence and the model was asked to correct it before it was sent. A warning means a conflict was still present when the answer was sent, so the reader saw a warning.",
            "Only outcomes and short findings are kept, for 180 days; no requester or message text is stored.",
        ],
    };
}

export const ACCURACY_TOOL_DEFINITION = {
    name: "threatintel_accuracy_report",
    label: "ThreatIntel Accuracy Report",
    description: [
        "Report how often answers conflicted with the evidence they were based on, over the last days (default 30, at most 90): answers checked, drafts that needed correcting, answers sent with a correction note or warning, the rates, the areas (vulnerability, indicator, email, freshness, attack for ATT&CK techniques no source named), and the most recent findings.",
        "Administrator only. If the result says owner_only, say only the administrator can see this report.",
        "Give the numbers as returned; a rate is null when nothing was checked.",
    ].join(" "),
    parameters: Type.Object({
        days: Type.Optional(Type.Integer({ minimum: 1, maximum: 90, description: "How many days back to report. Default 30." })),
    }),
} as const;

const OWNER_ONLY = { error: "owner_only", message: "Only the bot's administrator can see the accuracy report." };

export function buildAccuracyTool(context: { senderIsOwner?: boolean }, query?: Parameters<typeof accuracyReport>[1]) {
    return {
        ...ACCURACY_TOOL_DEFINITION,
        execute: async (_id: string, params: { days?: unknown }) => {
            const reply = (value: unknown) => {
                const text = toToolText(value);

                return { content: [{ type: "text" as const, text }], details: text };
            };

            if (context.senderIsOwner !== true) return reply(OWNER_ONLY);

            try {
                return reply(await accuracyReport(typeof params.days === "number" ? params.days : 30, query));
            } catch (error) {
                throw new Error(safeDatabaseError("Reading the accuracy log", error));
            }
        },
    };
}
