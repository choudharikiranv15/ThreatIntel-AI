import type { OpenClawPluginApi } from "openclaw/plugin-sdk/plugin-entry";
import type { AccuracyCategory, AccuracyEvent, AccuracyRecorder } from "./accuracy-log.js";

import type { HeaderAnalysisPayload } from "../email/analyze.js";
import type { LookupPayload } from "../lookup/lookup.js";
import type { InvestigationView } from "../tool-result.js";
import {
    checkAnswer,
    claimsFreshRetrieval,
    mentionsInvestigated,
} from "./check-answer.js";
import { recordHeaderAnalysis, recordInvestigation, recordLookup } from "../memory/case-note.js";
import { checkEmailAnswer, extractHeaderAnalysis } from "./check-email.js";
import { checkIndicatorAnswer, extractLookup, extractTriageLookups } from "./check-indicators.js";

const TECHNIQUE_ID = /\bT1\d{3}(?:\.\d{3})?\b/g;

/**
 * ATT&CK technique IDs in an answer that no tool result in the conversation
 * named. A technique is reported only as a source states it, never inferred.
 */
export function unsupportedTechniques(answer: string, seen: ReadonlySet<string> | undefined): Array<{ category: AccuracyCategory; text: string }> {
    const named = [...new Set(answer.match(TECHNIQUE_ID) ?? [])];
    const unsupported = named.filter((id) => !seen?.has(id)).slice(0, 3);

    return unsupported.map((id) => ({
        category: "attack" as const,
        text: `ATT&CK technique ${id} is named, but no source in this conversation names it. Name techniques only as a source states them.`,
    }));
}

const TOOL_NAMES = new Set([
    "threatintel_investigate",
    "threatintel_prior_investigation",
    "threatintel_lookup_indicator",
    "threatintel_analyze_email_headers",
    "threatintel_triage_alert",
]);

const MAX_SESSIONS = 100;

const WARNING_PREFIX = "⚠️ ThreatIntel evidence check:";

type SessionState = {
    views: Map<string, InvestigationView>;
    lookups: Map<string, LookupPayload>;
    emails: HeaderAnalysisPayload[];

    /** The run that last retrieved data from a provider, not from history. */
    lastRetrievalRunId?: string;
};

/** Every conflict between an answer and the session's evidence, by area. */
function conflicts(text: string, state: SessionState): Array<{ category: AccuracyCategory; text: string }> {
    return [
        ...checkAnswer(text, Array.from(state.views.values())).map((t) => ({ category: "vulnerability" as const, text: t })),
        ...checkIndicatorAnswer(text, Array.from(state.lookups.values())).map((t) => ({ category: "indicator" as const, text: t })),
        ...checkEmailAnswer(text, state.emails).map((t) => ({ category: "email" as const, text: t })),
    ];
}

function readPayload(result: unknown): unknown {
    const toolResult = (result ?? {}) as {
        details?: unknown;
        content?: { text?: unknown }[];
    };

    // Results are returned as JSON text, so details can hold that same string.
    if (toolResult.details && typeof toolResult.details !== "string") {
        return toolResult.details;
    }

    const text = toolResult.details ?? toolResult.content?.[0]?.text;

    if (typeof text !== "string") {
        return null;
    }

    try {
        return JSON.parse(text);
    } catch {
        return null;
    }
}

function extractView(payload: unknown): InvestigationView | null {
    const record = payload as
        | (Partial<InvestigationView> & { investigation?: unknown })
        | null;

    const candidate = (record?.investigation ?? record) as
        | Partial<InvestigationView>
        | null;

    return typeof candidate?.target === "string" &&
        candidate.summary?.correlations &&
        Array.isArray(candidate.facts)
        ? (candidate as InvestigationView)
        : null;
}

/**
 * Checks answers against the investigation results returned earlier in the same
 * session. Before a final answer is accepted, a conflict asks for one more model
 * pass. Any conflict still present at delivery is shown to the reader, because a
 * log line alone would let a known-wrong answer reach an analyst unmarked.
 *
 * The finalize check requires
 * plugins.entries.threatintel-ai-engine.hooks.allowConversationAccess.
 */
export function registerAnswerGate(
    api: OpenClawPluginApi,
    options: {
        /** Applied to every outgoing reply after the evidence check, such as putting redacted values back. */
        transformOutbound?: (text: string) => string;
        /** Told the outcome of every check, for the accuracy log. Must not throw or block. */
        recordCheck?: AccuracyRecorder;
    } = {},
): void {
    const record = (event: AccuracyEvent) => {
        try {
            options.recordCheck?.(event);
        } catch {
            /* The log never affects a reply. */
        }
    };

    const finish = (original: string, warned: string | undefined): string | undefined => {
        const base = warned ?? original;
        const out = options.transformOutbound ? options.transformOutbound(base) : base;

        return out !== original ? out : undefined;
    };

    const sessions = new Map<string, SessionState>();

    function withWarning(
        text: string,
        sessionKey: string | undefined,
    ): string | undefined {
        const state = sessionKey ? sessions.get(sessionKey) : undefined;

        if (!state || text.startsWith(WARNING_PREFIX)) {
            return undefined;
        }

        const found = conflicts(text, state);
        const findings = found.map((f) => f.text);

        if (findings.length === 0) {
            return undefined;
        }

        record({ stage: "delivery", outcome: "delivered_with_warning", findings: found });

        api.logger.warn(
            `threatintel answer gate: delivered with a warning: ${findings.join(" ")}`,
        );

        return `${WARNING_PREFIX} this answer conflicts with the retrieved evidence. ${findings.join(" ")}\n\n${text}`;
    }

    // ATT&CK IDs any tool returned in each conversation: the only ones an answer may name.
    const techniquesSeen = new Map<string, Set<string>>();

    api.on("after_tool_call", (event, context) => {
        const sessionKey = context.sessionKey ?? context.sessionId;

        if (sessionKey) {
            let text = "";

            try {
                text = typeof event.result === "string" ? event.result : JSON.stringify(event.result) ?? "";
            } catch {
                text = "";
            }

            const ids = text.match(TECHNIQUE_ID);

            if (ids) {
                const seen = techniquesSeen.get(sessionKey) ?? new Set<string>();
                ids.forEach((id) => seen.add(id));
                techniquesSeen.delete(sessionKey);
                techniquesSeen.set(sessionKey, seen);
                if (techniquesSeen.size > MAX_SESSIONS) techniquesSeen.delete(techniquesSeen.keys().next().value as string);
            }
        }

        if (!sessionKey || !TOOL_NAMES.has(event.toolName)) {
            return;
        }

        const payload = readPayload(event.result);
        const view = extractView(payload);
        const lookup = view ? null : extractLookup(payload);
        const email = view || lookup ? null : extractHeaderAnalysis(payload);
        // A whole email carries the lookups of its links and attachments.
        const triaged = view || lookup ? [] : extractTriageLookups(email ? { kind: "triage", lookups: (payload as { lookups?: unknown }).lookups } : payload);

        if (!view && !lookup && !email && triaged.length === 0) {
            return;
        }

        // Kept for the conversation's case note.
        if (view) recordInvestigation(sessionKey, view);
        for (const each of lookup ? [lookup, ...triaged] : triaged) recordLookup(sessionKey, each);
        if (email) recordHeaderAnalysis(sessionKey, email);

        // Re-inserting keeps the most recently active session last.
        const state: SessionState =
            sessions.get(sessionKey) ?? { views: new Map(), lookups: new Map(), emails: [] };

        if (view) {
            state.views.set(view.target.toUpperCase(), view);
        }

        for (const each of lookup ? [lookup, ...triaged] : triaged) {
            state.lookups.set(each.indicator.toLowerCase(), each);
        }

        if (email) {
            state.emails = [...state.emails.slice(-2), email];
        }

        if ((payload as { mode?: unknown }).mode === "refreshed") {
            state.lastRetrievalRunId = event.runId ?? context.runId;
        }

        sessions.delete(sessionKey);
        sessions.set(sessionKey, state);

        if (sessions.size > MAX_SESSIONS) {
            sessions.delete(sessions.keys().next().value as string);
        }
    });

    api.on("before_agent_finalize", (event, context) => {
        const sessionKey =
            event.sessionKey ??
            context.sessionKey ??
            event.sessionId;

        const state = sessions.get(sessionKey);
        const answer = event.lastAssistantMessage;

        if (event.stopHookActive || !answer) {
            return;
        }

        const attack = unsupportedTechniques(answer, techniquesSeen.get(sessionKey));

        if (!state && attack.length === 0) {
            return;
        }

        const found = [...(state ? conflicts(answer, state) : []), ...attack];

        // Only judged when the run is known, so a missing id cannot cause a retry.
        const runId = event.runId ?? context.runId;

        if (
            state &&
            runId &&
            runId !== state.lastRetrievalRunId &&
            claimsFreshRetrieval(answer) &&
            mentionsInvestigated(
                answer,
                Array.from(state.views.values()),
            )
        ) {
            found.push({
                category: "freshness",
                text: "The answer implies the data was just retrieved, but no provider was queried in this turn. State when it was retrieved, using checkedAt.",
            });
        }

        const findings = found.map((f) => f.text);

        record({ stage: "finalize", outcome: findings.length ? "revision_requested" : "clean", findings: found });

        if (findings.length === 0) {
            return;
        }

        api.logger.warn(
            `threatintel answer gate: ${findings.join(" ")}`,
        );

        return {
            action: "revise",
            reason: `Answer conflicts with retrieved evidence: ${findings.join(" ")}`,
            retry: {
                instruction:
                    "Correct or remove these statements using only the structured investigation, lookup, header analysis and other tool results. Do not explain the correction unless it matters to the analyst.",
                idempotencyKey: `threatintel-answer-gate:${event.runId ?? event.sessionId}`,
                maxAttempts: 1,
            },
        };
    });

    // Delivery paths differ by channel; the prefix check stops a double warning.
    api.on("message_sending", (event, context) => {
        const content = finish(event.content, withWarning(event.content, context.sessionKey));

        return content ? { content } : undefined;
    });

    api.on("reply_payload_sending", (event, context) => {
        const text = event.payload.text;

        if (!text) {
            return undefined;
        }

        const out = finish(
            text,
            withWarning(text, event.sessionKey ?? context.sessionKey),
        );

        return out
            ? { payload: { ...event.payload, text: out } }
            : undefined;
    });
}
