import { Type } from "typebox";

import type { LookupDeps, LookupPayload } from "../lookup/lookup.js";
import { toToolText } from "../tool-result.js";
import { extractIndicators } from "../triage/extract.js";
import { runTriage, type TriageSettings } from "../triage/triage.js";
import { correlateEvents, type CorrelateOptions } from "./correlate.js";
import { HASH_TYPES } from "./hashes.js";
import { requesterId } from "../requester.js";

export type CorrelateRequest = Omit<CorrelateOptions, "hashLookups"> & { logs: string };

/** File hashes looked up per call; the rest can be triaged on their own. */
const MAX_HASHES = 5;

export const CORRELATE_TOOL_DEFINITION = {
    name: "threatintel_correlate_events",
    label: "ThreatIntel Correlate Events",
    description: [
        "Read pasted log records and build a timeline by code: converts every Unix time to UTC, marks times with no timezone (syslog) as unknown, and correlates records on source IP, source port, destination port and time, with status CONFIRMED, POSSIBLE or UNMATCHED.",
        "Reads AWS VPC Flow Logs, Linux auth.log/syslog (sshd, sudo), Windows Security events, CloudTrail and Entra ID sign-in JSON, web access logs, and any other record with a full ISO date and time, such as a list of alerts one per line (a time with no zone stays unknown until the analyst states it); returns a timeline with the time between events.",
        "Use it whenever the analyst pastes log lines or alerts with times, asks to convert Unix or epoch times, to build a timeline, to say how far apart events are, or to correlate logs. Pass the records exactly as pasted.",
        "Quote every UTC time, time difference and status exactly as returned; never convert a time or compute a time difference yourself, and never upgrade POSSIBLE to CONFIRMED. If a log's timezone is unknown, say so and ask for it; when the analyst gives it, call again with logTimezone.",
        "When the result has an answerOutline, write the answer under its headings in its order. Report every observation and the clockReading; they are facts found in the records. When it has noConfirmedPair, call no pair, event or chain CONFIRMED. Hypotheses, severity and next steps are yours, and each must rest on those facts.",
        "File hashes in the records are looked up as well: report each hashLookups result under What the records show as its statement says, and every disagreements entry under Disagreements and gaps, naming both sides. A hash already checked here needs no second lookup.",
        "Never describe this as a tool and never name it.",
    ].join(" "),
    parameters: Type.Object({
        logs: Type.String({ maxLength: 60000, description: "The log records, exactly as the analyst pasted them, all sources together." }),
        logTimezone: Type.Optional(Type.String({ description: "Only when the analyst stated it (for example \"all UTC\"): the timezone of times that carry none, such as syslog/auth.log lines or an alert list like \"2026-12-09 07:58:00 MFA push denied\", as UTC or an offset such as +02:00." })),
        year: Type.Optional(Type.Integer({ minimum: 2001, maximum: 2100, description: "Only when the analyst stated it: the year of syslog times, which carry none." })),
    }),
} as const;

type ToolContext = { requesterSenderId?: string };

/** The file hashes in the records, in order, at most MAX_HASHES. Read locally; nothing is sent. */
export function recordHashes(logs: string): string[] {
    return extractIndicators(logs, { maxIndicators: 500 })
        .indicators.filter((indicator) => HASH_TYPES.includes(indicator.type))
        .map((indicator) => indicator.value)
        .slice(0, MAX_HASHES);
}

/*
 * The hashes go through alert triage, so they share its caches, budgets and
 * the per-person hourly limit (one lookup for the whole call). Records with
 * no hash make no outside call at all.
 */
async function lookUpHashes(logs: string, requestedBy: string, settings: TriageSettings, deps: LookupDeps): Promise<CorrelateOptions["hashLookups"]> {
    const hashes = recordHashes(logs);

    if (hashes.length === 0) return undefined;

    try {
        const outcome = await runTriage(hashes.join("\n"), requestedBy, settings, deps);

        return "error" in outcome
            ? { results: `File hashes not looked up: ${outcome.message}`, lookups: [] }
            : { results: outcome.payload.results, lookups: outcome.lookups };
    } catch {
        // The correlation stands on its own; the analyst can ask for the hash separately.
        return { results: "File hashes not looked up: the lookup failed. Ask for the hash on its own to check it.", lookups: [] };
    }
}

export function buildCorrelateTool(context: ToolContext = {}, settings?: TriageSettings, deps: LookupDeps = {}) {
    return {
        ...CORRELATE_TOOL_DEFINITION,
        execute: async (_id: string, params: CorrelateRequest) => {
            const logs = String(params.logs ?? "");
            const hashLookups = settings ? await lookUpHashes(logs, requesterId(context.requesterSenderId) ?? "unknown", settings, deps) : undefined;
            const text = toToolText(correlateEvents(logs, { logTimezone: params.logTimezone, year: params.year, hashLookups }));
            const lookups: LookupPayload[] = hashLookups?.lookups ?? [];

            // The full lookups go in details, as triage's do, so the answer check can verify quoted counts.
            return { content: [{ type: "text" as const, text }], details: lookups.length > 0 ? { kind: "triage", lookups } : text };
        },
    };
}
