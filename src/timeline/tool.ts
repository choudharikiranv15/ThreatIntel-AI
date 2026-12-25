import { Type } from "typebox";

import { toToolText } from "../tool-result.js";
import { correlateEvents, type CorrelateOptions } from "./correlate.js";

export type CorrelateRequest = CorrelateOptions & { logs: string };

export const CORRELATE_TOOL_DEFINITION = {
    name: "threatintel_correlate_events",
    label: "ThreatIntel Correlate Events",
    description: [
        "Read pasted log records and build a timeline by code: converts every Unix time to UTC, marks times with no timezone (syslog) as unknown, and correlates records on source IP, source port, destination port and time, with status CONFIRMED, POSSIBLE or UNMATCHED.",
        "Reads AWS VPC Flow Logs, Linux auth.log/syslog (sshd, sudo), Windows Security events, CloudTrail and Entra ID sign-in JSON, web access logs, and any other record with a full ISO time and zone; returns a timeline with the time between events.",
        "Use it whenever the analyst pastes log lines or alerts with times, asks to convert Unix or epoch times, to build a timeline, to say how far apart events are, or to correlate logs. Pass the records exactly as pasted.",
        "Quote every UTC time, time difference and status exactly as returned; never convert a time or compute a time difference yourself, and never upgrade POSSIBLE to CONFIRMED. If a log's timezone is unknown, say so and ask for it; when the analyst gives it, call again with logTimezone.",
        "When the result has an answerOutline, write the answer under its headings in its order. Report every observation and the clockReading; they are facts found in the records. When it has noConfirmedPair, call no pair, event or chain CONFIRMED. Hypotheses, severity and next steps are yours, and each must rest on those facts.",
        "Never describe this as a tool and never name it.",
    ].join(" "),
    parameters: Type.Object({
        logs: Type.String({ maxLength: 60000, description: "The log records, exactly as the analyst pasted them, all sources together." }),
        logTimezone: Type.Optional(Type.String({ description: "Only when the analyst stated it: the timezone of syslog/auth.log times, as UTC or an offset such as +02:00." })),
        year: Type.Optional(Type.Integer({ minimum: 2001, maximum: 2100, description: "Only when the analyst stated it: the year of syslog times, which carry none." })),
    }),
} as const;

export function buildCorrelateTool() {
    return {
        ...CORRELATE_TOOL_DEFINITION,
        execute: async (_id: string, params: CorrelateRequest) => {
            const text = toToolText(correlateEvents(String(params.logs ?? ""), { logTimezone: params.logTimezone, year: params.year }));

            return { content: [{ type: "text" as const, text }], details: text };
        },
    };
}
