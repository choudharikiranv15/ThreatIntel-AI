/*
 * Hunting queries reach chat exactly as the templates wrote them. The model is
 * told to post them unchanged, but a model can still "fix" a column name or
 * write a query of its own, so every query block in an outgoing reply is
 * compared with the queries the hunting tool returned in that conversation:
 *
 * - a block that is exactly one of them stays;
 * - a block that differs is replaced, in order, with a query from this turn's
 *   latest successful hunting request;
 * - any other query block (no request this turn, the latest request failed,
 *   or no tool result at all) is removed and a note says so.
 *
 * Only model replies are judged: the plugin's own posts (feed hunts, watch
 * alerts) reach message_sending without a conversation and are left alone.
 *
 * A query block is a fence labelled with a query language, or an unlabelled
 * or otherwise labelled fence whose body reads as KQL. Deterministic, and
 * independent of the model cooperating.
 */

const TOOL = "threatintel_hunting_query";
const MAX_SESSIONS = 200;
const MAX_KNOWN = 40;

const FENCE = /```([^\n`]*)\n([\s\S]*?)\n?```/g;
const QUERY_LABELS = new Set(["kql", "kusto", "sql", "spl", "splunk", "fpl", "esql", "eql", "lucene", "xql", "aql"]);
// KQL's lower-case pipe operators, or ago(7d), make a block KQL whatever its label;
// PowerShell's "| Where-Object" and "| where {" are not.
const KQL_SHAPE = /\|\s*(?:where|project(?:-away|-rename)?|summarize|extend|take|top|order\s+by|sort\s+by|join|union|parse|mv-expand|distinct|count)(?![-\w])(?!\s*\{)|\bago\(\s*\d+\s*[dhms]\s*\)/;

export const QUERY_REMOVED_NOTE = "-# Removed: a query the hunting templates did not write. Ask for a hunting query and it will be written from a fixed template.";

type HookApi = {
    on: (hook: string, handler: (event: never, context: never) => unknown) => void;
    logger?: { warn: (message: string) => void };
};

/** The queries in a hunting tool result; empty for a refusal or an unreadable result. */
export function queriesFromResult(result: unknown): string[] {
    const texts: string[] = [];
    const collect = (value: unknown) => {
        if (typeof value === "string") texts.push(value);
        else if (value && typeof value === "object") {
            const v = value as { details?: unknown; content?: unknown };
            if (typeof v.details === "string") texts.push(v.details);
            if (Array.isArray(v.content)) for (const part of v.content) if (part && typeof (part as { text?: unknown }).text === "string") texts.push((part as { text: string }).text);
        }
    };

    collect(result);

    for (const text of texts) {
        try {
            const parsed = JSON.parse(text) as { queries?: unknown };
            const queries = (Array.isArray(parsed.queries) ? parsed.queries : [])
                .map((q) => (q && typeof q === "object" ? (q as { query?: unknown }).query : undefined))
                .filter((q): q is string => typeof q === "string");
            if (queries.length) return queries;
        } catch {
            // Not the tool's JSON; nothing to keep.
        }
    }

    return [];
}

/** Whether a fenced block is a query: labelled with a query language, or reading as KQL. */
export function isQueryBlock(label: string, body: string): boolean {
    const name = label.trim().toLowerCase().split(/\s+/)[0] ?? "";
    return QUERY_LABELS.has(name) || KQL_SHAPE.test(body);
}

/**
 * Keeps each query block that is exactly one of the known queries; replaces
 * any other with the current query in the same position, or removes it when
 * there is none. Returns the text, how many blocks were corrected, and how
 * many were removed.
 */
export function enforceQueries(text: string, known: string[], current: string[] = known): { text: string; corrected: number; removed: number } {
    const exact = new Set(known.map((q) => q.trim()));
    let index = 0;
    let corrected = 0;
    let removed = 0;

    const out = text.replace(FENCE, (block, label: string, body: string) => {
        if (!isQueryBlock(label, body)) return block;

        const position = index++;

        if (exact.has(body.trim())) return block;

        const replacement = current[position];

        if (replacement) {
            corrected += 1;
            return `\`\`\`kql\n${replacement}\n\`\`\``;
        }

        removed += 1;
        return QUERY_REMOVED_NOTE;
    });

    return { text: out, corrected, removed };
}

type SessionQueries = {
    /** Every query the tool returned in this conversation: an exact repost of one stays. */
    known: string[];
    /** The latest request's queries, only until the next question; empty when it failed. */
    current: string[];
};

export function registerHuntingGuard(api: HookApi): void {
    const sessions = new Map<string, SessionQueries>();

    const remember = (key: string, state: SessionQueries) => {
        sessions.delete(key);
        sessions.set(key, state);
        if (sessions.size > MAX_SESSIONS) sessions.delete(sessions.keys().next().value as string);
    };

    // A new question: an earlier request's queries are not the answer to it.
    api.on("message_received", ((event: { sessionKey?: string }, context: { sessionKey?: string }) => {
        const key = event?.sessionKey ?? context?.sessionKey;
        const state = key ? sessions.get(key) : undefined;
        if (key && state) remember(key, { known: state.known, current: [] });
    }) as never);

    api.on("after_tool_call", ((event: { toolName?: string; result?: unknown }, context: { sessionKey?: string; sessionId?: string }) => {
        const key = context?.sessionKey ?? context?.sessionId;

        if (!key || event.toolName !== TOOL) return;

        const queries = queriesFromResult(event.result);
        const earlier = sessions.get(key)?.known ?? [];

        // A failed request leaves nothing to substitute: its answer must not borrow an older query.
        remember(key, {
            known: [...queries, ...earlier.filter((q) => !queries.includes(q))].slice(0, MAX_KNOWN),
            current: queries,
        });
    }) as never);

    const guard = (text: string | undefined, key: string | undefined): string | undefined => {
        /*
         * Without a conversation this is the plugin's own post (a feed item's
         * hunt, a watch alert), written by code and sent through OpenClaw's
         * outbound delivery: not a model reply, so not judged here.
         */
        if (!text || !key || !text.includes("```")) return undefined;

        // A conversation with no hunting result: no query block in it is the tool's.
        const state = sessions.get(key);
        const { text: fixed, corrected, removed } = enforceQueries(text, state?.known ?? [], state?.current ?? []);

        if (corrected === 0 && removed === 0) return undefined;

        api.logger?.warn(`threatintel hunting guard: replaced ${corrected} altered query block(s) with the template's query and removed ${removed} the templates did not write`);
        return fixed;
    };

    api.on("message_sending", ((event: { content: string }, context: { sessionKey?: string }) => {
        const content = guard(event.content, context?.sessionKey);
        return content ? { content } : undefined;
    }) as never);

    api.on("reply_payload_sending", ((event: { payload: { text?: string }; sessionKey?: string }, context: { sessionKey?: string }) => {
        const text = guard(event.payload.text, event.sessionKey ?? context?.sessionKey);
        return text ? { payload: { ...event.payload, text } } : undefined;
    }) as never);
}
