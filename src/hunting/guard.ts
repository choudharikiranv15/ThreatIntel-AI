/*
 * Hunting queries reach chat exactly as the templates wrote them. The model is
 * told to post them unchanged, but a model can still "fix" a column name, so
 * every kql code block in an outgoing reply is compared with the queries the
 * hunting tool returned in that conversation; a block that differs is replaced
 * with the tool's own query, in order. Deterministic, and independent of the
 * model cooperating.
 */

const TOOL = "threatintel_hunting_query";
const MAX_SESSIONS = 200;
const KQL_BLOCK = /```kql[^\S\n]*\n([\s\S]*?)\n?```/gi;

type HookApi = {
    on: (hook: string, handler: (event: never, context: never) => unknown) => void;
    logger?: { warn: (message: string) => void };
};

/** The queries in a hunting tool result, or none. */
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
            const parsed = JSON.parse(text) as { queries?: Array<{ query?: unknown }> };
            const queries = (parsed.queries ?? []).map((q) => q.query).filter((q): q is string => typeof q === "string");
            if (queries.length) return queries;
        } catch {
            // Not the tool's JSON; nothing to keep.
        }
    }

    return [];
}

/**
 * Replaces each kql block that is not exactly one of the queries with the
 * query in the same position; extra altered blocks are removed. Returns the
 * text and how many blocks were corrected.
 */
export function enforceQueries(text: string, queries: string[]): { text: string; corrected: number } {
    if (queries.length === 0) return { text, corrected: 0 };

    const exact = new Set(queries.map((q) => q.trim()));
    let index = 0;
    let corrected = 0;

    const out = text.replace(KQL_BLOCK, (block, body: string) => {
        const position = index++;

        if (exact.has(body.trim())) return block;

        corrected += 1;
        const replacement = queries[position];

        return replacement ? `\`\`\`kql\n${replacement}\n\`\`\`` : "";
    });

    return { text: out, corrected };
}

export function registerHuntingGuard(api: HookApi): void {
    const sessions = new Map<string, string[]>();

    api.on("after_tool_call", ((event: { toolName?: string; result?: unknown }, context: { sessionKey?: string; sessionId?: string }) => {
        const key = context?.sessionKey ?? context?.sessionId;

        if (!key || event.toolName !== TOOL) return;

        const queries = queriesFromResult(event.result);

        if (queries.length === 0) return;

        // The latest request's queries replace earlier ones, which may also stay valid.
        const known = [...queries, ...(sessions.get(key) ?? []).filter((q) => !queries.includes(q))].slice(0, 40);
        sessions.delete(key);
        sessions.set(key, known);
        if (sessions.size > MAX_SESSIONS) sessions.delete(sessions.keys().next().value as string);
    }) as never);

    const guard = (text: string | undefined, key: string | undefined): string | undefined => {
        if (!text || !key || !/```kql/i.test(text)) return undefined;

        const queries = sessions.get(key);

        if (!queries) return undefined;

        const { text: fixed, corrected } = enforceQueries(text, queries);

        if (corrected === 0) return undefined;

        api.logger?.warn(`threatintel hunting guard: replaced ${corrected} altered query block(s) with the template's query`);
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
