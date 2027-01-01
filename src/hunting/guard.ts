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
 * A query is a fence (``` or ~~~) labelled with a query language, or any fence
 * or indented code block whose body reads as KQL; outside code, an inline code
 * span or a line of text holding a KQL pipeline (a table name, then "| where"
 * and the like) is one too (retest 2027-01-01, F17-F18). Deterministic, and
 * independent of the model cooperating.
 */

import { trustedSession } from "../privacy/session.js";

const TOOL = "threatintel_hunting_query";
const MAX_SESSIONS = 200;
const MAX_KNOWN = 40;

const QUERY_LABELS = new Set(["kql", "kusto", "sql", "spl", "splunk", "fpl", "esql", "eql", "lucene", "xql", "aql"]);
// KQL's lower-case pipe operators, or ago(7d), make a block KQL whatever its label;
// PowerShell's "| Where-Object" and "| where {" are not.
const KQL_SHAPE = /\|\s*(?:where|project(?:-away|-rename)?|summarize|extend|take|top|order\s+by|sort\s+by|join|union|parse|mv-expand|distinct|count)(?![-\w])(?!\s*\{)|\bago\(\s*\d+\s*[dhms]\s*\)/;

const OPERATORS = String.raw`where|project(?:-away|-rename)?|summarize|extend|take|top|order\s+by|sort\s+by|join|union|parse|mv-expand|distinct|count`;
/*
 * A table (PascalCase, a custom _CL table, or a function call), then a pipe
 * operator: a query, where a bare "| where" in prose is only its name.
 */
const TABLE_PIPE = new RegExp(String.raw`(?:^|[\s:(>])((?:[A-Z]\w*|\w+_CL|\w+\([^()\n]*\))\s*\|\s*(?:${OPERATORS})(?![-\w])(?!\s*\{))`);
const CONTINUATION = new RegExp(String.raw`^\s*\|\s*(?:${OPERATORS})(?![-\w])(?!\s*\{)`);
const BARE_TABLE = /^\s*(?:[A-Z]\w*|\w+_CL)\s*$/;
const LET_LINE = /^\s*let\s+\w+\s*=/;
const INDENT = /^(?: {4}|\t)/;
const INLINE_CODE = /(`+)(?!`)([^\n]+?)(?<!`)\1(?!`)/g;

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

/** Where a query sits in a reply: a whole block of lines, or inside a line. */
type QueryUnit = {
    kind: "fence" | "indented" | "plain" | "inline";
    start: number;
    end: number;
    label: string;
    body: string;
};

type Line = { text: string; start: number; end: number };

function linesOf(text: string): Line[] {
    const lines: Line[] = [];
    let start = 0;

    for (const text_ of text.split("\n")) {
        lines.push({ text: text_, start, end: start + text_.length });
        start += text_.length + 1;
    }

    return lines;
}

/** Every query-shaped part of a reply, in order: fences, indented blocks, text lines, inline code. */
export function queryUnits(text: string): QueryUnit[] {
    const units: QueryUnit[] = [];
    const lines = linesOf(text);
    let i = 0;

    while (i < lines.length) {
        const line = lines[i]!;
        const open = /^ {0,3}(`{3,}|~{3,})(.*)$/.exec(line.text);

        // A fence runs to its closing fence, or to the end of the reply, as chat shows it.
        if (open && !(open[1]!.startsWith("`") && open[2]!.includes("`"))) {
            const close = new RegExp(String.raw`^ {0,3}${open[1]![0] === "`" ? "`" : "~"}{${open[1]!.length},}\s*$`);
            let j = i + 1;

            while (j < lines.length && !close.test(lines[j]!.text)) j += 1;

            const body = lines.slice(i + 1, j).map((l) => l.text).join("\n");

            if (isQueryBlock(open[2]!, body)) units.push({ kind: "fence", start: line.start, end: j < lines.length ? lines[j]!.end : text.length, label: open[2]!, body });
            i = j + 1;
            continue;
        }

        // An indented code block, after a blank line.
        if (INDENT.test(line.text) && (i === 0 || lines[i - 1]!.text.trim() === "")) {
            let j = i;

            while (j < lines.length && (INDENT.test(lines[j]!.text) || (lines[j]!.text.trim() === "" && j + 1 < lines.length && INDENT.test(lines[j + 1]!.text)))) j += 1;

            const body = lines.slice(i, j).map((l) => l.text.replace(INDENT, "")).join("\n");

            if (KQL_SHAPE.test(body)) {
                units.push({ kind: "indented", start: line.start, end: lines[j - 1]!.end, label: "", body });
                i = j;
                continue;
            }
        }

        // A query written as text: "let" lines or a bare table, then pipe lines; or a table and a pipe inside a line.
        // A markdown table row ("| source | count |") is not a pipeline.
        const tableRow = /^\s*\|.*\|\s*$/.test(line.text);
        const outsideCode = line.text.replace(INLINE_CODE, (m) => " ".repeat(m.length));
        const inLine = tableRow ? null : TABLE_PIPE.exec(outsideCode);
        let first = i;

        while (first < lines.length && LET_LINE.test(lines[first]!.text)) first += 1;

        const bareStart = first < lines.length - 1 && BARE_TABLE.test(lines[first]!.text) && CONTINUATION.test(lines[first + 1]!.text);

        if (inLine || bareStart || (first > i && first < lines.length && TABLE_PIPE.test(lines[first]!.text))) {
            const startsAt = inLine && first === i ? line.start + inLine.index + inLine[0].indexOf(inLine[1]!) : line.start;
            let j = (bareStart ? first + 1 : first) + 1;

            while (j < lines.length && CONTINUATION.test(lines[j]!.text)) j += 1;

            units.push({ kind: "plain", start: startsAt, end: lines[j - 1]!.end, label: "", body: text.slice(startsAt, lines[j - 1]!.end) });
            i = j;
            continue;
        }

        // Inline code holding a query.
        for (const match of line.text.matchAll(INLINE_CODE)) {
            const body = match[2]!.trim();

            if (TABLE_PIPE.test(` ${body}`)) units.push({ kind: "inline", start: line.start + match.index!, end: line.start + match.index! + match[0].length, label: "", body });
        }

        i += 1;
    }

    return units;
}

const normalised = (query: string) => query.replace(/\s+/g, " ").trim();

/**
 * Keeps each query that is exactly one of the known queries; replaces any
 * other with the current query in the same position, or removes it when
 * there is none. A query in text or inline code also stays when it is one of
 * the known queries, or part of one, with only its spacing changed. Returns
 * the text, how many queries were corrected, and how many were removed.
 */
export function enforceQueries(text: string, known: string[], current: string[] = known): { text: string; corrected: number; removed: number } {
    const exact = new Set(known.map((q) => q.trim()));
    const flat = known.map(normalised);
    let corrected = 0;
    let removed = 0;
    let noteNeeded = false;
    let out = "";
    let at = 0;

    queryUnits(text).forEach((unit, position) => {
        out += text.slice(at, unit.start);
        at = unit.end;

        const original = text.slice(unit.start, unit.end);
        const whole = unit.kind === "fence" || unit.kind === "indented";

        if (exact.has(unit.body.trim()) || (!whole && flat.some((q) => q.includes(normalised(unit.body))))) {
            out += original;
            return;
        }

        const replacement = current[position];

        if (replacement) {
            corrected += 1;
            out += `${unit.kind === "inline" ? "\n" : ""}\`\`\`kql\n${replacement}\n\`\`\`${unit.kind === "inline" ? "\n" : ""}`;
            return;
        }

        removed += 1;

        if (whole) {
            out += QUERY_REMOVED_NOTE;
        } else {
            out += "(query removed)";
            noteNeeded = true;
        }
    });

    out += text.slice(at);

    if (noteNeeded && !out.includes(QUERY_REMOVED_NOTE)) out = `${out.trimEnd()}\n\n${QUERY_REMOVED_NOTE}`;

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
        const key = trustedSession(context, event);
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
        if (!text || !key || !/`|~~~|\|/.test(text)) return undefined;

        // A conversation with no hunting result: no query block in it is the tool's.
        const state = sessions.get(key);
        const { text: fixed, corrected, removed } = enforceQueries(text, state?.known ?? [], state?.current ?? []);

        if (corrected === 0 && removed === 0) return undefined;

        api.logger?.warn(`threatintel hunting guard: replaced ${corrected} altered query(s) with the template's query and removed ${removed} the templates did not write`);
        return fixed;
    };

    api.on("message_sending", ((event: { content: string }, context: { sessionKey?: string }) => {
        const content = guard(event.content, context?.sessionKey);
        return content ? { content } : undefined;
    }) as never);

    api.on("reply_payload_sending", ((event: { payload: { text?: string }; sessionKey?: string }, context: { sessionKey?: string }) => {
        const text = guard(event.payload.text, trustedSession(context, event));
        return text ? { payload: { ...event.payload, text } } : undefined;
    }) as never);
}
