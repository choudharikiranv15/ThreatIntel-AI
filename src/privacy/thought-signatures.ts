/*
 * Gemini 3 thought signatures through the privacy gateway.
 *
 * Gemini 3 models return an opaque "thought signature" with each tool call
 * and refuse (HTTP 400) the next request if a tool call comes back without
 * it. OpenClaw replays signatures only when it recognises Google's endpoint by
 * its hostname; through this loopback gateway it does not, so the gateway
 * does it: it remembers the signature of each tool call in Gemini's responses
 * and puts it back on that tool call in later requests. When it never saw one
 * (after a restart, say), it uses Google's documented placeholder, which is
 * also what OpenClaw itself sends in that case.
 *
 * Signatures are model state, not conversation content: no text is kept.
 * Each is kept under a digest of its call's id, function name and arguments
 * (audit P2), so a call id that repeats, in another conversation or a crafted
 * request, never gets a different call's signature; it gets the placeholder.
 */

import { createHash } from "node:crypto";

export const SKIP_VALIDATOR = "skip_thought_signature_validator";
const MAX_SIGNATURES = 1000;
const MAX_SIGNATURE_CHARS = 64 * 1024;

/** Upstreams that speak Gemini's OpenAI-compatible API. */
export function isGeminiUpstream(name: string, url: string): boolean {
    return name === "gemini" || /^https:\/\/generativelanguage\.googleapis\.com\//i.test(url);
}

type ToolCallLike = { id?: unknown; index?: unknown; extra_content?: unknown; function?: unknown };

function signatureOf(call: ToolCallLike): string | null {
    const google = (call.extra_content as { google?: { thought_signature?: unknown } } | undefined)?.google;
    const sig = google?.thought_signature ?? (call.function as { thought_signature?: unknown } | undefined)?.thought_signature;

    return typeof sig === "string" && sig.length > 0 && sig.length <= MAX_SIGNATURE_CHARS ? sig : null;
}

/** The same arguments however they are spaced or ordered. */
function canonical(value: unknown): string {
    let parsed = value;

    if (typeof value === "string") {
        try {
            parsed = JSON.parse(value);
        } catch {
            return value;
        }
    }

    const sorted = (v: unknown): unknown =>
        Array.isArray(v) ? v.map(sorted)
            : v && typeof v === "object" ? Object.fromEntries(Object.keys(v as object).sort().map((k) => [k, sorted((v as Record<string, unknown>)[k])]))
                : v;

    return JSON.stringify(sorted(parsed ?? null)) ?? "";
}

/** A tool call as the cache knows it: its id, and what it called with which arguments. */
export type CallIdentity = { id: string; name?: unknown; arguments?: unknown };

function keyOf(call: CallIdentity): string {
    return createHash("sha256")
        .update(`${call.id}\u0000${typeof call.name === "string" ? call.name : ""}\u0000${canonical(call.arguments ?? "")}`)
        .digest("hex");
}

export class ThoughtSignatures {
    private readonly byCall = new Map<string, string>();

    remember(call: CallIdentity, signature: string): void {
        const key = keyOf(call);

        this.byCall.delete(key);
        this.byCall.set(key, signature);
        if (this.byCall.size > MAX_SIGNATURES) this.byCall.delete(this.byCall.keys().next().value as string);
    }

    get(call: CallIdentity): string | undefined {
        return this.byCall.get(keyOf(call));
    }

    get size(): number {
        return this.byCall.size;
    }

    /** Puts a signature on every assistant tool call that lacks one. Returns how many were added. */
    inject(body: Record<string, unknown>): number {
        let added = 0;

        for (const message of Array.isArray(body.messages) ? (body.messages as Array<{ role?: unknown; tool_calls?: unknown }>) : []) {
            if (message.role !== "assistant" || !Array.isArray(message.tool_calls)) continue;

            for (const call of message.tool_calls as ToolCallLike[]) {
                if (!call || typeof call !== "object" || signatureOf(call)) continue;

                const extra = call.extra_content && typeof call.extra_content === "object" ? (call.extra_content as Record<string, unknown>) : {};
                const google = extra.google && typeof extra.google === "object" ? (extra.google as Record<string, unknown>) : {};

                const fn = call.function && typeof call.function === "object" ? (call.function as { name?: unknown; arguments?: unknown }) : {};

                google.thought_signature = (typeof call.id === "string" && this.get({ id: call.id, name: fn.name, arguments: fn.arguments })) || SKIP_VALIDATOR;
                extra.google = google;
                call.extra_content = extra;
                added += 1;
            }
        }

        return added;
    }

    /**
     * Reads one response as it streams past, without changing it. Handles
     * server-sent events and a plain JSON body. In a stream the id comes in a
     * tool call's first chunk and the signature may come in a later one, so
     * calls are matched by index; the arguments arrive in pieces, so each
     * signature is kept once the response ends.
     */
    observer(): { push: (chunk: Uint8Array) => void; end: () => void } {
        const decoder = new TextDecoder();
        const calls = new Map<number, { id?: string; name?: string; args: string; sig?: string }>();
        let buffer = "";
        let whole = "";
        let sawEvents = false;

        const readCalls = (list: unknown, streamed: boolean) => {
            for (const [position, call] of (Array.isArray(list) ? (list as ToolCallLike[]) : []).entries()) {
                if (!call || typeof call !== "object") continue;

                const index = typeof call.index === "number" ? call.index : position;
                const entry = calls.get(index) ?? { args: "" };
                const fn = call.function && typeof call.function === "object" ? (call.function as { name?: unknown; arguments?: unknown }) : {};

                if (typeof call.id === "string" && call.id) entry.id = call.id;
                if (typeof fn.name === "string" && fn.name) entry.name = fn.name;
                if (typeof fn.arguments === "string") entry.args = streamed ? entry.args + fn.arguments : fn.arguments;

                const sig = signatureOf(call);
                if (sig) entry.sig = sig;
                calls.set(index, entry);
            }
        };

        const readJson = (text: string) => {
            try {
                const data = JSON.parse(text) as { choices?: Array<{ delta?: { tool_calls?: unknown }; message?: { tool_calls?: unknown } }> };
                for (const choice of data.choices ?? []) {
                    readCalls(choice.delta?.tool_calls, true);
                    readCalls(choice.message?.tool_calls, false);
                }
            } catch {
                // Not JSON; nothing to learn.
            }
        };

        return {
            push: (chunk) => {
                const text = decoder.decode(chunk, { stream: true });

                if (!sawEvents && whole.length < 2_000_000) whole += text;
                buffer += text;

                let newline: number;
                while ((newline = buffer.indexOf("\n")) >= 0) {
                    const line = buffer.slice(0, newline).trim();
                    buffer = buffer.slice(newline + 1);

                    if (line.startsWith("data:")) {
                        sawEvents = true;
                        whole = "";
                        const payload = line.slice(5).trim();
                        if (payload && payload !== "[DONE]") readJson(payload);
                    }
                }

                // A runaway line without a newline is not an event worth holding.
                if (buffer.length > 1_000_000) buffer = "";
            },
            end: () => {
                if (!sawEvents && whole) readJson(whole);

                for (const call of calls.values()) {
                    if (call.id && call.sig) this.remember({ id: call.id, name: call.name, arguments: call.args }, call.sig);
                }
            },
        };
    }
}
