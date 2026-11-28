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
 */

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

export class ThoughtSignatures {
    private readonly byId = new Map<string, string>();

    remember(id: string, signature: string): void {
        this.byId.delete(id);
        this.byId.set(id, signature);
        if (this.byId.size > MAX_SIGNATURES) this.byId.delete(this.byId.keys().next().value as string);
    }

    get(id: string): string | undefined {
        return this.byId.get(id);
    }

    get size(): number {
        return this.byId.size;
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

                google.thought_signature = (typeof call.id === "string" && this.get(call.id)) || SKIP_VALIDATOR;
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
     * calls are matched by index.
     */
    observer(): { push: (chunk: Uint8Array) => void; end: () => void } {
        const decoder = new TextDecoder();
        const idByIndex = new Map<number, string>();
        let buffer = "";
        let whole = "";
        let sawEvents = false;

        const readCalls = (calls: unknown) => {
            for (const call of Array.isArray(calls) ? (calls as ToolCallLike[]) : []) {
                const index = typeof call.index === "number" ? call.index : 0;
                if (typeof call.id === "string" && call.id) idByIndex.set(index, call.id);

                const id = typeof call.id === "string" && call.id ? call.id : idByIndex.get(index);
                const sig = signatureOf(call);
                if (id && sig) this.remember(id, sig);
            }
        };

        const readJson = (text: string) => {
            try {
                const data = JSON.parse(text) as { choices?: Array<{ delta?: { tool_calls?: unknown }; message?: { tool_calls?: unknown } }> };
                for (const choice of data.choices ?? []) {
                    readCalls(choice.delta?.tool_calls);
                    readCalls(choice.message?.tool_calls);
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
            },
        };
    }
}
