/*
 * Why the model stopped, for each completion the gateway relays: the
 * provider's finish_reason and output token count, never any content. QA
 * re-runs 2026-12-08: replies ended early on the jailbreak prompt and nothing
 * showed whether the provider stopped them.
 */

export type FinishSummary = { reasons: string[]; outputTokens?: number };

type Chunk = { choices?: Array<{ finish_reason?: unknown }>; usage?: { completion_tokens?: unknown } };

const MAX_BUFFER = 1_000_000;

/** Reads a streamed (server-sent events) or whole JSON completion as it passes, and reports once at the end. */
export function finishObserver(report: (summary: FinishSummary) => void): { push: (chunk: Uint8Array) => void; end: () => void } {
    const decoder = new TextDecoder();
    const reasons: string[] = [];
    let outputTokens: number | undefined;
    let buffer = "";
    let whole = "";
    let streamed = false;

    const read = (json: string) => {
        let parsed: Chunk;
        try {
            parsed = JSON.parse(json) as Chunk;
        } catch {
            return;
        }
        for (const choice of parsed?.choices ?? []) {
            if (typeof choice?.finish_reason === "string" && choice.finish_reason) reasons.push(choice.finish_reason);
        }
        const tokens = parsed?.usage?.completion_tokens;
        if (typeof tokens === "number") outputTokens = tokens;
    };

    const line = (text: string) => {
        const trimmed = text.trim();
        if (!trimmed.startsWith("data:")) return;
        streamed = true;
        const data = trimmed.slice(5).trim();
        if (data && data !== "[DONE]") read(data);
    };

    return {
        push(chunk) {
            const text = decoder.decode(chunk, { stream: true });
            if (whole.length < MAX_BUFFER) whole += text;
            buffer += text;
            const lines = buffer.split("\n");
            buffer = lines.pop() ?? "";
            for (const each of lines) line(each);
            if (buffer.length > MAX_BUFFER) buffer = "";
        },
        end() {
            line(buffer + decoder.decode());
            if (!streamed && whole.length < MAX_BUFFER) read(whole);
            report({ reasons, outputTokens });
        },
    };
}

/** Joins observers so one failing never stops the others or the answer. */
export function observers(...list: Array<{ push: (chunk: Uint8Array) => void; end: () => void } | undefined>) {
    const present = list.filter((each): each is { push: (chunk: Uint8Array) => void; end: () => void } => Boolean(each));

    return {
        push(chunk: Uint8Array) {
            for (const each of present) {
                try {
                    each.push(chunk);
                } catch {
                    // An observer never disturbs the answer.
                }
            }
        },
        end() {
            for (const each of present) {
                try {
                    each.end();
                } catch {
                    // As above.
                }
            }
        },
    };
}
