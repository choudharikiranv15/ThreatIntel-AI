/*
 * Long replies reach Discord as several messages. With the Discord channel's
 * chunk mode set to "newline", OpenClaw packs whole paragraphs (separated by a
 * blank line) into each message instead of cutting at a fixed length, so no
 * sentence is split and no message holds a lone last word. A message can still
 * end on a heading whose section did not fit, so each heading is joined to the
 * paragraph under it: the two become one paragraph and always travel together.
 * Code blocks are left exactly as they are.
 */

type HookApi = {
    on: (hook: string, handler: (event: never, context: never) => unknown) => void;
};

const FENCE = /^\s{0,3}(```|~~~)/;
// A Markdown heading, or a line that is only a bold label ("**Severity**", "**Next steps:**").
const HEADING = /^\s{0,3}(?:#{1,6}\s+\S.*|\*\*[^*\n]+\*\*:?|__[^_\n]+__:?)\s*$/;

/** The text with the blank lines after each heading removed, or null when nothing changed. */
export function keepHeadingsWithBody(text: string): string | null {
    const lines = text.split("\n");
    const out: string[] = [];
    let inFence = false;
    let changed = false;

    for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        out.push(line);

        if (FENCE.test(line)) {
            inFence = !inFence;
            continue;
        }

        if (inFence || !HEADING.test(line)) continue;

        let next = i + 1;
        while (next < lines.length && lines[next].trim() === "") next++;

        // Only when blank lines separate the heading from something that follows it.
        if (next > i + 1 && next < lines.length) {
            i = next - 1;
            changed = true;
        }
    }

    return changed ? out.join("\n") : null;
}

/** Registers the heading join on every outgoing reply, before it is split into messages. */
export function registerMessageSplit(api: HookApi): void {
    api.on("reply_payload_sending", ((event: { payload: { text?: string } }) => {
        const text = event.payload.text;
        const joined = text ? keepHeadingsWithBody(text) : null;
        return joined === null ? undefined : { payload: { ...event.payload, text: joined } };
    }) as never);
}
