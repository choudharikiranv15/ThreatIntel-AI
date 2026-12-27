/**
 * Long replies split into Discord messages (D15): with the "newline" chunk mode,
 * OpenClaw's own chunker packs whole paragraphs, and the heading join keeps each
 * heading with its section. Uses the chunker from the pinned OpenClaw.
 */

import { chunkMarkdownTextWithMode } from "openclaw/plugin-sdk/reply-chunking";

import { keepHeadingsWithBody, registerMessageSplit } from "../src/delivery/message-split.js";

const failures: string[] = [];
const assert = (condition: boolean, message: string) => { if (!condition) failures.push(message); };

const LIMIT = 2000;
const HEADING = /^\s{0,3}(?:#{1,6}\s+\S.*|\*\*[^*\n]+\*\*:?)\s*$/;
const split = (text: string) => chunkMarkdownTextWithMode(text, LIMIT, "newline");
const lastLine = (chunk: string) => chunk.trimEnd().split("\n").pop() ?? "";
const words = (text: string) => text.split(/\s+/).filter(Boolean);
/** Synthetic sentences, about `length` characters. */
const body = (length: number, ending = "") => {
    const sentence = "The firewall logged an outbound connection from 10.0.0.5 to 198.51.100.7 on port 443. ";
    return sentence.repeat(Math.ceil(length / sentence.length)).slice(0, length).trimEnd() + ending;
};

/* 1. The join itself. */
{
    assert(keepHeadingsWithBody("## Severity\n\nHigh: the host beaconed.") === "## Severity\nHigh: the host beaconed.", "a Markdown heading is joined to the paragraph under it");
    assert(keepHeadingsWithBody("**Next steps:**\n\n\n- Isolate the host") === "**Next steps:**\n- Isolate the host", "a bold label line is joined, however many blank lines follow it");
    assert(keepHeadingsWithBody("Plain answer.\n\nSecond paragraph.") === null, "text without headings is left alone");
    assert(keepHeadingsWithBody("Answer.\n\n## Sources\n\n") === null, "a heading with nothing after it is left alone");
    assert(keepHeadingsWithBody("Text with **bold** words.\n\nMore.") === null, "bold inside a sentence is not a heading");
    const fenced = "```kql\n**not a heading**\n\nSigninLogs\n```\n\nDone.";
    assert(keepHeadingsWithBody(fenced) === null, "code blocks are never changed");
}

/* 2. A message no longer ends on a heading. */
{
    const answer = [
        "**What the records show**", body(1200, "."),
        "**Correlation**", body(900, "."),
        "**Severity**", body(300, "."),
        "**Next steps**", "- Isolate the host.\n- Reset the account.",
    ].join("\n\n");

    const before = split(answer);
    assert(before.some((chunk) => HEADING.test(lastLine(chunk))), "without the join, paragraph packing ends a message on a heading (the case being fixed)");

    const joined = keepHeadingsWithBody(answer) ?? answer;
    const after = split(joined);
    assert(after.length >= 2, `the answer still needs more than one message: ${after.length}`);
    assert(after.every((chunk) => !HEADING.test(lastLine(chunk))), `no message ends on a heading: ${after.map(lastLine).join(" | ")}`);
    assert(after.every((chunk) => chunk.length <= LIMIT), "every message fits Discord's 2000-character limit");
    assert(words(after.join(" ")).join(" ") === words(answer).join(" "), "nothing is lost or reordered");
    console.log("✓ Headings stay with their sections, and every message fits the limit");
}

/* 3. No sentence split and no lone last word (s16: "transmitted."; qa01: "probability of" / "exploitation"). */
{
    const answer = [body(1100, "."), body(880, " and the data was transmitted.")].join("\n\n");
    assert(answer.length > LIMIT, "the answer is just over the limit");
    const chunks = split(answer);
    assert(chunks.length === 2, `two messages: ${chunks.length}`);
    assert(chunks.every((chunk) => /[.!?]$/.test(chunk.trimEnd())), `each message ends at the end of a paragraph: ${chunks.map((c) => c.slice(-20)).join(" | ")}`);
    assert(chunks.every((chunk) => words(chunk).length > 20), "no message is a lone word or a fragment");
    console.log("✓ Paragraphs are never cut mid-sentence and no message is a lone last word");
}

/* 4. The hook. */
{
    const handlers: Record<string, (event: unknown) => unknown> = {};
    registerMessageSplit({ on: (hook: string, handler: (event: never, context: never) => unknown) => { handlers[hook] = handler as (event: unknown) => unknown; } });
    const hook = handlers.reply_payload_sending;
    assert(typeof hook === "function", "the join runs on reply_payload_sending, before the reply is split");
    const out = hook?.({ payload: { text: "## Severity\n\nHigh.", replyToId: "1" } }) as { payload?: { text?: string; replyToId?: string } } | undefined;
    assert(out?.payload?.text === "## Severity\nHigh." && out.payload.replyToId === "1", "it changes only the text and keeps the rest of the payload");
    assert(hook?.({ payload: { text: "Nothing to join." } }) === undefined, "an unchanged reply returns nothing");
    assert(hook?.({ payload: {} }) === undefined, "a reply with no text returns nothing");
    console.log("✓ The hook changes only replies that have a heading to join");
}

if (failures.length > 0) {
    console.error("\n❌ Message split logic tests FAILED\n");
    for (const failure of failures) console.error(`  - ${failure}`);
    process.exitCode = 1;
} else {
    console.log("\nMessage split logic tests PASSED");
}
