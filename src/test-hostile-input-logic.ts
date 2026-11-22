/*
 * Hostile input, offline. Parsers run inside the gateway, so a slow parse
 * stalls every conversation: each must stay fast on large malformed input.
 */
import { parseMessageBody, parseParams } from "./email/message.js";
import { attachedMessages } from "./email/attached.js";
import { extractIocs, iocSections } from "./feed/iocs.js";
import { htmlToText, parseFeed } from "./feed/rss.js";
import { Redactor } from "./privacy/redact.js";
import { extractIndicators } from "./triage/extract.js";

function assert(condition: unknown, message: string): asserts condition {
    if (!condition) {
        throw new Error(`Assertion failed: ${message}`);
    }
}

/* Generous budgets: each case took minutes before its fix and takes milliseconds after. */
function within(ms: number, label: string, work: () => unknown): void {
    const started = performance.now();

    work();

    const took = performance.now() - started;

    assert(took < ms, `${label} took ${took.toFixed(0)} ms, over ${ms} ms`);
}

function testParsersStayFast(): void {
    const big = 1_000_000;
    const head = "From: a@b.example\nReceived: x\nContent-Type: text/html\n\n";

    within(1500, "Content-Type with many semicolons", () => parseParams("x/y" + '; a="b;c'.repeat(big / 8)));
    within(1500, "HTML with unclosed anchors", () => parseMessageBody(head + "<a ".repeat(60_000 / 3), true));
    within(1500, "HTML with unclosed tags", () => parseMessageBody(head + "<x ".repeat(60_000 / 3), true));
    within(1500, "prompt with unclosed file tags", () => attachedMessages('<file name="a">\n'.repeat(big / 16)));
    within(1500, "feed text with unclosed tags", () => htmlToText("<x ".repeat(big / 3)));
    within(1500, "feed text with unclosed scripts", () => htmlToText("<script>".repeat(big / 8)));
    within(1500, "indicator section with unclosed tags", () => extractIocs("<h2>Indicators of compromise</h2>" + "<x ".repeat(big / 3), "https://a.example/x"));
    within(1500, "indicator section with unclosed cells", () => extractIocs("<h2>IOCs</h2>" + "<td>".repeat(big / 4), "https://a.example/x"));
    within(1500, "a page of indicator headings", () => extractIocs("<h2>IOCs</h2>".repeat(big / 13), "https://a.example/x"));
    within(1500, "unclosed scripts before sections", () => iocSections("<script>".repeat(big / 8)));
    within(1500, "feed with unclosed items", () => parseFeed("<item>".repeat(big / 6)));
    within(1500, "feed item with unclosed titles", () => parseFeed("<item>" + "<title>".repeat(big / 7) + "</item>"));
    within(1500, "alert text of colons", () => extractIndicators(":".repeat(19_000)));
    within(2000, "redaction of colon and zone junk", () => new Redactor({ key: Buffer.alloc(32, 1) }).redact("fe80::1%".repeat(60_000 / 8)));

    /* Behaviour is kept: a caution is still found in a long section. */
    const caution = extractIocs(`<h2>IOCs</h2><p>${"x ".repeat(20_000)}. These domains use shared infrastructure, so do not block them outright. 185[.]220[.]101[.]47</p>`, "https://a.example/x");

    assert(caution[0]?.note?.startsWith("These domains use shared infrastructure"), `a source's caution is still found: ${caution[0]?.note}`);

    console.log("✓ Every parser stays fast on large malformed input");
}

async function main(): Promise<void> {
    testParsersStayFast();
    console.log("Hostile input logic tests PASSED");
}

main().catch((error) => {
    console.error("Hostile input logic tests FAILED");
    console.error(error);
    process.exitCode = 1;
});
