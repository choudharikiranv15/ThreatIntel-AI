/*
 * Hostile input, offline. Parsers run inside the gateway, so a slow parse
 * stalls every conversation: each must stay fast on large malformed input.
 * Feed links come from documents a third party controls, so they must never
 * send the gateway to another site or an internal address, and no response
 * may be read past its size cap.
 */
import fs from "node:fs";
import path from "node:path";

import { parseMessageBody, parseParams } from "../src/email/message.js";
import { attachedMessages } from "../src/email/attached.js";
import { extractIocs, iocSections } from "../src/feed/iocs.js";
import { htmlToText, parseFeed } from "../src/feed/rss.js";
import { articleAllowed, createSourceFetcher } from "../src/feed/sources.js";
import { Redactor } from "../src/privacy/redact.js";
import { readTextLimited } from "../src/sources/request-signal.js";
import { extractIndicators } from "../src/triage/extract.js";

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

async function testFeedLinks(): Promise<void> {
    const home = (url: string) => articleAllowed("dfir-report", new URL(url));

    assert(home("https://thedfirreport.com/2026/06/29/x/") && home("https://www.thedfirreport.com/x"), "the source's own articles are allowed");

    for (const bad of [
        "http://thedfirreport.com/x",
        "https://thedfirreport.com.evil.example/x",
        "https://evil.example/thedfirreport.com",
        "https://169.254.169.254/computeMetadata/v1/",
        "https://user:pw@thedfirreport.com/x",
        "https://thedfirreport.com:8443/x",
    ]) {
        assert(!home(bad), `refused: ${bad}`);
    }

    assert(!articleAllowed("unit42", new URL("https://thedfirreport.com/x")), "each source only to its own site");

    /* End to end: a tampered feed, redirects, and an oversized page. */
    const fixture = (name: string) => fs.readFileSync(path.join(process.cwd(), "tests/fixtures", "feed", name), "utf8");
    const links = [...fixture("dfir-report.xml").matchAll(/<link>(https:\/\/thedfirreport\.com\/20[^<]+)<\/link>/g)].map((m) => m[1]);

    assert(links.length === 4, `the fixture has four articles: ${links.length}`);

    const feed = fixture("dfir-report.xml")
        .replace(/<pubDate>[^<]*<\/pubDate>/g, `<pubDate>${new Date().toUTCString()}</pubDate>`)
        .replace(links[0], "http://169.254.169.254/computeMetadata/v1/instance/")
        .replace(links[1], "https://evil.example/steal");
    const requested: string[] = [];
    const realFetch = globalThis.fetch;

    globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
        const url = String(input);

        requested.push(url);

        if (url.endsWith("/feed/")) return new Response(feed, { status: 200 });
        // An on-site article that redirects to an internal address.
        if (url === links[2]) return new Response(null, { status: 302, headers: { location: "http://10.0.0.5/admin" } });
        // An on-site redirect to the canonical page is followed.
        if (url === links[3]) return new Response(null, { status: 301, headers: { location: `${links[3]}?canonical=1` } });
        if (url.startsWith(links[3])) {
            assert(init?.redirect === "manual", "article redirects are followed by hand, so each hop is checked");
            return new Response(fixture("dfir-report-article-indicators.html"), { status: 200 });
        }

        return new Response("unexpected", { status: 500 });
    }) as typeof fetch;

    try {
        const options = { timeoutMs: 2000, retry: { attempts: 1, maxDelayMs: 1, budgetMs: 1 }, since: () => new Date(Date.now() - 86_400_000), kevCatalog: async () => ({ catalog: {} }) };
        const items = await createSourceFetcher(options)("dfir-report");

        assert(!requested.some((u) => /169\.254|evil\.example|10\.0\.0\.5/.test(u)), `nothing off-site or internal was requested: ${requested.join(" ")}`);
        assert(items.length === 1 && items[0].iocs.length > 0, `only the article that stayed on the site was read: ${items.length}`);
    } finally {
        globalThis.fetch = realFetch;
    }

    /* Size caps: by header, and while streaming when the header lies. */
    let caught = "";

    try {
        await readTextLimited(new Response("x".repeat(100), { headers: { "content-length": "999999999" } }), 1000);
    } catch (error) {
        caught = String(error);
    }

    assert(/larger than 1000 bytes/.test(caught), "a declared size over the cap is refused before reading");

    caught = "";

    const stream = new ReadableStream({
        start(controller) {
            for (let i = 0; i < 50; i++) controller.enqueue(new Uint8Array(100));
            controller.close();
        },
    });

    try {
        await readTextLimited(new Response(stream), 1000);
    } catch (error) {
        caught = String(error);
    }

    assert(/larger than 1000 bytes/.test(caught), "a body that grows past the cap is cut off");
    assert((await readTextLimited(new Response("héllo"), 1000)) === "héllo", "a body within the cap is read whole");

    console.log("✓ Feed links stay on the source's site over https, redirects included, and bodies are size-capped");
}

async function main(): Promise<void> {
    testParsersStayFast();
    await testFeedLinks();
    console.log("Hostile input logic tests PASSED");
}

main().catch((error) => {
    console.error("Hostile input logic tests FAILED");
    console.error(error);
    process.exitCode = 1;
});
