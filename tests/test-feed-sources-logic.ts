/*
 * Feed reading for the news and research sources added on 2027-01-03
 * (BleepingComputer, SOCRadar, SOC Prime), offline and deterministic, with
 * feeds recorded from the sites on 2027-01-03 and trimmed to a few items.
 */
import { FULL_HTML_LIMIT, parseFeed } from "../src/feed/rss.js";

function assert(condition: unknown, message: string): asserts condition {
    if (!condition) {
        throw new Error(`Assertion failed: ${message}`);
    }
}

/* ------------------------------ 1. RSS fields ----------------------------- */

function testRssFields(): void {
    const rss = `<rss version="2.0" xmlns:content="http://purl.org/rss/1.0/modules/content/"><channel>
        <item><title>Full</title><link>https://example.test/a</link>
            <category><![CDATA[Cyber News]]></category><category>Dark Web</category><category><![CDATA[Cyber News]]></category>
            <description><![CDATA[<p>Short summary.</p>]]></description>
            <content:encoded><![CDATA[<h2>Body</h2><p>The whole article.</p>]]></content:encoded></item>
        <item><title>Summary only</title><link>https://example.test/b</link><description>Only a summary &amp; no more.</description></item>
    </channel></rss>`;
    const [full, summary] = parseFeed(rss);

    assert(full.html === "<p>Short summary.</p>", "the description stays the entry body");
    assert(full.fullHtml === "<h2>Body</h2><p>The whole article.</p>", "content:encoded is kept as the full article");
    assert(JSON.stringify(full.categories) === JSON.stringify(["Cyber News", "Dark Web"]), `categories are kept once each, in order: ${JSON.stringify(full.categories)}`);
    assert(summary.fullHtml === "" && summary.categories.length === 0, "a feed without full text or categories gives empty ones");
    assert(summary.html === "Only a summary & no more.", "entities in a plain description are still decoded");

    const atom = `<feed xmlns="http://www.w3.org/2005/Atom"><entry><title>Atom</title><link href="https://example.test/c"/>
        <category term="Research"/><category term="Research"/><content type="html">&lt;p&gt;Atom body&lt;/p&gt;</content></entry></feed>`;
    const [entry] = parseFeed(atom);

    assert(entry.html === "<p>Atom body</p>" && entry.fullHtml === "", "an Atom <content> is the body, not the full article");
    assert(JSON.stringify(entry.categories) === JSON.stringify(["Research"]), "an Atom category is read from its term");

    const many = Array.from({ length: 30 }, (_, i) => `<category>Tag ${i}</category>`).join("");
    const long = `<category>${"x".repeat(200)}</category>`;
    const huge = "a".repeat(FULL_HTML_LIMIT + 10);
    const [capped] = parseFeed(`<rss><channel><item><title>Caps</title><link>https://example.test/d</link>${long}${many}<content:encoded><![CDATA[${huge}]]></content:encoded></item></channel></rss>`);

    assert(capped.categories.length === 20 && capped.categories[0].length === 80, "categories are capped in number and length");
    assert(capped.fullHtml.length === FULL_HTML_LIMIT, "a very long article is cut at the limit, not refused");

    console.log("✓ RSS full text and categories are read, deduplicated and capped");
}

function main(): void {
    testRssFields();

    console.log("Feed source logic tests PASSED");
}

try {
    main();
} catch (error) {
    console.error("Feed source logic tests FAILED");
    console.error(error);
    process.exitCode = 1;
}
