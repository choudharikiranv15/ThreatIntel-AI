/*
 * Feed reading for the news and research sources added on 2027-01-03
 * (BleepingComputer, SOCRadar, SOC Prime), offline and deterministic, with
 * feeds recorded from the sites on 2027-01-03 and trimmed to a few items.
 */
import fs from "node:fs";
import path from "node:path";

import { evaluate, type ScopeConfig } from "../src/feed/classify.js";
import { FULL_HTML_LIMIT, parseFeed } from "../src/feed/rss.js";
import { headlineFrequencies, sameStory } from "../src/feed/select.js";
import { FEED_URLS, isNewsStory, parseSource } from "../src/feed/sources.js";
import { ALL_FEED_SOURCES, NEWS_SOURCES, SOURCE_LABELS, type EvaluatedItem, type RawItem } from "../src/feed/types.js";

function assert(condition: unknown, message: string): asserts condition {
    if (!condition) {
        throw new Error(`Assertion failed: ${message}`);
    }
}

const FIXTURES = path.join(process.cwd(), "tests/fixtures", "feed");
const fixture = (name: string) => fs.readFileSync(path.join(FIXTURES, name), "utf8");

const SCOPE: ScopeConfig = {
    bioPharmaTerms: [],
    bioPharmaProducts: [],
    securityProducts: ["FortiGate", "ScreenConnect", "Splunk", "CrowdStrike", "vCenter"],
    logSources: ["Microsoft 365", "Entra ID", "Exchange Online"],
};

const evaluated = (item: RawItem, scope = SCOPE): EvaluatedItem => ({ ...item, ...evaluate(item, scope, new Set()) });

const rssOf = (items: { title: string; link: string; description?: string; categories?: string[]; content?: string }[]): string =>
    `<rss version="2.0" xmlns:content="http://purl.org/rss/1.0/modules/content/"><channel>${items.map((i) =>
        `<item><title><![CDATA[${i.title}]]></title><link>${i.link}</link><pubDate>Sat, 02 Jan 2027 10:00:00 +0000</pubDate>` +
        (i.categories ?? []).map((c) => `<category><![CDATA[${c}]]></category>`).join("") +
        `<description><![CDATA[${i.description ?? ""}]]></description>` +
        (i.content ? `<content:encoded><![CDATA[${i.content}]]></content:encoded>` : "") +
        "</item>").join("")}</channel></rss>`;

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

/* ---------------------------- 2. BleepingComputer ------------------------- */

function testBleepingComputer(): void {
    assert(ALL_FEED_SOURCES.includes("bleepingcomputer") && NEWS_SOURCES.includes("bleepingcomputer"), "BleepingComputer is a news source, on by default");
    assert(SOURCE_LABELS.bleepingcomputer === "BleepingComputer" && FEED_URLS.bleepingcomputer === "https://www.bleepingcomputer.com/feed/", "it has its label and feed address");

    const recorded = parseFeed(fixture("bleepingcomputer.xml"));
    const items = parseSource("bleepingcomputer", fixture("bleepingcomputer.xml"));

    assert(recorded.length === 15, `the recorded feed holds 15 entries (${recorded.length})`);
    assert(items.length === 13 && !items.some((item) => /biggest cybersecurity and cyberattack stories|^webinar:/i.test(item.title)), `the yearly roundup and the webinar are left out, the 13 stories kept (${items.length})`);
    assert(items.every((item) =>
        item.news && !item.research && item.source === "bleepingcomputer" && item.itemKey.startsWith("bleepingcomputer:") &&
        item.url.startsWith("https://www.bleepingcomputer.com/news/") && item.publishedAt && !Number.isNaN(Date.parse(item.publishedAt)) &&
        item.iocs.length === 0 && item.text.length > 40 && !/\[(?:\.\.\.|…)\]\s*$/.test(item.text)), "stories are news, keyed by article, dated, with the summary and no closing [...], and no indicators");

    // The feed writes US Eastern times ("Wed, 30 Dec 2026 04:16:32 -0500"); they are stored as the same instant in UTC.
    const zoned = items.find((item) => item.itemKey === "bleepingcomputer:coinbase-says-december-crypto-theft-didnt-affect-customers");
    assert(zoned?.publishedAt === "2026-12-30T09:16:32.000Z", `a -0500 time is stored in UTC: ${zoned?.publishedAt}`);

    assert(!isNewsStory("The Week in Ransomware - January 2nd 2027 - Holiday leaks") && !isNewsStory("The biggest cybersecurity and cyberattack stories of 2026"), "weekly and yearly roundups are not stories");
    assert(isNewsStory("Hackers breach Zoho through employee accounts") && isNewsStory("Biggest data breach of the year hits retailer"), "ordinary headlines stay stories");

    const recordedScope = items.map((item) => evaluated(item)).filter((item) => item.priority !== "ignore");
    assert(recordedScope.length === 0, `none of the recorded stories names a tool in the test scope: ${recordedScope.map((i) => i.title).join("; ")}`);

    const [attack, mention] = parseSource("bleepingcomputer", rssOf([
        { title: "Hackers abuse ScreenConnect to breach managed service providers", link: "https://www.bleepingcomputer.com/news/security/hackers-abuse-screenconnect/", description: "Attackers are abusing ScreenConnect instances. [...]" },
        { title: "ScreenConnect 26.1 brings a new dashboard", link: "https://www.bleepingcomputer.com/news/software/screenconnect-dashboard/", description: "The release adds features. [...]" },
    ]));
    const posted = evaluated(attack);

    assert(posted.priority === "P2" && posted.reasons.some((r) => /news report describes an attack on or through ScreenConnect \(unverified: secondary reporting/.test(r)), `an attack through one of our tools in the headline is P2, marked unverified: ${posted.reasons.join(" | ")}`);
    assert(evaluated(mention).priority === "ignore", "a story that only mentions the tool is not posted");

    // The same story at The Hacker News and BleepingComputer is one post.
    const thn = { itemKey: "thehackernews:screenconnect", title: "Hackers Abuse ScreenConnect Flaw to Breach MSPs", cves: [] as string[] };
    const frequencies = headlineFrequencies([attack.title, thn.title, "Zoho confirms data breach"]);
    assert(sameStory(attack, thn, frequencies), "one story from two news sites is one story");

    console.log("✓ BleepingComputer: stories only, no roundups, summary without [...]; attacks through our tools post as unverified news; one story across sites is posted once");
}

function main(): void {
    testRssFields();
    testBleepingComputer();

    console.log("Feed source logic tests PASSED");
}

try {
    main();
} catch (error) {
    console.error("Feed source logic tests FAILED");
    console.error(error);
    process.exitCode = 1;
}
