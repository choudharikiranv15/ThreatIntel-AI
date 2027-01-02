/*
 * Feed reading for the news and research sources added on 2027-01-03
 * (BleepingComputer, SOCRadar, SOC Prime), offline and deterministic, with
 * feeds recorded from the sites on 2027-01-03 and trimmed to a few items.
 */
import fs from "node:fs";
import path from "node:path";

import { DARK_WEB_REASON, evaluate, isDarkWebPost, type ScopeConfig } from "../src/feed/classify.js";
import { formatFeedPost } from "../src/feed/format.js";
import { FULL_HTML_LIMIT, parseFeed } from "../src/feed/rss.js";
import { DEFAULT_SELECTION, headlineFrequencies, sameStory, sameThreat, selectForPublication, type RecentCve } from "../src/feed/select.js";
import { FEED_URLS, isNewsStory, parseSource, withoutSocradarPromotion } from "../src/feed/sources.js";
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

/* -------------------------------- 3. SOCRadar ----------------------------- */

const ADS = /See Your Exposure|Register for Free|See How It Works|Scan Your Domain|Get Free Access|Explore the Module|How Can SOCRadar|Powered by DarkMirror/i;

function testSocradarPromotion(): void {
    const box = (button: string) => `<div style="margin:40px 0 !important; border:2px solid #FF4562 !important;"><div><div>Is Your FortiGate Exposed?</div><div>Find what to fix.</div></div>${button}</div>`;
    const html = [
        "<p>Attackers abused the appliance.</p>",
        box(`<a href="https://socradar.io/products/x/" style="background:#FF4562 !important;">See Your Exposure</a>`),
        "<h2>What Happened?</h2><p>Details about Okta.</p>",
        box(`<form action="https://socradar.io/free-tools/dark-web-report"><input name="domain"><button style="background:#FF4562">Scan Your Domain</button></form>`),
        `<h2>How Can SOCRadar Help?</h2><p>SOCRadar watches Splunk and CrowdStrike feeds.</p><h3>Dark Web Monitoring</h3><p>Sign up.</p>`,
        "<h2>Methodology</h2><p>Counted from public reports.</p>",
        `<h5>Powered by DarkMirror<img alt="™"></h5><p>Filtered by country.</p>`,
    ].join("");
    const clean = withoutSocradarPromotion(html);

    assert(!/Exposed\?|See Your Exposure|Scan Your Domain|How Can SOCRadar|Splunk|CrowdStrike|Dark Web Monitoring|DarkMirror|Filtered by country/.test(clean), `advertising boxes, forms and sections are removed: ${clean}`);
    assert(/Attackers abused the appliance\.[\s\S]*What Happened\?[\s\S]*Details about Okta\.[\s\S]*Methodology[\s\S]*Counted from public reports\./.test(clean), `the article itself, and the section after the advertisement, are kept: ${clean}`);
}

function testSocradar(): void {
    assert(ALL_FEED_SOURCES.includes("socradar") && NEWS_SOURCES.includes("socradar"), "SOCRadar is on by default and joins the cross-site story check");
    assert(SOURCE_LABELS.socradar === "SOCRadar" && FEED_URLS.socradar === "https://socradar.io/feed/", "it has its label and feed address");

    testSocradarPromotion();

    const items = parseSource("socradar", fixture("socradar.xml"));
    const byKey = new Map(items.map((item) => [item.itemKey.replace("socradar:", ""), item]));
    const trellix = byKey.get("trellix-hx-vmware-vcenter-exploited-flaws-cisa-kev");
    const hexstrike = byKey.get("hexstrike-ai-attacker-toolkit");
    const netscaler = byKey.get("cve-2026-19490-netscaler-mass-exploitation");
    const voided = byKey.get("voided-forum-breach-private-messages");
    const roundup = byKey.get("ecuador-civil-registry-ebay-ibuypower-mouser");

    assert(items.length === 5 && trellix && hexstrike && netscaler && voided && roundup, `the five recorded posts parse, keyed by article: ${[...byKey.keys()].join(", ")}`);
    assert(items.every((item) => item.url.startsWith("https://socradar.io/blog/") && item.publishedAt && !ADS.test(item.text) && !/socradar|darkmirror/i.test(item.text)), "every post links to SOCRadar's blog, is dated, and carries no advertising or publisher name in its matching text");

    // The feed's category decides how a post is read.
    assert(trellix.news && !trellix.research && !trellix.darkWeb && trellix.text.length < 600, "Cyber News is news: the summary only");
    assert(netscaler.research && hexstrike.research && !netscaler.news && netscaler.text.length < 600, "Cyber Threat Intelligence is research, matched on its summary");
    assert(voided.darkWeb && roundup.darkWeb && !roundup.news && !roundup.research && roundup.text.length > 5000, "Dark Web posts are read whole: a roundup names many targets");

    // Research: techniques as the article names them; indicators only where the article publishes them.
    const techniques = netscaler.attack ?? [];
    assert(["T1583.003", "T1588.005", "T1595.002", "T1190", "T1059.004"].every((id) => techniques.includes(id)), `the article's ATT&CK table is read: ${techniques.join(", ")}`);
    assert(netscaler.iocs.length === 0, "the article masks its attacker infrastructure, so no indicator is invented");

    const withIocs = parseSource("socradar", rssOf([{
        title: "Loader campaign hits engineering firms", link: "https://socradar.io/blog/loader-campaign/", categories: ["Cyber Threat Intelligence"],
        description: "A loader campaign.", content: "<p>Analysis.</p><h2>Indicators of Compromise</h2><ul><li>update-cdn[.]example[.]net</li><li>45.133.1[.]20</li></ul>",
    }]))[0];
    const hunted = evaluated(withIocs);
    assert(withIocs.iocs.length === 2 && hunted.priority === "P3" && hunted.reasons.some((r) => /research article publishing 2 indicators/.test(r)), `published indicators make a research post worth hunting: ${hunted.reasons.join(" | ")}`);

    // News: the ordinary news rules.
    const trellixPost = evaluated(trellix);
    assert(trellixPost.priority === "P2" && trellixPost.matchedSecurityProducts.includes("vCenter") && trellixPost.reasons.some((r) => /news report describes exploitation \(unverified/.test(r)), `exploitation of one of our tools in the news is P2, unverified: ${trellixPost.reasons.join(" | ")}`);
    assert(evaluated(hexstrike).priority === "ignore", "research without indicators that names none of our tools is not posted (its FortiGate mention is outside the summary)");

    // Dark Web: posted only when the post names one of our tools or log sources.
    assert(evaluated(voided).priority === "ignore" && evaluated(roundup).priority === "ignore", "the recorded dark-web posts name none of the test scope's tools");
    const wider = { ...SCOPE, securityProducts: [...SCOPE.securityProducts, "SonicWall", "Jenkins"], logSources: [...SCOPE.logSources, "SharePoint"] };
    const named = evaluated(roundup, wider);
    assert(named.priority === "P2" && named.reasons.some((r) => r.startsWith(`${DARK_WEB_REASON} names SonicWall, Jenkins, SharePoint (unverified`)), `a roundup that names our tools anywhere is P2, marked as unverified claims: ${named.reasons.join(" | ")}`);

    const dark = (content: string) => parseSource("socradar", rssOf([{ title: "Access broker offers network access", link: "https://socradar.io/blog/access-broker/", categories: ["Dark Web"], description: "An actor offers access.", content }]))[0];
    const tool = evaluated(dark("<p>The actor offers remote access through hijacked ScreenConnect instances at a US manufacturer.</p>"));
    const logSource = evaluated(dark("<p>The listing includes Entra ID admin sessions for a retailer.</p>"));
    const adOnly = evaluated(dark(`<p>An actor sells a combolist.</p><h2>How Can SOCRadar Help?</h2><p>SOCRadar integrates with Splunk and CrowdStrike.</p>`));

    assert(tool.priority === "P2" && tool.exploitation !== "confirmed", "a claim about one of our security tools is P2, never confirmed exploitation");
    assert(logSource.priority === "P3" && logSource.reasons.some((r) => r.startsWith(`${DARK_WEB_REASON} names Entra ID`)), "a claim about one of our log sources is P3");
    assert(adOnly.priority === "ignore", "a tool named only in the advertisement does not count");

    const post = formatFeedPost(tool);
    assert(/\*\*Threat Name:\*\*\nAccess broker offers network access\n-# A claim made on criminal forums or markets, as SOCRadar reports it; not verified\.\n/.test(post), `the post says the claim is unverified, under the threat's name:\n${post}`);
    assert(isDarkWebPost({ reasons: tool.reasons }) && !/criminal forums/.test(formatFeedPost(trellixPost)), "the note comes from the stored reasons, so a deferred post keeps it, and other posts do not get it");

    // An item with indicators is judged by them, not hidden behind a story another site told without them.
    const story = { itemKey: "thehackernews:loader", title: "Loader Campaign Hits Engineering Firms Worldwide", publishedAt: "2027-01-02T08:00:00.000Z", iocValues: new Set<string>(), cves: [] };
    const frequencies = headlineFrequencies([withIocs.title, story.title]);
    const now = new Date("2027-01-02T12:00:00.000Z");
    assert(sameStory(withIocs, story, frequencies), "the headlines tell the same story");
    assert(sameThreat(hunted, [story], now, DEFAULT_SELECTION, frequencies) === null, "but the research post with indicators is not suppressed by it");
    assert(sameThreat(evaluated(trellix), [{ ...story, itemKey: "thehackernews:trellix", title: "Attackers Exploit Trellix HX and VMware vCenter Flaws" }], now, DEFAULT_SELECTION, headlineFrequencies([trellix.title, "Attackers Exploit Trellix HX and VMware vCenter Flaws"])) !== null, "a news post without indicators still joins the story check");

    console.log("✓ SOCRadar: news, research and dark-web posts told apart by category; advertising and the publisher's name removed; dark-web claims post only when they name our tools, marked unverified");
}

/* -------------------------------- 4. SOC Prime ---------------------------- */

function testSocprime(): void {
    assert(ALL_FEED_SOURCES.includes("socprime") && NEWS_SOURCES.includes("socprime"), "SOC Prime is a news source, on by default");
    assert(SOURCE_LABELS.socprime === "SOC Prime" && FEED_URLS.socprime === "https://socprime.com/blog/feed/", "it has its label and feed address");

    const items = parseSource("socprime", fixture("socprime.xml"));
    const byCve = (cve: string) => items.find((item) => item.cves.includes(cve));
    const node = byCve("CVE-2026-143945");
    const onlyoffice = byCve("CVE-2026-142119");
    const fortinet = byCve("CVE-2026-147577");

    assert(items.length === 3 && node && onlyoffice && fortinet, `the three recorded write-ups parse with their CVEs: ${items.map((i) => i.itemKey).join(", ")}`);
    assert(items.every((item) =>
        item.news && !item.research && item.itemKey.startsWith("socprime:") && item.url.startsWith("https://socprime.com/blog/") &&
        item.publishedAt && item.iocs.length === 0 && item.text.length > 200 &&
        !/appeared first on|Contact Sales|\[(?:\.\.\.|…)\]|SOC Prime/i.test(item.text)), "write-ups are news, matched on a summary without the footer, the button text, the closing ellipsis or the publisher's name, and carry no indicators");

    const techniques = onlyoffice.attack ?? [];
    assert(["T1190", "T1059.004", "T1505.003", "T1105", "T1572"].every((id) => techniques.includes(id)) && (node.attack ?? []).length === 0, `the techniques an article names are kept, and none are invented for one that names none: ${techniques.join(", ")}`);
    assert(/ATT&CK Techniques \(as named in the source[\s\S]*T1505\.003/.test(formatFeedPost(evaluated(onlyoffice))), "the post shows them in its ATT&CK section");

    // Matched on the summary only: the article's platform advertising names security tools.
    const promo = parseSource("socprime", rssOf([{
        title: "CVE-2027-0001: Critical Flaw in Acme Gateway Exploited in the Wild", link: "https://socprime.com/blog/cve-2027-0001/",
        description: "<p>Acme has disclosed a critical flaw that attackers are exploiting.</p>",
        content: "<p>Acme has disclosed a flaw.</p><p>SOC Prime's platform turns detections into queries for Splunk, CrowdStrike and Microsoft Sentinel.</p>",
    }]))[0];
    assert(evaluated(promo).priority === "ignore" && evaluated(promo).matchedSecurityProducts.length === 0, "tools named only in the platform advertisement do not count");

    const scope = { ...SCOPE, securityProducts: [...SCOPE.securityProducts, "FortiManager"] };
    const writeUp = evaluated(fortinet, scope);
    assert(writeUp.priority === "P2" && writeUp.exploitation === "reported" && writeUp.reasons.some((r) => /news report describes exploitation \(unverified/.test(r)), `a write-up of an exploited flaw in one of our tools is P2, unverified: ${writeUp.reasons.join(" | ")}`);

    // The vendor's own advisory for the CVE was posted earlier.
    const published = Date.parse(writeUp.publishedAt ?? "");
    const now = new Date(published + 6 * 3_600_000);
    const vendor = (exploitation: RecentCve["exploitation"]) => new Map<string, RecentCve>([["CVE-2026-147577", { itemKey: "fortinet:FG-IR-26-290", publishedAt: new Date(published - 3 * 3_600_000).toISOString(), exploitation, iocCount: 0 }]]);
    const decision = (exploitation: RecentCve["exploitation"]) => selectForPublication([{ item: writeUp, published: null }], vendor(exploitation), DEFAULT_SELECTION, now).get(writeUp.itemKey);

    assert(decision("reported")?.kind === "suppress" && decision("confirmed")?.kind === "suppress", `a write-up adds nothing to a vendor advisory that already said it was exploited: ${JSON.stringify(decision("reported"))}`);
    assert(decision("none")?.kind === "publish", "a write-up reporting exploitation the advisory did not state is posted, as for any news report");

    console.log("✓ SOC Prime: CVE write-ups as news, matched on the summary; the techniques the article names; held back when the vendor's advisory already covered the CVE");
}

function main(): void {
    testRssFields();
    testBleepingComputer();
    testSocradar();
    testSocprime();

    console.log("Feed source logic tests PASSED");
}

try {
    main();
} catch (error) {
    console.error("Feed source logic tests FAILED");
    console.error(error);
    process.exitCode = 1;
}
