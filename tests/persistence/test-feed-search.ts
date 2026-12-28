/*
 * Feed search against real PostgreSQL: which stored fields are searched, the
 * refanging, the date window, LIKE escaping, the coverage counts, and the
 * whole search with a fixed reading of the sources (no network).
 */
import "./test-database-guard.js";
import { createLiveLimiter, likePattern, parseQuery, searchFeed, type LiveReader } from "../../src/feed/search.js";
import * as feedStore from "../../src/feed/store.js";
import type { Ioc, RawItem } from "../../src/feed/types.js";
import { db } from "../../src/persistence/db.js";

function assert(condition: unknown, message: string): asserts condition {
    if (!condition) {
        throw new Error(`Assertion failed: ${message}`);
    }
}

async function reset(): Promise<void> {
    await db.query("DELETE FROM public.watch_events WHERE channel = 'feed'");
    await db.query("DELETE FROM public.feed_items");
}

type Seed = {
    key: string;
    title: string;
    source?: string;
    publishedDaysAgo: number | null;
    firstSeenDaysAgo?: number;
    cves?: string[];
    products?: string[];
    platforms?: string[];
    iocs?: Ioc[];
    attack?: string[];
    posted?: boolean;
    state?: string;
    priority?: string;
    severity?: string;
    exploitation?: string;
};

async function seed(item: Seed): Promise<void> {
    await db.query(
        `INSERT INTO public.feed_items (
             item_key, source, title, url, published_at, first_seen_at, cves, products, platforms, iocs,
             attack_techniques, priority, confidence, content_hash, state, last_published_at, expires_at,
             severity, exploitation
         ) VALUES (
             $1, $2, $3, $4,
             CASE WHEN $5::int IS NULL THEN NULL ELSE now() - make_interval(days => $5::int) END,
             now() - make_interval(days => $6::int),
             $7::text[], $8::text[], $9::text[], $10::jsonb, $11::text[], $12, 'high', 'test', $13,
             CASE WHEN $14::boolean THEN now() - make_interval(days => $6::int) ELSE NULL END,
             now() + interval '3 days',
             $15, $16
         )`,
        [
            item.key,
            item.source ?? "okta",
            item.title,
            `https://example.test/${item.key}`,
            item.publishedDaysAgo,
            item.firstSeenDaysAgo ?? item.publishedDaysAgo ?? 0,
            item.cves ?? [],
            item.products ?? [],
            item.platforms ?? [],
            JSON.stringify(item.iocs ?? []),
            item.attack ?? [],
            item.priority ?? "P2",
            item.state ?? (item.posted ? "published" : "ignored"),
            item.posted === true,
            item.severity ?? "unknown",
            item.exploitation ?? "none",
        ],
    );
}

const search = (query: string, days = 30, limit = 10) => feedStore.searchItems(parseQuery(query).terms.map(likePattern), days, limit);
const keys = (result: feedStore.StoredSearch) => result.rows.map((row) => row.itemKey).sort().join(",");

async function testFields(): Promise<void> {
    await reset();
    await seed({ key: "okta:title", title: "Okta Verify for Windows privilege escalation", publishedDaysAgo: 2, posted: true });
    await seed({ key: "cisco:cve", source: "cisco", title: "Cisco ASA advisory", publishedDaysAgo: 3, cves: ["CVE-2026-20001"] });
    await seed({ key: "msrc:product", source: "msrc", title: "Security update", publishedDaysAgo: 4, products: ["Microsoft Entra ID"] });
    await seed({
        key: "dfir-report:ioc",
        source: "dfir-report",
        title: "From a phish to domain ransom",
        publishedDaysAgo: 5,
        iocs: [{ type: "domain", value: "opmanager[.]pro", source: "https://thedfirreport.com/x" }],
        attack: ["T1059.001"],
    });
    await seed({ key: "aws:platform", source: "aws", title: "Bulletin", publishedDaysAgo: 6, platforms: ["AWS"] });
    await seed({ key: "okta:old", title: "Okta Verify older advisory", publishedDaysAgo: 40 });
    await seed({ key: "okta:undated", title: "Okta Verify undated advisory", publishedDaysAgo: null, firstSeenDaysAgo: 1 });

    assert(keys(await search("okta verify")) === "okta:title,okta:undated", `titles are searched, all terms required, within the window: ${keys(await search("okta verify"))}`);
    assert(keys(await search("CVE-2026-20001")) === "cisco:cve", "CVEs are searched");
    assert(keys(await search("entra")) === "msrc:product", "products are searched, case-insensitively");
    assert(keys(await search("opmanager.pro")) === "dfir-report:ioc", "a defanged stored indicator matches its plain form");
    assert(keys(await search("hxxps://opmanager[.]pro")) === "", "a URL is not a domain: no false match on the scheme");
    assert(keys(await search("t1059.001")) === "dfir-report:ioc", "ATT&CK techniques are searched");
    assert(keys(await search("aws")) === "aws:platform", "platforms and source names are searched");
    assert(keys(await search("okta verify", 60)) === "okta:old,okta:title,okta:undated", "a longer window reaches older items");

    console.log("✓ Titles, CVEs, products, platforms, indicators (refanged) and ATT&CK techniques are searched, within the date window");
}

async function testEscapingAndCoverage(): Promise<void> {
    await reset();
    await seed({ key: "okta:a", title: "Okta advisory A", publishedDaysAgo: 1, posted: true });
    await seed({ key: "okta:b", title: "Okta advisory B", publishedDaysAgo: 2 });
    await seed({ key: "okta:c", title: "Okta advisory C", publishedDaysAgo: 3 });
    await seed({ key: "cisco:d", source: "cisco", title: "100% exploited_now", publishedDaysAgo: 4 });

    const all = await search("okta", 30, 2);

    assert(all.total === 3 && all.rows.length === 2, `the total counts every match, the rows hold the newest: ${all.total}/${all.rows.length}`);
    assert(all.rows[0].itemKey === "okta:a" && all.rows[0].lastPublishedAt !== null && all.rows[1].lastPublishedAt === null, "newest first, posted state kept");
    assert(all.searched === 4 && all.earliest !== null && all.latest !== null && all.earliest < all.latest, `coverage counts every item in the window: ${all.searched}`);

    const percent = await feedStore.searchItems([likePattern("%")], 30, 10);

    assert(percent.total === 1 && percent.rows[0].itemKey === "cisco:d", `a literal % matches only text containing it: ${percent.total}`);

    // As a wildcard, "a_v" would match "adv" in "advisory"; as a literal it matches nothing here.
    const underscore = await feedStore.searchItems([likePattern("a_v")], 30, 10);

    assert(underscore.total === 0, "an underscore is literal, not a wildcard");

    const empty = await search("nothingmatches");

    assert(empty.total === 0 && empty.rows.length === 0 && empty.searched === 4, "a miss still reports how many items were searched");
    assert((await feedStore.storedKeys(["okta:a", "okta:zz"])).has("okta:a") && !(await feedStore.storedKeys(["okta:zz"])).has("okta:zz"), "stored keys are reported");

    console.log("✓ LIKE characters are literal, totals count every match, and coverage is reported even for a miss");
}

/* To-do item 4: the severity and CISA KEV filters, in SQL. */
async function testFilters(): Promise<void> {
    await reset();
    await seed({ key: "fortinet:crit", source: "fortinet", title: "FortiGate SSL-VPN overflow", publishedDaysAgo: 1, severity: "critical", exploitation: "confirmed" });
    await seed({ key: "fortinet:high", source: "fortinet", title: "FortiGate admin bypass", publishedDaysAgo: 2, severity: "high" });
    await seed({ key: "fortinet:med", source: "fortinet", title: "FortiGate XSS", publishedDaysAgo: 3, severity: "medium", exploitation: "reported" });
    await seed({ key: "cisa-kev:1", source: "cisa-kev", title: "Fortinet FortiGate added", publishedDaysAgo: 4, exploitation: "confirmed" });
    await seed({ key: "fortinet:os", source: "fortinet", title: "Out-of-bound write", publishedDaysAgo: 5, severity: "high", products: ["Fortinet", "FortiOS"] });
    await seed({ key: "fortinet:web", source: "fortinet", title: "Stored XSS", publishedDaysAgo: 5, severity: "high", products: ["Fortinet", "FortiWeb"] });

    const filtered = (severities?: string[], kevOnly?: boolean) =>
        feedStore.searchItems([likePattern("fortigate")], 30, 10, { ...(severities ? { severities: severities as never } : {}), ...(kevOnly ? { kevOnly } : {}) });

    assert(keys(await filtered()) === "cisa-kev:1,fortinet:crit,fortinet:high,fortinet:med", "no filter: every match");
    assert(keys(await feedStore.searchItems([likePattern("fortinet")], 30, 10, { severities: ["high"] })) === "fortinet:high,fortinet:os,fortinet:web", "the vendor's name finds every one of its products");
    assert(keys(await filtered(["critical", "high"])) === "fortinet:crit,fortinet:high", "severity: only those listed; unrated items left out");
    assert(keys(await filtered(undefined, true)) === "cisa-kev:1,fortinet:crit", "KEV: confirmed exploitation only, reported is not enough");
    const both = await filtered(["critical"], true);
    assert(keys(both) === "fortinet:crit" && both.total === 1 && both.searched === 6, `both filters, with the window still counted whole: ${keys(both)} ${both.searched}`);
    assert(keys(await feedStore.searchItems([likePattern("fortigate")], 30, 10, { severities: [] })) === "cisa-kev:1,fortinet:crit,fortinet:high,fortinet:med", "an empty severity list is no filter");

    // A product with two names: one of them is enough, and every other term still applies.
    const either = [[likePattern("fortigate"), likePattern("fortios")]];
    assert(keys(await feedStore.searchItems([], 30, 10, { alternatives: either })) === "cisa-kev:1,fortinet:crit,fortinet:high,fortinet:med,fortinet:os", `FortiGate or FortiOS: ${keys(await feedStore.searchItems([], 30, 10, { alternatives: either }))}`);
    assert(keys(await feedStore.searchItems([likePattern("bound")], 30, 10, { alternatives: either })) === "fortinet:os", "plain terms and alternatives together");
    assert(keys(await feedStore.searchItems([], 30, 10, { alternatives: either, severities: ["high"] })) === "fortinet:high,fortinet:os", "alternatives with a severity filter");
    assert(keys(await feedStore.searchItems([], 30, 10, { alternatives: [...either, [likePattern("nothing"), likePattern("none")]] })) === "", "every list must match");

    // Short words match whole (live check 28 Dec: "ad" matched "advisory").
    assert(keys(await feedStore.searchItems(["\u0002xss"], 30, 10)) === "fortinet:med,fortinet:web", "a short word as a whole word");
    assert(keys(await feedStore.searchItems(["\u0002ss"], 30, 10)) === "", "not inside another word");
    assert(keys(await feedStore.searchItems(["\u0002x.*"], 30, 10)) === "", "a malformed word is never read as a regular expression");

    // Several names for one product: any one name, with every one of its terms.
    const p = (term: string) => [likePattern(term)];
    const byNames = (names: string[][][], extra: feedStore.SearchFilters = {}) => feedStore.searchItems([], 30, 10, { names, ...extra });
    assert(keys(await byNames([[p("fortiweb")], [p("fortigate"), p("xss")]])) === "fortinet:med,fortinet:web", `any name: ${keys(await byNames([[p("fortiweb")], [p("fortigate"), p("xss")]]))}`);
    assert(keys(await byNames([[p("stored"), p("nothing")]])) === "", "every term of a name");
    assert(keys(await byNames([[p("fortiweb")], [[likePattern("nomatch"), likePattern("fortios")]]])) === "fortinet:os,fortinet:web", "a term by any of its patterns");
    assert(keys(await byNames([[p("fortiweb")], [p("ssl-vpn")]], { severities: ["high"] })) === "fortinet:web", "names with a severity filter");

    console.log("✓ Severity and CISA KEV filters narrow the stored search; coverage still counts the whole window");
}

async function testWholeSearch(): Promise<void> {
    await reset();
    await seed({ key: "dfir-report:collected", source: "dfir-report", title: "Akira ransomware intrusion", publishedDaysAgo: 2 });

    const fresh: RawItem = {
        source: "unit42",
        itemKey: "unit42:fresh",
        title: "Threat brief",
        url: "https://unit42.paloaltonetworks.com/fresh/",
        publishedAt: new Date().toISOString(),
        text: "Akira affiliates exploit SonicWall devices.",
        cves: [],
        severity: "unknown",
        exploitationClaim: null,
        products: [],
        platforms: [],
        sectors: [],
        iocs: [],
        kevListed: false,
        research: true,
    };
    let readCount = 0;
    const reads = () => readCount;
    const live: LiveReader = {
        isFresh: () => false,
        read: async () => {
            readCount += 1;
            return { reading: { readAt: new Date().toISOString(), sources: [{ source: "unit42", status: "read", error: null }], items: [fresh] }, reused: false };
        },
    };
    const deps = {
        searchStored: feedStore.searchItems,
        storedKeys: feedStore.storedKeys,
        live,
        limiter: createLiveLimiter(),
        sources: ["dfir-report", "unit42"] as const,
        feedEnabled: true,
    };

    const hit = await searchFeed({ query: "Akira" }, { id: "a", isOwner: false }, { ...deps, sources: [...deps.sources] });

    assert(reads() === 0 && String(hit.summary).startsWith('Found 1 item matching "Akira"'), `a stored match answers without reading the sources: ${hit.summary}`);

    const latest = await searchFeed({ query: "Akira", checkSourcesNow: true }, { id: "a", isOwner: false }, { ...deps, sources: [...deps.sources] });
    const now = latest.sourcesNow as { items: Array<{ collectedByFeed: boolean | null; title: string }> };

    assert(reads() === 1 && now.items.length === 1 && now.items[0].collectedByFeed === false, "asked for the latest, an item not yet collected is found and marked");
    assert(String(latest.summary).includes("1 more matching item, 1 of them not yet collected by the feed"), String(latest.summary));

    console.log("✓ The whole search: stored matches first, the sources' current feeds on request, uncollected items marked");
}

async function main(): Promise<void> {
    try {
        await testFields();
        await testEscapingAndCoverage();
        await testFilters();
        await testWholeSearch();

        console.log("Feed search database tests PASSED");
    } finally {
        await reset().catch(() => undefined);
        await db.end();
    }
}

main().catch((error) => {
    console.error("Feed search database tests FAILED");
    console.error(error);
    process.exitCode = 1;
});
