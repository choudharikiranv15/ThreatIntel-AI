/*
 * Feed search, offline: query handling, matching, the shared reading of the
 * sources' feeds and its limit, and what an answer says, above all when
 * nothing matched or something could not be searched. The SQL is checked
 * against PostgreSQL in tests/persistence/test-feed-search.ts.
 */
import fs from "node:fs";
import path from "node:path";

import {
    buildSearchFeedTool,
    createLiveLimiter,
    createLiveReader,
    foldForSearch,
    likePattern,
    LIVE_READS_PER_HOUR,
    MAX_TERMS,
    containsTerm,
    matchedName,
    namesOf,
    otherNameTerms,
    ownFeedsFor,
    parseQuery,
    rawItemMatches,
    searchFeed,
    severitiesFrom,
    termPattern,
    type LiveReader,
    type LiveReading,
    type SearchDeps,
} from "../src/feed/search.js";
import type { FeedSettings } from "../src/feed/runtime.js";
import { createSourceFetcher } from "../src/feed/sources.js";
import type { SearchRow, StoredSearch } from "../src/feed/store.js";
import type { FeedSourceId, RawItem } from "../src/feed/types.js";
import { MAX_TOOL_RESULT_CHARS } from "../src/tool-result.js";

function assert(condition: unknown, message: string): asserts condition {
    if (!condition) {
        throw new Error(`Assertion failed: ${message}`);
    }
}

const fixture = (name: string) => fs.readFileSync(path.join(process.cwd(), "tests/fixtures/feed", name), "utf8");
const NOW = new Date("2026-12-08T06:00:00.000Z");
const daysAgo = (days: number) => new Date(NOW.getTime() - days * 86_400_000).toISOString();

function raw(overrides: Partial<RawItem> & Pick<RawItem, "itemKey" | "title">): RawItem {
    return {
        source: "okta",
        url: `https://example.test/${encodeURIComponent(overrides.itemKey)}`,
        publishedAt: daysAgo(1),
        text: "",
        cves: [],
        severity: "unknown",
        exploitationClaim: null,
        products: [],
        platforms: [],
        sectors: [],
        iocs: [],
        kevListed: false,
        ...overrides,
    };
}

function row(overrides: Partial<SearchRow> & Pick<SearchRow, "itemKey" | "title">): SearchRow {
    return {
        source: "okta",
        url: `https://example.test/${encodeURIComponent(overrides.itemKey)}`,
        publishedAt: daysAgo(2),
        firstSeenAt: daysAgo(2),
        cves: [],
        products: [],
        platforms: [],
        iocs: [],
        attack: [],
        severity: "high",
        exploitation: "none",
        priority: "P2",
        state: "published",
        lastPublishedAt: daysAgo(2),
        ...overrides,
    };
}

const stored = (rows: SearchRow[], total = rows.length, searched = 412): StoredSearch => ({
    rows,
    total,
    searched,
    earliest: "2026-11-08T03:00:00.000Z",
    latest: "2026-12-08T03:00:00.000Z",
});

/** A reader over fixed items, counting real readings. */
function fixedReader(items: RawItem[], failed: FeedSourceId[] = []): LiveReader & { reads: number } {
    let at: string | null = null;
    const reader = {
        reads: 0,
        isFresh: () => at !== null,
        read: async () => {
            const reused = at !== null;

            if (!reused) {
                reader.reads += 1;
                at = NOW.toISOString();
            }

            const reading: LiveReading = {
                readAt: at!,
                sources: [
                    { source: "okta" as FeedSourceId, status: "read" as const, error: null },
                    ...failed.map((source) => ({ source, status: "failed" as const, error: "HTTP 503" })),
                ],
                items,
            };

            return { reading, reused };
        },
    };

    return reader;
}

function deps(overrides: Partial<SearchDeps> = {}): SearchDeps & { storedCalls: string[][] } {
    const storedCalls: string[][] = [];

    return {
        storedCalls,
        searchStored: async (patterns) => {
            storedCalls.push(patterns);
            return stored([]);
        },
        storedKeys: async () => new Set(),
        live: fixedReader([]),
        limiter: createLiveLimiter(),
        sources: ["okta", "cisco", "dfir-report"],
        feedEnabled: true,
        now: () => NOW,
        ...overrides,
    };
}

const ANALYST = { id: "analyst-1", isOwner: false };

/** Runs work whose errors are expected, keeping them out of the test output and returning them for checks. */
async function quietly<T>(work: () => Promise<T>): Promise<{ value: T; logged: string[] }> {
    const realError = console.error;
    const logged: string[] = [];

    console.error = (...args: unknown[]) => void logged.push(args.map(String).join(" "));

    try {
        return { value: await work(), logged };
    } finally {
        console.error = realError;
    }
}

function testQueries(): void {
    assert(foldForSearch("185.220.101[.]47") === "185.220.101.47", "a defanged IP is matched as plain");
    assert(foldForSearch("hxxps://Evil(.)com/X") === "https://evil.com/x", "a defanged URL is matched as plain, in any case");

    assert(parseQuery("What have our sources reported about Okta?").terms.join(" ") === "okta", `asking words are not searched for: ${parseQuery("What have our sources reported about Okta?").terms}`);
    assert(parseQuery("CVE-2024-3400").terms[0] === "cve-2024-3400", "a CVE is one term");
    assert(parseQuery("T1059.001, evil[.]com").terms.join(" ") === "t1059.001 evil.com", "technique IDs and domains keep their dots");
    assert(parseQuery("\"Akira\" ransomware!").terms.join(" ") === "akira ransomware", "quotes and punctuation around words are dropped");
    assert(parseQuery("the of a").terms.length === 0, "a query of filler words has no terms");

    const many = parseQuery("alpha bravo charlie delta echo foxtrot golf hotel");

    assert(many.terms.length === MAX_TERMS && many.dropped === 2, `terms are capped and the rest counted: ${many.terms.length}/${many.dropped}`);

    assert(likePattern("50%_off\\") === "%50\\%\\_off\\\\%", `LIKE's own characters are escaped: ${likePattern("50%_off\\")}`);

    const item = raw({
        itemKey: "dfir-report:x",
        source: "dfir-report",
        title: "From a phish to ransomware",
        text: "The intrusion ended with Akira ransomware deployed across the domain.",
        iocs: [{ type: "domain", value: "opmanager[.]pro", source: "https://example.test" }],
        attack: ["T1059.001"],
    });

    assert(rawItemMatches(item, ["akira"]), "a summary match counts in the sources' current feeds");
    assert(rawItemMatches(item, ["opmanager.pro"]), "a defanged indicator matches its plain form");
    assert(rawItemMatches(item, ["t1059.001", "ransomware"]), "every term must be present, in any field");
    assert(!rawItemMatches(item, ["akira", "lockbit"]), "an item missing one term does not match");

    console.log("✓ Queries: asking words dropped, CVEs, techniques and indicators kept whole, defanged values matched, LIKE characters escaped");
}

async function testLiveReader(): Promise<void> {
    let clock = 0;
    let requests = 0;
    const fetches = () => requests;
    const reader = createLiveReader({
        sources: ["okta", "cisco"],
        fetchSource: async (source) => {
            requests += 1;
            if (source === "cisco") throw new Error("HTTP 503 from the source");
            return [raw({ itemKey: "okta:1", title: "Okta advisory", text: "x".repeat(10_000) })];
        },
        ttlMs: 1000,
        now: () => clock,
    });

    assert(!reader.isFresh(), "nothing is fresh before the first reading");

    const [first, concurrent] = await Promise.all([reader.read(), reader.read()]);

    assert(fetches() === 2, `two searches at once share one reading: ${fetches()} requests`);
    assert(!first.reused && first.reading.sources.find((s) => s.source === "cisco")?.status === "failed", "a failing source is recorded, the others still read");
    assert(first.reading.items.length === 1 && first.reading.items[0].text.length <= 4000, "summaries are capped in memory");
    assert(concurrent.reading === first.reading, "the concurrent search gets the same reading");

    clock = 500;
    const second = await reader.read();

    assert(second.reused && fetches() === 2 && reader.isFresh(), "within the time limit the reading is reused, without a request");

    clock = 1500;
    await reader.read();

    assert(fetches() === 4, "after the time limit the sources are read again");

    let now = 0;
    const limiter = createLiveLimiter(LIVE_READS_PER_HOUR, () => now);

    for (let i = 0; i < LIVE_READS_PER_HOUR; i++) assert(limiter.allow("a", false), `reading ${i + 1} is allowed`);

    assert(!limiter.allow("a", false), "past the hourly limit, an analyst's reading is refused");
    assert(limiter.allow("b", false), "the limit is per analyst");
    assert(limiter.allow("a", true), "the owner is not limited");

    now = 3_600_001;
    assert(limiter.allow("a", false), "the limit resets after an hour");

    console.log("✓ The sources' feeds: one shared reading at a time, reused for 30 minutes, failures recorded per source, limited per analyst per hour");
}

async function testStoredHit(): Promise<void> {
    const reader = fixedReader([]);
    const result = await searchFeed(
        { query: "Okta" },
        ANALYST,
        deps({
            live: reader,
            searchStored: async () =>
                stored([
                    row({ itemKey: "okta:sa-1", title: "Okta Verify for Windows privilege escalation", products: ["Okta Verify"] }),
                    row({ itemKey: "okta:sa-2", title: "Okta Workflows advisory", state: "ignored", lastPublishedAt: null, priority: "ignore" }),
                ]),
        }),
    );
    const summary = String(result.summary);
    const collected = result.collected as { matches: number; items: Array<{ posted: boolean; feedPriority: string; source: string; kind: string }> };

    assert(reader.reads === 0 && (result.sourcesNow as { status: string }).status === "not_needed", "a stored match needs no reading of the sources");
    assert(summary.startsWith('Found 2 items matching "Okta"') && summary.includes("1 of those shown were posted to the feed channel"), summary);
    assert(summary.includes("412 items, 2026-11-08 to 2026-12-08"), `the summary states what was searched: ${summary}`);
    assert(collected.items[0].posted && !collected.items[1].posted && collected.items[1].feedPriority === "ignore", "posted and only-collected items are told apart");
    assert(collected.items[0].source === "Okta" && collected.items[0].kind === "advisory", "sources are named and typed for the analyst");

    console.log("✓ A match in what the feed collected is answered without reading the sources, with what was searched and what was posted");
}

async function testNotCollectedYet(): Promise<void> {
    const fresh = raw({
        itemKey: "dfir-report:new",
        source: "dfir-report",
        title: "From a phish to ransomware",
        text: "The operators deployed Akira ransomware.",
        publishedAt: daysAgo(0.1),
    });
    const old = raw({ itemKey: "dfir-report:old", source: "dfir-report", title: "Akira again", publishedAt: daysAgo(45) });
    const d = deps({ live: fixedReader([fresh, old]) });
    const result = await searchFeed({ query: "Akira" }, ANALYST, d);
    const now = result.sourcesNow as { status: string; matches: number; items: Array<{ collectedByFeed: boolean | null; kind: string }> };
    const summary = String(result.summary);

    assert(d.storedCalls.length === 1 && d.storedCalls[0][0] === "%akira%", "the stored items are searched first, with an escaped pattern");
    assert(now.status === "read" && now.matches === 1, `a stored miss reads the sources' current feeds, within the window: ${now.matches}`);
    assert(now.items[0].collectedByFeed === false && now.items[0].kind === "research", "an item the feed has not collected yet is marked so");
    assert(summary.includes("list 1 matching item, 1 of them not yet collected by the feed"), summary);
    assert(!summary.includes("Nothing matching"), "a match is not reported as a miss");

    console.log("✓ What the feed has not collected yet is found in the sources' current feeds, by its summary, and marked as not yet collected");
}

/* Words that are also names on every object are search terms, nothing more (audit P1-L). */
async function testObjectKeyTerms(): Promise<void> {
    for (const term of ["constructor", "__proto__", "toString", "hasOwnProperty"]) {
        assert(JSON.stringify(namesOf(term)) === JSON.stringify([term]), `${term} has no other names: ${JSON.stringify(namesOf(term))}`);
    }

    assert(rawItemMatches(raw({ itemKey: "x:1", title: "A constructor flaw" }), ["constructor"]), "the word is matched as a word");

    const result = await searchFeed({ query: "constructor" }, ANALYST, deps({}));
    assert(typeof result.summary === "string", "a search for it answers instead of throwing");

    console.log("✓ constructor, __proto__ and similar words are searched as words, never read as table entries");
}

async function testMiss(): Promise<void> {
    const result = await searchFeed(
        { query: "zzunknownthreat", days: 7 },
        ANALYST,
        deps({ live: fixedReader([raw({ itemKey: "okta:1", title: "Okta advisory" })], ["cisco"]) }),
    );
    const summary = String(result.summary);

    assert(summary.startsWith('Nothing matching "zzunknownthreat" in what the feed collected from its 3 trusted sources over the last 7 days'), summary);
    assert(summary.includes("nor in the sources' current feeds read at 2026-12-08T06:00:00.000Z (1 could not be read: Cisco)"), `failed sources are named: ${summary}`);
    assert(summary.includes("it is not evidence that nothing was reported elsewhere"), "a miss is never presented as absence");
    assert(!/\b(safe|clean|no reports)\b/i.test(summary), `a miss never reassures: ${summary}`);

    const empty = await searchFeed({ query: "what about the" }, ANALYST, deps());

    assert(empty.error === "query_empty", "a query with nothing to search for is refused with a reason");

    console.log("✓ A miss states the sources, dates and fields searched, names sources that could not be read, and is never presented as absence");
}

async function testStoreUnavailable(): Promise<void> {
    const { value: result, logged } = await quietly(() =>
        searchFeed(
            { query: "Akira" },
            ANALYST,
            deps({
                searchStored: async () => {
                    throw new Error('connect ECONNREFUSED db.internal.example:5432 user "threatintel_app"');
                },
                live: fixedReader([raw({ itemKey: "unit42:a", source: "unit42", title: "Akira targets VPNs" })]),
            }),
        ),
    );
    const text = JSON.stringify(result);

    assert(logged.length === 1 && !logged[0].includes("db.internal.example") && !logged[0].includes("threatintel_app"), `the log names neither host nor user: ${logged.join(" | ")}`);
    const now = result.sourcesNow as { items: Array<{ collectedByFeed: boolean | null }> };

    assert(String(result.summary).startsWith("The feed's collected items could not be read, so only the sources' current feeds could be searched."), String(result.summary));
    assert(String(result.summary).includes("list 1 matching item") && !String(result.summary).includes("more matching"), "with nothing stored to add to, live matches are not called 'more'");
    assert(now.items[0].collectedByFeed === null, "whether the feed collected an item is unknown when the records cannot be read");
    assert(!text.includes("db.internal.example") && !text.includes("threatintel_app"), "a database error never shows hosts or users");

    console.log("✓ When the collected items cannot be read, the sources' current feeds are still searched and the gap is stated");
}

async function testLimitAndRefresh(): Promise<void> {
    const limiter = createLiveLimiter(0);
    const reader = fixedReader([raw({ itemKey: "okta:2", title: "Okta advisory" })]);
    const limited = await searchFeed({ query: "zz" }, ANALYST, deps({ limiter, live: reader }));

    assert((limited.sourcesNow as { status: string }).status === "limited" && reader.reads === 0, "past the limit, the sources are not read");
    assert(String(limited.summary).includes("the hourly limit for reading them was reached"), String(limited.summary));

    await reader.read();
    const reused = await searchFeed({ query: "zz" }, ANALYST, deps({ limiter, live: reader }));

    assert((reused.sourcesNow as { status: string }).status === "reused", "a reading already made is shared even past the limit");
    assert(String(reused.summary).includes("a reading reused from the last 30 minutes"), String(reused.summary));

    /* Asked for the latest, with stored matches: collected items are not counted twice. */
    const summaryOnly = raw({ itemKey: "okta:3", title: "Okta security update", text: "Affects Okta Verify on macOS." });
    const alreadyCounted = raw({ itemKey: "okta:4", title: "Okta Verify advisory" });
    const brandNew = raw({ itemKey: "okta:5", title: "Okta Verify for Android" });
    const both = await searchFeed(
        { query: "Okta Verify", checkSourcesNow: true },
        ANALYST,
        deps({
            searchStored: async () => stored([row({ itemKey: "okta:1", title: "Okta Verify for Windows" })], 12),
            storedKeys: async () => new Set(["okta:3", "okta:4"]),
            live: fixedReader([summaryOnly, alreadyCounted, brandNew]),
        }),
    );
    const now = both.sourcesNow as { matches: number; items: Array<{ title: string }> };

    assert(now.matches === 2 && now.items.every((item) => item.title !== "Okta Verify advisory"), `a collected item already in the stored count is not repeated: ${now.items.map((i) => i.title)}`);
    assert(String(both.summary).includes("Found 12 items") && String(both.summary).includes("list 2 more matching items, 1 of them not yet collected by the feed"), String(both.summary));

    console.log("✓ Reading the sources is limited per analyst, a recent reading is shared, and asking for the latest never counts an item twice");
}

async function testSizeAndTool(): Promise<void> {
    const long = "A".repeat(1000);
    const rows = Array.from({ length: 10 }, (_, i) =>
        row({ itemKey: `k${i}`, title: `${long} okta ${i}`, cves: Array.from({ length: 30 }, (_, n) => `CVE-2026-${1000 + n}`), iocs: Array.from({ length: 50 }, (_, n) => ({ type: "domain" as const, value: `okta-${n}.evil.test`, source: "x" })) }),
    );
    const items = Array.from({ length: 30 }, (_, i) => raw({ itemKey: `live${i}`, title: `${long} okta live ${i}`, text: long }));
    const tool = buildSearchFeedTool(
        { requesterSenderId: "analyst-9" },
        { sources: ["okta"], enabled: true } as FeedSettings,
        { searchStored: async () => stored(rows, 40), storedKeys: async () => new Set(), live: fixedReader(items), limiter: createLiveLimiter() },
    );
    const out = await tool.execute("call-1", { query: "okta", checkSourcesNow: true });
    const text = out.content[0].text;
    const parsed = JSON.parse(text) as { collected: { shown: number; matches: number }; sourcesNow: { shown: number; matches: number } };

    assert(text.length < MAX_TOOL_RESULT_CHARS, `the result fits the tool result limit: ${text.length}`);
    assert(parsed.collected.shown === 10 && parsed.collected.matches === 40 && parsed.sourcesNow.matches === 30 && parsed.sourcesNow.shown === 10, "lists say how many matched and how many are shown");
    assert(tool.name === "threatintel_search_feed", "the tool is registered under its contract name");

    const broken = buildSearchFeedTool({}, { sources: ["okta"], enabled: false } as FeedSettings, {
        searchStored: async () => stored([]),
        storedKeys: async () => new Set(),
        live: { isFresh: () => false, read: async () => { throw new Error("password=hunter2 at 10.0.0.5"); } },
        limiter: createLiveLimiter(),
    });
    const { value: out2, logged } = await quietly(() => broken.execute("call-2", { query: "okta" }));
    const failed = JSON.parse(out2.content[0].text) as { error: string; message: string };

    assert(failed.error === "search_failed" && !failed.message.includes("hunter2") && !failed.message.includes("10.0.0.5"), `an unexpected failure is reported without its details: ${failed.message}`);
    assert(logged.length === 1 && !logged[0].includes("hunter2") && !logged[0].includes("10.0.0.5"), `the log carries the error type only: ${logged.join(" | ")}`);

    console.log("✓ The result stays within the tool result limit, counts what is not shown, and failures reveal nothing internal");
}

async function testOnlyFeedDocumentsAreRead(): Promise<void> {
    const realFetch = globalThis.fetch;
    const requested: string[] = [];
    const feed = fixture("dfir-report.xml").replace(/<pubDate>[^<]*<\/pubDate>/g, `<pubDate>${new Date().toUTCString()}</pubDate>`);

    globalThis.fetch = (async (input: string | URL | Request) => {
        const url = String(input instanceof Request ? input.url : input);

        requested.push(url);

        return url.endsWith("/feed/") ? new Response(feed, { status: 200 }) : new Response("article", { status: 200 });
    }) as typeof fetch;

    try {
        const fetchSource = createSourceFetcher({
            timeoutMs: 2000,
            retry: { attempts: 1, maxDelayMs: 1, budgetMs: 1 },
            since: () => new Date(Date.now() - 86_400_000),
            kevCatalog: async () => ({ catalog: {} }),
            pages: false,
        });
        const items = await fetchSource("dfir-report");

        assert(items.length > 0, "the feed document's items are returned");
        assert(requested.length === 1 && requested[0] === "https://thedfirreport.com/feed/", `only the fixed feed address is requested, never an article page: ${requested.join(", ")}`);
    } finally {
        globalThis.fetch = realFetch;
    }

    console.log("✓ Reading the sources requests only their fixed feed addresses: no article page, no other site");
}

/* To-do item 4: a product search with severity, CISA KEV and count filters. */
async function testProductFilters(): Promise<void> {
    assert(parseQuery("vulnerabilities published for FortiGate in the last seven days").terms.join(" ") === "fortigate", `request words are not search terms: ${parseQuery("vulnerabilities published for FortiGate in the last seven days").terms.join(" ")}`);
    assert(parseQuery("Microsoft Exchange vulnerabilities added to CISA KEV this month").terms.join(" ") === "microsoft exchange cisa kev", parseQuery("Microsoft Exchange vulnerabilities added to CISA KEV this month").terms.join(" "));
    assert(severitiesFrom("high")?.join(",") === "critical,high" && severitiesFrom("Critical")?.join(",") === "critical" && severitiesFrom("low")?.length === 4, "a minimum severity keeps it and those above");
    assert(severitiesFrom(undefined) === undefined && severitiesFrom("unknown") === undefined && severitiesFrom("severe") === undefined, "no filter for anything else");
    assert(ownFeedsFor(["fortigate"], ["cisa-kev", "fortinet", "cisco"]).join() === "fortinet" && ownFeedsFor(["exchange"], ["msrc"]).join() === "msrc" && ownFeedsFor(["google", "cloud"], ["gcp"]).join() === "gcp", "the vendor's own feed is found from its products");
    assert(ownFeedsFor(["vcenter"], ["cisa-kev", "fortinet", "msrc"]).length === 0 && ownFeedsFor(["fortigate"], ["cisa-kev"]).length === 0, "none for a vendor without one, or one not configured");

    // The filters reach the stored search; the count limits what is shown.
    const calls: unknown[][] = [];
    const rows = [row({ itemKey: "fortinet:1", source: "fortinet", title: "FortiOS heap overflow", severity: "critical", exploitation: "confirmed", products: ["FortiGate"] })];
    const narrowed = await searchFeed(
        { query: "FortiGate", days: 7, minSeverity: "high", kevOnly: true, limit: 3 },
        { id: "a", isOwner: false },
        deps({ sources: ["cisa-kev", "fortinet"], searchStored: async (...args) => { calls.push(args); return stored(rows, 1); } }),
    );
    assert(JSON.stringify(calls[0]) === JSON.stringify([[], 7, 3, { severities: ["critical", "high"], kevOnly: true, alternatives: [["%fortigate%", "%fortios%"]] }]), `stored search arguments: ${JSON.stringify(calls[0])}`);
    assert(JSON.stringify(narrowed.alsoSearchedAs) === JSON.stringify({ fortigate: ["fortios"] }), `the other name is reported: ${JSON.stringify(narrowed.alsoSearchedAs)}`);
    // FortiGate runs FortiOS: Fortinet's advisories name FortiOS, news names FortiGate.
    assert(rawItemMatches(raw({ itemKey: "f", title: "Out-of-bound write", products: ["Fortinet", "FortiOS"] }), ["fortigate"]) && rawItemMatches(raw({ itemKey: "g", title: "FortiGate devices hacked" }), ["fortios"]), "FortiGate and FortiOS match each other");
    assert(!rawItemMatches(raw({ itemKey: "h", title: "FortiWeb flaw", products: ["Fortinet", "FortiWeb"] }), ["fortigate"]), "but not another Fortinet product");
    assert(String(narrowed.summary).startsWith('Found 1 item matching "FortiGate" (high severity or higher, in CISA KEV) in what the feed collected from its 2 trusted sources over the last 7 days'), String(narrowed.summary));
    assert(JSON.stringify(narrowed.filters) === JSON.stringify({ minSeverity: "high", kevOnly: true, limit: 3 }), `filters reported: ${JSON.stringify(narrowed.filters)}`);
    const coverage = narrowed.coverage as { ownFeedForQuery: string[]; vendorsWithOwnFeed: string[] };
    assert(coverage.ownFeedForQuery.join() === "Fortinet" && coverage.vendorsWithOwnFeed.join() === "Fortinet", `coverage: ${JSON.stringify(coverage)}`);

    const plain = await searchFeed({ query: "okta" }, { id: "a", isOwner: false }, deps({ searchStored: async (...args) => { calls.push(args); return stored([row({ itemKey: "okta:1", title: "Okta" })]); } }));
    assert(JSON.stringify(calls[1]) === JSON.stringify([["%okta%"], 30, 10, {}]) && plain.filters === undefined && String(plain.summary).startsWith('Found 1 item matching "okta" in'), `no filters by default: ${JSON.stringify(calls[1])}`);
    const clamped = await searchFeed({ query: "okta", limit: 99, minSeverity: "severe" }, { id: "a", isOwner: false }, deps({ searchStored: async (...args) => { calls.push(args); return stored([]); } }));
    assert(calls[2][2] === 10 && JSON.stringify(calls[2][3]) === "{}" && clamped.filters === undefined, `an out-of-range count is capped and an unknown severity ignored: ${JSON.stringify(calls[2])}`);

    // The sources' current feeds are filtered the same way.
    const items = [
        raw({ itemKey: "fortinet:crit", source: "fortinet", title: "FortiGate SSL-VPN overflow", severity: "critical", cves: ["CVE-2026-1"] }),
        raw({ itemKey: "fortinet:med", source: "fortinet", title: "FortiGate XSS", severity: "medium", cves: ["CVE-2026-2"] }),
        raw({ itemKey: "cisa-kev:1", source: "cisa-kev", title: "Fortinet FortiGate added to KEV", severity: "unknown", kevListed: true, cves: ["CVE-2026-3"] }),
        raw({ itemKey: "fortinet:bundle", source: "fortinet", title: "FortiGate bundle", severity: "critical", cves: Array.from({ length: 11 }, (_, i) => `CVE-2026-${100 + i}`) }),
    ];
    const kevCves = async () => new Set(["CVE-2026-1", "CVE-2026-100"]);
    const liveKeys = async (params: Parameters<typeof searchFeed>[0], extra: Partial<SearchDeps> = {}) => {
        const result = await searchFeed(params, { id: "a", isOwner: true }, deps({ sources: ["cisa-kev", "fortinet"], live: fixedReader(items), kevCves, ...extra }));
        return ((result.sourcesNow as { items: Array<{ url: string }> }).items).map((item) => decodeURIComponent(item.url.split("/").pop()!)).sort().join(",");
    };
    assert(await liveKeys({ query: "fortigate", minSeverity: "high" }) === "fortinet:bundle,fortinet:crit", "severity filters the current feeds; unrated items are left out");
    assert(await liveKeys({ query: "fortigate", kevOnly: true }) === "cisa-kev:1,fortinet:crit", "KEV: catalog entries and listed CVEs, not a large bundle");
    assert(await liveKeys({ query: "fortigate", kevOnly: true }, { kevCves: async () => { throw new Error("down"); } }) === "cisa-kev:1", "without the catalog, only its own entries");
    assert((await liveKeys({ query: "fortigate", limit: 1 })).split(",").length === 1, "the count limits the current feeds too");

    console.log("✓ Product search: request words dropped, severity, CISA KEV and count filters on both places searched, the vendor's own feed named");
}

/* A product searched by the other names the model knows: Azure AD is now Microsoft Entra ID. */
async function testOtherNames(): Promise<void> {
    const azure = parseQuery("Azure AD").terms;
    const names = otherNameTerms(["Microsoft Entra ID", "entra id", "Azure AD", "", 42, "the of", "Entra", "AAD", "Microsoft Entra", "Entra Connect"], azure);
    assert(names.map((name) => name.name).join("|") === "Microsoft Entra ID|entra id|Entra|AAD|Microsoft Entra", `each name once, none the query, nothing empty, at most five: ${names.map((name) => name.name).join("|")}`);
    assert(otherNameTerms("Entra ID", azure).length === 0 && otherNameTerms(undefined, azure).length === 0, "only a list is read");
    assert(otherNameTerms(["x".repeat(500)], azure)[0].name.length === 60, "a name is capped");
    assert(matchedName(raw({ itemKey: "m", title: "Microsoft Entra ID elevation of privilege" }), [{ name: "Azure AD", terms: azure }, ...names]) === "Microsoft Entra ID", "the first name that matches is reported");
    assert(matchedName(raw({ itemKey: "n", title: "Okta Verify" }), [{ name: "Azure AD", terms: azure }, ...names]) === null, "no name, no match");

    const calls: unknown[][] = [];
    const rows = [row({ itemKey: "msrc:1", source: "msrc", title: "Microsoft Entra ID Elevation of Privilege Vulnerability", products: ["Microsoft Entra ID"] })];
    const items = [raw({ itemKey: "thn:1", source: "thehackernews", title: "Azure AD tokens stolen", publishedAt: daysAgo(1) }), raw({ itemKey: "thn:2", source: "thehackernews", title: "Entra Connect sync flaw", publishedAt: daysAgo(1) })];
    const result = await searchFeed(
        { query: "Azure AD", otherNames: ["Microsoft Entra ID", "Entra ID"], checkSourcesNow: true },
        { id: "a", isOwner: true },
        deps({ sources: ["msrc", "thehackernews"], live: fixedReader(items), searchStored: async (...args) => { calls.push(args); return stored(rows); } }),
    );
    assert(JSON.stringify(calls[0]) === JSON.stringify([[], 30, 10, { names: [[["%azure%"], ["\u0002ad"]], [["%microsoft%"], ["%entra%"], ["\u0002id"]], [["%entra%"], ["\u0002id"]]] }]), `every name goes to the stored search, short words whole: ${JSON.stringify(calls[0])}`);
    assert(String(result.summary).startsWith('Found 1 item matching "Azure AD" or "Microsoft Entra ID", "Entra ID" in'), String(result.summary));
    assert(JSON.stringify(result.otherNamesSearched) === JSON.stringify(["Microsoft Entra ID", "Entra ID"]), "the names searched are reported");
    const collected = (result.collected as { items: Array<{ matchedAs: string | null }> }).items;
    const now = (result.sourcesNow as { items: Array<{ title: string; matchedAs: string | null }> }).items;
    assert(collected[0].matchedAs === "Microsoft Entra ID", `a stored item says which name matched: ${collected[0].matchedAs}`);
    assert(now.length === 1 && now[0].title === "Azure AD tokens stolen" && now[0].matchedAs === "Azure AD", `current feeds match any name, and a related product (Entra Connect) is not one: ${JSON.stringify(now)}`);
    assert(JSON.stringify((result.coverage as { ownFeedForQuery: string[] }).ownFeedForQuery) === JSON.stringify(["Microsoft"]), "the vendor's feed is found from any of the names");

    const plain = await searchFeed({ query: "okta" }, { id: "a", isOwner: false }, deps({ searchStored: async (...args) => { calls.push(args); return stored([row({ itemKey: "okta:1", title: "Okta" })]); } }));
    assert(plain.otherNamesSearched === undefined && !("matchedAs" in (plain.collected as { items: object[] }).items[0]), "without other names the result is as before");

    // Live check 28 Dec: "Azure AD" matched ASP.NET and ICS advisories through "ad" inside other words.
    assert(!rawItemMatches(raw({ itemKey: "x", title: "Critical vulnerabilities in ASP.NET require immediate patching", text: "Azure customers should read the advisory" }), azure), "a short word matches only as a whole word");
    assert(rawItemMatches(raw({ itemKey: "y", title: "Azure AD tokens stolen" }), azure) && rawItemMatches(raw({ itemKey: "z", title: "Flaw in Azure (AD) sync" }), azure), "but does as one, next to punctuation too");
    assert(containsTerm("ad", "ad") && containsTerm("x ad", "ad") && !containsTerm("read", "ad") && containsTerm("advisory", "advisory"), "containsTerm");
    assert(termPattern("ad") === "\u0002ad" && termPattern("okta") === "%okta%" && termPattern("a_v") === "%a\\_v%" && termPattern("7.4") === "%7.4%", "short words get the whole-word mark, others a LIKE pattern");

    console.log("✓ Other names: each searched like the query in both places, capped and deduplicated, and every item says which name it matched");
}

/*
 * Live check 28 Dec: a Fortinet advisory stored before the parser named its products matched
 * nothing stored, and the current feed's copy (which names FortiOS) was dropped as already counted.
 */
async function testStaleStoredCopy(): Promise<void> {
    const advisory = raw({ itemKey: "fortinet:FG-IR-26-900", source: "fortinet", title: "Missing release of memory after effective lifetime in iked", severity: "high", products: ["Fortinet", "FortiOS"], text: "A vulnerability in FortiOS may allow..." });
    const result = await searchFeed(
        { query: "FortiGate", minSeverity: "high" },
        { id: "a", isOwner: true },
        deps({ sources: ["fortinet"], live: fixedReader([advisory]), searchStored: async () => stored([], 0), storedKeys: async () => new Set([advisory.itemKey]) }),
    );
    const now = result.sourcesNow as { matches: number; items: Array<{ title: string; collectedByFeed: boolean | null }> };
    assert(now.matches === 1 && now.items[0].collectedByFeed === true, `found in the current feed and marked collected: ${JSON.stringify(now)}`);
    assert(String(result.summary).includes("list 1 matching item"), String(result.summary));

    // When the stored search showed every match it had, nothing else is "already counted" either.
    const shown = row({ itemKey: "fortinet:other", source: "fortinet", title: "FortiOS heap overflow", products: ["Fortinet", "FortiOS"] });
    const both = await searchFeed(
        { query: "FortiOS", checkSourcesNow: true },
        { id: "a", isOwner: true },
        deps({ sources: ["fortinet"], live: fixedReader([advisory]), searchStored: async () => stored([shown], 1), storedKeys: async () => new Set([advisory.itemKey]) }),
    );
    assert((both.sourcesNow as { matches: number }).matches === 1, "all stored matches shown: the current feed's extra match is new");

    console.log("✓ A stored copy from before a parser change does not hide the current feed's match");
}

async function main(): Promise<void> {
    testQueries();
    await testStaleStoredCopy();
    await testOtherNames();
    await testProductFilters();
    await testLiveReader();
    await testStoredHit();
    await testNotCollectedYet();
    await testMiss();
    await testObjectKeyTerms();
    await testStoreUnavailable();
    await testLimitAndRefresh();
    await testSizeAndTool();
    await testOnlyFeedDocumentsAreRead();

    console.log("Feed search logic tests PASSED");
}

main().catch((error) => {
    console.error("Feed search logic tests FAILED");
    console.error(error);
    process.exitCode = 1;
});
