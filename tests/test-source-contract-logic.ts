/*
 * CVE sources, offline: an answer in the wrong shape, with an impossible date,
 * a miscount, a record for something else or a declared oversized body is a
 * failed check through each real client (global fetch replaced), and the
 * investigation built from such answers states "unknown", never "not listed",
 * "no record" or a 0% exploitation estimate.
 */
import { investigateCve } from "../src/engine.js";
import { checkKevCatalog, fetchCisaKev } from "../src/sources/cisa-kev.js";
import { fetchEpssRecord, fetchEpssScores, parseEpss } from "../src/sources/epss.js";
import { checkNvdAnswer, fetchNvdCve } from "../src/sources/nvd.js";
import { fetchOsvRecord } from "../src/sources/osv.js";
import { fetchRedHatCve } from "../src/sources/redhat.js";
import { fetchWithRetry, RedirectRefused, redirectAllowed } from "../src/sources/request-signal.js";
import { isPlausibleDate } from "../src/sources/response-shape.js";
import { articleAllowed, indicatorFileAllowed } from "../src/feed/sources.js";

function assert(condition: unknown, message: string): asserts condition {
    if (!condition) {
        throw new Error(`Assertion failed: ${message}`);
    }
}

const CVE = "CVE-2021-44228";
const OPTIONS = { timeoutMs: 1000, retry: { attempts: 1, maxDelayMs: 1, budgetMs: 1 } };

const realFetch = globalThis.fetch;

function serve(route: (url: string) => Response): void {
    globalThis.fetch = (async (input: string | URL | Request) => route(String(input))) as typeof fetch;
}

const nvdRecord = (overrides: Record<string, unknown> = {}) => ({
    id: CVE,
    published: "2021-12-10T10:15:09.143",
    lastModified: "2025-04-03T20:03:00.000",
    vulnStatus: "Analyzed",
    descriptions: [{ lang: "en", value: "Apache Log4j2 JNDI features do not protect against attacker controlled LDAP endpoints." }],
    ...overrides,
});

const kevCatalog = (overrides: Record<string, unknown> = {}) => ({
    catalogVersion: "2026.12.30",
    dateReleased: "2026-12-30T17:00:00.0000Z",
    count: 2,
    vulnerabilities: [
        { cveID: CVE, vendorProject: "Apache", product: "Log4j2", dateAdded: "2021-12-10", dueDate: "2021-12-24" },
        { cveID: "CVE-2000-0001", dateAdded: "2022-01-01" },
    ],
    ...overrides,
});

/* --------------------------------- Dates ---------------------------------- */

function testDates(): void {
    const now = Date.UTC(2027, 0, 1);

    for (const good of ["2026-12-26", "2021-12-10T10:15:09.143", "2026-12-30T17:00:00.0000Z", "2026-01-01T00:00:00Z", "2024-02-29", "2027-01-02"]) {
        assert(isPlausibleDate(good, now), `a real date is accepted: ${good}`);
    }

    for (const bad of ["2026-02-30", "2026-13-01", "2026-00-10", "2023-02-29", "2099-01-01", "1900-01-01", "2026-12-26T25:00:00Z", "26-12-2026", "", "yesterday", 20261226, null]) {
        assert(!isPlausibleDate(bad, now), `an impossible date is refused: ${String(bad)}`);
    }

    console.log("✓ Source dates must be real calendar dates that have already happened");
}

/* ---------------------------------- NVD ----------------------------------- */

async function testNvd(): Promise<void> {
    const shapes: Array<[string, unknown]> = [
        ["an empty object", {}],
        ["a list", []],
        ["no result count", { vulnerabilities: [] }],
        ["a count but no list", { totalResults: 0 }],
        ["records promised but none sent", { totalResults: 1, vulnerabilities: [] }],
        ["a record without its cve", { totalResults: 1, vulnerabilities: [{}] }],
        ["a count as text", { totalResults: "0", vulnerabilities: [] }],
    ];

    for (const [name, body] of shapes) {
        serve(() => Response.json(body));
        const result = await fetchNvdCve(CVE, OPTIONS);
        assert(result.status === "error" && result.evidence === null, `NVD with ${name} is a failed check, not ${result.status}`);
    }

    serve(() => Response.json({ totalResults: 0, vulnerabilities: [] }));
    assert((await fetchNvdCve(CVE, OPTIONS)).status === "observed_absence", "NVD saying it found nothing is still no record");

    for (const [name, record] of [
        ["an impossible published date", nvdRecord({ published: "2021-02-30T10:15:09.143" })],
        ["a published date in the future", nvdRecord({ published: "2099-01-01T00:00:00.000" })],
        ["no last-modified date", nvdRecord({ lastModified: undefined })],
    ] as Array<[string, unknown]>) {
        serve(() => Response.json({ totalResults: 1, vulnerabilities: [{ cve: record }] }));
        const result = await fetchNvdCve(CVE, OPTIONS);
        assert(result.status === "error" && /impossible date/.test(result.error ?? ""), `NVD with ${name} is refused: ${result.error}`);
    }

    serve(() => Response.json({ totalResults: 1, vulnerabilities: [{ cve: nvdRecord() }] }));
    assert((await fetchNvdCve(CVE, OPTIONS)).status === "success", "a well-formed NVD record is read");

    // Declared oversized: refused before the body is read, whatever the body really holds.
    serve(() => new Response(JSON.stringify({ totalResults: 0, vulnerabilities: [] }), { status: 200, headers: { "content-length": "50000000" } }));
    const huge = await fetchNvdCve(CVE, OPTIONS);
    assert(huge.status === "error" && /larger than 10 MB/.test(huge.error ?? ""), `a declared oversized NVD answer is refused: ${huge.error}`);

    serve(() => new Response("<html>maintenance</html>", { status: 200 }));
    assert((await fetchNvdCve(CVE, OPTIONS)).status === "error", "a non-JSON NVD answer is a failed check");

    assert((() => { try { checkNvdAnswer({ totalResults: 0, vulnerabilities: [] }); return true; } catch { return false; } })(), "the NVD contract accepts its documented empty answer");

    console.log("✓ NVD: a wrong shape, a miscount, an impossible date or an oversized answer is a failed check");
}

/* ---------------------------------- KEV ----------------------------------- */

async function testKev(): Promise<void> {
    const shapes: Array<[string, unknown]> = [
        ["an empty object", {}],
        ["an empty catalog that claims entries", kevCatalog({ count: 1400, vulnerabilities: [] })],
        ["an empty catalog", kevCatalog({ count: 0, vulnerabilities: [] })],
        ["fewer entries than its count", kevCatalog({ count: 1400 })],
        ["no count", kevCatalog({ count: undefined })],
        ["an entry that is not an object", kevCatalog({ count: 2, vulnerabilities: [null, { cveID: "CVE-2000-0001" }] })],
        ["an impossible release date", kevCatalog({ dateReleased: "2026-02-31" })],
    ];

    for (const [name, body] of shapes) {
        assert((() => { try { checkKevCatalog(body); return false; } catch { return true; } })(), `the KEV contract refuses ${name}`);

        serve(() => Response.json(body));
        const other = await fetchCisaKev("CVE-2024-3400", 1000, undefined, { retry: OPTIONS.retry });
        assert(other.status === "error", `KEV with ${name} must not make a CVE look unlisted: ${other.status}`);
    }

    serve(() => Response.json(kevCatalog()));
    assert((await fetchCisaKev("CVE-2024-3400", 1000, undefined, { retry: OPTIONS.retry })).status === "observed_absence", "an unlisted CVE in a whole catalog is not listed");
    assert((await fetchCisaKev(CVE, 1000, undefined, { retry: OPTIONS.retry })).status === "success", "a listed CVE is found");

    const badEntry = kevCatalog();
    (badEntry.vulnerabilities as Array<Record<string, unknown>>)[0].dateAdded = "2021-13-10";
    serve(() => Response.json(badEntry));
    const listed = await fetchCisaKev(CVE, 1000, undefined, { retry: OPTIONS.retry });
    assert(listed.status === "error" && /impossible date/.test(listed.error ?? ""), `a KEV entry with an impossible date is refused: ${listed.error}`);

    serve(() => new Response("{}", { status: 200, headers: { "content-length": "90000000" } }));
    assert(/larger than 30 MB/.test((await fetchCisaKev(CVE, 1000, undefined, { retry: OPTIONS.retry })).error ?? ""), "a declared oversized KEV catalog is refused");

    console.log("✓ KEV: an empty, miscounted or impossibly dated catalog never makes a CVE look unlisted");
}

/* ---------------------------------- EPSS ---------------------------------- */

async function testEpss(): Promise<void> {
    const row = (overrides: Record<string, unknown>) => ({ status: "OK", data: [{ cve: CVE, epss: "0.944250000", percentile: "0.999990000", date: "2026-12-30", ...overrides }] });
    const unreadable: Array<[string, Record<string, unknown>]> = [
        ["a null score", { epss: null }],
        ["an empty score", { epss: "" }],
        ["a blank percentile", { percentile: " " }],
        ["a boolean score", { epss: false }],
        ["a score above 1", { epss: "1.5" }],
        ["a negative score", { epss: "-0.1" }],
        ["a score in words", { epss: "high" }],
        ["an impossible date", { date: "2026-02-30" }],
        ["a future date", { date: "2099-01-01" }],
        ["a timestamp instead of a date", { date: "2026-12-30T00:00:00Z" }],
        ["no date", { date: undefined }],
    ];

    for (const [name, overrides] of unreadable) {
        assert((() => { try { parseEpss(CVE, row(overrides)); return false; } catch { return true; } })(), `EPSS with ${name} is refused by the parser`);

        serve(() => Response.json(row(overrides)));
        const result = await fetchEpssRecord(CVE, OPTIONS);
        assert(result.status === "error" && result.evidence === null, `EPSS with ${name} is a failed check, never a 0% score: ${result.status} ${JSON.stringify(result.evidence?.facts)}`);
        assert((await fetchEpssScores([CVE], OPTIONS)) === null, `the feed's batch read treats ${name} as not checked`);
    }

    serve(() => Response.json({ status: "OK", data: [null] }));
    assert((await fetchEpssRecord(CVE, OPTIONS)).status === "error", "a data list with a non-object row is a failed check");

    serve(() => Response.json(row({ epss: 0, percentile: "0.00001" })));
    const zero = await fetchEpssRecord(CVE, OPTIONS);
    assert(zero.status === "success" && (zero.evidence?.facts as { epss: number }).epss === 0, "a genuine 0 from EPSS is still read");

    serve(() => Response.json({ status: "OK", data: [] }));
    assert((await fetchEpssRecord(CVE, OPTIONS)).status === "observed_absence", "a CVE EPSS has not scored is still no score");

    serve(() => new Response("{}", { status: 200, headers: { "content-length": "5000000" } }));
    assert((await fetchEpssRecord(CVE, OPTIONS)).status === "error", "a declared oversized EPSS answer is refused");

    console.log("✓ EPSS: a missing, empty or out-of-range score or an impossible date is never read as 0%");
}

/* ---------------------------------- OSV ----------------------------------- */

async function testOsv(): Promise<void> {
    const GHSA = "GHSA-jfh8-c2jp-5v3q";
    const root = { id: CVE, aliases: [GHSA], modified: "2026-01-01T00:00:00Z" };
    const advisory = (overrides: Record<string, unknown> = {}) => ({
        id: GHSA,
        aliases: [CVE],
        modified: "2026-01-01T00:00:00Z",
        database_specific: { github_reviewed: true, severity: "CRITICAL" },
        affected: [{ package: { ecosystem: "Maven", name: "org.apache.logging.log4j:log4j-core" }, ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "2.0-beta9" }, { fixed: "2.15.0" }] }] }],
        ...overrides,
    });
    const route = (root: unknown, adv: unknown) => serve((url) => Response.json(url.endsWith(encodeURIComponent(CVE)) ? root : adv));
    const facts = async () => (await fetchOsvRecord(CVE, OPTIONS));

    // Another advisory that merely lists this CVE as an alias does not speak for the one asked for.
    route(root, advisory({ id: "GHSA-xxxx-yyyy-zzzz" }));
    const mismatched = await facts();
    const stored = mismatched.evidence?.facts as { advisories: unknown[]; advisoriesFailed: string[] };
    assert(mismatched.status === "success" && stored.advisories.length === 0 && stored.advisoriesFailed.includes(GHSA), `a mismatched advisory ID is not used: ${JSON.stringify(stored)}`);

    route(root, advisory({ aliases: `${CVE} and more` }));
    assert(((await facts()).evidence?.facts as { advisories: unknown[] }).advisories.length === 0, "aliases given as text, not a list, are not read");

    route(root, advisory({ modified: "2026-02-30T00:00:00Z" }));
    assert(((await facts()).evidence?.facts as { advisories: unknown[] }).advisories.length === 0, "an advisory with an impossible date is not used");

    route({ ...root, id: GHSA, aliases: [CVE] }, advisory());
    assert((await facts()).status === "error", "a root record that is not the CVE asked for is a failed check");

    route({ ...root, published: "2099-01-01T00:00:00Z" }, advisory());
    assert((await facts()).status === "error", "a root record with a future date is a failed check");

    route([], advisory());
    assert((await facts()).status === "error", "a root answer that is not a record is a failed check");

    route(root, advisory());
    const good = await facts();
    assert(good.status === "success" && ((good.evidence?.facts as { advisories: unknown[] }).advisories.length === 1), "a matching advisory is used");

    console.log("✓ OSV: only the record asked for, in its documented shape and with real dates, is used");
}

/* -------------------------------- Red Hat --------------------------------- */

async function testRedHat(): Promise<void> {
    for (const body of [[], "text", { name: CVE, package_state: "none" }]) {
        serve(() => Response.json(body));
        assert((await fetchRedHatCve(CVE, OPTIONS)).status === "error", `Red Hat's ${JSON.stringify(body)} is a failed check`);
    }

    serve(() => new Response("{}", { status: 200, headers: { "content-length": "50000000" } }));
    assert(/larger than 10 MB/.test((await fetchRedHatCve(CVE, OPTIONS)).error ?? ""), "a declared oversized Red Hat answer is refused");

    serve(() => Response.json({ name: CVE, threat_severity: "Critical" }));
    assert((await fetchRedHatCve(CVE, OPTIONS)).status === "success", "a record without package data is still read");

    console.log("✓ Red Hat: a wrong-shaped or oversized answer is a failed check");
}

/* ------------------------------ Investigation ----------------------------- */

/* The whole investigation through the real clients: bad answers become "unknown", never a quiet result. */
async function testInvestigation(): Promise<void> {
    serve((url) => {
        if (url.includes("nvd.nist.gov")) return Response.json({ totalResults: 1, vulnerabilities: [{ cve: nvdRecord() }] });
        if (url.includes("cisa.gov")) return Response.json(kevCatalog({ count: 1400, vulnerabilities: [] }));
        if (url.includes("api.first.org")) return Response.json({ status: "OK", data: [{ cve: CVE, epss: null, percentile: null, date: "2026-12-30" }] });
        if (url.includes("api.osv.dev")) return Response.json({});
        return Response.json({ name: CVE });
    });

    const result = await investigateCve(CVE, { requestTimeoutMs: 1000, retry: OPTIONS.retry });
    const status = (provider: string) => result.providerResults.find((row) => row.provider === provider)?.status;

    assert(result.summary.kevStatus === "unknown", `an empty KEV catalog leaves KEV unknown, never not listed: ${result.summary.kevStatus}`);
    assert(result.summary.exploitPrediction == null, `a null EPSS score gives no estimate, never 0%: ${JSON.stringify(result.summary.exploitPrediction)}`);
    assert(status("CISA_KEV") === "error" && status("EPSS") === "error" && status("OSV") === "error", `each bad answer is recorded as a failed check: ${JSON.stringify(result.providerResults.map((row) => [row.provider, row.status]))}`);
    assert(!JSON.stringify(result).includes("\"not-listed\""), "nothing in the result says not listed");

    serve(() => Response.json({}));
    const empty = await investigateCve(CVE, { requestTimeoutMs: 1000, retry: OPTIONS.retry });
    assert(empty.providerResults.length >= 4 && empty.providerResults.every((row) => row.status === "error"), `wrong-shaped answers from every source are failed checks, never "no record": ${JSON.stringify(empty.providerResults.map((row) => [row.provider, row.status]))}`);

    console.log("✓ An investigation built from bad answers states unknown, never not listed, no record or 0%");
}

/* Redirects are followed by hand, each hop checked (audit P1-K). No real address is contacted. */
async function testRedirects(): Promise<void> {
    const from = new URL("https://services.nvd.nist.gov/rest/json/cves/2.0");
    const ok = (to: string) => redirectAllowed(from, new URL(to));

    assert(ok("https://nvd.nist.gov/x") && ok("https://www.nvd.nist.gov/x") && ok("https://api.services.nvd.nist.gov/x"), "the same site is followed");
    for (const bad of ["http://services.nvd.nist.gov/x", "https://services.nvd.nist.gov:444/x", "https://user:pw@services.nvd.nist.gov/x", "https://evil.example/x",
        "https://169.254.169.254/latest/meta-data/", "https://[::1]/x", "https://10.0.0.5/x", "https://metadata/x", "https://nvd.nist.gov.evil.example/x", "https://gateway.internal/x"]) {
        assert(!ok(bad), `not followed: ${bad}`);
    }

    const asked: string[] = [];
    const redirects: Record<string, string> = {
        "https://api.first.org/data/v1/epss": "https://www.first.org/data/v1/epss",
        "https://api.osv.dev/v1/vulns/x": "http://169.254.169.254/latest/meta-data/",
        "https://access.redhat.com/a": "https://access.redhat.com/b",
        "https://access.redhat.com/b": "https://access.redhat.com/c",
        "https://access.redhat.com/c": "https://access.redhat.com/d",
        "https://access.redhat.com/d": "https://access.redhat.com/e",
    };
    globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
        const url = String(input);
        asked.push(url);
        assert(init?.redirect === "manual", `every hop is fetched without automatic redirects: ${url}`);
        const to = redirects[url];
        return to ? new Response(null, { status: 302, headers: { location: to } }) : new Response("{}", { status: 200 });
    }) as typeof fetch;

    const same = await fetchWithRetry("https://api.first.org/data/v1/epss", { method: "GET" }, OPTIONS);
    assert(same.status === 200 && asked.at(-1) === "https://www.first.org/data/v1/epss", "a same-site redirect is followed");

    const before = asked.length;
    const internal = await fetchWithRetry("https://api.osv.dev/v1/vulns/x", { method: "GET" }, OPTIONS).then(() => "followed", (error: unknown) => (error instanceof RedirectRefused ? "refused" : String(error)));
    assert(internal === "refused" && asked.length === before + 1, `a redirect to an internal address is refused and never requested: ${internal}`);

    const chain = await fetchWithRetry("https://access.redhat.com/a", { method: "GET" }, OPTIONS).then(() => "followed", (error: unknown) => (error instanceof RedirectRefused ? "refused" : String(error)));
    assert(chain === "refused", `more than three redirects are refused: ${chain}`);

    /* Feed links: article pages on the source's own site, indicator files from the one trusted repository, default port only. */
    assert(articleAllowed("dfir-report", new URL("https://thedfirreport.com/2026/01/01/x/")) && !articleAllowed("dfir-report", new URL("https://thedfirreport.com:444/x")), "an article on another port is refused");
    assert(indicatorFileAllowed(new URL("https://raw.githubusercontent.com/The-DFIR-Report/DFIR-Report-Indicators/main/x.csv")), "the trusted indicator file is allowed");
    for (const bad of ["https://raw.githubusercontent.com:444/The-DFIR-Report/DFIR-Report-Indicators/main/x.csv", "https://u:p@raw.githubusercontent.com/The-DFIR-Report/DFIR-Report-Indicators/main/x.csv", "https://raw.githubusercontent.com/The-DFIR-Report/Other/main/x.csv", "http://raw.githubusercontent.com/The-DFIR-Report/DFIR-Report-Indicators/main/x.csv"]) {
        assert(!indicatorFileAllowed(new URL(bad)), `indicator file refused: ${bad}`);
    }

    console.log("✓ Redirects are followed only on the same site over https, checked hop by hop");
}

async function main(): Promise<void> {
    try {
        testDates();
        await testRedirects();
        await testNvd();
        await testKev();
        await testEpss();
        await testOsv();
        await testRedHat();
        await testInvestigation();
    } finally {
        globalThis.fetch = realFetch;
    }

    console.log("\nSource contract logic tests PASSED");
}

main().catch((error) => {
    console.error("\nSource contract logic tests FAILED");
    console.error(error);
    process.exit(1);
});
