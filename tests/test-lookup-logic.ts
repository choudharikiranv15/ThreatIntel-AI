import { networkBlock, networkContext } from "../src/lookup/network.js";
import { formatLookupReply } from "../src/fastpath/format.js";
/*
 * Indicator lookup, offline: input handling, each service's parser on recorded
 * responses, the summary, limits, error handling, key handling, and the
 * answer-gate checks. Database behaviour is in persistence/test-lookup.ts.
 */
import fs from "node:fs";
import path from "node:path";

import { parseIndicator, refang, type Indicator } from "../src/lookup/indicator.js";
import { corroboratedNames, runLookup, summarise, type LookupPayload, type LookupSettings } from "../src/lookup/lookup.js";
import {
    lookupSource,
    parseAbuseIpDb,
    parseGreyNoise,
    parseInternetDb,
    parseOtx,
    parseVirusTotal,
    reserveVirusTotalCall,
    resetVirusTotalCallsForTesting,
    virusTotalUrlId,
    UNREADABLE_ANSWER,
    type LookupSourceId,
    type SourceResult,
} from "../src/lookup/sources.js";
import { buildLookupTool, lookupSettings } from "../src/lookup/tool.js";
import { MAX_TOOL_RESULT_CHARS } from "../src/tool-result.js";
import { checkIndicatorAnswer } from "../src/verification/check-indicators.js";
import { repairAnswer } from "../src/verification/repair.js";
import { withReservation } from "./fake-lookup-store.js";

function assert(condition: unknown, message: string): asserts condition {
    if (!condition) {
        throw new Error(`Assertion failed: ${message}`);
    }
}

const fixture = (name: string) => JSON.parse(fs.readFileSync(path.join(process.cwd(), "tests/fixtures", "lookup", name), "utf8"));

/* ------------------------------ Input handling ----------------------------- */

function testIndicators(): void {
    const ok = (input: string, value: string, type: string) => {
        const result = parseIndicator(input);

        assert(!("error" in result) && result.value === value && result.type === type, `${input} -> ${type} ${value}: ${JSON.stringify(result)}`);
    };

    ok("194.127.178.21", "194.127.178.21", "ipv4");
    ok("194.127.178[.]21", "194.127.178.21", "ipv4");
    ok("  `194[.]127[.]178[.]21`  ", "194.127.178.21", "ipv4");
    ok("hxxps://cdn.bad-host[.]example/payload.bin".replace("example", "com"), "https://cdn.bad-host.com/payload.bin", "url");
    ok("OPManager[.]PRO", "opmanager.pro", "domain");
    ok("evil[dot]com", "evil.com", "domain");
    ok("275A021BBFB6489E54D471899F7DB9D1663FC695EC2FE2A2C4538AABF651FD0F", "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", "sha256");
    ok("3d5ee8429ef00824c0351cba507dfeb92b54f83b", "3d5ee8429ef00824c0351cba507dfeb92b54f83b", "sha1");
    ok("44d88612fea8a8f36de82e1278abb02f", "44d88612fea8a8f36de82e1278abb02f", "md5");

    /* URLs are looked up whole, with credentials and fragments removed, and only on public hosts. */
    const url = parseIndicator("hxxp://user:pa55@Example-C2[.]com/path?q=1#frag") as Indicator;

    assert(url.type === "url" && url.value === "http://example-c2.com/path?q=1", `a URL keeps its path and query, loses credentials and fragment: ${JSON.stringify(url)}`);
    assert(/Credentials in the URL were removed/.test(url.note ?? "") && /look up example-c2\.com/.test(url.note ?? ""), "and says so, pointing to the host lookup");

    for (const internal of ["http://169.254.169.254/latest/meta-data/", "https://10.0.0.5/admin", "http://intranet.corp/x", "http://localhost:8080/"]) {
        const result = parseIndicator(internal);

        assert("error" in result, `a URL on a non-public host is refused: ${internal}`);
    }

    assert((parseIndicator("javascript:alert(1)") as { error?: string }).error !== undefined, "a non-web scheme is refused");
    assert((parseIndicator("file:///etc/passwd") as { error?: string }).error === "unsupported", "file URLs are refused");

    /* Never sent anywhere: private, internal, reserved. */
    for (const address of ["10.0.0.5", "172.16.4.1", "192.168.1.10", "127.0.0.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "224.0.0.1", "255.255.255.255", "198.18.0.1", "192.0.2.10", "203.0.113.7"]) {
        const result = parseIndicator(address);

        assert("error" in result && result.error === "not_public", `${address} must be refused as not public`);
    }

    /* The refusal names each range (SOC re-run 2026-12-10, s03), and still says nothing was sent. */
    const refusal = (value: string) => (parseIndicator(value) as { message: string }).message;
    const RANGES: Array<[string, RegExp]> = [
        ["10.20.30.40", /^10\.20\.30\.40 is not public: private \(RFC 1918\)\./],
        ["100.64.1.1", /^100\.64\.1\.1 is not public: shared address space \/ carrier-grade NAT \(RFC 6598\)\./],
        ["192.0.2.15", /^192\.0\.2\.15 is not public: documentation range TEST-NET-1 \(RFC 5737\), not used on the internet\./],
        ["198.51.100.77", /^198\.51\.100\.77 is not public: documentation range TEST-NET-2 \(RFC 5737\)/],
        ["203.0.113.7", /TEST-NET-3 \(RFC 5737\)/],
        ["127.0.0.1", /loopback \(RFC 1122\)/],
        ["169.254.169.254", /link-local \(RFC 3927\)/],
        ["198.18.0.1", /benchmarking range \(RFC 2544\)/],
        ["224.0.0.1", /multicast \(RFC 5771\)/],
        ["0.0.0.0", /reserved \(RFC 6890\)/],
        ["2001:db8::1", /^2001:db8::1 is not public: IPv6 documentation range 2001:db8::\/32 \(RFC 3849\)/],
        ["3fff::1", /IPv6 documentation range 3fff::\/20 \(RFC 9637\)/],
        ["fd00::1", /private IPv6 \(unique local or link-local\)/],
        ["fe80::1", /private IPv6 \(unique local or link-local\)/],
        ["::1", /IPv6 loopback \(RFC 4291\)/],
        ["::ffff:10.0.0.5", /^10\.0\.0\.5 is not public: private \(RFC 1918\)/],
    ];

    for (const [value, expected] of RANGES) {
        assert(expected.test(refusal(value)) && /It is not sent to any external service\.$/.test(refusal(value)), `${value}: ${refusal(value)}`);
    }

    for (const name of ["fileserver.corp", "printer.local", "db.internal", "intranet.lan", "host.home", "x.onion", "a.test"]) {
        const result = parseIndicator(name);

        assert("error" in result && result.error === "not_public", `${name} must be refused as internal`);
    }

    for (const junk of ["", "   ", "localhost", "not an indicator", "1.2.3", "999.1.1.1", "-bad-.com", "a".repeat(400), "exa mple.com"]) {
        assert("error" in parseIndicator(junk), `junk must be refused: ${junk.slice(0, 30)}`);
    }

    assert((parseIndicator(42 as unknown as string) as { error: string }).error === "invalid_indicator", "a non-string is refused");
    assert((parseIndicator("2001:4860:4860::8888") as { type?: string }).type === "ipv6", "a public IPv6 address is accepted (covered in detail by the IPv6 tests)");
    assert(refang("hxxp://a[.]b[:]8080") === "http://a.b:8080", "defanging is reversed");

    console.log("✓ Indicators are normalised from defanged forms; private, internal, and junk input is refused");
}

/* --------------------------------- Parsers --------------------------------- */

function testParsers(): void {
    const idb = parseInternetDb(200, fixture("internetdb-found.json"));

    assert(idb.status === "success" && (idb.facts?.ports as number[]).includes(53) && (idb.facts?.hostnames as string[]).includes("dns.google"), "InternetDB facts are read");
    assert(parseInternetDb(404, fixture("internetdb-none.json")).status === "observed_absence", "InternetDB 404 is no record, not an error");

    assert(parseGreyNoise(404, fixture("greynoise-none.json")).status === "observed_absence", "GreyNoise 'not observed' is no record");

    const scanner = parseGreyNoise(200, fixture("greynoise-malicious.json"));

    assert(scanner.status === "success" && scanner.facts?.classification === "malicious" && scanner.facts.noise === true, "a GreyNoise scanner is read");
    assert(parseGreyNoise(200, fixture("greynoise-riot.json")).facts?.riot === true, "a GreyNoise known service is read");

    const reported = parseAbuseIpDb(fixture("abuseipdb-reported.json"));

    assert(reported.status === "success" && reported.facts?.abuseConfidenceScore === 100 && reported.facts.totalReports === 1, "AbuseIPDB reports are read");

    const clean = parseAbuseIpDb(fixture("abuseipdb-clean.json"));

    assert(clean.status === "observed_absence" && clean.facts?.isWhitelisted === true, "AbuseIPDB with no reports is no record, and the allowlist flag is kept");

    const domain = parseOtx(fixture("otx-domain.json"));

    assert(domain.status === "success" && domain.facts?.pulseCount === 18, `OTX report count is read: ${domain.facts?.pulseCount}`);
    assert((domain.facts?.pulses as Array<{ name: string }>)[0].name.includes("Akira"), "OTX report names are kept");
    assert(parseOtx(fixture("otx-hash.json")).facts?.pulseCount === 50, "OTX file hashes are read");
    assert(parseOtx(fixture("otx-none.json")).status === "observed_absence", "OTX with no reports is no record");

    const benign = parseOtx(fixture("otx-ip-benign.json"));

    assert(benign.status === "observed_absence" && benign.facts?.acceptedFalsePositive === true, "an OTX accepted false positive is kept");

    console.log("✓ Each service's recorded answer parses, with 'no record' kept apart from failure");
}

/* --------------------------------- Summary --------------------------------- */

const result = (source: LookupSourceId, parsed: Pick<SourceResult, "status" | "facts">): SourceResult => ({
    source, checkedAt: "2026-11-18T12:00:00.000Z", reference: null, error: null, ...parsed,
});

function testSummary(): void {
    const bad = summarise([
        result("abuseipdb", parseAbuseIpDb(fixture("abuseipdb-reported.json"))),
        result("otx", parseOtx(fixture("otx-domain.json"))),
        result("greynoise", parseGreyNoise(200, fixture("greynoise-malicious.json"))),
        result("internetdb", parseInternetDb(200, fixture("internetdb-found.json"))),
    ]);

    assert(bad.threatReports.length === 3 && /AbuseIPDB \(abuse confidence 100%, 1 reports/.test(bad.statement) && /18 community reports/.test(bad.statement), `threat reports are stated with their figures: ${bad.statement}`);
    assert(bad.exposure.some((entry) => /open ports 53, 443/.test(entry)) && !bad.threatReports.some((entry) => /InternetDB/.test(entry)), "open ports are exposure, never a threat report");

    // #general 2026-12-08/09: example.com (18 OTX reports) and firebasestorage.googleapis.com (50) were marked malicious on OTX alone.
    const otxOnly = summarise([
        result("otx", parseOtx(fixture("otx-domain.json"))),
        result("virustotal", { status: "success", facts: { malicious: 0, suspicious: 0, engines: 93 } }),
    ]);
    assert(otxOnly.threatReports.length === 0 && /^No service reports it as malicious\./.test(otxOnly.statement) && /Low-confidence signals: AlienVault OTX \(18 community reports; not confirmed by another source/.test(otxOnly.statement), `OTX reports alone are a low-confidence signal: ${otxOnly.statement}`);
    const otxAndOneEngine = summarise([
        result("otx", parseOtx(fixture("otx-domain.json"))),
        result("virustotal", { status: "success", facts: { malicious: 1, suspicious: 0, engines: 92 } }),
    ]);
    assert(otxAndOneEngine.threatReports.length === 0 && otxAndOneEngine.lowConfidence.length === 2, "one engine of 92 does not confirm them either");
    const otxConfirmed = summarise([
        result("otx", parseOtx(fixture("otx-domain.json"))),
        result("virustotal", { status: "success", facts: { malicious: 14, suspicious: 0, engines: 92 } }),
    ]);
    assert(otxConfirmed.threatReports.length === 2 && /AlienVault OTX \(18 community reports\)/.test(otxConfirmed.statement), `confirmed by another source, they stay a threat report: ${otxConfirmed.statement}`);
    const otxBenign = summarise([
        result("otx", parseOtx(fixture("otx-domain.json"))),
        result("abuseipdb", { status: "success", facts: { isWhitelisted: true, totalReports: 3, abuseConfidenceScore: 5, distinctReporters: 2 } }),
    ]);
    assert(!otxBenign.threatReports.some((entry) => /OTX/.test(entry)), "a source calling it benign keeps OTX reports low-confidence");

    const quiet = summarise([
        result("abuseipdb", { status: "not_configured", facts: null }),
        result("otx", parseOtx(fixture("otx-none.json"))),
        result("greynoise", parseGreyNoise(404, fixture("greynoise-none.json"))),
    ]);

    assert(/^No service that answered reports it as malicious\./.test(quiet.statement) && !/safe|clean/i.test(quiet.statement), `absence is stated as no reports, never as safe: ${quiet.statement}`);
    assert(/Not checked: AbuseIPDB \(no API key\)/.test(quiet.statement), "an unconfigured service is named as not checked");

    const benign = summarise([result("otx", parseOtx(fixture("otx-ip-benign.json"))), result("greynoise", parseGreyNoise(200, fixture("greynoise-riot.json")))]);

    assert(benign.knownBenign.length === 2 && /Known benign according to/.test(benign.statement), "benign markers are stated as such");

    /* AbuseIPDB reports it no longer rates as abusive are not a threat report (seen live: 118.25.6.39, 8.8.8.8). */
    const zero = (data: Record<string, unknown>) => result("abuseipdb", parseAbuseIpDb({ data: { abuseConfidenceScore: 0, ...data } }));
    const stale = summarise([zero({ totalReports: 2, numDistinctUsers: 2 })]);

    assert(stale.threatReports.length === 0 && stale.lowConfidence.length === 1, "0% confidence reports are low confidence, not a threat report");
    assert(/No service reports it as malicious/.test(stale.statement) && /Low-confidence signals: AbuseIPDB \(2 past reports from 2 reporters, abuse confidence 0%\)/.test(stale.statement), `and the statement says so: ${stale.statement}`);

    const allowlisted = summarise([zero({ totalReports: 199, numDistinctUsers: 64, isWhitelisted: true })]);

    assert(!/Reported as malicious/.test(allowlisted.statement) && allowlisted.knownBenign.length === 1, `an allowlisted address is never called malicious: ${allowlisted.statement}`);

    const scored = summarise([result("abuseipdb", parseAbuseIpDb({ data: { abuseConfidenceScore: 1, totalReports: 3, numDistinctUsers: 1 } }))]);

    assert(scored.threatReports.length === 1 && /abuse confidence 1%/.test(scored.statement), "any confidence above zero is a threat report, with its figure");

    /* Malware and adversary names from OTX: only when corroborated, and labelled as claims. */
    const pulses = (name: string) => (parseOtx(fixture(name)).facts as { pulses: unknown }).pulses;

    assert(JSON.stringify(corroboratedNames(pulses("otx-domain.json"))) === JSON.stringify(["Bumblebee - S1039", "AdaptixC2", "Akira"]), `names from OTX's own research are kept: ${corroboratedNames(pulses("otx-domain.json"))}`);
    assert(corroboratedNames(pulses("otx-hash.json")).length === 0, "one community author's labels are left out (the EICAR test file is 'attributed' to a person)");
    assert(corroboratedNames(pulses("otx-ip.json")).length === 0, "a comma-separated adversary list from one author is left out");
    assert(
        JSON.stringify(corroboratedNames([{ author: "a", malwareFamilies: ["LockBit"] }, { author: "b", malwareFamilies: ["lockbit"] }, { author: "c", malwareFamilies: ["Noise"] }, { author: "c", malwareFamilies: ["Noise"] }])) === JSON.stringify(["LockBit"]),
        "two different authors corroborate a name; one author twice does not",
    );

    const named = summarise([result("otx", parseOtx(fixture("otx-domain.json")))]);

    assert(/AlienVault OTX reports associate it with Bumblebee - S1039, AdaptixC2, Akira \(community-written, unverified\)\./.test(named.statement), `the statement labels them as unverified claims: ${named.statement}`);

    console.log("✓ The summary separates threat reports, exposure, benign markers, and what was not checked");
}

/* ------------------------------ Orchestration ------------------------------ */

const SETTINGS: LookupSettings = lookupSettings({ requestTimeoutMs: 2000, abuseipdbApiKey: "test-key-not-real" });

function fakeStore(overrides: Partial<{ cached: SourceResult | null; calls: number; perHour: number }> = {}) {
    const recorded: Array<{ indicator: Indicator; results: SourceResult[] }> = [];

    return {
        recorded,
        store: withReservation({
            cachedResult: async (_i: Indicator, source: LookupSourceId) => (overrides.cached && overrides.cached.source === source ? overrides.cached : null),
            callsToday: async () => overrides.calls ?? 0,
            lookupsLastHour: async () => overrides.perHour ?? 0,
            recordLookup: async (_id: string, indicator: Indicator, _by: string, results: SourceResult[]) => {
                recorded.push({ indicator, results });
            },
        }),
    };
}

async function testOrchestration(): Promise<void> {
    let calls: LookupSourceId[] = [];
    const fetchSource = async (source: LookupSourceId) => {
        calls.push(source);
        return result(source, { status: "observed_absence", facts: null });
    };

    /* A private address is refused before anything is sent or recorded. */
    const privateStore = fakeStore();
    const refused = await runLookup("169.254.169.254", "u1", SETTINGS, { fetchSource, store: privateStore.store });

    assert("error" in refused && calls.length === 0 && privateStore.recorded.length === 0, "the metadata address is never sent or recorded");

    /* An IP goes to all five; a hash to OTX and VirusTotal; a URL to VirusTotal and OTX. */
    const ipStore = fakeStore();
    const ip = (await runLookup("194.127.178[.]21", "u1", SETTINGS, { fetchSource, store: ipStore.store })) as LookupPayload;

    assert(calls.sort().join(",") === "abuseipdb,greynoise,internetdb,otx,virustotal" && ip.indicator === "194.127.178.21", `an IP is checked by all five services: ${calls}`);
    assert(ipStore.recorded[0].results.length === 5, "every source result is recorded");

    calls = [];
    await runLookup("44d88612fea8a8f36de82e1278abb02f", "u1", SETTINGS, { fetchSource, store: fakeStore().store });
    assert(calls.sort().join(",") === "otx,virustotal", `a hash is checked by OTX and VirusTotal: ${calls}`);

    calls = [];
    const urlLookup = (await runLookup("hxxps://evil[.]com/login", "u1", SETTINGS, { fetchSource, store: fakeStore().store })) as LookupPayload;
    assert(calls.sort().join(",") === "otx,virustotal" && urlLookup.type === "url" && /look up evil\.com/.test(urlLookup.note ?? ""), `a URL is checked by the URL services: ${calls}`);

    /* Audit 2026-12-29 (P0-C): a query string can carry a recipient's address or a token; it is sent only when asked. */
    const sent: string[] = [];
    const recordingFetch = async (source: LookupSourceId, indicator: { value: string }) => {
        sent.push(`${source} ${indicator.value}`);
        return result(source, { status: "observed_absence", facts: null });
    };
    const personal = "hxxps://login-paypa1[.]com/verify?user=jane.doe%40contoso-example.com&t=abc123#step2";
    const stripped = (await runLookup(personal, "u1", SETTINGS, { fetchSource: recordingFetch as never, store: fakeStore().store })) as LookupPayload;

    assert(sent.length === 2 && sent.every((line) => line.endsWith(" https://login-paypa1.com/verify")), `by default the services get the URL without its query string or fragment: ${sent.join(" | ")}`);
    assert(stripped.indicator === "https://login-paypa1.com/verify" && /without its query string/.test(stripped.note ?? "") && /ask to check the full URL/.test(stripped.note ?? "") && /look up login-paypa1\.com for the domain/i.test(stripped.note ?? ""), `the answer says what was removed and how to include it: ${stripped.note}`);

    sent.length = 0;
    await runLookup(personal, "u1", SETTINGS, { fetchSource: recordingFetch as never, store: fakeStore().store }, { fullUrl: true });
    assert(sent.length === 2 && sent.every((line) => line.endsWith("/verify?user=jane.doe%40contoso-example.com&t=abc123")), `asked for the full URL, the query string is sent, never the fragment: ${sent.join(" | ")}`);

    sent.length = 0;
    const credentials = (await runLookup("https://admin:hunter2@185.220.101.47/panel?id=7", "u1", SETTINGS, { fetchSource: recordingFetch as never, store: fakeStore().store })) as LookupPayload;
    assert(sent.every((line) => line.endsWith(" https://185.220.101.47/panel")) && /Credentials in the URL were removed/.test(credentials.note ?? "") && /for the address itself/.test(credentials.note ?? ""), `credentials and the query string both go; the note keeps both facts: ${credentials.note}`);

    sent.length = 0;
    const plain = (await runLookup("https://evil.com/login", "u1", SETTINGS, { fetchSource: recordingFetch as never, store: fakeStore().store })) as LookupPayload;
    assert(sent.every((line) => line.endsWith(" https://evil.com/login")) && !/query string/.test(plain.note ?? ""), "a URL without a query string is looked up and described as before");

    /* Retest 2027-01-01 (F12), reproduced live the same day: the services got an address and a UUID from the path. */
    const paths: Array<[string, string]> = [
        ["https://example.com/reset/synth.user%40example.org/9f8c2a7e-1b3d-4c5e-8f9a-0b1c2d3e4f50?session=synthABC123", "https://example.com/reset/"],
        ["https://example.com/u/synth.user%2540example.org", "https://example.com/u/"],
        ["https://example.com/auth/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJzeW50aCJ9.c2lnbmF0dXJlLXN5bnRo/next", "https://example.com/auth/"],
        ["https://example.com/s/aB3dE5fG7hJ9kL1mN2pQr4/doc", "https://example.com/s/"],
        [`https://example.com/t/${Buffer.from("synth.user@example.org").toString("base64url")}`, "https://example.com/t/"],
        ["https://example.com/session/0123456789abcdef0123456789abcdef", "https://example.com/session/"],
    ];

    for (const [raw, expected] of paths) {
        sent.length = 0;
        const minimised = (await runLookup(raw, "u1", SETTINGS, { fetchSource: recordingFetch as never, store: fakeStore().store })) as LookupPayload;

        assert(sent.length === 2 && sent.every((line) => line.endsWith(` ${expected}`)), `by default the services get only the public part of ${raw}: ${sent.join(" | ")}`);
        assert(minimised.indicator === expected && /the end of its path/.test(minimised.note ?? "") && /ask to check the full URL/.test(minimised.note ?? ""), `the answer says the path was shortened and how to include it: ${minimised.note}`);
    }

    sent.length = 0;
    await runLookup(paths[0]![0], "u1", SETTINGS, { fetchSource: recordingFetch as never, store: fakeStore().store }, { fullUrl: true });
    assert(sent.every((line) => line.endsWith(" https://example.com/reset/synth.user%40example.org/9f8c2a7e-1b3d-4c5e-8f9a-0b1c2d3e4f50?session=synthABC123")), `asked for the full URL, the whole path is sent: ${sent.join(" | ")}`);

    sent.length = 0;
    const kit = (await runLookup("https://evil.com/wp-admin/css/2024-12-31-report-final-v2/login.php", "u1", SETTINGS, { fetchSource: recordingFetch as never, store: fakeStore().store })) as LookupPayload;
    assert(sent.every((line) => line.endsWith(" https://evil.com/wp-admin/css/2024-12-31-report-final-v2/login.php")) && !/path/.test(kit.note ?? ""), "an ordinary path is looked up whole, with no note");

    /* Cache, budget, and per-person limit. */
    calls = [];
    const cached = { ...result("otx", parseOtx(fixture("otx-domain.json"))), cached: true };
    const fromCache = (await runLookup("opmanager.pro", "u1", SETTINGS, { fetchSource, store: fakeStore({ cached }).store })) as LookupPayload;

    assert(
        calls.join(",") === "virustotal" && fromCache.sources.find((s) => s.source === "otx")?.cached === true && fromCache.notes.some((note) => /reused/.test(note)),
        `a recent answer is reused and labelled; only the uncached service is called: ${calls}`,
    );

    calls = [];
    const spent = (await runLookup("opmanager.pro", "u1", SETTINGS, { fetchSource, store: fakeStore({ calls: 99_999 }).store })) as LookupPayload;

    assert(calls.length === 0 && spent.sources[0].status === "budget_exhausted" && /budget is used/.test(spent.summary.statement), "an exhausted daily budget stops calls and is stated");

    const limited = await runLookup("opmanager.pro", "u1", SETTINGS, { fetchSource, store: fakeStore({ perHour: 20 }).store });

    assert("error" in limited && limited.error === "rate_limited", "the per-person hourly limit is enforced");

    /* The requester is the runtime's, never the model's. */
    const seen: string[] = [];
    const store = fakeStore().store;
    const tool = buildLookupTool({ requesterSenderId: "discord:111" }, SETTINGS, {
        fetchSource,
        store: withReservation({ ...store, lookupsLastHour: async (by: string) => (seen.push(by), 0) }),
    });
    const output = await tool.execute("x", { indicator: "opmanager.pro", requesterSenderId: "discord:999" } as never);

    assert(seen[0] === "discord:111", "the hourly limit counts the real requester, not one named in arguments");
    assert(output.content[0].text.length <= MAX_TOOL_RESULT_CHARS, "the tool result fits the size limit");

    console.log("✓ Lookups route by type, reuse answers, respect budgets and per-person limits, and never send refused input");
}

/* ------------------------------ Network edges ------------------------------ */

async function testNetwork(): Promise<void> {
    const realFetch = globalThis.fetch;
    const requests: Array<{ url: string; headers: Record<string, string> }> = [];
    let reply: () => Response = () => new Response("{}", { status: 200 });

    globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
        requests.push({ url: String(input), headers: Object.fromEntries(new Headers(init?.headers).entries()) });
        return reply();
    }) as typeof fetch;

    const ip: Indicator = { value: "194.127.178.21", type: "ipv4" };
    const options = { timeoutMs: 2000, retry: { attempts: 1, maxDelayMs: 1, budgetMs: 1 }, keys: { abuseipdb: "SECRET-KEY-123" } };

    try {
        reply = () => Response.json(fixture("abuseipdb-reported.json"));
        const abuse = await lookupSource("abuseipdb", ip, options);

        assert(abuse.status === "success" && requests[0].headers.key === "SECRET-KEY-123" && !requests[0].url.includes("SECRET"), "the key travels in a header, never in the URL");

        reply = () => new Response("{}", { status: 401 });
        const refused = await lookupSource("abuseipdb", ip, options);

        assert(refused.status === "error" && !JSON.stringify(refused).includes("SECRET"), "a refused key is reported without echoing it");

        reply = () => new Response("{}", { status: 429 });
        assert((await lookupSource("otx", ip, options)).status === "rate_limited", "429 is reported as rate limited");

        reply = () => new Response("not json", { status: 200 });
        assert((await lookupSource("otx", ip, options)).status === "error", "an unreadable answer is an error, never a clean result");

        // An oversized answer is refused while downloading and stated as too large (audit TI-15).
        reply = () => new Response(new ReadableStream({ start(c) { for (let i = 0; i < 6; i++) c.enqueue(new Uint8Array(1_000_000).fill(32)); c.close(); } }), { status: 200 });
        const huge = await lookupSource("otx", ip, options);
        assert(huge.status === "error" && /larger than 5 MB/.test(huge.error ?? "") && huge.facts === null, `an oversized answer is refused: ${huge.error}`);
        reply = () => new Response("{}", { status: 200, headers: { "content-length": "9000000" } });
        assert(/larger than 5 MB/.test((await lookupSource("otx", ip, options)).error ?? ""), "a declared oversized body is refused before reading");

        requests.length = 0;
        assert((await lookupSource("abuseipdb", ip, { ...options, keys: {} })).status === "not_configured" && requests.length === 0, "without a key, AbuseIPDB is not called");

        assert((await lookupSource("internetdb", { value: "a.com", type: "domain" }, options)).status === "not_applicable", "a service never receives a type it does not cover");

        /* VirusTotal: key in the x-apikey header, report reads only, 404 is no record, per-minute limit. */
        const vt = { ...options, keys: { virustotal: "VT-SECRET-456" }, virustotalPerMinute: 4 };
        const methods: string[] = [];

        globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
            requests.push({ url: String(input), headers: Object.fromEntries(new Headers(init?.headers).entries()) });
            methods.push(init?.method ?? "GET");
            return reply();
        }) as typeof fetch;

        resetVirusTotalCallsForTesting();
        requests.length = 0;
        reply = () => Response.json(fixture("virustotal-url.json"));

        const page = "http://www.eicar.org/download/eicar.com.txt";
        const vtUrl = await lookupSource("virustotal", { value: page, type: "url" }, vt);

        assert(vtUrl.status === "success" && requests[0].url === `https://www.virustotal.com/api/v3/urls/${virusTotalUrlId(page)}`, `a URL is read by its VirusTotal id: ${requests[0]?.url}`);
        assert(requests[0].headers["x-apikey"] === "VT-SECRET-456" && !requests[0].url.includes("VT-SECRET") && !JSON.stringify(vtUrl).includes("VT-SECRET"), "the VirusTotal key stays in the header and out of results");
        assert(virusTotalUrlId(page) === "aHR0cDovL3d3dy5laWNhci5vcmcvZG93bmxvYWQvZWljYXIuY29tLnR4dA", "the URL id is unpadded base64url, as VirusTotal defines it");
        assert(/^https:\/\/www\.virustotal\.com\/gui\/url\/[0-9a-f]{64}$/.test(vtUrl.reference ?? ""), "the reference links to the URL's report page");

        reply = () => new Response(JSON.stringify(fixture("virustotal-none.json")), { status: 404 });
        assert((await lookupSource("virustotal", { value: "0".repeat(63) + "1", type: "sha256" }, vt)).status === "observed_absence", "an unknown hash is no record, not an error");

        reply = () => Response.json(fixture("virustotal-ip.json"));
        await lookupSource("virustotal", { value: "8.8.8.8", type: "ipv4" }, vt);
        await lookupSource("virustotal", { value: "opmanager.pro", type: "domain" }, vt);

        const fifth = requests.length;
        const overLimit = await lookupSource("virustotal", { value: "8.8.4.4", type: "ipv4" }, vt);

        assert(overLimit.status === "rate_limited" && requests.length === fifth, "a fifth request within a minute is not sent");
        assert(methods.every((method) => method === "GET") && requests.every((r) => !/\/analyse|\/scan|\/files$|\/urls$/.test(r.url)), "nothing is ever submitted for scanning");

        requests.length = 0;
        resetVirusTotalCallsForTesting();
        assert((await lookupSource("virustotal", ip, { ...options, keys: {} })).status === "not_configured" && requests.length === 0, "without a key, VirusTotal is not called");

        const now = 1_000_000;
        resetVirusTotalCallsForTesting();
        for (let i = 0; i < 4; i += 1) reserveVirusTotalCall(4, now + i);
        assert(!reserveVirusTotalCall(4, now + 59_000) && reserveVirusTotalCall(4, now + 60_001), "the per-minute window slides");
        resetVirusTotalCallsForTesting();
    } finally {
        globalThis.fetch = realFetch;
    }

    console.log("✓ Keys stay in headers, failures are never read as clean, and unconfigured services are not called");
}

/* ------------------------- Wrong-shaped answers ---------------------------- */

/*
 * A service that answers HTTP 200 with JSON in the wrong shape (a proxy page,
 * an API change, a truncated body) has not said it has no record: each such
 * answer must be "could not be read", through the parser, the client and the summary.
 */
async function testMalformed(): Promise<void> {
    const wrong: unknown[] = [{}, [], null, "text", 0, { data: {} }, { data: { attributes: {} } }, { pulse_info: {} }];
    const parsers: Array<[string, (body: unknown) => { status: string; facts: unknown; error?: string }]> = [
        ["InternetDB", (body) => parseInternetDb(200, body)],
        ["GreyNoise", (body) => parseGreyNoise(200, body)],
        ["AbuseIPDB", (body) => parseAbuseIpDb(body)],
        ["OTX", (body) => parseOtx(body)],
        ["VirusTotal", (body) => parseVirusTotal(200, body, "ipv4")],
    ];

    for (const [name, parse] of parsers) {
        for (const body of wrong) {
            const parsed = parse(body);
            assert(parsed.status === "error" && parsed.facts === null && parsed.error === UNREADABLE_ANSWER, `${name} must not read ${JSON.stringify(body)} as an answer: ${parsed.status}`);
        }
    }

    /* Field-level contracts: each of these once read as zero, false or no record. */
    const abuse = fixture("abuseipdb-clean.json");
    const otx = fixture("otx-none.json");
    const vt = fixture("virustotal-ip.json");
    const cases: Array<[string, { status: string }]> = [
        ["AbuseIPDB without totalReports", parseAbuseIpDb({ data: { ...abuse.data, totalReports: undefined } })],
        ["AbuseIPDB totalReports as text", parseAbuseIpDb({ data: { ...abuse.data, totalReports: "0" } })],
        ["AbuseIPDB score above 100", parseAbuseIpDb({ data: { ...abuse.data, abuseConfidenceScore: 250 } })],
        ["AbuseIPDB score missing", parseAbuseIpDb({ data: { ...abuse.data, abuseConfidenceScore: null } })],
        ["OTX count as text", parseOtx({ ...otx, pulse_info: { count: "lots", pulses: [] } })],
        ["OTX pulses missing", parseOtx({ ...otx, pulse_info: { count: 0 } })],
        ["OTX count below the pulses listed", parseOtx({ ...otx, pulse_info: { count: 0, pulses: [{ name: "x" }] } })],
        ["OTX pulse that is not an object", parseOtx({ ...otx, pulse_info: { count: 1, pulses: [null] } })],
        ["GreyNoise without noise/riot", parseGreyNoise(200, { ip: "194.127.178.21", message: "Success" })],
        ["GreyNoise noise as text", parseGreyNoise(200, { noise: "false", riot: false })],
        ["InternetDB without ports", parseInternetDb(200, { ip: "194.127.178.21", hostnames: [] })],
        ["InternetDB impossible port", parseInternetDb(200, { ip: "194.127.178.21", ports: [99999] })],
        ["VirusTotal without verdict counts", parseVirusTotal(200, { data: { attributes: { ...vt.data.attributes, last_analysis_stats: undefined } } }, "ipv4")],
        ["VirusTotal count as text", parseVirusTotal(200, { data: { attributes: { ...vt.data.attributes, last_analysis_stats: { malicious: "0", harmless: 50 } } } }, "ipv4")],
        ["VirusTotal negative count", parseVirusTotal(200, { data: { attributes: { ...vt.data.attributes, last_analysis_stats: { malicious: -1 } } } }, "ipv4")],
    ];

    for (const [name, parsed] of cases) {
        assert(parsed.status === "error", `${name} is unreadable, not ${parsed.status}`);
    }

    /* A genuine "no record" still reads as one, and a count above the pulses listed is paging, not a mismatch. */
    assert(parseOtx({ ...otx, pulse_info: { count: 40, pulses: [{ name: "a" }] } }).status === "success", "OTX lists at most a page of its reports");
    assert(parseAbuseIpDb(abuse).status === "observed_absence" && parseOtx(otx).status === "observed_absence", "documented empty answers are still no record");
    assert(parseGreyNoise(200, fixture("greynoise-none.json")).status === "observed_absence", "GreyNoise's documented not-seen answer is still no record");

    /* Through each client: HTTP 200 with {} is stated as unreadable, never no record. */
    const realFetch = globalThis.fetch;
    globalThis.fetch = (async () => Response.json({ unexpected: true })) as typeof fetch;

    try {
        resetVirusTotalCallsForTesting();
        const options = { timeoutMs: 2000, retry: { attempts: 1, maxDelayMs: 1, budgetMs: 1 }, keys: { abuseipdb: "k1", virustotal: "k2", otx: "k3", greynoise: "k4" }, virustotalPerMinute: 10 };
        const ip: Indicator = { value: "194.127.178.21", type: "ipv4" };
        const results: SourceResult[] = [];

        for (const source of ["internetdb", "greynoise", "abuseipdb", "otx", "virustotal"] as LookupSourceId[]) {
            const found = await lookupSource(source, ip, options);
            assert(found.status === "error" && found.error === UNREADABLE_ANSWER && found.facts === null, `${source} through its client: ${found.status} ${found.error}`);
            results.push(found);
        }

        const summary = summarise(results);
        assert(summary.noRecord.length === 0 && summary.noDetections.length === 0 && summary.notChecked.length === 5, `wrong-shaped answers are "not checked", never "no record": ${summary.statement}`);
        assert(/^No service could be checked/.test(summary.statement) && /AbuseIPDB \(its answer could not be read\)/.test(summary.statement), `and the statement says so: ${summary.statement}`);
        resetVirusTotalCallsForTesting();
    } finally {
        globalThis.fetch = realFetch;
    }

    console.log("✓ A wrong-shaped answer from any service is 'could not be read', never no record or clean");
}

/* -------------------------------- Answer gate ------------------------------ */

function payload(sources: SourceResult[], indicator = "194.127.178.21"): LookupPayload {
    return { indicator, type: "ipv4", summary: summarise(sources), sources, notes: [] };
}

function testGate(): void {
    const quiet = payload([
        result("abuseipdb", parseAbuseIpDb(fixture("abuseipdb-clean.json").data.isWhitelisted ? { data: { ...fixture("abuseipdb-clean.json").data, isWhitelisted: false } } : {})),
        result("otx", parseOtx(fixture("otx-none.json"))),
    ]);

    assert(checkIndicatorAnswer("194.127.178.21 is safe.", [quiet]).some((f) => /not proof of safety/.test(f)), "'safe' from mere absence is flagged");
    assert(checkIndicatorAnswer("194.127.178[.]21 appears to be clean.", [quiet]).length === 1, "a defanged mention is matched too");
    assert(checkIndicatorAnswer("No service has reported 194.127.178.21.", [quiet]).length === 0, "'no reports' wording passes");
    assert(checkIndicatorAnswer("No reports does not mean 194.127.178.21 is safe.", [quiet]).length === 0, "a negated safety claim passes");

    const benign = payload([result("otx", parseOtx(fixture("otx-ip-benign.json")))], "8.8.8.8");

    assert(checkIndicatorAnswer("8.8.8.8 is benign; OTX lists it as a known false positive.", [benign]).length === 0, "'benign' is allowed when a service says so");

    const notConfigured = payload([result("abuseipdb", { status: "not_configured", facts: null }), result("otx", parseOtx(fixture("otx-none.json")))]);

    assert(checkIndicatorAnswer("AbuseIPDB reports 194.127.178.21 with a score of 0.", [notConfigured]).some((f) => /was not checked/.test(f)), "a result from an unchecked service is flagged");
    assert(checkIndicatorAnswer("AbuseIPDB was not checked because no API key is configured.", [notConfigured]).length === 0, "saying it was not checked passes");

    const reported = payload([result("abuseipdb", parseAbuseIpDb(fixture("abuseipdb-reported.json"))), result("otx", parseOtx(fixture("otx-domain.json")))]);

    assert(checkIndicatorAnswer("AbuseIPDB gives an abuse confidence of 85%.", [reported]).some((f) => /85%/.test(f)), "a misquoted confidence score is flagged");
    assert(checkIndicatorAnswer("AbuseIPDB gives an abuse confidence of 100% from 1 report.", [reported]).length === 0, "a correct quote passes");
    assert(checkIndicatorAnswer("AbuseIPDB lists 40 reports for it.", [reported]).some((f) => /40 AbuseIPDB reports/.test(f)), "a misquoted report count is flagged");
    assert(checkIndicatorAnswer("OTX has 25 pulses for it.", [reported]).some((f) => /25 OTX reports/.test(f)), "a misquoted OTX count is flagged");
    assert(checkIndicatorAnswer("OTX has 18 pulses for it.", [reported]).length === 0, "a correct OTX count passes");
    assert(checkIndicatorAnswer("Unrelated text about CVE-2024-3094.", []).length === 0, "no lookups, no findings");

    const vtDomain = payload([result("virustotal", parseVirusTotal(200, fixture("virustotal-domain.json"), "domain"))], "opmanager.pro");

    assert(checkIndicatorAnswer("VirusTotal: 20 of 92 engines flag opmanager.pro as malicious.", [vtDomain]).some((f) => /20 VirusTotal detections/.test(f)), "a misquoted VirusTotal count is flagged");
    assert(checkIndicatorAnswer("VirusTotal: 11 of 92 engines flag opmanager.pro as malicious.", [vtDomain]).length === 0, "a correct VirusTotal count passes");
    assert(checkIndicatorAnswer("VirusTotal shows 1 engine rating opmanager.pro suspicious.", [vtDomain]).length === 0, "the suspicious count is checked against suspicious");

    /* A14: the engine total is checked, not only the detection count. */
    assert(checkIndicatorAnswer("VirusTotal: 11/70 engines flag opmanager.pro as malicious.", [vtDomain]).some((f) => /11 VirusTotal detections of 70 engines, but the lookup returned 11 of 92/.test(f)), "a wrong engine total is flagged");
    assert(checkIndicatorAnswer("VirusTotal shows 11 detections out of 70 engines for opmanager.pro, all malicious.", [vtDomain]).some((f) => /of 70 engines/.test(f)), "a wrong total in words is flagged");
    assert(checkIndicatorAnswer("VirusTotal: 11/92 engines flag opmanager.pro as malicious.", [vtDomain]).length === 0, "the right total passes");

    const vtEvidence = { views: [], lookups: [vtDomain], emails: [] };
    const ratioFix = repairAnswer("VirusTotal: 11/70 engines flag opmanager.pro as malicious.", vtEvidence as never);
    assert(ratioFix.text === "VirusTotal: 11/92 engines flag opmanager.pro as malicious." && ratioFix.changes.some((c) => /detections 11 of 70 → 11 of 92 engines/.test(c.text)), `a wrong total is corrected from the result: ${ratioFix.text} ${JSON.stringify(ratioFix.changes)}`);
    const wordsFix = repairAnswer("VirusTotal shows 20 detections out of 70 engines for opmanager.pro, all malicious.", vtEvidence as never);
    assert(wordsFix.text === "VirusTotal shows 11 detections out of 92 engines for opmanager.pro, all malicious.", `both figures in words are corrected: ${wordsFix.text}`);

    /* A12: a safety claim about several indicators at once is judged for each. */
    const other = payload([result("otx", parseOtx(fixture("otx-none.json")))], "185.220.101.47");
    const google = payload([result("otx", parseOtx(fixture("otx-ip-benign.json")))], "8.8.8.8");
    const both = checkIndicatorAnswer("194.127.178.21 and 185.220.101.47 are both clean.", [quiet, other]);
    assert(both.length === 2 && both.some((f) => f.startsWith("194.127.178.21")) && both.some((f) => f.startsWith("185.220.101.47")), `a grouped safety claim is flagged for each: ${both.join(" | ")}`);
    assert(checkIndicatorAnswer("8.8.8.8 and 185.220.101.47 are benign.", [google, other]).length === 1, "an indicator a service calls benign is not flagged, the other is");
    const split = checkIndicatorAnswer("8.8.8.8 is clean, but 185.220.101.47 is flagged by AbuseIPDB.", [google, other]);
    assert(split.length === 0, `a claim is judged only for the indicator in its own clause: ${split.join(" | ")}`);
    assert(checkIndicatorAnswer("Neither 194.127.178.21 nor 185.220.101.47 is proven safe.", [quiet, other]).length === 0, "a negated grouped claim passes");

    /* A13: allowlisting is a safety claim. */
    for (const claim of ["You can whitelist 194.127.178.21.", "194.127.178.21 is safe to allow through the firewall.", "194.127.178.21 can be allowlisted.", "194.127.178.21 is trusted."]) {
        assert(checkIndicatorAnswer(claim, [quiet]).some((f) => /not proof of safety/.test(f)), `allowlisting from absence is flagged: ${claim}`);
    }
    for (const fine of ["Do not whitelist 194.127.178.21 on the basis of no reports.", "Before you allowlist 194.127.178.21, check your own logs."]) {
        assert(checkIndicatorAnswer(fine, [quiet]).length === 0, `advice against allowlisting passes: ${fine}`);
    }
    assert(checkIndicatorAnswer("8.8.8.8 can be allowlisted: OTX lists it as a known false positive.", [google]).length === 0, "allowlisting what a service calls benign passes");

    const vtMissing = payload([result("virustotal", { status: "not_configured", facts: null })], "opmanager.pro");

    assert(checkIndicatorAnswer("VirusTotal flagged opmanager.pro with 11 detections.", [vtMissing]).some((f) => /was not checked/.test(f)), "a VirusTotal result without a VirusTotal check is flagged");

    console.log("✓ The answer gate catches 'safe' from absence, unchecked services, and misquoted figures");
}

function testVirusTotal(): void {
    const ip = parseVirusTotal(200, fixture("virustotal-ip.json"), "ipv4");
    const f = ip.facts as Record<string, unknown>;

    assert(ip.status === "success" && f.malicious === 1 && f.engines === 92 && f.asOwner === "Google LLC" && f.asn === 15169 && (f.flaggedMalicious as unknown[]).length === 1, `IP reports are read: ${JSON.stringify(f).slice(0, 200)}`);

    const file = parseVirusTotal(200, fixture("virustotal-file.json"), "sha256").facts as Record<string, unknown>;

    assert(file.malicious === 65 && file.engines === 67 && file.threatLabel === "virus.eicar/test" && (file.flaggedMalicious as unknown[]).length === 8, "file reports give the label, and list at most 8 engines; unsupported types are not counted");

    const url = parseVirusTotal(200, fixture("virustotal-url.json"), "url").facts as Record<string, unknown>;

    assert(url.malicious === 12 && url.suspicious === 1 && typeof url.finalUrl === "string", "URL reports are read");
    assert(parseVirusTotal(404, fixture("virustotal-none.json"), "sha256").status === "observed_absence", "404 is no record");

    /* The summary: detections are counts, a clean scan is not 'safe', suspicious alone is low confidence. */
    const flagged = summarise([result("virustotal", parseVirusTotal(200, fixture("virustotal-file.json"), "sha256"))]);

    assert(/VirusTotal \(65 of 67 engines flag it malicious, labelled virus\.eicar\/test\)/.test(flagged.statement), `detections are stated as counts with the label: ${flagged.statement}`);

    const none = summarise([result("virustotal", parseVirusTotal(200, fixture("virustotal-badip.json"), "ipv4"))]);

    assert(/No detections: VirusTotal \(0 of 92 engines\)/.test(none.statement) && !/safe|clean/i.test(none.statement), `no detections is stated as such: ${none.statement}`);

    const suspicious = summarise([result("virustotal", parseVirusTotal(200, { data: { attributes: { last_analysis_stats: { malicious: 0, suspicious: 2, harmless: 60, undetected: 30 } } } }, "domain"))]);

    assert(suspicious.threatReports.length === 0 && /2 of 92 engines rate it suspicious/.test(suspicious.statement), "suspicious without malicious is not a threat report");

    /* One or two detections among ~90 engines are low confidence (seen live: 8.8.8.8, 1 of 92). */
    const single = summarise([result("virustotal", parseVirusTotal(200, fixture("virustotal-ip.json"), "ipv4"))]);

    assert(single.threatReports.length === 0 && !/Reported as malicious/.test(single.statement), `a single detection is not a threat report: ${single.statement}`);
    assert(/Low-confidence signals: VirusTotal \(only 1 of 92 engines flag it malicious; so few detections are often false positives\)/.test(single.statement), `and is stated with its exact count: ${single.statement}`);

    const engines = (malicious: number) => summarise([result("virustotal", parseVirusTotal(200, { data: { attributes: { last_analysis_stats: { malicious, suspicious: 0, harmless: 60, undetected: 30 - malicious } } } }, "domain"))]);

    assert(engines(2).threatReports.length === 0 && engines(2).lowConfidence.length === 1, "two detections are still low confidence");
    assert(engines(3).threatReports.length === 1 && /3 of 90 engines flag it malicious/.test(engines(3).statement), "three or more detections are a threat report");

    console.log("✓ VirusTotal reports are read as engine counts, and stated without overclaiming");
}


async function testFreshness(): Promise<void> {
    const now = new Date("2026-11-28T00:00:00Z");
    const reported = result("abuseipdb", parseAbuseIpDb(fixture("abuseipdb-reported.json")));
    const scanning = result("greynoise", parseGreyNoise(200, fixture("greynoise-malicious.json")));

    // One recent and one old report: dated, and only the old one is marked.
    const mixed = summarise([reported, scanning], "ipv4", now);
    assert(/AbuseIPDB last report 2018-12-20 \(over 90 days ago\)/.test(mixed.statement) && /GreyNoise last seen 2026-11-17[;.]/.test(mixed.statement), `each date is given: ${mixed.statement}`);
    assert(mixed.freshness.allReportsOld === false && !/may no longer be malicious/.test(mixed.statement), "a recent report keeps the indicator current");

    // Only old reports on an address: historical, and said so.
    const old = summarise([reported], "ipv4", now);
    assert(old.freshness.allReportsOld && /Every report is over 90 days old/.test(old.statement) && /may no longer be malicious/.test(old.statement), `old reports are called historical: ${old.statement}`);
    assert(old.threatReports.length === 1, "an old report is still reported, never dropped");

    // A file hash does not change hands, so its reports are dated but never called old.
    const hash = summarise([result("otx", parseOtx(fixture("otx-hash.json")))], "sha256", new Date("2028-01-01T00:00:00Z"));
    assert(/AlienVault OTX newest report 2026-10-20/.test(hash.statement) && !hash.freshness.allReportsOld && !/over 90 days/.test(hash.statement), `hash reports are dated, not aged: ${hash.statement}`);

    // OTX times carry no zone; they are read as UTC.
    const otx = summarise([result("otx", parseOtx(fixture("otx-domain.json")))], "domain", now);
    assert(otx.freshness.activity[0]?.date === "2026-07-29T15:09:52.822Z" && otx.freshness.activity[0].old, `OTX time read as UTC: ${JSON.stringify(otx.freshness.activity[0])}`);

    // Missing or broken dates give no claim at all.
    const undated = summarise([result("abuseipdb", parseAbuseIpDb({ data: { abuseConfidenceScore: 50, totalReports: 2, numDistinctUsers: 1, lastReportedAt: "not a date" } }))], "ipv4", now);
    assert(undated.freshness.activity.length === 0 && undated.freshness.statement === null && !undated.freshness.allReportsOld, "an unreadable date is no claim");

    // Revalidation: refresh asks the service again even when a recent answer exists.
    const cached: SourceResult = { ...reported, cached: true, checkedAt: "2026-11-27T23:00:00.000Z" };
    const calls: string[] = [];
    const fetchSource = async (source: LookupSourceId) => { calls.push(source); return { ...reported, checkedAt: new Date().toISOString() }; };
    const only = { ...SETTINGS, sources: ["abuseipdb" as LookupSourceId] };
    await runLookup("185.220.101.47", "analyst-1", only, { fetchSource: fetchSource as never, store: fakeStore({ cached }).store });
    const callCount = () => calls.length;
    assert(callCount() === 0, "a recent answer is reused by default");
    await runLookup("185.220.101.47", "analyst-1", only, { fetchSource: fetchSource as never, store: fakeStore({ cached }).store }, { refresh: true });
    assert(callCount() === 1, "refresh asks the service again");
    const spent = await runLookup("185.220.101.47", "analyst-1", only, { fetchSource: fetchSource as never, store: fakeStore({ cached, calls: 1_000_000 }).store }, { refresh: true });
    assert(callCount() === 1 && "sources" in spent && spent.sources[0]?.status === "budget_exhausted", "refresh still respects the daily budget");

    console.log("✓ lookups date each service's latest activity, call old reports historical, and can be revalidated");
}

async function testNetworkContext(): Promise<void> {
    const google = [
        result("internetdb", parseInternetDb(200, fixture("internetdb-found.json"))),
        result("abuseipdb", parseAbuseIpDb({ data: { abuseConfidenceScore: 0, totalReports: 0, isp: "Google LLC", countryCode: "US", usageType: "Content Delivery Network", isTor: false } })),
        result("otx", parseOtx(fixture("otx-ip-benign.json"))),
        result("virustotal", parseVirusTotal(200, fixture("virustotal-ip.json"), "ipv4")),
    ];
    const net = networkContext(google, "ipv4")!;
    assert(net.asn?.value === "AS15169" && net.asn.sources.join(",") === "AlienVault OTX,VirusTotal", `ASN with its sources: ${JSON.stringify(net.asn)}`);
    assert(net.organisation?.value === "Google LLC" && net.isp?.value === "Google LLC" && net.country?.name === "United States" && net.otherCountries.length === 0, "organisation, ISP and country agree");
    assert(net.block === [
        "**ASN:** AS15169 Google LLC *(AlienVault OTX, VirusTotal)*",
        "**ISP:** Google LLC *(AbuseIPDB)*",
        "**Location:** United States (US) *(AbuseIPDB, AlienVault OTX, VirusTotal)*",
        "**Usage:** Content Delivery Network *(AbuseIPDB)*",
        "**Range:** 8.8.8.0/24 *(VirusTotal)*",
        "**Hostname:** dns.google, homeloan-uat.kbzbank.com *(Shodan InternetDB)*",
    ].join("\n"), `one field per line, bold labels, sources in italics: ${net.block}`);
    assert(networkBlock(net.fields, "plain", "  ").split("\n")[0] === "  ASN: AS15169 Google LLC (AlienVault OTX, VirusTotal)", "plain text for case notes");

    // Sources that disagree are all shown, never silently resolved.
    const split = networkContext([
        result("abuseipdb", parseAbuseIpDb(fixture("abuseipdb-reported.json"))),
        result("otx", parseOtx(fixture("otx-ip.json"))),
    ], "ipv4")!;
    assert((split.block ?? "").includes("**Location:** sources disagree: China (CN) per AbuseIPDB; United Kingdom (GB) per AlienVault OTX *(AbuseIPDB, AlienVault OTX)*"), `both countries shown with their sources: ${split.block}`);

    // A Tor exit is named; hostile text in a record cannot format or ping.
    const tor = networkContext([result("abuseipdb", parseAbuseIpDb({ data: { abuseConfidenceScore: 100, totalReports: 5, isTor: true, isp: "<@123> **Evil** `ISP` @everyone", countryCode: "DE" } }))], "ipv4")!;
    assert((tor.block ?? "").endsWith("**Tor exit node:** Yes *(AbuseIPDB)*") && !/<@|`|@everyone|Evil\*/.test(tor.block ?? "") && (tor.block ?? "").split("**").length === 7, `Tor flag, and no markup or mentions from the record: ${tor.block}`);

    // Only IP addresses; nothing known, no line.
    assert(networkContext(google, "domain") === null && networkContext([], "ipv4")?.block === null, "IPs only, and no empty block");
    assert(networkContext([result("internetdb", { status: "observed_absence", facts: null })], "ipv6")?.block === null, "no network data, no block");

    // The same line in a lookup, its fast-path card, and its triage entry.
    const payload = await runLookup("8.8.8.8", "a1", { ...SETTINGS, sources: ["internetdb", "abuseipdb", "otx", "virustotal"] as LookupSourceId[] }, {
        fetchSource: (async (source: LookupSourceId) => google.find((r) => r.source === source)!) as never,
        store: fakeStore().store,
    });
    assert("network" in payload && payload.network?.block === net.block, "the lookup carries the block");
    const card = formatLookupReply(payload as LookupPayload);
    const lines = card.split("\n");
    assert(lines[1] === "**ASN:** AS15169 Google LLC *(AlienVault OTX, VirusTotal)*" && lines[2]!.startsWith("**ISP:**") && lines[7] === "" , `the card shows the block right under the IP, then a blank line: ${lines.slice(0, 9).join(" | ")}`);
    console.log("✓ IP lookups carry one fixed Network line: ASN, ISP, location, usage, range and hostnames, with sources");
}

async function main(): Promise<void> {
    testIndicators();
    testVirusTotal();
    testParsers();
    testSummary();
    await testOrchestration();
    await testNetwork();
    await testMalformed();
    testGate();
    await testFreshness();
    await testNetworkContext();
    console.log("Indicator lookup logic tests PASSED");
}

main().catch((error) => {
    console.error("Indicator lookup logic tests FAILED");
    console.error(error);
    process.exitCode = 1;
});
