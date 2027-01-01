/**
 * Correlation across the team's records (CVE, feed article, indicator,
 * watchlist, investigation): stated as records with dates, never inferred.
 */

import { cveContextStatement, cveTeamContext, relatedCvesStatement } from "../src/correlation/team-context.js";
import { runLookup } from "../src/lookup/lookup.js";
import { lookupSettings } from "../src/lookup/tool.js";
import type { LookupSourceId, SourceResult } from "../src/lookup/sources.js";
import { withReservation } from "./fake-lookup-store.js";

const failures: string[] = [];
const assert = (condition: boolean, message: string) => { if (!condition) failures.push(message); };

/* 1. A CVE's records become one statement, in a fixed order. */
{
    const queries: string[] = [];
    const fake = async <T>(text: string, values: unknown[]): Promise<{ rows: T[] }> => {
        queries.push(text);
        if (text.includes("FROM public.feed_items")) {
            assert(values[0] === "CVE-2024-3400", `normalised CVE: ${values[0]}`);
            return { rows: [
                { title: "PAN-OS GlobalProtect exploited", source: "unit42", url: "https://unit42.example/a", d: new Date("2026-11-20T00:00:00Z"), posted: true, iocs: [{ value: "185.220.101[.]47", type: "ipv4" }, { value: "evil-cdn.xyz", type: "domain" }, { value: "svchost.exe", type: "filename" }, { value: "10.0.0.5", type: "ipv4" }] },
                { title: "KEV entry", source: "cisa-kev", url: "https://cisa.example/kev", d: new Date("2024-04-12T00:00:00Z"), posted: false, iocs: [] },
            ] as T[] };
        }
        if (text.includes("FROM public.watchlist")) return { rows: [{ enabled: true, created_at: new Date("2026-11-01T00:00:00Z") }] as T[] };
        if (text.includes("FROM public.watch_events")) return { rows: [{ n: 2, last: new Date("2026-11-25T00:00:00Z") }] as T[] };
        if (text.includes("FROM public.investigations")) {
            assert(values[1] === "11111111-1111-1111-1111-111111111111", "the shown investigation is excluded");
            return { rows: [{ n: 3, first: new Date("2026-11-10T00:00:00Z") }] as T[] };
        }
        if (text.includes("FROM public.indicator_lookups")) {
            const asked = values[0] as string[];
            assert(asked.includes("185.220.101.47") && asked.includes("evil-cdn.xyz") && !asked.includes("svchost.exe") && !asked.includes("10.0.0.5"), `only public indicators, refanged: ${asked}`);
            return { rows: [{ indicator: "185.220.101.47" }] as T[] };
        }
        return { rows: [] };
    };

    const context = await cveTeamContext(" cve-2024-3400 ", { excludeInvestigationId: "11111111-1111-1111-1111-111111111111", query: fake });
    assert(context !== null, "a context for a CVE");
    assert(context!.statement === [
        'The threat feed posted "PAN-OS GlobalProtect exploited" (unit42, 2026-11-20), which lists 4 indicators.',
        'The threat feed collected "KEV entry" (cisa-kev, 2024-04-12).',
        "1 of the indicators those articles list was looked up by the team in the last 90 days: 185.220.101.47.",
        "On the watchlist since 2026-11-01, with 2 change alerts (last 2026-11-25).",
        "Investigated 3 times before (first 2026-11-10).",
    ].join(" "), `statement: ${context!.statement}`);

    assert((await cveTeamContext("not a cve", { query: fake })) === null, "only CVE identifiers");
    const empty = cveContextStatement({ feedArticles: [], indicatorsLookedUp: [], watchlist: null, previousInvestigations: { count: 0, firstAt: null } });
    assert(/no feed article, watchlist entry or earlier investigation/.test(empty), `nothing is stated as nothing in the records: ${empty}`);
    assert(!queries.some((q) => /requested_by|created_by|marked_by/.test(q)), "no query reads who did anything");
    console.log("✓ a CVE is linked to feed articles, their indicators, the watchlist and earlier investigations");
}

/* 2. An indicator's InternetDB CVEs are cross-checked with the team's records. */
{
    assert(relatedCvesStatement([]) === null, "no links, no statement");
    const line = relatedCvesStatement([{ cve: "CVE-2024-3400", inKev: true, watched: true, postedInFeed: false }]);
    assert(line === "Shodan InternetDB associates this host with CVE-2024-3400 (in CISA KEV, on our watchlist). InternetDB infers CVEs from software versions it sees, so this is unconfirmed.", `${line}`);

    const internetdb: SourceResult = { source: "internetdb", status: "success", checkedAt: "2026-11-28T00:00:00Z", reference: null, error: null, facts: { ports: [443], vulns: ["CVE-2024-3400", "CVE-2023-0001"], hostnames: [], cpes: [], tags: [] } };
    const settings = { ...lookupSettings({ requestTimeoutMs: 2000 }), sources: ["internetdb" as LookupSourceId] };
    const store = withReservation({ cachedResult: async () => null, callsToday: async () => 0, lookupsLastHour: async () => 0, recordLookup: async () => undefined });
    let asked: string[] = [];
    const payload = await runLookup("8.8.4.4", "a1", settings, {
        fetchSource: (async () => internetdb) as never,
        store,
        related: async (cves) => { asked = cves; return [{ cve: "CVE-2024-3400", inKev: true, watched: false, postedInFeed: true }]; },
    });
    assert(asked.join(",") === "CVE-2024-3400,CVE-2023-0001", "the host's listed CVEs are checked");
    assert("summary" in payload && /CVE-2024-3400 \(in CISA KEV, posted to the threat feed\)\. InternetDB infers CVEs/.test(payload.summary.statement), `stated in the lookup: ${"summary" in payload ? payload.summary.statement : ""}`);
    assert("relatedCves" in payload && payload.relatedCves?.length === 1, "and returned as records");

    const failing = await runLookup("8.8.4.4", "a1", settings, { fetchSource: (async () => internetdb) as never, store, related: async () => { throw new Error("db down"); } });
    assert("summary" in failing && !("relatedCves" in failing) && !/InternetDB associates/.test(failing.summary.statement), "a failed correlation never fails the lookup");
    console.log("✓ a host's listed CVEs are linked to KEV, the watchlist and the feed, and never block a lookup");
}

if (failures.length > 0) {
    console.error("\n❌ Correlation logic tests FAILED\n");
    for (const failure of failures) console.error(`  - ${failure}`);
    process.exitCode = 1;
} else {
    console.log("\nCorrelation logic tests PASSED");
}
