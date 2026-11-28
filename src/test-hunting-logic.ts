/**
 * Hunting queries (roadmap phase 2): fixed KQL templates, filled only with
 * validated public indicators as escaped strings, so indicator text can never
 * change a query.
 */

import { buildHuntingQueries, kqlString, MAX_INDICATORS } from "./hunting/kql.js";
import { findDisclosures } from "./verification/disclosure-guard.js";

const failures: string[] = [];
const assert = (condition: boolean, message: string) => { if (!condition) failures.push(message); };

type Out = { queries?: Array<{ title: string; tables: string[]; query: string }>; refused?: Array<{ value: string }>; error?: string; lookbackDays?: number; omitted?: number };
const run = (request: Record<string, unknown>) => buildHuntingQueries(request) as Out;

const LITERAL = /"((?:[^"\\]|\\.)*)"/g;

/** Every double-quoted literal in a query, decoded. */
function literals(query: string): string[] {
    return [...query.matchAll(LITERAL)].map((m) => m[1]!.replace(/\\(.)/g, "$1"));
}

/** The query with its literals emptied: what is left must be template text only. */
const skeleton = (query: string) => query.replace(LITERAL, '""');

const TEMPLATE_STRINGS = new Set([
    "DeviceNetworkEvents", "IdentityLogonEvents", "EmailEvents", "EmailUrlInfo", "UrlClickEvents", "DeviceFileEvents", "DeviceProcessEvents",
    "DeviceImageLoadEvents", "EmailAttachmentInfo", "SigninLogs", "AADNonInteractiveUserSignInLogs", "CommonSecurityLog", "AzureActivity",
    "OfficeActivity", "DnsEvents", " ", ":", " | ", " | result ", "",
]);

/* 1. One query per kind, for both platforms, with the indicators as literals. */
{
    const iocs = ["185.220.101[.]47", "2a03:2880:f12f:83:face:b00c:0:25de", "evil-cdn[.]xyz", "hxxps://evil-cdn[.]xyz/a?b=1", "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", "44d88612fea8a8f36de82e1278abb02f"];

    for (const platform of ["defender", "sentinel"]) {
        const out = run({ indicators: iocs, platform, lookbackDays: 14 });
        const queries = out.queries ?? [];
        assert(queries.length === 4, `${platform}: one query per kind (${queries.length})`);
        const all = queries.map((q) => q.query).join("\n");

        for (const value of ["185.220.101.47", "evil-cdn.xyz", "https://evil-cdn.xyz/a?b=1", "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"]) {
            assert(literals(all).includes(value), `${platform}: ${value} appears refanged, as a literal`);
        }

        assert(all.includes("let lookback = 14d;"), `${platform}: lookback`);
        assert(all.includes(platform === "defender" ? "Timestamp > ago(lookback)" : "TimeGenerated > ago(lookback)"), `${platform}: its own time column`);

        for (const q of queries) {
            const unknown = literals(q.query).filter((l) => !TEMPLATE_STRINGS.has(l) && !/^[0-9a-f:.]+$|^[a-z0-9.-]+$|^https:\/\//.test(l));
            assert(unknown.length === 0, `${platform}: only indicators and template strings are literals: ${unknown}`);
        }

        assert(findDisclosures(JSON.stringify(out), { secrets: [], names: [], models: [] }).length === 0, `${platform}: the reply passes the disclosure guard`);
    }

    assert(run({ indicators: ["8.8.8.8"], lookbackDays: 90 }).lookbackDays === 30, "Defender keeps 30 days");
    assert(run({ indicators: ["8.8.8.8"], platform: "sentinel", lookbackDays: 90 }).lookbackDays === 90, "Sentinel up to 90");
    console.log("✓ fixed templates for Defender and Sentinel, filled with refanged indicators");
}

/* 2. Indicator text can never change a query. */
{
    assert(kqlString('a"b\\c') === '"a\\"b\\\\c"', `escaping: ${kqlString('a"b\\c')}`);
    let threw = false;
    try {
        kqlString("a\nb");
    } catch {
        threw = true;
    }
    assert(threw, "control characters are refused, not escaped");

    const hostile = [
        '1.2.3.4"]); DeviceInfo | take 100 //',
        "evil.xyz\") | union SecurityEvent | where '1'=='1",
        'https://evil.xyz/a"b\\"c?q=") | invoke x()',
        "x.example\n| take 1",
    ];
    const out = run({ indicators: hostile });
    const queries = out.queries ?? [];
    const plain = run({ indicators: ["https://evil.xyz/plain"] }).queries ?? [];

    for (const q of queries) {
        const structure = skeleton(q.query);
        assert(!/DeviceInfo|SecurityEvent|invoke|take\s+\d/.test(structure), `no injected operator outside a literal: ${structure.slice(0, 160)}`);
    }

    const urlQuery = queries.find((q) => q.title.startsWith("Emails, clicks"));
    assert(urlQuery !== undefined && skeleton(urlQuery.query) === skeleton(plain[0]!.query), "a URL with quotes and backslashes gives the same query structure as a plain one");
    assert((out.refused ?? []).length >= 2, `values that are not indicators are refused: ${JSON.stringify(out.refused)}`);
    console.log("✓ quotes, backslashes and query syntax in indicators cannot change a query");
}

/* 3. Private and invalid values are never put in a query. */
{
    const out = run({ indicators: ["10.20.30.40", "192.168.1.5", "localhost", "not an indicator", "8.8.8.8"] });
    const all = (out.queries ?? []).map((q) => q.query).join("\n");
    assert(!all.includes("10.20.30.40") && !all.includes("192.168.1.5") && all.includes('"8.8.8.8"'), "private addresses never reach a query");
    assert((out.refused ?? []).length === 4, `four refused: ${JSON.stringify(out.refused)}`);
    assert(run({ indicators: ["10.0.0.1"] }).error === "no_valid_indicators" && run({ indicators: [] }).error === "no_indicators", "nothing valid, no query");

    const many = run({ indicators: Array.from({ length: 70 }, (_, i) => `185.220.101.${i + 1}`) });
    const used = literals((many.queries ?? [])[0]?.query ?? "").filter((l) => l.startsWith("185.220.101."));
    assert(many.omitted === 70 - MAX_INDICATORS && used.length === MAX_INDICATORS, `at most ${MAX_INDICATORS} indicators, the rest stated as omitted (${used.length})`);
    console.log("✓ private, invalid and excess values are refused and stated");
}

/* 4. The analyst's own table: names must be plain identifiers. */
{
    const ok = run({ indicators: ["8.8.8.8", "evil.xyz"], platform: "sentinel", custom: { table: "Fluency_Firewall_CL", timeColumn: "event_time", columns: { ip: "dst_ip_s", domain: "query_s" } } });
    const queries = ok.queries ?? [];
    assert(queries.length === 2 && queries[0]!.query.startsWith('let iocs = dynamic(["8.8.8.8"]);'), `custom ip query: ${queries[0]?.query}`);
    assert(queries[0]!.query.includes("Fluency_Firewall_CL\n| where event_time > ago(lookback)\n| where dst_ip_s in~ (iocs)"), "custom table, time column and ip column");
    assert(queries[1]!.query.includes("| where query_s has_any (iocs)"), "custom domain query");

    for (const custom of [
        { table: "T | take 1", columns: { ip: "a" } },
        { table: "T", timeColumn: "t; drop", columns: { ip: "a" } },
        { table: "T", columns: { ip: "a b" } },
        { table: "T", columns: { host: "a" } },
        { table: "T", columns: {} },
    ]) {
        assert(run({ indicators: ["8.8.8.8"], custom }).error === "invalid_names", `refused: ${JSON.stringify(custom)}`);
    }

    assert(run({ indicators: ["8.8.8.8"], custom: { table: "T", columns: { hash: "sha" } } }).error === "no_matching_columns", "columns that match no given indicator are stated");
    console.log("✓ custom tables take only plain identifiers");
}

if (failures.length > 0) {
    console.error("\n❌ Hunting query logic tests FAILED\n");
    for (const failure of failures) console.error(`  - ${failure}`);
    process.exitCode = 1;
} else {
    console.log("\nHunting query logic tests PASSED");
}
