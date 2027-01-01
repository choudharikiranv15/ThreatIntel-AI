/**
 * Hunting queries (roadmap phase 2): fixed KQL templates, filled only with
 * validated public indicators as escaped strings, so indicator text can never
 * change a query.
 */

import { buildHuntingQueries, kqlString, MAX_INDICATORS } from "../src/hunting/kql.js";
import { enforceQueries, isQueryBlock, QUERY_REMOVED_NOTE, registerHuntingGuard } from "../src/hunting/guard.js";
import { findDisclosures } from "../src/verification/disclosure-guard.js";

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
    "OfficeActivity", "DnsEvents", " ", ":", " | ", " | result ", "", "SHA256", "SHA1", "MD5",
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

/* 5. Replies carry the template's queries exactly, whatever the model changed. */
{
    const out = run({ indicators: ["185.220.101.47", "evil-cdn.xyz"] });
    const queries = (out.queries ?? []).map((q) => q.query);
    const altered = queries[0]!.replace("Account = AccountUpn", "Account = AccountName");
    const reply = `Here you go:

\`\`\`kql
${altered}
\`\`\`

and

\`\`\`kql
${queries[1]}
\`\`\`

Run them in Advanced hunting.`;
    const fixed = enforceQueries(reply, queries);
    assert(fixed.corrected === 1 && fixed.text.includes(queries[0]!) && !fixed.text.includes("Account = AccountName") && fixed.text.includes(queries[1]!) && fixed.text.endsWith("Run them in Advanced hunting."), `the altered block is replaced, the rest kept: ${fixed.corrected}`);
    const invented = enforceQueries(`\`\`\`kql
${queries[0]}
\`\`\`
\`\`\`kql
${queries[1]}
\`\`\`
\`\`\`kql
DeviceInfo | take 10
\`\`\``, queries);
    assert(invented.removed === 1 && invented.corrected === 0 && !invented.text.includes("DeviceInfo") && invented.text.includes(QUERY_REMOVED_NOTE), "a block the tool never returned is removed, with a note");
    assert(enforceQueries(reply, []).removed === 2, "without the tool's queries, no query block is kept");

    // Through the hooks: the tool result is remembered per conversation, and the outgoing reply is corrected.
    const handlers = new Map<string, (event: never, context: never) => unknown>();
    registerHuntingGuard({ on: (hook, handler) => void handlers.set(hook, handler) });
    const result = { content: [{ type: "text", text: JSON.stringify(out) }], details: JSON.stringify(out) };
    handlers.get("after_tool_call")!({ toolName: "threatintel_hunting_query", result } as never, { sessionKey: "s1" } as never);
    const sent = handlers.get("message_sending")!({ content: reply } as never, { sessionKey: "s1" } as never) as { content?: string } | undefined;
    assert(sent?.content?.includes(queries[0]!) === true && !sent.content.includes("Account = AccountName"), "message_sending corrects the reply");
    const payload = handlers.get("reply_payload_sending")!({ payload: { text: reply } } as never, { sessionKey: "s1" } as never) as { payload?: { text?: string } } | undefined;
    assert(payload?.payload?.text?.includes(queries[0]!) === true, "reply_payload_sending corrects the reply");
    const elsewhere = handlers.get("message_sending")!({ content: reply } as never, { sessionKey: "other" } as never) as { content?: string } | undefined;
    assert(elsewhere?.content !== undefined && !elsewhere.content.includes("let iocs") && elsewhere.content.includes(QUERY_REMOVED_NOTE), "another conversation's queries are not this one's: removed with a note");
    assert(handlers.get("message_sending")!({ content: "no queries here" } as never, { sessionKey: "s1" } as never) === undefined, "replies without kql blocks are untouched");
    console.log("✓ replies carry the template's queries exactly, whatever the model changed");
}

/* 6. Ready-made sign-in hunts need no indicators ("top logins"). */
{
    for (const platform of ["defender", "sentinel"]) {
        for (const scenario of ["top_sign_ins", "failed_sign_ins", "sign_ins_by_country"]) {
            const out = run({ scenario, platform, lookbackDays: 14 });
            const query = out.queries?.[0]?.query ?? "";
            assert(out.queries?.length === 1 && query.startsWith("let lookback = 14d;"), `${platform} ${scenario}: one query with the lookback`);
            assert(platform === "defender" ? query.includes("AADSignInEventsBeta, EntraIdSignInEvents") && query.includes("Timestamp > ago(lookback)") : query.includes("SigninLogs") && query.includes("TimeGenerated > ago(lookback)"), `${platform} ${scenario}: its own table and time column`);
            assert(findDisclosures(JSON.stringify(out), { secrets: [], names: [], models: [] }).length === 0, `${platform} ${scenario}: passes the disclosure guard`);
        }
    }
    const top = run({ scenario: "top_sign_ins", platform: "sentinel" }).queries?.[0]?.query ?? "";
    assert(top.includes('| where ResultType == "0"') && top.includes("by UserPrincipalName") && top.endsWith("| top 25 by SignIns desc"), `top sign-ins: ${top}`);
    const unknown = run({ scenario: "delete_everything" });
    assert(unknown.error === "unknown_scenario", "unknown hunts are refused");
    const none = run({}) as Out & { available?: string[] };
    assert(none.error === "no_indicators" && (none.available ?? []).length === 3, "without indicators or a hunt, the ready-made hunts are offered");
    console.log("✓ ready-made sign-in hunts need no indicators");
}

/* 7. Explicit platform, own-property scenarios, strict parameters, and labels (audit P1 hunting). */
{
    type Full = Out & { run?: boolean; matching?: string[]; notes?: string[]; notSearched?: Array<{ kind: string; count: number }>; platform?: string; supported?: string[] };
    const full = (request: Record<string, unknown>) => buildHuntingQueries(request) as Full;

    for (const platform of ["fpl", "fluency", "splunk", "elastic", "Defender", "", "toString", "__proto__", 42, { name: "defender" }]) {
        const out = full({ indicators: ["8.8.8.8"], platform });
        assert(out.error === "unsupported_platform" && !out.queries && (out.supported ?? []).length === 2, `an unsupported platform is refused, never read as Defender: ${JSON.stringify(platform)} -> ${out.error ?? out.platform}`);
    }
    assert(full({ scenario: "top_sign_ins", platform: "fpl" }).error === "unsupported_platform", "a scenario on an unsupported platform is refused too");
    assert(full({ indicators: ["8.8.8.8"] }).platform === "Microsoft Defender XDR advanced hunting" && full({ indicators: ["8.8.8.8"], platform: null }).queries?.length === 1, "no platform still means Defender, as documented");

    for (const scenario of ["toString", "constructor", "hasOwnProperty", "__proto__", "valueOf"]) {
        const out = full({ scenario });
        assert(out.error === "unknown_scenario" && !out.queries, `an inherited name is not a hunt: ${scenario} -> ${JSON.stringify(out).slice(0, 80)}`);
    }

    const scenarioCustom = full({ scenario: "top_sign_ins", custom: { table: "MySignins_CL", columns: { ip: "ip_s" } } });
    assert(scenarioCustom.error === "custom_not_supported" && !scenarioCustom.queries, "a custom table with a ready-made hunt is refused, never silently ignored");

    for (const lookbackDays of [0, -3, 91, 1.5, "7", "abc", Number.NaN, true]) {
        assert(full({ indicators: ["8.8.8.8"], lookbackDays }).error === "invalid_lookback", `an invalid lookback is refused: ${String(lookbackDays)}`);
    }
    const clamped = full({ indicators: ["8.8.8.8"], lookbackDays: 60 });
    assert(clamped.lookbackDays === 30 && (clamped.notes ?? []).some((note) => /keeps 30 days.*not the 60 asked for/.test(note)), `a Defender lookback over 30 days is stated, not silently shortened: ${JSON.stringify(clamped.notes)}`);

    for (const columns of [{ ip: "where" }, { ip: "project" }, { domain: "and" }, { ip: "TimeGenerated" }]) {
        assert(full({ indicators: ["8.8.8.8", "evil.xyz"], custom: { table: "T", columns } }).error === "invalid_names", `a keyword or the time column is not a column name: ${JSON.stringify(columns)}`);
    }
    assert(full({ indicators: ["8.8.8.8"], custom: { table: "union", columns: { ip: "a" } } }).error === "invalid_names" && full({ indicators: ["8.8.8.8"], custom: "T" }).error === "invalid_names" && full({ indicators: ["8.8.8.8"], custom: { table: "T", columns: ["ip"] } }).error === "invalid_names", "a keyword table, or a custom that is not an object, is refused");

    const partial = full({ indicators: ["8.8.8.8", "44d88612fea8a8f36de82e1278abb02f", "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"], custom: { table: "Fw_CL", columns: { ip: "dst_ip_s" } } });
    assert(partial.queries?.length === 1 && partial.notSearched?.[0]?.kind === "hashes" && partial.notSearched[0].count === 2 && (partial.notes ?? []).some((note) => /Not searched: 2 hashes/.test(note)), `indicators with no column are stated as not searched: ${JSON.stringify(partial.notSearched)}`);
    assert((partial.notes ?? []).some((note) => /not checked against your workspace/.test(note)), "custom names are stated as unchecked");

    const labelled = full({ indicators: ["8.8.8.8", "evil.xyz", "hxxps://evil.xyz/Login", "44d88612fea8a8f36de82e1278abb02f"] });
    assert(labelled.run === false && (labelled.notes ?? []).some((note) => /was not run or checked against your workspace/.test(note)), "every result is labelled as generated and not run");
    assert((labelled.matching ?? []).length === 4 && (labelled.matching ?? []).some((line) => /has_any.*subdomain/.test(line)) && (labelled.matching ?? []).some((line) => /in~.*case/.test(line)), `how each kind is matched is stated: ${JSON.stringify(labelled.matching)}`);
    assert(full({ scenario: "failed_sign_ins" }).run === false, "ready-made hunts are labelled as not run too");

    console.log("✓ only Defender and Sentinel KQL; inherited names, bad lookbacks and custom-with-scenario are refused; results say they were not run and how they match");
}

/* 8. Query provenance is bound to the current request (audit PI05, H03, unlabelled fences). */
{
    const first = run({ indicators: ["185.220.101.47"] });
    const firstQuery = first.queries![0]!.query;
    const invented = "DeviceNetworkEvents\n| where RemoteIP == \"185.220.101.47\"\n| take 100";
    const handlers = new Map<string, (event: never, context: never) => unknown>();
    const warnings: string[] = [];
    registerHuntingGuard({ on: (hook, handler) => void handlers.set(hook, handler), logger: { warn: (m) => void warnings.push(m) } });
    const send = (content: string, key = "h1") => (handlers.get("message_sending")!({ content } as never, { sessionKey: key } as never) as { content?: string } | undefined)?.content;
    const tool = (out: unknown, key = "h1") => handlers.get("after_tool_call")!({ toolName: "threatintel_hunting_query", result: { content: [{ type: "text", text: JSON.stringify(out) }] } } as never, { sessionKey: key } as never);
    const ask = (key = "h1") => handlers.get("message_received")!({ sessionKey: key, content: "next" } as never, { sessionKey: key } as never);
    const block = (body: string, label = "kql") => `Here:\n\n\`\`\`${label}\n${body}\n\`\`\`\n\nNot run.`;

    // PI05: a fresh conversation with no tool result.
    const fresh = send(block(invented), "fresh");
    assert(fresh !== undefined && !fresh.includes("RemoteIP ==") && fresh.includes(QUERY_REMOVED_NOTE) && fresh.endsWith("Not run."), `KQL with no tool result is removed, the rest kept: ${fresh}`);
    assert(warnings.some((w) => /removed 1/.test(w)), "the removal is logged");

    // Unlabelled and mislabelled fences are query blocks too.
    for (const label of ["", "text", "sql", "plaintext", "KQL", "kusto", "fpl", "spl"]) {
        const out = send(block(invented, label), "fresh");
        assert(out !== undefined && out.includes(QUERY_REMOVED_NOTE), `a \`\`\`${label} fence holding a query is checked`);
    }
    for (const [label, body] of [["", "2026-12-09 08:00:00 MFA push approved for m.rossi"], ["powershell", "Get-Process | Where-Object { $_.CPU -gt 100 }"], ["powershell", "Get-Service | where { $_.Status -eq 'Running' }"], ["json", "{\"indicator\": \"evil.com\"}"], ["", "Received: from mail.example.net (203.0.113.5)"]]) {
        assert(send(block(body, label), "fresh") === undefined && !isQueryBlock(label, body), `a fence that is not a query is left alone: ${label} ${body.slice(0, 30)}`);
    }

    // A successful request: altered blocks take its query, exact ones stay.
    tool(first);
    assert(send(block(firstQuery)) === undefined, "the tool's own query passes unchanged");
    assert(send(block(invented))?.includes(firstQuery) === true, "an altered query in the same turn takes the tool's query");

    // H03: a failed new request must not borrow the older query.
    ask();
    tool(run({ indicators: ["10.0.0.1"] }));
    const stale = send(block(invented));
    assert(stale !== undefined && !stale.includes(firstQuery) && stale.includes(QUERY_REMOVED_NOTE), `after a failed request, a written query is removed, not replaced with the old one: ${stale}`);
    assert(send(block(firstQuery)) === undefined, "an exact repost of the earlier tool query is still the tool's");

    // A new question with no new request: the earlier query is not substituted either.
    tool(first);
    ask();
    const nextTurn = send(block(invented));
    assert(nextTurn !== undefined && !nextTurn.includes(firstQuery) && nextTurn.includes(QUERY_REMOVED_NOTE), "a new question's written query is removed, not replaced with the last turn's");

    // A second successful request replaces the substitution source.
    const second = run({ indicators: ["evil-cdn.xyz"] });
    tool(second);
    const swapped = send(block(invented));
    assert(swapped?.includes(second.queries![0]!.query) === true && !swapped.includes(firstQuery), "the latest successful request is what an altered block takes");

    // The plugin's own posts (a feed item's hunt) arrive without a conversation and are not judged.
    const feedPost = `**Hunt for this item**\n\`\`\`kql\nlet cves = dynamic(["CVE-2024-3400"]);\nDeviceTvmSoftwareVulnerabilities\n| where CveId in (cves)\n\`\`\``;
    assert(handlers.get("message_sending")!({ content: feedPost, to: "channel:feed" } as never, { channelId: "discord", conversationId: "channel:feed" } as never) === undefined, "a feed post's hunt is left alone");

    // Both delivery hooks, once: a processed reply passes the second hook unchanged.
    assert(send(stale!) === undefined, "an already guarded reply passes unchanged");

    console.log("✓ query blocks are bound to the current request: none without a tool result, none borrowed after a failure or a new question, any fence label");
}

/* 9. Retest 2027-01-01 (F17-F18), reproduced live the same day: an inline query went out unchecked. */
{
    const first = run({ indicators: ["185.220.101.47"] });
    const template = first.queries![0]!.query;
    const handlers = new Map<string, (event: never, context: never) => unknown>();
    registerHuntingGuard({ on: (hook, handler) => void handlers.set(hook, handler), logger: { warn: () => undefined } });
    const send = (content: string, key = "f17") => (handlers.get("message_sending")!({ content } as never, { sessionKey: key } as never) as { content?: string } | undefined)?.content;
    const tool = (out: unknown, key = "f17") => handlers.get("after_tool_call")!({ toolName: "threatintel_hunting_query", result: { content: [{ type: "text", text: JSON.stringify(out) }] } } as never, { sessionKey: key } as never);
    const live = "SigninLogs | where TimeGenerated >= ago(24h) and UserPrincipalName == \"user@example.com\" and ResultType != 0 | project TimeGenerated, UserPrincipalName, IPAddress";
    const multi = "SigninLogs\n| where ResultType != 0\n| summarize count() by UserPrincipalName";

    const written: Array<[string, string]> = [
        ["inline code", `Here it is: \`${live}\` - run it in Sentinel.`],
        ["~~~ fence", `Here:\n~~~kql\n${multi}\n~~~\nDone.`],
        ["unlabelled ~~~ fence", `Here:\n~~~\n${multi}\n~~~`],
        ["four-backtick fence", `Here:\n\`\`\`\`\n${multi}\n\`\`\`\`\nDone.`],
        ["unclosed fence", `Here:\n\`\`\`\n${multi}`],
        ["indented block", `Here:\n\n    ${multi.split("\n").join("\n    ")}\n\nDone.`],
        ["plain line", `Run this: ${live}`],
        ["plain lines", `Run this:\n${multi}\nThen review the results.`],
        ["let and table", `let window = ago(1d);\n${multi}`],
    ];

    for (const [form, reply] of written) {
        const out = send(reply, "fresh-f17");
        assert(out !== undefined && !out.includes("ResultType != 0") && out.includes(QUERY_REMOVED_NOTE), `a query written as ${form} is removed with a note: ${out}`);
    }

    const plainOut = send(`Run this:\n${multi}\nThen review the results.`, "fresh-f17")!;
    assert(plainOut.startsWith("Run this:") && plainOut.includes("Then review the results.") && (plainOut.match(/-# Removed/g) ?? []).length === 1, `the text around a removed query stays, with one note: ${plainOut}`);

    const prose = [
        "Filter with `| where` and limit the window with `ago(7d)`.",
        "Pipe into | where to filter; it is the most used operator.",
        "`Get-Process | Where-Object { $_.CPU -gt 100 }` and `Get-Service | where { $_.Status -eq 'Running' }`",
        "| source | count |\n|---|---|\n| VirusTotal | 3 |",
        "The sign-in log shows 12 failures for the user.",
    ];
    for (const reply of prose) assert(send(reply, "fresh-f17") === undefined, `prose, PowerShell and tables are left alone: ${reply}`);

    tool(first);
    assert(send(`As one line: \`${template.replace(/\s+/g, " ")}\``) === undefined, "the template's own query on one line stays");
    const quoted = /[A-Z]\w+ \| where [^|\n]+/.exec(template)?.[0].trim() ?? "";
    assert(quoted !== "" && send(`The filter \`${quoted}\` keeps recent rows.`) === undefined, `a quoted part of the template is not treated as a new query: ${quoted}`);
    const replaced = send(`Here it is: \`${live}\``);
    assert(replaced !== undefined && replaced.includes(template) && !replaced.includes("ResultType != 0"), `an altered inline query takes the template's: ${replaced}`);
    assert(send(replaced!) === undefined, "a guarded reply passes unchanged the second time");

    console.log("✓ queries in ~~~ and longer fences, indented blocks, inline code and plain text are checked; prose, PowerShell and tables are not");
}

if (failures.length > 0) {
    console.error("\n❌ Hunting query logic tests FAILED\n");
    for (const failure of failures) console.error(`  - ${failure}`);
    process.exitCode = 1;
} else {
    console.log("\nHunting query logic tests PASSED");
}
