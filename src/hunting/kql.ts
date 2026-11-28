import { Type } from "typebox";

import { parseIndicator, type IndicatorType } from "../lookup/indicator.js";
import { toToolText } from "../tool-result.js";

/*
 * Hunting queries. Fixed KQL templates for Microsoft Defender XDR advanced
 * hunting and Microsoft Sentinel, filled only with indicators that pass the
 * same validation as a lookup (public values only), each written as an
 * escaped string literal. No AI writes any part of a query, and the bot never
 * runs one: it has no access to the SOC's systems. Analysts whose tables or
 * columns differ give their names, which must be plain identifiers.
 */

export type Platform = "defender" | "sentinel";
type Kind = "ip" | "domain" | "url" | "hash";

export const MAX_INDICATORS = 50;
const IDENTIFIER = /^[A-Za-z_][A-Za-z0-9_]{0,63}$/;

/** A KQL string literal: backslashes and quotes escaped, nothing else allowed through. */
export function kqlString(value: string): string {
    if (/[\u0000-\u001f\u007f]/.test(value)) throw new Error("control characters are not allowed in a query value");

    return `"${value.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
}

const kindOf = (type: IndicatorType): Kind =>
    type === "ipv4" || type === "ipv6" ? "ip" : type === "domain" ? "domain" : type === "url" ? "url" : "hash";

const list = (values: string[]) => `dynamic([${values.map(kqlString).join(", ")}])`;

type Query = { title: string; tables: string[]; query: string };

function lines(...parts: string[]): string {
    return parts.join("\n");
}

/* Microsoft's standard schemas. Defender uses Timestamp; Sentinel uses TimeGenerated. */

function defender(kind: Kind, values: string[], days: number, hashes: Record<"sha256" | "sha1" | "md5", string[]>): Query[] {
    const head = (name: string) => [`let iocs = ${list(values)};`, `let lookback = ${days}d;`, name];

    switch (kind) {
        case "ip":
            return [{
                title: "Devices and sign-ins that contacted these addresses",
                tables: ["DeviceNetworkEvents", "IdentityLogonEvents", "EmailEvents"],
                query: lines(
                    ...head("union isfuzzy=true"),
                    "    (DeviceNetworkEvents | where Timestamp > ago(lookback) | where RemoteIP in (iocs) or LocalIP in (iocs)",
                    "        | project Timestamp, Table = \"DeviceNetworkEvents\", DeviceName, Account = InitiatingProcessAccountName, Process = InitiatingProcessFileName, Indicator = iff(RemoteIP in (iocs), RemoteIP, LocalIP), Detail = strcat(ActionType, \" \", RemoteUrl, \":\", RemotePort)),",
                    "    (IdentityLogonEvents | where Timestamp > ago(lookback) | where IPAddress in (iocs)",
                    "        | project Timestamp, Table = \"IdentityLogonEvents\", DeviceName, Account = AccountUpn, Process = Application, Indicator = IPAddress, Detail = strcat(ActionType, \" \", LogonType)),",
                    "    (EmailEvents | where Timestamp > ago(lookback) | where SenderIPv4 in (iocs) or SenderIPv6 in (iocs)",
                    "        | project Timestamp, Table = \"EmailEvents\", DeviceName = \"\", Account = RecipientEmailAddress, Process = \"\", Indicator = coalesce(SenderIPv4, SenderIPv6), Detail = strcat(Subject, \" | \", DeliveryAction))",
                    "| order by Timestamp desc",
                ),
            }];
        case "domain":
            return [{
                title: "Connections, email and clicks involving these domains",
                tables: ["DeviceNetworkEvents", "EmailEvents", "EmailUrlInfo", "UrlClickEvents"],
                query: lines(
                    ...head("union isfuzzy=true"),
                    "    (DeviceNetworkEvents | where Timestamp > ago(lookback) | where RemoteUrl has_any (iocs)",
                    "        | project Timestamp, Table = \"DeviceNetworkEvents\", DeviceName, Account = InitiatingProcessAccountName, Indicator = RemoteUrl, Detail = strcat(ActionType, \" \", RemoteIP)),",
                    "    (EmailEvents | where Timestamp > ago(lookback) | where SenderFromDomain in~ (iocs) or SenderMailFromDomain in~ (iocs)",
                    "        | project Timestamp, Table = \"EmailEvents\", DeviceName = \"\", Account = RecipientEmailAddress, Indicator = SenderFromDomain, Detail = strcat(Subject, \" | \", DeliveryAction)),",
                    "    (EmailUrlInfo | where Timestamp > ago(lookback) | where UrlDomain in~ (iocs)",
                    "        | project Timestamp, Table = \"EmailUrlInfo\", DeviceName = \"\", Account = \"\", Indicator = Url, Detail = NetworkMessageId),",
                    "    (UrlClickEvents | where Timestamp > ago(lookback) | where Url has_any (iocs)",
                    "        | project Timestamp, Table = \"UrlClickEvents\", DeviceName = \"\", Account = AccountUpn, Indicator = Url, Detail = ActionType)",
                    "| order by Timestamp desc",
                ),
            }];
        case "url":
            return [{
                title: "Emails, clicks and connections involving these URLs",
                tables: ["EmailUrlInfo", "UrlClickEvents", "DeviceNetworkEvents"],
                query: lines(
                    ...head("union isfuzzy=true"),
                    "    (EmailUrlInfo | where Timestamp > ago(lookback) | where Url in~ (iocs)",
                    "        | project Timestamp, Table = \"EmailUrlInfo\", DeviceName = \"\", Account = \"\", Indicator = Url, Detail = NetworkMessageId),",
                    "    (UrlClickEvents | where Timestamp > ago(lookback) | where Url in~ (iocs)",
                    "        | project Timestamp, Table = \"UrlClickEvents\", DeviceName = \"\", Account = AccountUpn, Indicator = Url, Detail = ActionType),",
                    "    (DeviceNetworkEvents | where Timestamp > ago(lookback) | where RemoteUrl in~ (iocs)",
                    "        | project Timestamp, Table = \"DeviceNetworkEvents\", DeviceName, Account = InitiatingProcessAccountName, Indicator = RemoteUrl, Detail = ActionType)",
                    "| order by Timestamp desc",
                ),
            }];
        case "hash": {
            const lets = [
                `let sha256 = ${list(hashes.sha256)};`,
                `let sha1 = ${list(hashes.sha1)};`,
                `let md5 = ${list(hashes.md5)};`,
                `let lookback = ${days}d;`,
            ];
            const match = "SHA256 in (sha256) or SHA1 in (sha1) or MD5 in (md5)";

            return [{
                title: "Files, processes and attachments with these hashes",
                tables: ["DeviceFileEvents", "DeviceProcessEvents", "DeviceImageLoadEvents", "EmailAttachmentInfo"],
                query: lines(
                    ...lets,
                    "union isfuzzy=true",
                    `    (DeviceFileEvents | where Timestamp > ago(lookback) | where ${match}`,
                    "        | project Timestamp, Table = \"DeviceFileEvents\", DeviceName, Account = InitiatingProcessAccountName, FileName, FolderPath, SHA256, Detail = ActionType),",
                    `    (DeviceProcessEvents | where Timestamp > ago(lookback) | where ${match}`,
                    "        | project Timestamp, Table = \"DeviceProcessEvents\", DeviceName, Account = AccountName, FileName, FolderPath, SHA256, Detail = ProcessCommandLine),",
                    `    (DeviceImageLoadEvents | where Timestamp > ago(lookback) | where ${match}`,
                    "        | project Timestamp, Table = \"DeviceImageLoadEvents\", DeviceName, Account = InitiatingProcessAccountName, FileName, FolderPath, SHA256, Detail = InitiatingProcessFileName),",
                    "    (EmailAttachmentInfo | where Timestamp > ago(lookback) | where SHA256 in (sha256)",
                    "        | project Timestamp, Table = \"EmailAttachmentInfo\", DeviceName = \"\", Account = RecipientEmailAddress, FileName, FolderPath = \"\", SHA256, Detail = SenderFromAddress)",
                    "| order by Timestamp desc",
                ),
            }];
        }
    }
}

function sentinel(kind: Kind, values: string[], days: number, hashes: Record<"sha256" | "sha1" | "md5", string[]>): Query[] {
    const head = [`let iocs = ${list(values)};`, `let lookback = ${days}d;`, "union isfuzzy=true"];

    switch (kind) {
        case "ip":
            return [{
                title: "Sign-ins, firewall and cloud activity from these addresses",
                tables: ["SigninLogs", "AADNonInteractiveUserSignInLogs", "CommonSecurityLog", "AzureActivity", "OfficeActivity"],
                query: lines(
                    ...head,
                    "    (SigninLogs | where TimeGenerated > ago(lookback) | where IPAddress in (iocs)",
                    "        | project TimeGenerated, Table = \"SigninLogs\", Account = UserPrincipalName, Indicator = IPAddress, Detail = strcat(AppDisplayName, \" | result \", ResultType)),",
                    "    (AADNonInteractiveUserSignInLogs | where TimeGenerated > ago(lookback) | where IPAddress in (iocs)",
                    "        | project TimeGenerated, Table = \"AADNonInteractiveUserSignInLogs\", Account = UserPrincipalName, Indicator = IPAddress, Detail = strcat(AppDisplayName, \" | result \", ResultType)),",
                    "    (CommonSecurityLog | where TimeGenerated > ago(lookback) | where SourceIP in (iocs) or DestinationIP in (iocs)",
                    "        | project TimeGenerated, Table = \"CommonSecurityLog\", Account = SourceUserName, Indicator = iff(SourceIP in (iocs), SourceIP, DestinationIP), Detail = strcat(DeviceVendor, \" \", DeviceProduct, \" \", DeviceAction)),",
                    "    (AzureActivity | where TimeGenerated > ago(lookback) | where CallerIpAddress in (iocs)",
                    "        | project TimeGenerated, Table = \"AzureActivity\", Account = Caller, Indicator = CallerIpAddress, Detail = OperationNameValue),",
                    "    (OfficeActivity | where TimeGenerated > ago(lookback) | where ClientIP in (iocs)",
                    "        | project TimeGenerated, Table = \"OfficeActivity\", Account = UserId, Indicator = ClientIP, Detail = Operation)",
                    "| order by TimeGenerated desc",
                ),
            }];
        case "domain":
            return [{
                title: "DNS and proxy activity for these domains",
                tables: ["DnsEvents", "CommonSecurityLog"],
                query: lines(
                    ...head,
                    "    (DnsEvents | where TimeGenerated > ago(lookback) | where Name has_any (iocs)",
                    "        | project TimeGenerated, Table = \"DnsEvents\", Account = \"\", Indicator = Name, Detail = strcat(Computer, \" \", ClientIP)),",
                    "    (CommonSecurityLog | where TimeGenerated > ago(lookback) | where DestinationHostName has_any (iocs) or RequestURL has_any (iocs)",
                    "        | project TimeGenerated, Table = \"CommonSecurityLog\", Account = SourceUserName, Indicator = coalesce(DestinationHostName, RequestURL), Detail = strcat(SourceIP, \" \", DeviceAction))",
                    "| order by TimeGenerated desc",
                ),
            }];
        case "url":
            return [{
                title: "Proxy activity for these URLs",
                tables: ["CommonSecurityLog"],
                query: lines(
                    ...head,
                    "    (CommonSecurityLog | where TimeGenerated > ago(lookback) | where RequestURL in~ (iocs) or RequestURL has_any (iocs)",
                    "        | project TimeGenerated, Table = \"CommonSecurityLog\", Account = SourceUserName, Indicator = RequestURL, Detail = strcat(SourceIP, \" \", DeviceAction))",
                    "| order by TimeGenerated desc",
                ),
            }];
        case "hash":
            return [{
                title: "Files and processes with these hashes (Defender data in Sentinel)",
                tables: ["DeviceFileEvents", "DeviceProcessEvents"],
                query: lines(
                    `let sha256 = ${list(hashes.sha256)};`,
                    `let sha1 = ${list(hashes.sha1)};`,
                    `let md5 = ${list(hashes.md5)};`,
                    `let lookback = ${days}d;`,
                    "union isfuzzy=true",
                    "    (DeviceFileEvents | where TimeGenerated > ago(lookback) | where SHA256 in (sha256) or SHA1 in (sha1) or MD5 in (md5)",
                    "        | project TimeGenerated, Table = \"DeviceFileEvents\", DeviceName, FileName, FolderPath, SHA256, Detail = ActionType),",
                    "    (DeviceProcessEvents | where TimeGenerated > ago(lookback) | where SHA256 in (sha256) or SHA1 in (sha1) or MD5 in (md5)",
                    "        | project TimeGenerated, Table = \"DeviceProcessEvents\", DeviceName, FileName, FolderPath, SHA256, Detail = ProcessCommandLine)",
                    "| order by TimeGenerated desc",
                ),
            }];
    }
}

export type CustomTable = { table?: unknown; timeColumn?: unknown; columns?: unknown };

/** A query over the analyst's own table; every name must be a plain identifier. */
function custom(spec: CustomTable, byKind: Map<Kind, string[]>, days: number): Query[] | { error: string; message: string } {
    const table = spec.table;
    const timeColumn = spec.timeColumn ?? "TimeGenerated";
    const columns = (spec.columns && typeof spec.columns === "object" ? spec.columns : {}) as Partial<Record<Kind, unknown>>;
    const named = Object.entries(columns).filter(([, column]) => column !== undefined && column !== null && column !== "");

    if (typeof table !== "string" || !IDENTIFIER.test(table) || typeof timeColumn !== "string" || !IDENTIFIER.test(timeColumn)) {
        return { error: "invalid_names", message: "Table and time column names must be plain names: letters, digits and underscores." };
    }

    if (named.length === 0 || named.some(([kind, column]) => !["ip", "domain", "url", "hash"].includes(kind) || typeof column !== "string" || !IDENTIFIER.test(column))) {
        return { error: "invalid_names", message: "Give the column for each kind of indicator (ip, domain, url or hash) as a plain name: letters, digits and underscores." };
    }

    const queries: Query[] = [];

    for (const [kind, column] of named as Array<[Kind, string]>) {
        const values = byKind.get(kind);

        if (!values?.length) continue;

        const match = kind === "domain" || kind === "url" ? `${column} has_any (iocs)` : `${column} in~ (iocs)`;

        queries.push({
            title: `${table}: ${kind === "ip" ? "addresses" : kind === "hash" ? "hashes" : `${kind}s`} in ${column}`,
            tables: [table],
            query: lines(`let iocs = ${list(values)};`, `let lookback = ${days}d;`, table, `| where ${timeColumn} > ago(lookback)`, `| where ${match}`, `| order by ${timeColumn} desc`),
        });
    }

    return queries;
}

/*
 * Common hunts that need no indicators, from fixed templates over Microsoft's
 * sign-in tables. Defender's table was renamed (AADSignInEventsBeta became
 * EntraIdSignInEvents), so both are searched.
 */
export const SCENARIOS = {
    top_sign_ins: "Accounts with the most successful sign-ins",
    failed_sign_ins: "Accounts with the most failed sign-ins",
    sign_ins_by_country: "Sign-ins by country",
} as const;

export type Scenario = keyof typeof SCENARIOS;

const DEFENDER_SIGNINS = "union isfuzzy=true AADSignInEventsBeta, EntraIdSignInEvents";

function scenarioQuery(scenario: Scenario, platform: Platform, days: number): Query {
    const d = platform === "defender"
        ? { table: DEFENDER_SIGNINS, tables: ["AADSignInEventsBeta", "EntraIdSignInEvents"], time: "Timestamp", user: "AccountUpn", ok: "ErrorCode == 0", failed: "ErrorCode != 0", reason: "tostring(ErrorCode)", country: "Country", app: "Application" }
        : { table: "SigninLogs", tables: ["SigninLogs"], time: "TimeGenerated", user: "UserPrincipalName", ok: 'ResultType == "0"', failed: 'ResultType != "0"', reason: "ResultDescription", country: "Location", app: "AppDisplayName" };
    const head = [`let lookback = ${days}d;`, d.table, `| where ${d.time} > ago(lookback)`];

    switch (scenario) {
        case "top_sign_ins":
            return { title: SCENARIOS[scenario], tables: d.tables, query: lines(...head, `| where ${d.ok}`, `| summarize SignIns = count(), Apps = dcount(${d.app}), IPAddresses = dcount(IPAddress), Countries = make_set(${d.country}, 10), LastSignIn = max(${d.time}) by ${d.user}`, "| top 25 by SignIns desc") };
        case "failed_sign_ins":
            return { title: SCENARIOS[scenario], tables: d.tables, query: lines(...head, `| where ${d.failed}`, `| summarize Failures = count(), Reasons = make_set(${d.reason}, 5), IPAddresses = dcount(IPAddress), Countries = make_set(${d.country}, 10), LastFailure = max(${d.time}) by ${d.user}`, "| top 25 by Failures desc") };
        case "sign_ins_by_country":
            return { title: SCENARIOS[scenario], tables: d.tables, query: lines(...head, `| where ${d.ok}`, `| summarize SignIns = count(), Accounts = dcount(${d.user}), FirstSeen = min(${d.time}), LastSeen = max(${d.time}) by Country = ${d.country}`, "| order by SignIns desc") };
    }
}

export type HuntingRequest = { indicators?: unknown; platform?: unknown; lookbackDays?: unknown; custom?: unknown; scenario?: unknown };

export function buildHuntingQueries(request: HuntingRequest): Record<string, unknown> {
    const raw = Array.isArray(request.indicators) ? request.indicators : typeof request.indicators === "string" ? [request.indicators] : [];
    const platform: Platform = request.platform === "sentinel" ? "sentinel" : "defender";
    const maxDays = platform === "defender" ? 30 : 90;
    const days = Math.min(maxDays, Math.max(1, Math.trunc(Number(request.lookbackDays)) || 7));

    if (typeof request.scenario === "string" && request.scenario in SCENARIOS) {
        return {
            platform: platform === "defender" ? "Microsoft Defender XDR advanced hunting" : "Microsoft Sentinel (Log Analytics)",
            lookbackDays: days,
            queries: [scenarioQuery(request.scenario as Scenario, platform, days)],
            notes: [
                "Written from a fixed template. Post the query exactly as returned, in a kql code block.",
                "The query was not run: the bot has no access to your SOC's systems.",
                "Tables and columns are Microsoft's standard sign-in schema. If yours differ, give their names; otherwise adjust the query in your own console.",
            ],
        };
    }

    if (request.scenario !== undefined && request.scenario !== null) {
        return { error: "unknown_scenario", message: "Ready-made hunts without indicators are available for: top sign-ins, failed sign-ins and sign-ins by country.", available: Object.values(SCENARIOS) };
    }

    if (raw.length === 0) {
        return { error: "no_indicators", message: "Give the indicators to hunt for, or ask for one of the ready-made hunts: top sign-ins, failed sign-ins, or sign-ins by country.", available: Object.values(SCENARIOS) };
    }

    const byKind = new Map<Kind, string[]>();
    const hashes = { sha256: [] as string[], sha1: [] as string[], md5: [] as string[] };
    const refused: Array<{ value: string; reason: string }> = [];
    const seen = new Set<string>();

    for (const value of raw.slice(0, MAX_INDICATORS)) {
        const parsed = parseIndicator(value);

        if ("error" in parsed) {
            refused.push({ value: String(value).slice(0, 80), reason: parsed.message });
            continue;
        }

        if (seen.has(parsed.value)) continue;
        seen.add(parsed.value);

        const kind = kindOf(parsed.type);
        byKind.set(kind, [...(byKind.get(kind) ?? []), parsed.value]);
        if (parsed.type === "sha256" || parsed.type === "sha1" || parsed.type === "md5") hashes[parsed.type].push(parsed.value);
    }

    if (byKind.size === 0) {
        return { error: "no_valid_indicators", message: "None of the values is a public IP address, domain, URL or file hash, so no query was written.", refused };
    }

    let queries: Query[];

    if (request.custom !== undefined && request.custom !== null) {
        const result = custom(request.custom as CustomTable, byKind, days);

        if ("error" in result) return result;
        if (result.length === 0) return { error: "no_matching_columns", message: "None of the given columns matches the kinds of indicator given." };
        queries = result;
    } else {
        queries = [...byKind.entries()].flatMap(([kind, values]) => (platform === "defender" ? defender(kind, values, days, hashes) : sentinel(kind, values, days, hashes)));
    }

    return {
        platform: request.custom ? "custom table" : platform === "defender" ? "Microsoft Defender XDR advanced hunting" : "Microsoft Sentinel (Log Analytics)",
        lookbackDays: days,
        indicators: [...byKind.values()].reduce((n, v) => n + v.length, 0),
        queries,
        ...(refused.length ? { refused } : {}),
        ...(raw.length > MAX_INDICATORS ? { omitted: raw.length - MAX_INDICATORS } : {}),
        notes: [
            "Written from fixed templates; each indicator is an escaped string. Post each query exactly as returned, in a kql code block.",
            "The queries were not run: the bot has no access to your SOC's systems. No results means the tables searched hold no match for the period, not that the indicator is harmless.",
            "Tables and columns are Microsoft's standard schema. union isfuzzy=true skips tables your workspace does not have. If your tables or columns are named differently, give their names and the query is rewritten for them.",
        ],
    };
}

export const HUNTING_TOOL_DEFINITION = {
    name: "threatintel_hunting_query",
    label: "ThreatIntel Hunting Query",
    description: [
        "Write KQL hunting queries for Microsoft Defender XDR advanced hunting (default) or Microsoft Sentinel, from fixed templates: for public IP addresses, domains, URLs and file hashes, or, with scenario and no indicators, for common sign-in hunts (top_sign_ins for the most sign-ins or logins, failed_sign_ins, sign_ins_by_country). The bot never runs them.",
        "For any other kind of query, say which hunts are available and ask for indicators. Never describe this as a tool and never name it: say what you can write.",
        "Use it when the analyst asks for a hunting query, KQL, or how to search their logs for indicators.",
        "Post every returned query exactly as given, in a ```kql code block. Never write, edit, extend or 'improve' KQL yourself, and never add filters, tables or columns to it.",
        "If the analyst uses other tables or column names, or a SIEM with its own schema, ask them for the table name, the time column, and the column that holds each kind of indicator (ip, domain, url, hash), then call again with custom.",
        "Say that the queries were not run and that no results is not proof the indicator is harmless. Mention any refused values and why.",
    ].join(" "),
    parameters: Type.Object({
        indicators: Type.Optional(Type.Array(Type.String(), { maxItems: 60, description: "The indicators, as the analyst gave them. Defanged forms are fine." })),
        scenario: Type.Optional(Type.Union([Type.Literal("top_sign_ins"), Type.Literal("failed_sign_ins"), Type.Literal("sign_ins_by_country")], { description: "A ready-made hunt that needs no indicators." })),
        platform: Type.Optional(Type.Union([Type.Literal("defender"), Type.Literal("sentinel")], { description: "defender (advanced hunting) or sentinel. Default defender." })),
        lookbackDays: Type.Optional(Type.Integer({ minimum: 1, maximum: 90, description: "How far back to search. Default 7; Defender keeps 30 days." })),
        custom: Type.Optional(Type.Object({
            table: Type.String({ description: "The analyst's table name." }),
            timeColumn: Type.Optional(Type.String({ description: "Its time column. Default TimeGenerated." })),
            columns: Type.Object({
                ip: Type.Optional(Type.String()),
                domain: Type.Optional(Type.String()),
                url: Type.Optional(Type.String()),
                hash: Type.Optional(Type.String()),
            }, { description: "The column holding each kind of indicator, as the analyst named it." }),
        }, { description: "Only when the analyst gave their own table and column names." })),
    }),
} as const;

export function buildHuntingTool() {
    return {
        ...HUNTING_TOOL_DEFINITION,
        execute: async (_id: string, params: HuntingRequest) => {
            const text = toToolText(buildHuntingQueries(params));

            return { content: [{ type: "text" as const, text }], details: text };
        },
    };
}
