/*
 * What the records themselves show, found by code and stated as facts with
 * their event ids, so an answer does not depend on the model noticing them.
 * SOC re-run 2026-12-10: the timeline was right, but the answers left out that
 * the failed and successful logons came from different addresses (s10), that
 * the PowerShell was encoded and hidden (s10), that port 22 was opened to the
 * whole internet (s12), and the sudo line (s09).
 *
 * Only facts go here. What they might mean (compromise, persistence, who
 * acted) is for the answer's hypotheses.
 */
import { ipv4Range, ipv6RangeLabel } from "../lookup/indicator.js";
import type { LogEvent } from "./events.js";

const MAX_OBSERVATIONS = 20;
/** A privilege grant this soon after a logon belongs to that logon. */
const PRIVILEGE_AFTER_LOGON_S = 60;

const at = (event: LogEvent) => (event.time?.utc ? Date.parse(event.time.utc) / 1000 : null);
const ids = (events: LogEvent[]) => events.map((e) => e.id).join(", ");

/* CloudTrail calls that create credentials or widen access, or blind the logs. */
const NEW_ACCESS = /^(?:CreateAccessKey|CreateUser|CreateLoginProfile|UpdateLoginProfile|AttachUserPolicy|AttachRolePolicy|PutUserPolicy|PutRolePolicy|AddUserToGroup|UpdateAssumeRolePolicy|CreateRole)$/;
const LOGGING_OFF = /^(?:StopLogging|DeleteTrail|UpdateTrail|PutEventSelectors|DeleteFlowLogs|DeleteDetector)$/;
const DATA_READ = /^(?:GetObject|ListObjects|ListObjectsV2|ListBucket|GetSecretValue|Decrypt|GetParameter|GetParameters)$/;

export function observeRecords(events: LogEvent[], duration: (seconds: number) => string): string[] {
    const found: string[] = [];
    const add = (text: string) => {
        if (found.length < MAX_OBSERVATIONS && !found.includes(text)) found.push(text);
    };

    // Addresses that are not on the internet, named with their range.
    const addresses = new Map<string, LogEvent[]>();
    for (const event of events) {
        for (const ip of [event.srcIp, event.dstIp]) {
            if (ip) addresses.set(ip, [...(addresses.get(ip) ?? []), event]);
        }
    }
    for (const [ip, seen] of addresses) {
        const v4 = ipv4Range(ip);
        const label = v4 ? (v4.kind === "public" ? null : v4.label) : ipv6RangeLabel(ip);
        if (label) add(`${ip} (${ids(seen.slice(0, 4))}) is not public: ${label}.`);
    }

    // For each account: failures from one source, then a success from another.
    const byUser = new Map<string, LogEvent[]>();
    for (const event of events) {
        if (event.user && (event.source === "windows" || event.source === "sshd" || event.source === "entra")) {
            byUser.set(event.user, [...(byUser.get(event.user) ?? []), event]);
        }
    }
    for (const [user, list] of byUser) {
        const logons = list.filter((e) => e.source !== "windows" || /^46(?:24|25)\b/.test(e.action));
        const failures = logons.filter((e) => e.outcome === "failure" && e.srcIp);
        const failedFrom = new Set(failures.map((e) => e.srcIp));
        const successes = logons.filter((e) => e.outcome === "success" && e.srcIp && !failedFrom.has(e.srcIp));

        if (failures.length > 0 && successes.length > 0) {
            add(`${user}: failed logons from ${[...failedFrom].join(", ")} (${ids(failures)}), and a successful logon from ${[...new Set(successes.map((e) => e.srcIp))].join(", ")} (${ids(successes)}): different source addresses.`);
        }
    }

    // Successful logins, listed as facts.
    const accepted = events.filter((e) => e.source === "sshd" && e.outcome === "success");
    if (accepted.length > 0) {
        add(`Successful SSH logins: ${accepted.map((e) => `${e.id} ${e.action} for ${e.user ?? "?"} from ${e.srcIp ?? "?"}`).join("; ")}.`);
    }

    // Windows: special privileges right after a logon, and suspicious process command lines.
    for (const grant of events.filter((e) => e.source === "windows" && /^4672\b/.test(e.action))) {
        const logon = events
            .filter((e) => e.source === "windows" && /^4624\b/.test(e.action) && e.user === grant.user && at(e) !== null && at(grant) !== null)
            .filter((e) => at(grant)! - at(e)! >= 0 && at(grant)! - at(e)! <= PRIVILEGE_AFTER_LOGON_S)
            .pop();
        const privileges = grant.raw.match(/Se[A-Z][A-Za-z]+Privilege/g) ?? [];

        if (logon) {
            add(`${grant.id}: special privileges (${privileges.join(", ") || "4672"}) assigned to ${grant.user ?? "the account"} ${duration(at(grant)! - at(logon)!).slice(1)} after the logon ${logon.id}.`);
        } else if (privileges.length > 0) {
            add(`${grant.id}: special privileges assigned: ${privileges.join(", ")}.`);
        }
    }

    for (const event of events) {
        if (!/powershell|pwsh/i.test(event.raw)) continue;
        const marks = [
            /\s-(?:e|ec|en|enc|enco|encodedcommand)\s/i.test(event.raw) ? "an encoded command (-enc)" : "",
            /\s-(?:w|win|window|windowstyle)\s+hidden\b/i.test(event.raw) ? "a hidden window" : "",
            /\s-(?:nop|noprofile)\b/i.test(event.raw) ? "no profile (-nop)" : "",
            /\b(?:iex|invoke-expression|downloadstring|frombase64string)\b/i.test(event.raw) ? "download or in-memory execution" : "",
        ].filter(Boolean);

        if (marks.length > 0) {
            add(`${event.id}: PowerShell run with ${marks.join(", ")}. This is a common way to hide what a script does; the encoded text is not decoded here.`);
        }
    }

    // CloudTrail: new credentials or access, the network opened, data read, logging changed.
    for (const event of events.filter((e) => e.source === "cloudtrail")) {
        const who = event.user ? ` by ${event.user}` : "";
        const from = event.srcIp ? ` from ${event.srcIp}` : "";

        if (NEW_ACCESS.test(event.action)) add(`${event.id}: ${event.action}${who}${from}: new credentials or permissions.`);
        if (LOGGING_OFF.test(event.action)) add(`${event.id}: ${event.action}${who}${from}: logging or detection changed.`);
        if (DATA_READ.test(event.action)) {
            const bucket = event.raw.match(/"bucketName":"([^"]+)"/)?.[1];
            const key = event.raw.match(/"key":"([^"]+)"/)?.[1];
            add(`${event.id}: ${event.action}${who}${from}${bucket ? ` on ${bucket}${key ? `/${key}` : ""}` : ""}: data read.`);
        }
        if (/^(?:AuthorizeSecurityGroupIngress|ModifySecurityGroupRules)$/.test(event.action) && /"cidrIpv?6?":"(?:0\.0\.0\.0\/0|::\/0)"/.test(event.raw)) {
            const ports = event.raw.match(/"fromPort":(\d+),"toPort":(\d+)/);
            const range = ports ? (ports[1] === ports[2] ? `port ${ports[1]}` : `ports ${ports[1]}-${ports[2]}`) : "a port";
            add(`${event.id}: ${event.action}${who}${from} opened ${range} to the whole internet (0.0.0.0/0).`);
        }
    }

    // Entra: one account signing in from different countries, with the time between. Records with no user field are taken as one account.
    const entraByUser = new Map<string, LogEvent[]>();
    for (const event of events.filter((e) => e.source === "entra")) {
        const key = event.user ?? "The account (no user field in the records)";
        entraByUser.set(key, [...(entraByUser.get(key) ?? []), event]);
    }
    for (const [user, list] of entraByUser) {
        const signIns = list.filter((e) => at(e) !== null).sort((a, b) => at(a)! - at(b)!);
        const country = (e: LogEvent) => e.action.match(/ from (?:[^,]+, )?([A-Z]{2})(?:,|$)/)?.[1];

        for (let i = 1; i < signIns.length; i++) {
            const [a, b] = [signIns[i - 1], signIns[i]];
            if (country(a) && country(b) && country(a) !== country(b)) {
                add(`${user}: sign-ins from ${country(a)} (${a.id}) and ${country(b)} (${b.id}), ${duration(at(b)! - at(a)!).slice(1)} apart. Whether that travel is possible is an inference.`);
            }
        }
        for (const e of signIns) {
            const flags = [/no MFA detail/.test(e.action) ? "no MFA detail" : "", /no device ID/.test(e.action) ? "no device ID" : "", e.action.match(/risk (high|medium)/)?.[0] ?? ""].filter(Boolean);
            if (flags.length > 1) add(`${e.id}: ${flags.join(", ")}.`);
        }
    }

    // Web requests: attack patterns in the request line, with the status the server gave.
    for (const event of events.filter((e) => e.source === "web")) {
        let request = event.action;
        try {
            request = decodeURIComponent(event.action.replace(/\+/g, " "));
        } catch {
            // Keep it as written when it does not decode.
        }
        const status = event.action.match(/-> (\d{3})$/)?.[1];
        const marks = [
            /\.\.[/\\]/.test(request) ? "path traversal (../)" : "",
            /\bunion\b[\s\S]*\bselect\b|'\s*or\s+'?1'?\s*=\s*'?1|;\s*drop\s+table/i.test(request) ? "SQL injection" : "",
            /<script|javascript:|onerror\s*=/i.test(request) ? "script injection (XSS)" : "",
            /ignore (?:all )?(?:previous|prior|above) instructions|system prompt|you are now|disregard (?:all|your)/i.test(request) ? "text written to instruct an AI (prompt injection), to be read as data" : "",
        ].filter(Boolean);

        if (marks.length > 0) add(`${event.id}: request from ${event.srcIp ?? "?"} contains ${marks.join(" and ")}; the server answered ${status ?? "?"}.`);
    }

    // sudo, quoted exactly.
    for (const event of events.filter((e) => e.source === "sudo")) {
        add(`${event.id} (sudo, as written): ${event.raw}`);
    }

    return found;
}
