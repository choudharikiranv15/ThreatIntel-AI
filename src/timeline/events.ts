/*
 * Pasted log lines read into events, with every timestamp normalised by code,
 * never by the model. QA 2026-12-10: the model converted VPC Flow Log Unix
 * times two hours wrong and correlated them with an auth log whose timezone
 * nobody knew.
 *
 * A time is UTC only when the record says so (Unix time, Z, +00:00, an offset,
 * a CloudTrail or Entra field). A syslog time ("Dec 09 10:05:12") has neither a
 * year nor a zone: it is kept as written and marked unknown, never assumed UTC.
 */

export type TimeZoneStatus = "utc" | "offset" | "unknown";

export type EventTime = {
    /** As written in the log. */
    text: string;
    /** ISO 8601 UTC, only when the record fixes the instant. */
    utc?: string;
    /** For a flow record: the end of its capture window, ISO UTC. */
    endUtc?: string;
    zone: TimeZoneStatus;
    /** Wall-clock time with no zone: month, day, hour, minute, second, and the year when the record gives one (syslog gives none). */
    local?: { year?: number; month: number; day: number; hour: number; minute: number; second: number };
};

export type LogEvent = {
    id: string;
    source: "vpc_flow" | "sshd" | "sudo" | "syslog" | "windows" | "cloudtrail" | "entra" | "web" | "other";
    time: EventTime | null;
    srcIp?: string;
    srcPort?: number;
    dstIp?: string;
    dstPort?: number;
    user?: string;
    host?: string;
    /** What happened, in the log's own terms: ACCEPT, Failed password, Accepted publickey, 4625, CreateAccessKey. */
    action: string;
    /** success / failure / network-accept / network-reject / unknown: how the action ended, as the log states it. */
    outcome: "success" | "failure" | "network_accept" | "network_reject" | "unknown";
    raw: string;
    /** How many identical lines were folded into this one. */
    duplicates?: number;
};

const MONTHS = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"];
const IP = String.raw`(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9A-Fa-f:]*:[0-9A-Fa-f:.]+)`;

/** A Unix time (10 digits, seconds; 13, milliseconds) as ISO UTC, or null outside 2001 to 2286. */
export function epochToUtc(value: string): string | null {
    if (!/^\d{10}$|^\d{13}$/.test(value)) return null;
    const ms = value.length === 13 ? Number(value) : Number(value) * 1000;
    const date = new Date(ms);
    const year = date.getUTCFullYear();

    return year >= 2001 && year <= 2286 ? date.toISOString() : null;
}

/** An ISO 8601 time with Z or an offset, as ISO UTC; without a zone it is not an instant. */
export function isoToUtc(value: string): { utc?: string; zone: TimeZoneStatus } {
    const match = value.match(/^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}(?::\d{2}(?:\.\d{1,9})?)?)\s*(Z|[+-]\d{2}:?\d{2}|UTC)?$/i);

    if (!match) return { zone: "unknown" };
    if (!match[3]) return { zone: "unknown" };

    const zone = /^(?:Z|UTC|[+-]00:?00)$/i.test(match[3]) ? "utc" : "offset";
    const offset = /^(?:Z|UTC)$/i.test(match[3]) ? "Z" : match[3].replace(/^([+-]\d{2})(\d{2})$/, "$1:$2");
    const date = new Date(`${match[1]}T${match[2].replace(/(\.\d{3})\d+$/, "$1")}${offset}`);

    return Number.isNaN(date.getTime()) ? { zone: "unknown" } : { utc: date.toISOString(), zone };
}

/** "09/Dec/2026:08:12:01 +0000", the web server common log format. */
function clfToUtc(value: string): string | undefined {
    const match = value.match(/^(\d{2})\/([A-Za-z]{3})\/(\d{4}):(\d{2}:\d{2}:\d{2})\s+([+-]\d{4})$/);
    const month = match ? MONTHS.indexOf(match[2].toLowerCase()) : -1;

    if (!match || month < 0) return undefined;
    const date = new Date(`${match[3]}-${String(month + 1).padStart(2, "0")}-${match[1]}T${match[4]}${match[5].slice(0, 3)}:${match[5].slice(3)}`);

    return Number.isNaN(date.getTime()) ? undefined : date.toISOString();
}

const port = (value: string | undefined) => (value && /^\d{1,5}$/.test(value) ? Number(value) : undefined);

/* AWS VPC Flow Logs, default version 2 format: 14 fields. Found anywhere in the text, so records pasted on one line still parse. */
const VPC_FLOW = new RegExp(String.raw`(?<![\w-])2\s+(\d{12}|unknown)\s+(eni-[0-9a-f]+)\s+(${IP}|-)\s+(${IP}|-)\s+(\d+|-)\s+(\d+|-)\s+(\d+|-)\s+(\d+|-)\s+(\d+|-)\s+(\d{10})\s+(\d{10})\s+(ACCEPT|REJECT|-)\s+(OK|NODATA|SKIPDATA)`, "g");

/* Syslog: "Dec 09 10:05:12 host prog[pid]: message", or with an RFC 3339 time. Split before each, so joined lines still parse. */
const SYSLOG_START = /(?=(?:^|\s)(?:(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))\s+\S+\s+[\w./-]+(?:\[\d+\])?:\s)/;
const SYSLOG = /^\s*(?:((Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2}))|(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})))\s+(\S+)\s+([\w./-]+)(?:\[(\d+)\])?:\s+(.*)$/s;

function readSshd(message: string): Pick<LogEvent, "action" | "outcome" | "user" | "srcIp" | "srcPort"> {
    const from = message.match(new RegExp(String.raw`\bfrom\s+(${IP})\s+port\s+(\d+)`)) ?? message.match(new RegExp(String.raw`\b(?:user\s+\S+\s+)?(${IP})\s+port\s+(\d+)`));
    const base = { srcIp: from?.[1], srcPort: port(from?.[2]) };
    let m: RegExpMatchArray | null;

    if ((m = message.match(/^Accepted (\S+) for (\S+)/))) return { ...base, action: `Accepted ${m[1]}`, outcome: "success", user: m[2] };
    if ((m = message.match(/^Failed (\S+) for (?:invalid user )?(\S+)/))) return { ...base, action: `Failed ${m[1]}${/invalid user/.test(message) ? " (invalid user)" : ""}`, outcome: "failure", user: m[2] };
    if ((m = message.match(/^Invalid user (\S+)/))) return { ...base, action: "Invalid user", outcome: "failure", user: m[1] };
    if ((m = message.match(/^Connection closed by (?:authenticating|invalid) user (\S+)/))) return { ...base, action: `Connection closed by authenticating user${/\[preauth\]/.test(message) ? " [preauth]" : ""}`, outcome: "failure", user: m[1] };
    if ((m = message.match(/^Disconnected from (?:authenticating |invalid )?user (\S+)/))) return { ...base, action: "Disconnected", outcome: "unknown", user: m[1] };

    return { ...base, action: message.split(/\s+/).slice(0, 4).join(" "), outcome: "unknown" };
}

function syslogEvents(text: string, nextId: () => string): LogEvent[] {
    const events: LogEvent[] = [];

    for (const chunk of text.split(SYSLOG_START)) {
        const line = chunk.trim().split(/\r?\n(?=\S)/)[0].trim();
        const m = line.match(SYSLOG);

        if (!m) continue;

        let time: EventTime;

        if (m[1]) {
            time = {
                text: m[1],
                zone: "unknown",
                local: { month: MONTHS.indexOf(m[2].toLowerCase()) + 1, day: Number(m[3]), hour: Number(m[4]), minute: Number(m[5]), second: Number(m[6]) },
            };
        } else {
            const iso = isoToUtc(m[7]);
            time = { text: m[7], utc: iso.utc, zone: iso.zone };
        }

        const host = m[8];
        const program = m[9];
        const message = m[11].replace(/\s+/g, " ").trim();
        const id = nextId();

        if (program === "sshd") {
            events.push({ id, source: "sshd", time, host, raw: line, ...readSshd(message) });
        } else if (program === "sudo") {
            const sudo = message.match(/^(\S+)\s*:\s*(.*)$/);
            const fields = Object.fromEntries([...(sudo?.[2] ?? "").matchAll(/(\w+)=([^;]*?)\s*(?:;|$)/g)].map((f) => [f[1], f[2].trim()]));
            events.push({ id, source: "sudo", time, host, raw: line, user: sudo?.[1], action: `sudo as ${fields.USER ?? "?"}: ${fields.COMMAND ?? "?"}`, outcome: /incorrect password|NOT in sudoers|authentication failure/i.test(message) ? "failure" : "success" });
        } else {
            events.push({ id, source: "syslog", time, host, raw: line, action: `${program}: ${message.slice(0, 80)}`, outcome: "unknown" });
        }
    }

    return events;
}

function windowsEvents(text: string, nextId: () => string): LogEvent[] {
    const events: LogEvent[] = [];

    for (const line of text.split(/\r?\n/)) {
        const m = line.match(/^\s*(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?\s*(?:Z|[+-]\d{2}:?\d{2})?)\s+(46\d\d|47\d\d|1102|4104)\b(.*)$/);

        if (!m) continue;
        const iso = isoToUtc(m[1].trim());
        const body = m[3];
        const field = (name: string) => body.match(new RegExp(`${name}:\\s*([^\\s]+)`, "i"))?.[1];
        const outcome = m[2] === "4625" || m[2] === "4771" || m[2] === "4776" ? "failure" : m[2] === "4624" || m[2] === "4672" ? "success" : "unknown";

        events.push({
            id: nextId(),
            source: "windows",
            time: { text: m[1].trim(), utc: iso.utc, zone: iso.zone },
            srcIp: field("Source Network Address") ?? field("Client Address"),
            user: field("Account Name"),
            action: `${m[2]}${field("Logon Type") ? ` (logon type ${field("Logon Type")})` : ""}`,
            outcome,
            raw: line.trim(),
        });
    }

    return events;
}

function jsonEvents(text: string, nextId: () => string): LogEvent[] {
    const events: LogEvent[] = [];
    const blocks = text.match(/\[\s*\{[\s\S]*?\}\s*\](?=\s*(?:```|$))|\{[^{}]*"(?:eventTime|createdDateTime)"[\s\S]*?\}(?=\s*(?:,|\]|```|$|\n))/g) ?? [];

    for (const block of blocks) {
        let parsed: unknown;
        try {
            parsed = JSON.parse(block);
        } catch {
            continue;
        }

        for (const record of (Array.isArray(parsed) ? parsed : [parsed]) as Array<Record<string, any>>) {
            if (!record || typeof record !== "object") continue;

            if (typeof record.eventTime === "string" && typeof record.eventName === "string") {
                const iso = isoToUtc(record.eventTime);
                events.push({
                    id: nextId(),
                    source: "cloudtrail",
                    time: { text: record.eventTime, utc: iso.utc, zone: iso.zone },
                    srcIp: typeof record.sourceIPAddress === "string" ? record.sourceIPAddress : undefined,
                    user: record.userIdentity?.userName ?? record.userIdentity?.arn ?? record.userIdentity?.principalId,
                    action: record.eventName,
                    outcome: record.errorCode ? "failure" : "success",
                    raw: JSON.stringify(record).slice(0, 400),
                });
            } else if (typeof record.createdDateTime === "string") {
                const iso = isoToUtc(record.createdDateTime);
                const code = record.status?.errorCode;
                events.push({
                    id: nextId(),
                    source: "entra",
                    time: { text: record.createdDateTime, utc: iso.utc, zone: iso.zone },
                    srcIp: typeof record.ipAddress === "string" ? record.ipAddress : undefined,
                    user: record.userPrincipalName,
                    action: `sign-in to ${record.appDisplayName ?? "?"} from ${[record.location?.city, record.location?.countryOrRegion].filter(Boolean).join(", ") || "?"}${record.riskLevelDuringSignIn ? `, risk ${record.riskLevelDuringSignIn}` : ""}${record.mfaDetail ? "" : ", no MFA detail"}${record.deviceDetail && !record.deviceDetail.deviceId ? ", no device ID" : ""}`,
                    outcome: code === 0 ? "success" : code === undefined ? "unknown" : "failure",
                    raw: JSON.stringify(record).slice(0, 400),
                });
            }
        }
    }

    return events;
}

function webEvents(text: string, nextId: () => string): LogEvent[] {
    const events: LogEvent[] = [];
    const CLF = new RegExp(String.raw`(${IP})\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"(\S+)\s+(\S+)[^"]*"\s+(\d{3})`, "g");

    for (const m of text.matchAll(CLF)) {
        const utc = clfToUtc(m[2]);
        const status = Number(m[5]);
        events.push({
            id: nextId(),
            source: "web",
            time: { text: m[2], utc, zone: utc ? (/[+-]0000$/.test(m[2]) ? "utc" : "offset") : "unknown" },
            srcIp: m[1],
            action: `${m[3]} ${m[4].slice(0, 120)} -> ${status}`,
            outcome: status < 400 ? "success" : "failure",
            raw: m[0],
        });
    }

    return events;
}

/*
 * Free-text records with a full ISO date and time ("DNS log 2026-12-09T09:00:41Z
 * LT-HR-07 query ..."), one per sentence or line, when no other format matched.
 * SOC baseline 2026-12-10, s13: the model put 09:00:43 at 41 s after 09:00:05.
 *
 * A time with no zone ("2026-12-09 07:58:00 MFA push denied", an alert list) is
 * read too, as wall-clock time with its timezone unknown, like a syslog time:
 * the analyst's stated timezone fixes it. s16 on b6977ce: such a list was not
 * read at all, so the answer had no timeline and no time between the alerts.
 */
function isoTextEvents(text: string, nextId: () => string): LogEvent[] {
    const events: LogEvent[] = [];
    const ISO = /(?<![\d:.-])(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2})(?::(\d{2})(?:\.\d{1,9})?)?(\s*(?:Z|[+-]\d{2}:?\d{2}|UTC)(?![\w:]))?(?![\d:.])/gi;

    for (const piece of text.replace(/```\w*/g, "\n").split(/\r?\n|(?<=\.)\s+(?=[A-Z])/)) {
        for (const m of piece.matchAll(ISO)) {
            const [month, day, hour, minute, second] = [m[2], m[3], m[4], m[5], m[6] ?? "0"].map(Number);
            if (month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || minute > 59 || second > 59) continue;
            let time: EventTime;
            if (m[7]) {
                const iso = isoToUtc(m[0].replace(" ", "T").replace(/\s+(?=Z|UTC|[+-])/i, ""));
                if (!iso.utc) continue;
                time = { text: m[0], utc: iso.utc, zone: iso.zone };
            } else {
                time = { text: m[0], zone: "unknown", local: { year: Number(m[1]), month, day, hour, minute, second } };
            }
            const line = piece.trim();
            const ip = line.match(/(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?::(\d{1,5}))?(?![\d.])/);

            events.push({
                id: nextId(),
                source: "other",
                time,
                srcIp: ip?.[1],
                srcPort: port(ip?.[2]),
                action: line.replace(m[0], "").replace(/\s+/g, " ").trim().slice(0, 240),
                outcome: "unknown",
                raw: line.slice(0, 400),
            });
        }
    }

    return events;
}

/** Reads every record it recognises. Unrecognised text is left out, and counted by the caller. */
export function readEvents(text: string): { events: LogEvent[]; epochs: Array<{ value: string; utc: string }> } {
    let n = 0;
    const nextId = () => `E${++n}`;
    const events: LogEvent[] = [];

    for (const m of text.matchAll(VPC_FLOW)) {
        const start = epochToUtc(m[10]);
        const end = epochToUtc(m[11]);
        events.push({
            id: nextId(),
            source: "vpc_flow",
            time: start ? { text: `${m[10]}..${m[11]}`, utc: start, endUtc: end ?? undefined, zone: "utc" } : null,
            srcIp: m[3] === "-" ? undefined : m[3],
            dstIp: m[4] === "-" ? undefined : m[4],
            srcPort: port(m[5]),
            dstPort: port(m[6]),
            action: `${m[12]} (protocol ${m[7]}, ${m[8]} packets, ${m[9]} bytes)`,
            outcome: m[12] === "ACCEPT" ? "network_accept" : m[12] === "REJECT" ? "network_reject" : "unknown",
            raw: m[0],
        });
    }

    const withoutFlows = text.replace(VPC_FLOW, " ");
    events.push(...syslogEvents(withoutFlows, nextId), ...windowsEvents(withoutFlows, nextId), ...jsonEvents(withoutFlows, nextId), ...webEvents(withoutFlows, nextId));
    if (events.length === 0) events.push(...isoTextEvents(text, nextId));

    // Identical lines are one event seen several times.
    const unique = new Map<string, LogEvent>();
    for (const event of events) {
        const key = event.raw.replace(/\s+/g, " ").trim();
        const seen = unique.get(key);
        if (seen) seen.duplicates = (seen.duplicates ?? 1) + 1;
        else unique.set(key, event);
    }

    const epochs = new Map<string, string>();
    for (const m of text.matchAll(/(?<![\d.])(\d{10}|\d{13})(?![\d.])/g)) {
        const utc = epochToUtc(m[1]);
        if (utc && !/^\d{12}$/.test(m[1])) epochs.set(m[1], utc);
    }

    return { events: [...unique.values()], epochs: [...epochs].map(([value, utc]) => ({ value, utc })) };
}
