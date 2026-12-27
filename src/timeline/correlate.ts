/*
 * Correlates pasted log records by code: the same source IP and port, and a
 * time that falls in the flow's capture window. The model only reports what
 * this returns; it never converts a time or decides a match itself.
 *
 * CONFIRMED: same IP and source port (and port 22 for sshd), both times fixed
 *            to UTC, and the auth time inside the flow window.
 * POSSIBLE:  same IP and source port, but a time is not fixed (a syslog time
 *            with no timezone) or falls a little outside the window.
 * UNMATCHED: a record with no counterpart, or times far apart.
 */
import type { LookupPayload } from "../lookup/lookup.js";
import { readEvents, type EventTime, type LogEvent } from "./events.js";
import { hashDisagreements } from "./hashes.js";
import { observeRecords } from "./observe.js";

export type CorrelationStatus = "CONFIRMED" | "POSSIBLE" | "UNMATCHED";

export type Correlation = {
    eventA: string;
    eventB?: string;
    status: CorrelationStatus;
    evidence: string;
    timeDifference?: string;
    explanation: string;
};

export type CorrelateOptions = {
    /** The analyst's statement of the syslog clock: "UTC", "+02:00", "-0500". */
    logTimezone?: string;
    /** The year of syslog times, when the analyst gave it. */
    year?: number;
    /** The file hashes in the records, looked up by the tool: what was found, and the full lookups. */
    hashLookups?: { results: unknown; lookups: LookupPayload[] };
};

/** A flow's start and end are approximate (the capture window): a minute either side still counts as inside. */
const WINDOW_TOLERANCE_S = 60;
/** Same IP and port but further apart than this, with both times fixed, is not the same connection. */
const NEAR_S = 600;

export function formatUtc(iso: string): string {
    return iso.replace("T", " ").replace(/\.000Z$/, " UTC").replace(/Z$/, " UTC");
}

export function formatDuration(seconds: number): string {
    const sign = seconds < 0 ? "-" : "+";
    let rest = Math.round(Math.abs(seconds));
    const h = Math.floor(rest / 3600);
    rest -= h * 3600;
    const m = Math.floor(rest / 60);
    const s = rest - m * 60;
    const parts = [h ? `${h} h` : "", m ? `${m} min` : "", s || (!h && !m) ? `${s} s` : ""].filter(Boolean);

    return `${sign}${parts.join(" ")}`;
}

function formatOffset(seconds: number): string {
    const sign = seconds < 0 ? "-" : "+";
    const abs = Math.abs(seconds);

    return `UTC${sign}${String(Math.floor(abs / 3600)).padStart(2, "0")}:${String(Math.floor((abs % 3600) / 60)).padStart(2, "0")}`;
}

/** "+02:00", "-0500", "UTC", "GMT", "Z" as seconds east of UTC, or null. */
export function parseOffset(value: string | undefined): number | null {
    if (!value) return null;
    const text = value.trim();

    if (/^(?:UTC|GMT|Z)$/i.test(text)) return 0;
    const m = text.match(/^(?:UTC|GMT)?\s*([+-])(\d{1,2})(?::?(\d{2}))?$/i);
    if (!m) return null;
    const seconds = Number(m[2]) * 3600 + Number(m[3] ?? 0) * 60;

    return seconds > 14 * 3600 ? null : m[1] === "-" ? -seconds : seconds;
}

const seconds = (iso: string) => Date.parse(iso) / 1000;

/** A syslog wall-clock time read as if it were UTC, in seconds; only for arithmetic. */
function localAsUtc(time: EventTime, year: number): number | null {
    if (!time.local) return null;
    const { month, day, hour, minute, second } = time.local;

    return Date.UTC(time.local.year ?? year, month - 1, day, hour, minute, second) / 1000;
}

function describe(event: LogEvent): string {
    const where = event.srcIp ? ` from ${event.srcIp}${event.srcPort ? ` port ${event.srcPort}` : ""}` : "";
    const to = event.dstPort ? ` to ${event.dstIp ?? "?"}:${event.dstPort}` : "";
    const who = event.user ? ` (${event.user})` : "";

    return `${event.id} ${event.source} ${event.action}${who}${where}${to}`;
}

function flowWindow(flow: LogEvent): { start: number; end: number } | null {
    if (!flow.time?.utc) return null;
    const start = seconds(flow.time.utc);

    return { start, end: flow.time.endUtc ? seconds(flow.time.endUtc) : start };
}

/** Where a time sits relative to a window: 0 inside, else seconds before (negative) or after (positive). */
function outside(at: number, window: { start: number; end: number }): number {
    if (at < window.start) return at - window.start;
    if (at > window.end) return at - window.end;

    return 0;
}

/** Which clock offsets (in half hours) would put a wall-clock time inside the window, and the nearest whole hour if none does. */
function offsetsThatAlign(local: number, window: { start: number; end: number }): { aligning: number[]; nearest: number; residual: number } {
    const aligning: number[] = [];

    for (let offset = -12 * 3600; offset <= 14 * 3600; offset += 1800) {
        if (Math.abs(outside(local - offset, window)) <= WINDOW_TOLERANCE_S) aligning.push(offset);
    }

    const nearest = Math.max(-12, Math.min(14, Math.round((local - window.start) / 3600))) * 3600;

    return { aligning, nearest, residual: outside(local - nearest, window) };
}

function pairFlowAuth(flow: LogEvent, auth: LogEvent, year: number): Correlation {
    const window = flowWindow(flow);
    const evidence = [`same source IP ${flow.srcIp}`, `same source port ${flow.srcPort}`];
    const portNote = flow.dstPort === 22 ? "destination port 22 (SSH)" : `destination port ${flow.dstPort ?? "?"}, not 22, though sshd logged it`;
    evidence.push(portNote);

    const rejected = flow.outcome === "network_reject"
        ? " The flow was REJECTED at the network, yet sshd logged this IP and port: check that both logs come from the same host and period."
        : "";
    const authResult = auth.outcome === "success" ? `authentication succeeded (${auth.action})` : auth.outcome === "failure" ? `authentication failed (${auth.action})` : `sshd: ${auth.action}`;
    const base = { eventA: flow.id, eventB: auth.id, evidence: evidence.join(", ") };

    if (!window) {
        return { ...base, status: "POSSIBLE", explanation: `The flow has no readable time. Network ${flow.outcome === "network_accept" ? "ACCEPT" : "REJECT"}; ${authResult}.${rejected}` };
    }

    if (auth.time?.utc) {
        const gap = outside(seconds(auth.time.utc), window);
        const difference = formatDuration(seconds(auth.time.utc) - window.start);

        if (Math.abs(gap) <= WINDOW_TOLERANCE_S && flow.dstPort === 22 && !rejected) {
            return { ...base, status: "CONFIRMED", timeDifference: difference, explanation: `Both times are UTC and the auth event falls in the flow window. Network ACCEPT is the connection; ${authResult} is the login result.` };
        }

        return {
            ...base,
            status: Math.abs(gap) <= NEAR_S ? "POSSIBLE" : "UNMATCHED",
            timeDifference: difference,
            explanation: `${Math.abs(gap) <= WINDOW_TOLERANCE_S ? "Times agree" : `The auth event is ${formatDuration(Math.abs(gap)).slice(1)} ${gap < 0 ? "before" : "after"} the flow window`}; ${authResult}.${rejected}`,
        };
    }

    const local = auth.time ? localAsUtc(auth.time, year) : null;
    if (local === null) {
        return { ...base, status: "POSSIBLE", explanation: `The auth event has no readable time; ${authResult}.${rejected}` };
    }

    const { aligning, nearest, residual } = offsetsThatAlign(local, window);
    const clock = aligning.length > 0
        ? `It falls in the flow window only if the log clock is ${aligning.map(formatOffset).join(" or ")}.`
        : `No whole or half-hour clock offset puts it in the flow window: read as ${formatOffset(nearest)} it is ${formatDuration(Math.abs(residual)).slice(1)} ${residual < 0 ? "before" : "after"} the window.`;

    return {
        ...base,
        status: "POSSIBLE",
        timeDifference: `${formatDuration(local - window.start)} if the log clock were UTC`,
        explanation: `The auth log time "${auth.time?.text}" has no timezone, so the times cannot confirm the pair. ${clock} ${authResult}.${rejected}`.replace(/\s+/g, " ").trim(),
    };
}

/*
 * One reading of an unknown log clock across all flow/auth pairs: the offset
 * that puts the most auth events inside their flow windows, and how far out
 * the rest sit. SOC re-run 2026-12-10, s09: each pair's explanation held its
 * own offset, and the answer gave none of them.
 */
function clockReading(pairs: Array<{ flow: LogEvent; auth: LogEvent }>, year: number): string | null {
    const usable = pairs
        .map(({ flow, auth }) => ({ flow, auth, window: flowWindow(flow), local: auth.time && !auth.time.utc ? localAsUtc(auth.time, year) : null }))
        .filter((p): p is typeof p & { window: { start: number; end: number }; local: number } => p.window !== null && p.local !== null && p.flow.outcome !== "network_reject");

    if (usable.length === 0) return null;

    let best = { offset: 0, inside: -1, spread: Infinity };
    for (let offset = -12 * 3600; offset <= 14 * 3600; offset += 1800) {
        const gaps = usable.map((p) => Math.abs(outside(p.local - offset, p.window)));
        const inside = gaps.filter((g) => g <= WINDOW_TOLERANCE_S).length;
        const spread = gaps.reduce((sum, g) => sum + g, 0);
        if (inside > best.inside || (inside === best.inside && spread < best.spread)) best = { offset, inside, spread };
    }

    const name = (p: (typeof usable)[number]) => `${p.flow.id}/${p.auth.id} ${p.auth.srcIp} port ${p.auth.srcPort}`;
    const inside = usable.filter((p) => Math.abs(outside(p.local - best.offset, p.window)) <= WINDOW_TOLERANCE_S);
    const out = usable.filter((p) => !inside.includes(p)).map((p) => Math.abs(outside(p.local - best.offset, p.window)));
    const insideText = inside.length > 0 ? `${inside.length} of ${usable.length} pair(s) fall inside their flow window (${inside.map(name).join("; ")})` : `no pair falls inside its flow window`;
    const outText = out.length > 0 ? `; the other ${out.length} sit ${formatDuration(Math.min(...out)).slice(1)} to ${formatDuration(Math.max(...out)).slice(1)} outside theirs` : "";

    const rejected = pairs.filter((p) => p.flow.outcome === "network_reject").map((p) => `${p.flow.id}/${p.auth.id}`);
    const rejectedText = rejected.length > 0 ? ` (${rejected.join(", ")}, whose flow was REJECTED, left out)` : "";

    return `The auth log has no timezone. Read as ${formatOffset(best.offset)}${rejectedText}, ${insideText}${outText}. This is a reading, not a fact: ask which timezone the host logs in, and call again with it to confirm.`;
}

/*
 * The sections every log analysis answer has, in this order. SOC re-run
 * 2026-12-10: the timelines were right, but s10, s11 and s12 gave no severity
 * or next steps, s13 called a chain CONFIRMED that nothing confirmed, and
 * s11/s16 stated who acted as fact.
 */
export const NO_CONFIRMED_PAIR = "No pair or chain here is CONFIRMED.";

export const ANSWER_SECTIONS = ["What the records show", "Correlation", "Disagreements and gaps", "Hypotheses", "Severity", "Next steps"] as const;

const ANSWER_OUTLINE = [
    "Write the answer under these bold headings, in this order. Leave out Correlation when there are no correlations. Before the first heading, answer the question asked in one or two sentences: for example whether the events look related, what links them (the same user, host or IP) and the time from the first to the last exactly as the timeline gives it.",
    "**What the records show**: facts only, from observations, the timeline and the events, each with its event id and its UTC time or time difference exactly as given here.",
    "**Correlation**: each pair with its status exactly as given, and the clock reading when there is one. Never upgrade a status.",
    "**Disagreements and gaps**: every entry in disagreements, then any other records or sources that disagree (name each side), times with no timezone, missing or unmatched records. Write 'None found' if there are none.",
    "**Hypotheses**: what it might mean (compromise, persistence, data access, who acted), each as a hypothesis with the evidence that would confirm or rule it out. ATT&CK techniques only here, as hypotheses tied to an event id.",
    "**Severity**: one level (Low, Medium, High or Critical) and the reason, from the facts above. Critical only when the records show the harm already happened at scale (several accounts or hosts, data confirmed taken, ransomware, an administrator account taken over); while the compromise is a hypothesis, at most High.",
    "**Next steps**: concrete checks and containment actions, most urgent first.",
];

/** Applies the analyst's stated syslog timezone and year. */
function resolveSyslog(events: LogEvent[], offset: number | null, year: number): void {
    if (offset === null) return;

    for (const event of events) {
        if (!event.time?.local) continue;
        const local = localAsUtc(event.time, year);
        if (local === null) continue;
        event.time = { ...event.time, utc: new Date((local - offset) * 1000).toISOString(), zone: offset === 0 ? "utc" : "offset" };
    }
}

/** Consecutive events for one user or one IP, with the gap when both times share a clock. */
function sequences(events: LogEvent[], year: number): string[] {
    const groups = new Map<string, LogEvent[]>();
    const add = (key: string, event: LogEvent) => groups.set(key, [...(groups.get(key) ?? []), event]);

    for (const event of events) {
        if (event.user) add(`user ${event.user}`, event);
        else if (event.source === "entra" || event.source === "cloudtrail" || event.source === "windows") add(`${event.source} records with no user field`, event);
        if (event.srcIp && event.source !== "vpc_flow") add(`IP ${event.srcIp}`, event);
    }

    const lines: string[] = [];
    const at = (event: LogEvent) => (event.time?.utc ? seconds(event.time.utc) : event.time ? localAsUtc(event.time, year) : null);

    for (const [key, group] of groups) {
        if (group.length < 2) continue;
        const sorted = [...group].sort((a, b) => (at(a) ?? 0) - (at(b) ?? 0));
        const steps = sorted.map((event, i) => {
            if (i === 0) return `${event.id} ${event.action}`;
            const before = sorted[i - 1];
            const sameClock = Boolean(before.time?.utc && event.time?.utc) || Boolean(before.time?.local && event.time?.local && !before.time.utc && !event.time.utc);
            const gap = sameClock ? ` (${formatDuration((at(event) ?? 0) - (at(before) ?? 0))})` : " (different clocks, gap unknown)";
            return `${event.id} ${event.action}${gap}`;
        });
        const ips = [...new Set(sorted.map((e) => e.srcIp).filter(Boolean))];
        lines.push(`${key}: ${steps.join(" -> ")}${!key.startsWith("IP") && ips.length > 1 ? `; source IPs ${ips.join(", ")}` : ""}`);
        if (lines.length >= 30) break;
    }

    return lines;
}

export function correlateEvents(text: string, options: CorrelateOptions = {}) {
    const { events, epochs } = readEvents(text);
    const fixedYears = events.map((e) => e.time?.utc?.slice(0, 4)).filter(Boolean).map(Number);
    const year = options.year ?? (fixedYears.length > 0 ? Math.min(...fixedYears) : new Date().getUTCFullYear());
    const offset = parseOffset(options.logTimezone);
    const notes: string[] = [];

    if (options.logTimezone && offset === null) notes.push(`The timezone "${options.logTimezone}" was not understood; times with no timezone stay unknown. Give it as UTC or an offset such as +02:00.`);
    resolveSyslog(events, offset, year);

    const unzoned = events.filter((e) => e.time?.local && !e.time.utc);
    const local = unzoned.filter((e) => e.time?.local?.year === undefined);
    const dated = unzoned.filter((e) => e.time?.local?.year !== undefined);
    if (dated.length > 0) {
        notes.push(`${dated.length} time(s) such as "${dated[0].time?.text}" have no timezone, so their UTC time is unknown and they are shown as written in localTimeline. The order and gaps between them are reliable. If the analyst stated the timezone (for example "all UTC"), call again with logTimezone; otherwise ask which timezone they are in.`);
    }
    if (local.length > 0) {
        notes.push(`${local.length} syslog time(s) such as "${local[0].time?.text}" have no year and no timezone, so their UTC time is unknown and they are shown as written. The order and gaps between them are reliable; their relation to UTC records is not. Ask which timezone the host logs in.`);
    }
    if (offset !== null && events.some((e) => e.time?.local)) {
        notes.push(`Times with no timezone were read as ${formatOffset(offset)}${events.some((e) => e.time?.local && e.time.local.year === undefined) ? ` in ${year}` : ""}, as the analyst stated${options.year || !events.some((e) => e.time?.local && e.time.local.year === undefined) ? "" : " (year taken from the other records)"}.`);
    }

    const flows = events.filter((e) => e.source === "vpc_flow");
    const auths = events.filter((e) => e.source === "sshd" && e.srcIp);
    const correlations: Correlation[] = [];
    const pairedAuth = new Set<string>();
    const pairs: Array<{ flow: LogEvent; auth: LogEvent }> = [];

    for (const flow of flows) {
        const matches = auths.filter((a) => a.srcIp === flow.srcIp && a.srcPort !== undefined && a.srcPort === flow.srcPort);

        for (const auth of matches) {
            correlations.push(pairFlowAuth(flow, auth, year));
            pairs.push({ flow, auth });
            pairedAuth.add(auth.id);
        }

        if (matches.length === 0) {
            const sameIp = auths.filter((a) => a.srcIp === flow.srcIp);
            const reason = flow.outcome === "network_reject"
                ? "Network REJECT and no auth event for this IP and port, as expected: the connection never reached sshd."
                : sameIp.length > 0
                    ? `No auth event with this source port; the same IP appears in ${sameIp.map((a) => a.id).join(", ")} with other ports, which are other connections.`
                    : "Network ACCEPT but no auth event for this IP and port: the connection may not have reached authentication, or the auth log is incomplete.";
            correlations.push({ eventA: flow.id, status: "UNMATCHED", evidence: `${flow.srcIp ?? "?"} port ${flow.srcPort ?? "?"} -> ${flow.dstPort ?? "?"}`, explanation: reason });
        }
    }

    if (flows.length > 0) {
        for (const auth of auths) {
            if (pairedAuth.has(auth.id)) continue;
            correlations.push({ eventA: auth.id, status: "UNMATCHED", evidence: `${auth.srcIp} port ${auth.srcPort ?? "?"}`, explanation: "No flow record with this source IP and port." });
        }
    }

    if (flows.length > 0 && auths.length > 0) {
        notes.push("Network ACCEPT means the connection was allowed, not that anyone logged in. Only an sshd 'Accepted' line is an authentication success. A matching IP and port is evidence of the same connection; compromise is a hypothesis to test.");
    }

    const duplicates = events.filter((e) => e.duplicates);
    if (duplicates.length > 0) notes.push(`Identical records were folded: ${duplicates.map((e) => `${e.id} x${e.duplicates}`).join(", ")}.`);
    if (events.length === 0) notes.push("No log record was recognised. Supported: AWS VPC Flow Logs (version 2), Linux syslog/auth.log (sshd, sudo), Windows Security events with an ISO time and event id, CloudTrail and Entra ID sign-in JSON, and web server access logs. So nothing was correlated and there is no correlation status: say so, give none, and describe the events only as the analyst gave them.");

    // Every event fixed to UTC, in order, with the gaps computed here.
    const fixed = events.filter((e) => e.time?.utc).sort((a, b) => seconds(a.time!.utc!) - seconds(b.time!.utc!));
    const first = fixed.length > 0 ? seconds(fixed[0].time!.utc!) : 0;
    const timeline = fixed.slice(0, 40).map((e, i) => {
        const at = seconds(e.time!.utc!);
        const previous = i > 0 ? `${formatDuration(at - seconds(fixed[i - 1].time!.utc!))} after ${fixed[i - 1].id}` : "first";
        return `${formatUtc(e.time!.utc!)} ${e.id} (${previous}${i > 1 ? `; ${formatDuration(at - first)} after ${fixed[0].id}` : ""})`;
    });

    // Times with no timezone share one clock: their order and gaps, as written.
    const floating = events.filter((e) => e.time?.local && !e.time.utc).sort((a, b) => (localAsUtc(a.time!, year) ?? 0) - (localAsUtc(b.time!, year) ?? 0));
    const localTimeline = floating.length < 2 ? [] : floating.slice(0, 40).map((e, i) => {
        const at = localAsUtc(e.time!, year) ?? 0;
        const previous = i > 0 ? `${formatDuration(at - (localAsUtc(floating[i - 1].time!, year) ?? 0))} after ${floating[i - 1].id}` : "first";
        return `${e.time!.text} ${e.id} (${previous}${i > 1 ? `; ${formatDuration(at - (localAsUtc(floating[0].time!, year) ?? 0))} after ${floating[0].id}` : ""}; timezone unknown)`;
    });

    const observations = observeRecords(events, formatDuration);
    const disagreements = hashDisagreements(events, options.hashLookups?.lookups ?? []);
    const reading = offset === null ? clockReading(pairs, year) : null;
    const statuses = (["CONFIRMED", "POSSIBLE", "UNMATCHED"] as const)
        .map((status) => [status, correlations.filter((c) => c.status === status).length] as const)
        .filter(([, count]) => count > 0);
    const confirmed = correlations.some((c) => c.status === "CONFIRMED");
    // Log analysis, not a time conversion: two or more records with something to say about them.
    const seqs = sequences(events, year);
    // A list of alerts, one per line, each starting with its time (s16): an analysis too, not a time conversion.
    const alertList = events.filter((e) => e.source === "other" && e.time && e.raw.startsWith(e.time.text)).length >= 2;
    const analysis = events.length >= 2 && (correlations.length > 0 || observations.length > 0 || seqs.length > 0 || disagreements.length > 0 || alertList);

    return {
        // First, so they are read before the long lists below.
        ...(analysis ? { answerOutline: ANSWER_OUTLINE } : {}),
        ...(observations.length > 0 ? { observations } : {}),
        ...(options.hashLookups ? { hashLookups: options.hashLookups.results } : {}),
        ...(disagreements.length > 0 ? { disagreements } : {}),
        ...(reading ? { clockReading: reading } : {}),
        ...(statuses.length > 0 ? { correlationCounts: Object.fromEntries(statuses) } : {}),
        // Written to be quoted: s10, s12 and s13 on dc97d4d copied the earlier rule
        // ("never call any pair...") into the answer word for word.
        ...(analysis && !confirmed ? { noConfirmedPair: NO_CONFIRMED_PAIR } : {}),
        conversions: epochs.map((e) => ({ unix: e.value, utc: formatUtc(e.utc) })),
        timeline,
        ...(localTimeline.length > 0 ? { localTimeline } : {}),
        events: events.slice(0, 80).map((e) => ({
            id: e.id,
            source: e.source,
            time: e.time?.text ?? null,
            utc: e.time?.utc ? formatUtc(e.time.utc) : null,
            ...(e.time?.endUtc ? { utcEnd: formatUtc(e.time.endUtc) } : {}),
            timezone: e.time?.zone ?? "unknown",
            summary: describe(e),
            outcome: e.outcome,
            ...(e.duplicates ? { seen: e.duplicates } : {}),
        })),
        correlations: correlations.slice(0, 60),
        sequences: seqs,
        notes,
        rules: [
            "Every UTC time above was computed by code. Quote them exactly; never convert a Unix time or shift a timezone yourself.",
            // s16 on c2ad5d9: with no correlation the answer still gave a status.
            correlations.length > 0
                ? "Report each correlation with its status as given. Do not upgrade POSSIBLE to CONFIRMED."
                : "No pair of records was correlated, so there is no correlation status to report: say so and give none.",
            "Keep facts (what the records show) apart from hypotheses (what they might mean).",
        ],
    };
}
