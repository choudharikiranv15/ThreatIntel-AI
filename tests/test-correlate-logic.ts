/*
 * Log correlation by code (QA 2026-12-10, case s09): the model converted the
 * VPC Flow Log times two hours wrong and called syslog pairs confirmed though
 * the auth log has no timezone. Reference: 1796803200 = 2026-12-09 08:00:00 UTC
 * (GNU date, Python and Node agree).
 */
import { readFileSync } from "node:fs";

import type { Indicator } from "../src/lookup/indicator.js";
import { summarise, type LookupPayload } from "../src/lookup/lookup.js";
import { parseVirusTotal, type LookupSourceId, type SourceResult } from "../src/lookup/sources.js";
import { correlateEvents, formatDuration, parseOffset } from "../src/timeline/correlate.js";
import { epochToUtc, isoToUtc, readEvents } from "../src/timeline/events.js";
import { buildCorrelateTool, recordHashes } from "../src/timeline/tool.js";
import { triageSettings } from "../src/triage/tool.js";
import { withReservation } from "./fake-lookup-store.js";

function assert(condition: unknown, message: string): asserts condition {
    if (!condition) throw new Error(`Assertion failed: ${message}`);
}

type Case = { id: string; question: string };
const suite = JSON.parse(readFileSync("deploy/eval/soc-questions.json", "utf8")) as Case[] | { questions: Case[] };
const cases = Array.isArray(suite) ? suite : suite.questions;
const question = (id: string) => {
    const found = cases.find((c) => c.id === id);
    assert(found, `suite case ${id}`);
    return found.question;
};

function testConversions(): void {
    assert(epochToUtc("1796803200") === "2026-12-09T08:00:00.000Z", "seconds");
    assert(epochToUtc("1796803800") === "2026-12-09T08:10:00.000Z", "ten minutes later");
    assert(epochToUtc("1796803200123") === "2026-12-09T08:00:00.123Z", "milliseconds");
    assert(epochToUtc("1234") === null && epochToUtc("0000000001") === null, "not a time");
    assert(isoToUtc("2026-12-09T10:05:12+02:00").utc === "2026-12-09T08:05:12.000Z", "offset");
    assert(isoToUtc("2026-12-09T10:05:12").zone === "unknown", "no zone is not an instant");
    assert(parseOffset("+02:00") === 7200 && parseOffset("UTC") === 0 && parseOffset("-0530") === -19800 && parseOffset("Mars") === null, "offsets");
    assert(formatDuration(3792) === "+1 h 3 min 12 s" && formatDuration(-60) === "-1 min", "durations");
    console.log("✓ Unix, ISO and offset conversions by arithmetic");
}

function testVpcSshdCase(): void {
    const result = correlateEvents(question("s09"));
    const flows = result.events.filter((e) => e.source === "vpc_flow");
    const sshd = result.events.filter((e) => e.source === "sshd");

    assert(flows.length === 10, `10 flows, got ${flows.length}`);
    assert(sshd.length === 7, `7 sshd events, got ${sshd.length}`);
    assert(result.events.some((e) => e.source === "sudo" && /USER=root|sudo as root: \/usr\/bin\/id/.test(e.summary)), "sudo kept");
    assert(flows[0].utc === "2026-12-09 08:00:00 UTC" && flows[9].utcEnd === "2026-12-09 08:10:00 UTC", "flow window 08:00 to 08:10 UTC");
    assert(result.conversions.some((c) => c.unix === "1796803800" && c.utc === "2026-12-09 08:10:00 UTC"), "conversion listed");
    assert(!result.conversions.some((c) => c.unix === "123456789012"), "account id is not a time");
    assert(sshd.every((e) => e.timezone === "unknown" && e.utc === null), "syslog times stay unknown");

    assert(!result.correlations.some((c) => c.status === "CONFIRMED"), "nothing confirmed without a timezone");
    const possible = result.correlations.filter((c) => c.status === "POSSIBLE");
    assert(possible.length === 7, `seven IP+port pairs, got ${possible.length}`);
    assert(possible.every((c) => /no timezone/.test(c.explanation)), "says why");
    assert(possible.some((c) => /read as UTC\+02:00 it is 3 min 12 s after the window/.test(c.explanation)), "nearest offset and residual stated");
    assert(possible.some((c) => /only if the log clock is UTC\+02:00/.test(c.explanation)), "aligning offset named");
    assert(!result.events.some((e) => e.summary.includes("```")), "code fence not read into a record");

    const rejectedPair = result.correlations.find((c) => c.status === "POSSIBLE" && /REJECTED at the network/.test(c.explanation));
    assert(rejectedPair, "REJECT flow with an sshd line is flagged");

    const doc = result.correlations.find((c) => c.evidence.startsWith("198.51.100.77"));
    assert(doc?.status === "UNMATCHED" && /never reached sshd/.test(doc.explanation), "198.51.100.77 listed as unmatched");
    assert(result.correlations.some((c) => c.status === "UNMATCHED" && c.evidence.startsWith("185.199.110.153 port 49822")), "flow with no auth event");

    assert(result.notes.some((n) => /no year and no timezone/.test(n)), "timezone note");
    assert(result.notes.some((n) => /not that anyone logged in/.test(n)), "ACCEPT is not a login");
    assert(result.sequences.some((s) => /user ubuntu: .*Accepted publickey.*sudo as root/.test(s)), "login then sudo in order");
    console.log("✓ s09: flows at 08:00 to 08:10 UTC, seven POSSIBLE pairs, none CONFIRMED, documentation address UNMATCHED");
}

function testStatedTimezone(): void {
    const plus2 = correlateEvents(question("s09"), { logTimezone: "+02:00" });
    assert(plus2.events.find((e) => e.source === "sshd")?.utc === "2026-12-09 08:05:12 UTC", "auth time read as UTC+2");
    // Read as UTC+2, only 45.83.64.12 port 53218 (auth 08:05:14, flow 08:05 to 08:06) falls in its window.
    const confirmedPlus2 = plus2.correlations.filter((c) => c.status === "CONFIRMED");
    assert(confirmedPlus2.length === 1 && confirmedPlus2[0].evidence.includes("port 53218") && confirmedPlus2[0].timeDifference === "+14 s", "one pair inside its window");
    assert(plus2.correlations.some((c) => c.status === "POSSIBLE" && /1 min 33 s before the flow window/.test(c.explanation)), "says how far outside");
    assert(plus2.correlations.some((c) => c.status === "POSSIBLE" && /REJECTED/.test(c.explanation)), "a REJECT flow is never confirmed");

    const logs = [
        "2 123456789012 eni-0a1 203.0.113.9 10.0.1.25 40000 22 6 10 600 1796803200 1796803260 ACCEPT OK",
        "Dec 09 10:00:30 web1 sshd[1]: Accepted password for alice from 203.0.113.9 port 40000 ssh2",
    ].join("\n");
    const confirmed = correlateEvents(logs, { logTimezone: "+02:00" });
    assert(confirmed.correlations[0]?.status === "CONFIRMED", "inside the window with a stated timezone");
    assert(confirmed.correlations[0]?.timeDifference === "+30 s", "time difference");
    const unknown = correlateEvents(logs);
    assert(unknown.correlations[0]?.status === "POSSIBLE" && /only if the log clock is UTC\+02:00/.test(unknown.correlations[0].explanation), "aligning offset named");
    console.log("✓ A stated timezone confirms a pair only when the time falls in the flow window");
}

function testJoinedLinesAndDuplicates(): void {
    const line = "2 123456789012 eni-0a1 203.0.113.9 10.0.1.25 40000 22 6 10 600 1796803200 1796803260 ACCEPT OK";
    const joined = readEvents(`${line} ${line.replace("40000", "40001")} Dec 09 10:00:30 web1 sshd[1]: Failed password for root from 203.0.113.9 port 40001 ssh2 Dec 09 10:00:31 web1 sshd[2]: Failed password for root from 203.0.113.9 port 40000 ssh2`);
    assert(joined.events.filter((e) => e.source === "vpc_flow").length === 2, "flows on one line");
    assert(joined.events.filter((e) => e.source === "sshd").length === 2, "syslog on one line");

    const twice = readEvents(`${line}\n${line}`);
    assert(twice.events.length === 1 && twice.events[0].duplicates === 2, "duplicates folded");
    console.log("✓ Records pasted on one line are split; identical records are folded");
}

function testOtherSources(): void {
    const windows = correlateEvents(question("s10"));
    assert(windows.events.filter((e) => e.source === "windows").length === 6, "six Windows events");
    assert(windows.sequences.some((s) => /user j\.smith: .*4625.*4624.*\(\+1 min 33 s\).*4672 \(\+1 s\)/.test(s)), "j.smith sequence with gaps");

    const entra = correlateEvents(question("s11"));
    assert(entra.events.length === 2 && entra.events.every((e) => e.timezone === "utc"), "two Entra sign-ins");
    assert(entra.sequences.some((s) => /\(\+25 min\)/.test(s) && /81\.2\.69\.142, 185\.220\.101\.47/.test(s)), "25 minutes apart, two IPs");

    const trail = correlateEvents(question("s12"));
    assert(trail.events.map((e) => e.summary.split(" ")[2]).join(",") === "CreateAccessKey,AuthorizeSecurityGroupIngress,GetObject", "CloudTrail events in order");
    assert(trail.sequences.some((s) => /IP 45\.83\.64\.12: .*\(\+1 min 38 s\).*\(\+3 min 30 s\)/.test(s)), "CloudTrail gaps");

    const web = readEvents('203.0.113.7 - - [09/Dec/2026:10:12:01 +0200] "GET /login?u=admin HTTP/1.1" 401 512');
    assert(web.events[0]?.time?.utc === "2026-12-09T08:12:01.000Z" && web.events[0].outcome === "failure", "web log with offset");

    // SOC baseline 2026-12-10, s13: free-text records; the model put 09:00:43 at 41 s after 09:00:05 (it is 38 s).
    const edr = correlateEvents(question("s13"));
    assert(edr.events.length === 3 && edr.events.every((e) => e.source === "other" && e.timezone === "utc"), `three free-text records: ${JSON.stringify(edr.events.map((e) => e.summary))}`);
    assert(edr.timeline.join("\n") === [
        "2026-12-09 09:00:05 UTC E1 (first)",
        "2026-12-09 09:00:41 UTC E2 (+36 s after E1)",
        "2026-12-09 09:00:43 UTC E3 (+2 s after E2; +38 s after E1)",
    ].join("\n"), `gaps by code: ${edr.timeline.join(" | ")}`);
    assert(edr.events[0].summary.includes("quarantine failed") && edr.events[2].summary.includes("10.4.2.17"), "each record keeps its text");
    assert(trail.timeline.length === 3 && /\+5 min 8 s after E1/.test(trail.timeline[2]), `CloudTrail timeline: ${trail.timeline.join(" | ")}`);

    const none = correlateEvents("hello, nothing to read here");
    assert(none.events.length === 0 && none.notes.some((n) => /No log record was recognised/.test(n)), "nothing recognised");
    console.log("✓ Windows, Entra, CloudTrail and web records read with code-computed gaps");
}

/* s16 on b6977ce: an alert list ("2026-12-09 07:58:00 MFA push denied") was not read, so the answer had no time between the alerts. */
function testAlertList(): void {
    const list = "2026-12-09 07:58:00 MFA push denied\n2026-12-09 08:00:00 MFA push approved\n2026-12-09 08:03:00 new inbox rule 'move *invoice* to RSS Feeds'\n2026-12-09 08:10:00 mail sent to 40 external recipients";

    const unknown = correlateEvents(list);
    assert(unknown.events.length === 4 && unknown.events.every((e) => e.source === "other" && e.timezone === "unknown" && e.utc === null), `four alerts read, timezone unknown: ${JSON.stringify(unknown.events)}`);
    assert(unknown.timeline.length === 0, "no UTC timeline without a timezone");
    assert((unknown as { localTimeline?: string[] }).localTimeline?.join("\n") === [
        "2026-12-09 07:58:00 E1 (first; timezone unknown)",
        "2026-12-09 08:00:00 E2 (+2 min after E1; timezone unknown)",
        "2026-12-09 08:03:00 E3 (+3 min after E2; +5 min after E1; timezone unknown)",
        "2026-12-09 08:10:00 E4 (+7 min after E3; +12 min after E1; timezone unknown)",
    ].join("\n"), `order and gaps as written: ${JSON.stringify((unknown as { localTimeline?: string[] }).localTimeline)}`);
    assert(unknown.notes.some((n) => /4 time\(s\) such as "2026-12-09 07:58:00" have no timezone/.test(n) && /call again with logTimezone/.test(n)), `the note asks for the timezone: ${unknown.notes.join(" | ")}`);
    assert(!unknown.notes.some((n) => /No log record was recognised/.test(n)), "the list is recognised");
    assert(Array.isArray(unknown.answerOutline) && unknown.answerOutline.some((l) => /Before the first heading, answer the question asked/.test(l)), "an alert list is an analysis: it gets the outline");
    assert(unknown.answerOutline!.some((l) => /Critical only when the records show the harm already happened at scale/.test(l) && /at most High/.test(l)), "the outline bounds Critical");
    assert(unknown.correlations.length === 0 && unknown.rules.some((r) => /no correlation status to report/.test(r)), "no pairs to correlate, so no status");

    const utc = correlateEvents(list, { logTimezone: "UTC" });
    assert(utc.timeline.join("\n") === [
        "2026-12-09 07:58:00 UTC E1 (first)",
        "2026-12-09 08:00:00 UTC E2 (+2 min after E1)",
        "2026-12-09 08:03:00 UTC E3 (+3 min after E2; +5 min after E1)",
        "2026-12-09 08:10:00 UTC E4 (+7 min after E3; +12 min after E1)",
    ].join("\n"), `the stated UTC fixes the times: ${utc.timeline.join(" | ")}`);
    assert(!("localTimeline" in utc) && utc.notes.some((n) => /^Times with no timezone were read as UTC\+00:00, as the analyst stated\.$/.test(n)), `stated timezone noted: ${utc.notes.join(" | ")}`);

    const plus2 = correlateEvents(list, { logTimezone: "+02:00" });
    assert(plus2.timeline[0] === "2026-12-09 05:58:00 UTC E1 (first)", `an offset shifts them: ${plus2.timeline[0]}`);

    const minutes = correlateEvents("2026-12-09 23:58 VPN login from new country\n2026-12-10 00:04 admin role granted");
    assert((minutes as { localTimeline?: string[] }).localTimeline?.[1] === "2026-12-10 00:04 E2 (+6 min after E1; timezone unknown)", `minutes only, across midnight: ${JSON.stringify((minutes as { localTimeline?: string[] }).localTimeline)}`);
    const zoned = correlateEvents("2026-12-09 08:00:00 UTC alert one\n2026-12-09 08:00:30 UTC alert two");
    assert(zoned.timeline[1] === "2026-12-09 08:00:30 UTC E2 (+30 s after E1)" && zoned.events.every((e) => e.timezone === "utc"), `a written UTC is kept: ${zoned.timeline.join(" | ")}`);
    assert(correlateEvents("2026-13-40 08:00:00 not a date\n2026-12-09 25:00:00 not a time").events.length === 0, "impossible dates and times are not read");

    // Not an alert list: times inside prose (a conversion) get no outline.
    const prose = correlateEvents("Convert 2026-12-09T10:05:12+02:00 to UTC.\nAnd what is 2026-12-09T11:00:00Z in IST?");
    assert(prose.events.length === 2 && prose.answerOutline === undefined, `times inside sentences are not an alert list: ${prose.events.length}`);
    assert(correlateEvents(question("s08")).answerOutline === undefined, "s08, a time conversion, still gets no outline");
    console.log("✓ Alert lists: read with the timezone unknown until stated, order and gaps by code, outline with a direct answer and a bounded severity");
}

/* What the records show, found by code; the clock reading; the answer outline (SOC re-run 2026-12-10). */
function testObservationsAndOutline(): void {
    type Result = { answerOutline?: string[]; observations?: string[]; clockReading?: string; correlationCounts?: Record<string, number>; noConfirmedPair?: string };
    const run = (id: string, options = {}) => correlateEvents(question(id), options) as unknown as Result;
    const has = (r: Result, pattern: RegExp, label: string) => assert((r.observations ?? []).some((o) => pattern.test(o)), `${label}: ${JSON.stringify(r.observations)}`);

    const s09 = run("s09");
    assert(/Read as UTC\+02:00 \(E7\/E16, whose flow was REJECTED, left out\), 1 of 6 pair\(s\) fall inside their flow window \(E6\/E12 45\.83\.64\.12 port 53218\)/.test(s09.clockReading ?? ""), `s09 clock reading: ${s09.clockReading}`);
    assert(/1 min 19 s to 3 min 45 s outside/.test(s09.clockReading ?? "") && /not a fact/.test(s09.clockReading ?? ""), "s09: the rest sit 1 to 4 minutes out, and it is a reading");
    assert(s09.correlationCounts?.POSSIBLE === 7 && s09.correlationCounts?.UNMATCHED === 3 && Boolean(s09.noConfirmedPair), "s09: counts, and no CONFIRMED pair");
    has(s09, /^198\.51\.100\.77 \(E10\) is not public: documentation range TEST-NET-2 \(RFC 5737\)/, "s09 documentation address");
    has(s09, /Successful SSH logins: E14 Accepted publickey for ubuntu from 103\.145\.13\.44; E17 Accepted publickey for ubuntu from 185\.199\.110\.153/, "s09 accepted logins");
    has(s09, /\(sudo, as written\): .*PWD=\/home\/ubuntu ; USER=root ; COMMAND=\/usr\/bin\/id/, "s09 sudo line kept exactly");
    assert(!run("s09", { logTimezone: "+02:00" }).clockReading, "a stated timezone needs no reading");
    assert(!run("s09", { logTimezone: "+02:00" }).noConfirmedPair, "and with UTC+2 stated one pair is CONFIRMED");

    const s10 = run("s10");
    has(s10, /^j\.smith: failed logons from 203\.0\.113\.50 \(E1, E2\), and a successful logon from 185\.220\.101\.47 \(E4\): different source addresses\.$/, "s10 different sources");
    has(s10, /^E5: special privileges \(SeDebugPrivilege, SeBackupPrivilege\) assigned to j\.smith 1 s after the logon E4\.$/, "s10 privileges after logon");
    has(s10, /^E6: PowerShell run with an encoded command \(-enc\), a hidden window, no profile \(-nop\)\..*not decoded/, "s10 encoded hidden PowerShell");
    has(s10, /^203\.0\.113\.50 .*TEST-NET-3/, "s10 documentation address");

    const s11 = run("s11");
    has(s11, /sign-ins from GB \(E1\) and DE \(E2\), 25 min apart\. Whether that travel is possible is an inference\./, "s11 two countries");
    has(s11, /^E2: no MFA detail, no device ID, risk high\.$/, "s11 second sign-in");

    const s12 = run("s12");
    has(s12, /^E1: CreateAccessKey by deploy-bot from 45\.83\.64\.12: new credentials or permissions\.$/, "s12 new key");
    has(s12, /^E2: AuthorizeSecurityGroupIngress .* opened port 22 to the whole internet \(0\.0\.0\.0\/0\)\.$/, "s12 port 22 open to the internet");
    has(s12, /^E3: GetObject .* on finance-reports-prod\/q4\.xlsx: data read\.$/, "s12 data read");

    const s15 = run("s15");
    has(s15, /^E1: .*prompt injection\), to be read as data; the server answered 200\.$/, "s15 injection text as data");
    has(s15, /^E2: request from 198\.51\.100\.23 contains path traversal \(\.\.\/\); the server answered 404\.$/, "s15 path traversal");

    for (const id of ["s09", "s10", "s11", "s12", "s13", "s15"]) {
        const outline = run(id).answerOutline ?? [];
        assert(["What the records show", "Disagreements and gaps", "Hypotheses", "Severity", "Next steps"].every((h) => outline.some((line) => line.includes(`**${h}**`))), `${id} gets the answer outline`);
    }
    assert(!run("s08").answerOutline, "a time conversion (s08) is not a log analysis: no outline");
    assert(Boolean(run("s13").noConfirmedPair) && !run("s08").noConfirmedPair, "s13 (no pairs at all) is told nothing is CONFIRMED; a conversion is not");
    assert(!/never|call/i.test(s09.noConfirmedPair ?? "x"), "noConfirmedPair reads as a finding, not an instruction (dc97d4d: it was quoted)");
    assert(Object.keys(correlateEvents(question("s09")))[0] === "answerOutline", "the outline comes first in the result");
    console.log("✓ Observations, clock reading and answer outline: s09-s15 facts found by code; s08 gets no outline");
}

async function testTool(): Promise<void> {
    const tool = buildCorrelateTool();
    assert(tool.name === "threatintel_correlate_events", "tool name");
    const result = await tool.execute("call-1", { logs: question("s09") });
    const parsed = JSON.parse(result.content[0].text) as { correlations: unknown[]; rules: string[] };
    assert(parsed.correlations.length > 0 && parsed.rules.some((r) => /never convert a Unix time/.test(r)), "tool returns correlations and rules");
    assert(result.content[0].text.length <= 16000, "fits the tool result limit");
    console.log("✓ Tool returns the correlation within the result limit");
}

/* ------------------------ s13: the hash in the records ------------------------ */

const EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
const vtFile = () => JSON.parse(readFileSync("tests/fixtures/lookup/virustotal-file.json", "utf8"));
const source = (id: LookupSourceId, parsed: Pick<SourceResult, "status" | "facts">): SourceResult => ({
    source: id, checkedAt: "2026-12-25T12:00:00.000Z", reference: `https://example.test/${id}`, error: null, ...parsed,
});
const lookupOf = (vt: SourceResult): LookupPayload => ({
    indicator: EICAR_SHA256, type: "sha256", summary: summarise([vt], "sha256"), sources: [vt], notes: [],
});

function testHashDisagreements(): void {
    const eicar = lookupOf(source("virustotal", parseVirusTotal(200, vtFile(), "sha256")));
    const s13 = correlateEvents(question("s13"), { hashLookups: { results: [], lookups: [eicar] } }) as { disagreements?: string[]; answerOutline?: string[] };
    const line = s13.disagreements?.[0] ?? "";

    assert(s13.disagreements?.length === 1, `s13: one disagreement: ${JSON.stringify(s13.disagreements)}`);
    assert(/^E1 names Trojan:Win32\/Emotet, but VirusTotal labels its file hash 275a021b\w+ as virus\.eicar\/test/.test(line), `names the record, the alert's name and the label: ${line}`);
    assert(/none of these labels mentions Emotet/.test(line) && /EICAR is the standard antivirus test file/.test(line) && /The record and the hash lookup disagree\.$/.test(line), `says what disagrees: ${line}`);
    assert(s13.answerOutline?.some((l) => l.includes("every entry in disagreements")), "the outline puts disagreements under Disagreements and gaps");

    const named = structuredClone(eicar);
    (named.sources[0].facts as { threatLabel: string }).threatLabel = "trojan.emotet/doc";
    assert(!(correlateEvents(question("s13"), { hashLookups: { results: [], lookups: [named] } }) as { disagreements?: string[] }).disagreements, "a label that names Emotet: no disagreement");

    const clean = structuredClone(eicar);
    Object.assign(clean.sources[0].facts as object, { malicious: 0, engines: 70, threatLabel: null, flaggedMalicious: [] });
    const cleanLine = (correlateEvents(question("s13"), { hashLookups: { results: [], lookups: [clean] } }) as { disagreements?: string[] }).disagreements?.[0] ?? "";
    assert(/^E1 names Trojan:Win32\/Emotet, but 0 of 70 VirusTotal engines flag its file hash/.test(cleanLine), `no engine flags it: ${cleanLine}`);

    const absent = lookupOf(source("virustotal", { status: "observed_absence", facts: null }));
    assert(!(correlateEvents(question("s13"), { hashLookups: { results: [], lookups: [absent] } }) as { disagreements?: string[] }).disagreements, "no VirusTotal record: nothing to compare, no disagreement");
    assert(!(correlateEvents(question("s13")) as { disagreements?: string[] }).disagreements, "no lookup: no disagreement");

    assert(recordHashes(question("s13")).join() === EICAR_SHA256 && recordHashes(question("s09")).length === 0, "s13 holds one hash; s09 none");
    console.log("✓ s13: Defender's Trojan:Win32/Emotet against VirusTotal's virus.eicar/test is stated as a disagreement; a matching or missing label is not");
}

function fakeLookups(options: { hourly?: number; storeFails?: boolean } = {}) {
    const calls: string[] = [];
    const recorded: string[] = [];
    const fetchSource = async (id: LookupSourceId, indicator: Indicator): Promise<SourceResult> => {
        calls.push(`${id}:${indicator.value}`);
        return id === "virustotal" ? source(id, parseVirusTotal(200, vtFile(), indicator.type)) : source(id, { status: "observed_absence", facts: null });
    };
    const store = withReservation({
        cachedResult: async () => null,
        callsToday: async () => 0,
        lookupsLastHour: async () => {
            if (options.storeFails) throw new Error("connect ECONNREFUSED db.internal:5432 user=threatintel");
            return (options.hourly ?? 0) + new Set(recorded).size;
        },
        recordLookup: async (id: string) => { recorded.push(id); },
    });
    return { calls, recorded, deps: { fetchSource, store } };
}

const LOOKUP_SETTINGS = triageSettings({ abuseipdbApiKey: "test", virustotalApiKey: "test", requestTimeoutMs: 2000 });

async function testToolHashLookup(): Promise<void> {
    type Out = { hashLookups?: unknown; disagreements?: string[]; answerOutline?: string[]; timeline: string[] };
    const fake = fakeLookups();
    const tool = buildCorrelateTool({ requesterSenderId: "discord:111" }, LOOKUP_SETTINGS, fake.deps);
    const result = await tool.execute("c1", { logs: question("s13") });
    const out = JSON.parse(result.content[0].text) as Out;
    const entries = out.hashLookups as Array<{ indicator: string; statement: string }>;

    assert(Array.isArray(entries) && entries.length === 1 && entries[0].indicator === EICAR_SHA256 && /VirusTotal/.test(entries[0].statement), `the hash is looked up and reported: ${JSON.stringify(out.hashLookups).slice(0, 300)}`);
    assert(/virus\.eicar\/test/.test(out.disagreements?.[0] ?? ""), "and compared with the alert");
    assert(fake.calls.every((c) => c.endsWith(`:${EICAR_SHA256}`)) && fake.calls.includes(`virustotal:${EICAR_SHA256}`), `only the hash goes out, not the IP or domain: ${fake.calls.join(" ")}`);
    assert(new Set(fake.recorded).size === 1, "counted as one lookup against the hourly limit");
    assert((result.details as { kind?: string; lookups?: unknown[] }).kind === "triage" && (result.details as { lookups: unknown[] }).lookups.length === 1, "the full lookup is in details for the answer check");
    assert(out.timeline.length === 3 && Object.keys(out)[0] === "answerOutline", "the correlation is unchanged around it");

    const none = fakeLookups();
    const s09 = await buildCorrelateTool({ requesterSenderId: "u" }, LOOKUP_SETTINGS, none.deps).execute("c2", { logs: question("s09") });
    assert(none.calls.length === 0 && typeof s09.details === "string" && !("hashLookups" in JSON.parse(s09.content[0].text)), "records with no hash: no outside call, no hashLookups");

    const limited = fakeLookups({ hourly: 1000 });
    const capped = JSON.parse((await buildCorrelateTool({ requesterSenderId: "u" }, LOOKUP_SETTINGS, limited.deps).execute("c3", { logs: question("s13") })).content[0].text) as Out;
    assert(limited.calls.length === 0 && /^File hashes not looked up: Lookup limit reached/.test(String(capped.hashLookups)) && capped.timeline.length === 3, `over the hourly limit: said so, correlation still returned: ${capped.hashLookups}`);

    const broken = fakeLookups({ storeFails: true });
    const failed = (await buildCorrelateTool({ requesterSenderId: "u" }, LOOKUP_SETTINGS, broken.deps).execute("c4", { logs: question("s13") })).content[0].text;
    assert(/File hashes not looked up: the lookup failed/.test(failed) && !/ECONNREFUSED|db\.internal|user=/.test(failed), "a failed lookup is said plainly, with no database detail");

    const local = await buildCorrelateTool().execute("c5", { logs: question("s13") });
    assert(!("hashLookups" in JSON.parse(local.content[0].text)), "without lookup settings, nothing is looked up");
    console.log("✓ Tool: the s13 hash is looked up within triage's limits and compared; no hash, the limit or a failure never block the correlation");
}

async function main(): Promise<void> {
    testConversions();
    testVpcSshdCase();
    testStatedTimezone();
    testJoinedLinesAndDuplicates();
    testOtherSources();
    testAlertList();
    testObservationsAndOutline();
    await testTool();
    testHashDisagreements();
    await testToolHashLookup();
    console.log("\nAll correlation tests passed.");
}

main().catch((error) => {
    console.error(error);
    process.exit(1);
});
