/*
 * Case notes, offline: the request, the note written from a conversation's
 * evidence (indicators from the fast path and from tools, CVEs, email
 * analyses), separation between conversations, and determinism.
 */
import fs from "node:fs";
import path from "node:path";

import { runHeaderAnalysis, type HeaderAnalysisPayload } from "../src/email/analyze.js";
import { headerAnalysisSettings } from "../src/email/tool.js";
import { conversationKey, registerFastPath, UNCONFIRMED_CONVERSATION } from "../src/fastpath/index.js";
import { isCaseNoteRequest } from "../src/fastpath/intent.js";
import type { Indicator } from "../src/lookup/indicator.js";
import type { LookupSourceId, SourceResult } from "../src/lookup/sources.js";
import { ageCaseEvidenceForTesting, CASE_EVIDENCE_TTL_MS, caseNote, clearCaseEvidenceForTesting, NOTHING_TO_NOTE, recordHeaderAnalysis, recordInvestigation, recordLookup } from "../src/memory/case-note.js";
import type { InvestigationView } from "../src/tool-result.js";
import { registerAnswerGate } from "../src/verification/answer-gate.js";
import { withReservation } from "./fake-lookup-store.js";

function assert(condition: unknown, message: string): asserts condition {
    if (!condition) {
        throw new Error(`Assertion failed: ${message}`);
    }
}

type Handler = (event: Record<string, unknown>, context: Record<string, unknown>) => Promise<{ handled: boolean; text: string } | undefined>;

const make = (source: LookupSourceId, status: SourceResult["status"], facts: Record<string, unknown> | null = null): SourceResult => ({
    source,
    status,
    checkedAt: "2026-11-22T10:15:00.000Z",
    reference: status === "success" ? `https://example.test/${source}` : null,
    facts,
    error: null,
});

const deps = {
    fetchSource: async (source: LookupSourceId, indicator: Indicator) =>
        source === "abuseipdb" && indicator.value === "185.220.101.47"
            ? make(source, "success", { abuseConfidenceScore: 100, totalReports: 301, distinctReporters: 91 })
            : source === "greynoise" && indicator.value === "45.33.10.9"
                ? make(source, "success", { riot: true, classification: "benign", name: "@everyone" })
                : make(source, "observed_absence"),
    store: withReservation({ cachedResult: async () => null, callsToday: async () => 0, lookupsLastHour: async () => 0, recordLookup: async () => undefined }),
    history: async () => null,
};

function fastPath(): Handler {
    const hooks = new Map<string, Handler>();

    registerFastPath({ on: (name: string, h: Handler) => hooks.set(name, h), logger: { info: () => undefined, warn: () => undefined } } as never, { abuseipdbApiKey: "k" }, deps);
    return hooks.get("before_dispatch")!;
}

async function main(): Promise<void> {
    clearCaseEvidenceForTesting();

    /* The request. */
    for (const yes of ["case note", "<@1538> Case note please", "casenote", "write a case note", "case summary.", "ticket note"]) assert(isCaseNoteRequest(yes), `case note request: ${yes}`);
    for (const no of ["what is a case note?", "case note for 8.8.8.8 and more", "check 8.8.8.8"]) assert(!isCaseNoteRequest(no), `not a case note request: ${no}`);

    const hook = fastPath();

    /* Nothing checked yet: said plainly. */
    assert((await hook({ content: "case note", sessionKey: "thread-a" }, {}))?.text === NOTHING_TO_NOTE, "an empty conversation gets an explanation, not an empty note");

    /* Fast-path lookups in one thread are noted. */
    await hook({ content: "check 185.220.101.47 and 45.33.10.9", sessionKey: "thread-a" }, { senderId: "1" });
    const note = (await hook({ content: "<@1538> case note", sessionKey: "thread-a" }, {}))!.text;

    assert(note.startsWith("**Case note** ·") && note.includes("**Indicators (2)**"), `the note lists the conversation's indicators: ${note.slice(0, 200)}`);
    assert(/`185\.220\.101\.47` \(ipv4\): Reported as malicious or abusive by AbuseIPDB \(abuse confidence 100%, 301 reports from 91 reporters\)/.test(note), "each with the source's own statement");
    assert(note.includes("Checked 2026-11-22 10:15 UTC") && note.includes("AbuseIPDB <https://example.test/abuseipdb>"), "its check time and record links, which do not unfurl");
    assert(!/@everyone/.test(note), "a source's text cannot ping anyone from the note");
    assert(/written without AI/.test(note) && /No reports is not proof of safety/.test(note), "and says how it was written");

    /* Another conversation has its own note. */
    assert(caseNote("thread-b") === null, "another conversation sees none of this evidence");

    /* Tools' results (through the answer check) are noted too. */
    const gate = new Map<string, (event: unknown, context: unknown) => unknown>();

    registerAnswerGate({ logger: { warn: () => undefined }, on: (name: string, h: (e: unknown, c: unknown) => unknown) => gate.set(name, h) } as never);
    gate.get("after_tool_call")!(
        { toolName: "threatintel_lookup_indicator", result: { details: { indicator: "evil.top", type: "domain", sources: [make("otx", "observed_absence")], summary: { statement: "No service reports it as malicious.", knownBenign: [], threatReports: [] }, notes: [] } } },
        { sessionKey: "thread-c" },
    );

    assert(caseNote("thread-c")?.includes("`evil.top` (domain): No service reports it as malicious."), "a lookup made by the model's tool is noted in its conversation");

    /* CVEs and email analyses. */
    const view = {
        target: "CVE-2024-3400",
        status: "confirmed",
        summary: {
            severity: "critical",
            cvss: { baseScore: 10, source: "NVD", vector: null, version: "3.1", severity: "critical" },
            kevStatus: "listed",
            correlations: { items: [], total: 0, omitted: 0 },
            cwe: { items: [], total: 0, omitted: 0 },
            affectedVersions: { items: ["PAN-OS 10.2"], total: 3, omitted: 2 },
            vendorImpact: { items: [], total: 0, omitted: 0, statusCounts: {} },
            packageFixes: { items: [], total: 0, omitted: 0 },
            exploitPrediction: { probability: 0.9443, percentile: 0.999, scoreDate: "2026-11-21", band: "high", evidenceId: "EPSS:x" },
        },
        providerResults: [{ provider: "NVD", status: "success", checkedAt: "2026-11-22T09:00:00.000Z", error: null }],
    } as unknown as InvestigationView;

    recordInvestigation("thread-d", view);

    const headers = fs.readFileSync(path.join(process.cwd(), "tests/fixtures", "email", "phish.txt"), "utf8");
    const analysis = (await runHeaderAnalysis(headers, "1", { ...headerAnalysisSettings({}), dnsChecks: false })) as HeaderAnalysisPayload;

    recordHeaderAnalysis("thread-d", analysis);

    const mixed = caseNote("thread-d", new Date("2026-11-22T11:00:00Z"))!;

    assert(/- CVE-2024-3400: CVSS 10 \(NVD\); severity critical; listed in CISA KEV \(known exploited\); EPSS 94\.4% \(scored 2026-11-21, an estimate\); 3 affected version range\(s\) in NVD\./.test(mixed), `a CVE line states its facts, EPSS as an estimate: ${mixed}`);
    assert(/From domain `paypa1-secure\.com`: SPF softfail, DKIM none, DMARC fail\. Likely sending server `185\.220\.101\.47`\./.test(mixed) && /High-risk signs: dmarc fail, reply to mismatch, lookalike domain, display name spoof/.test(mixed), "an email line gives the authentication results and the high-risk signs, the look-alike sender domain included");
    assert(!/victim\./.test(mixed), "recipients never appear in a note");

    /* Determinism: the same evidence gives the same note. */
    assert(caseNote("thread-d", new Date("2026-11-22T11:00:00Z")) === mixed, "the same evidence always gives the same note");

    /* Repeated lookups replace, not duplicate. */
    recordLookup("thread-a", { indicator: "185.220.101.47", type: "ipv4", summary: { statement: "Updated." } as never, sources: [], notes: [] });
    assert((caseNote("thread-a")!.match(/185\.220\.101\.47/g) ?? []).length === 1 && caseNote("thread-a")!.includes("Updated."), "a re-checked indicator appears once, with its latest result");

    /* Expired evidence is not read back, even with nothing recorded since (audit P1-F). */
    recordLookup("thread-e", { indicator: "45.33.10.9", type: "ipv4", summary: { statement: "Old." } as never, sources: [], notes: [] });
    ageCaseEvidenceForTesting("thread-e", CASE_EVIDENCE_TTL_MS - 60_000);
    assert(caseNote("thread-e")?.includes("Old.") === true, "evidence inside the TTL is read");
    ageCaseEvidenceForTesting("thread-e", 120_000);
    assert(caseNote("thread-e") === null, "evidence past the TTL is not read");
    recordLookup("thread-e", { indicator: "45.33.10.10", type: "ipv4", summary: { statement: "New." } as never, sources: [], notes: [] });
    assert(!caseNote("thread-e")!.includes("Old."), "and does not come back when the conversation is used again");

    /* The gateway's conversation key is trusted; a different key in the event ties the message to none. */
    assert(conversationKey("a", "a").key === "a" && conversationKey(undefined, "a").key === "a" && conversationKey("a", undefined).key === "a", "matching or single keys are used");
    const mismatch = conversationKey("thread-a", "thread-z");
    assert(mismatch.mismatch && mismatch.key === undefined, "mismatched keys give no conversation");
    assert((await hook({ content: "case note", sessionKey: "thread-a" }, { sessionKey: "thread-z" }))?.text === UNCONFIRMED_CONVERSATION, "a case note is refused when the keys differ, not read from the event's conversation");
    await hook({ content: "check 185.220.101.99", sessionKey: "thread-f" }, { senderId: "1", sessionKey: "thread-g" });
    assert(caseNote("thread-f") === null && caseNote("thread-g") === null, "a lookup with mismatched keys is recorded in neither conversation");
    await hook({ content: "check 185.220.101.99", sessionKey: "thread-g" }, { senderId: "1", sessionKey: "thread-g" });
    assert(caseNote("thread-g")?.includes("185.220.101.99") === true, "the same lookup with matching keys is recorded");

    console.log("✓ Case notes are written from each conversation's own evidence, deterministically, without AI");
    console.log("Case note logic tests PASSED");
}

main().catch((error) => {
    console.error("Case note logic tests FAILED");
    console.error(error);
    process.exitCode = 1;
});
