import { networkBlock } from "../lookup/network.js";
import type { HeaderAnalysisPayload } from "../email/analyze.js";
import type { BodyReport } from "../email/body.js";
import type { LookupPayload } from "../lookup/lookup.js";
import { SOURCE_NAMES } from "../lookup/sources.js";
import type { InvestigationView } from "../tool-result.js";

/*
 * Case notes. Everything checked in a conversation (indicators, CVEs, email
 * headers) is kept for that conversation in this process, and "case note"
 * turns it into a fixed-format summary for the ticket: each line is the
 * source's own summary with its time and record links, written by code, not
 * by a model, so the same evidence always gives the same note.
 */

type Evidence = {
    lookups: Map<string, LookupPayload>;
    cves: Map<string, { view: InvestigationView; at: string }>;
    emails: Array<{ analysis: HeaderAnalysisPayload; at: string }>;
    touched: number;
};

const MAX_SESSIONS = 200;
const MAX_ITEMS = 40;
const TTL_MS = 24 * 60 * 60 * 1000;
const REGISTRY = Symbol.for("threatintel-ai.case-evidence");

/* One table per process, shared by every registration of the plugin. */
function registry(): Map<string, Evidence> {
    const holder = globalThis as unknown as Record<symbol, Map<string, Evidence> | undefined>;

    return (holder[REGISTRY] ??= new Map());
}

/* Forgets conversations idle for longer than the TTL. */
function expire(all: Map<string, Evidence>, now: number): void {
    for (const [key, value] of all) {
        if (now - value.touched > TTL_MS) all.delete(key);
    }
}

function evidenceFor(sessionKey: string): Evidence {
    const all = registry();
    const now = Date.now();

    expire(all, now);

    let entry = all.get(sessionKey);

    if (!entry) {
        entry = { lookups: new Map(), cves: new Map(), emails: [], touched: now };
    }

    // Re-inserting keeps the most recently used session last.
    all.delete(sessionKey);
    entry.touched = now;
    all.set(sessionKey, entry);

    while (all.size > MAX_SESSIONS) all.delete(all.keys().next().value as string);

    return entry;
}

const trimMap = <V>(map: Map<string, V>) => {
    while (map.size > MAX_ITEMS) map.delete(map.keys().next().value as string);
};

export function recordLookup(sessionKey: string | undefined, lookup: LookupPayload): void {
    if (!sessionKey) return;
    const entry = evidenceFor(sessionKey);

    entry.lookups.delete(lookup.indicator);
    entry.lookups.set(lookup.indicator, lookup);
    trimMap(entry.lookups);
}

export function recordInvestigation(sessionKey: string | undefined, view: InvestigationView): void {
    if (!sessionKey) return;
    const entry = evidenceFor(sessionKey);
    const id = view.target.toUpperCase();

    entry.cves.delete(id);
    entry.cves.set(id, { view, at: new Date().toISOString() });
    trimMap(entry.cves);
}

export function recordHeaderAnalysis(sessionKey: string | undefined, analysis: HeaderAnalysisPayload): void {
    if (!sessionKey) return;
    const entry = evidenceFor(sessionKey);

    entry.emails.push({ analysis, at: new Date().toISOString() });
    if (entry.emails.length > 10) entry.emails.shift();
}

export function clearCaseEvidenceForTesting(): void {
    registry().clear();
}

/** Ages a conversation's evidence, for tests of the TTL. */
export function ageCaseEvidenceForTesting(sessionKey: string, ms: number): void {
    const entry = registry().get(sessionKey);
    if (entry) entry.touched -= ms;
}

export const CASE_EVIDENCE_TTL_MS = TTL_MS;

/* ---------------------------------- Note ----------------------------------- */

const at = (iso: string | null | undefined) => (iso ? `${iso.slice(0, 16).replace("T", " ")} UTC` : "time not recorded");
const code = (value: string) => `\`${value.replace(/`/g, "'")}\``;

function plain(text: string, limit: number): string {
    const clipped = text.length > limit ? `${text.slice(0, limit)}…` : text;

    return clipped.replace(/[\r\n]+/g, " ").replace(/@/g, "@​").replace(/<(?=[@#&!:a])/g, "<​").replace(/`/g, "'");
}

function lookupLine(lookup: LookupPayload): string {
    const newest = lookup.sources.map((s) => s.checkedAt).sort().at(-1);
    const records = lookup.sources
        .filter((s) => s.status === "success" && s.reference && /^https:\/\/[^\s<>()]+$/.test(s.reference))
        .map((s) => `${SOURCE_NAMES[s.source]} <${s.reference}>`);

    return [
        `- ${code(lookup.indicator)} (${lookup.type}): ${plain(lookup.summary.statement, 600)}`,
        ...(lookup.network?.fields.length ? [networkBlock(lookup.network.fields.map((f) => ({ ...f, value: plain(f.value, 160) })), "plain", "  ")] : []),
        `  Checked ${at(newest)}.${records.length ? ` Records: ${records.join(", ")}.` : ""}`,
        ...(lookup.history && (lookup.history.previousLookups > 0 || lookup.history.feed.length > 0 || lookup.history.feedback) ? [`  Team history: ${plain(lookup.history.statement, 300)}`] : []),
    ].join("\n");
}

function cveLine(id: string, view: InvestigationView, recordedAt: string): string {
    const s = view.summary;
    const facts = [
        s.cvss?.baseScore !== null && s.cvss?.baseScore !== undefined ? `CVSS ${s.cvss.baseScore}${s.cvss.source ? ` (${s.cvss.source})` : ""}` : "no CVSS score",
        s.severity ? `severity ${s.severity}` : null,
        s.kevStatus === "listed" ? "listed in CISA KEV (known exploited)" : s.kevStatus === "not-listed" ? "not in CISA KEV" : "CISA KEV not checked",
        s.exploitPrediction ? `EPSS ${(s.exploitPrediction.probability * 100).toFixed(1)}% (scored ${s.exploitPrediction.scoreDate}, an estimate)` : s.exploitPrediction === null ? "no EPSS score" : null,
        s.affectedVersions.total > 0 ? `${s.affectedVersions.total} affected version range(s) in NVD` : null,
        s.packageFixes.total > 0 ? `${s.packageFixes.total} package fix(es) in OSV` : null,
    ].filter(Boolean);
    const checked = view.providerResults.map((p) => p.checkedAt).filter((t): t is string => Boolean(t)).sort().at(-1);

    return [
        `- ${id}: ${facts.join("; ")}.`,
        `  Retrieved ${at(checked ?? recordedAt)}. Status: ${view.status}. Source: <https://nvd.nist.gov/vuln/detail/${encodeURIComponent(id)}>`,
    ].join("\n");
}

function emailLine(analysis: HeaderAnalysisPayload, recordedAt: string): string {
    const auth = analysis.authentication;
    const results = auth
        ? `SPF ${auth.spf?.result ?? "not evaluated"}, DKIM ${auth.dkim.length ? auth.dkim.map((d) => d.result).join("/") : "not evaluated"}, DMARC ${auth.dmarc?.result ?? "not evaluated"}`
        : "no receiving-server authentication results";
    // Each kind of sign once: two look-alike sender domains are one sign here.
    const high = [...new Set(analysis.findings.filter((f) => f.severity === "high").map((f) => f.code.replace(/_/g, " ")))];
    const body = (analysis as HeaderAnalysisPayload & { body?: BodyReport }).body;
    const bodyLines = body
        ? [
            `  Body: ${body.urls.length + body.urlsOmitted} link(s), ${body.attachments.length + body.attachmentsOmitted} attachment(s).${body.linkMismatches.length ? ` Link text names a different site: ${body.linkMismatches.map((m) => `${plain(m.shown, 80)} -> ${plain(m.target, 80)}`).join("; ")}.` : ""}`,
            // File names are the sender's text; hashes are given only when exact.
            ...body.attachments.slice(0, 10).map((a) => `  Attachment ${code(plain(a.name ?? "unnamed", 100))}: ${a.sha256 ? `SHA-256 ${code(a.sha256)}` : `no hash (${plain(a.notHashed ?? "not computed", 120)})`}${a.risky ? `; ${plain(a.risky, 120)}` : ""}.`),
        ]
        : [];

    return [
        `- From domain ${code(analysis.from?.domain ?? "unknown")}: ${results}.${analysis.originatingIp ? ` Likely sending server ${code(analysis.originatingIp)}.` : ""}`,
        `  ${high.length ? `High-risk signs: ${high.join(", ")}.` : "No high-risk signs in the headers."} Analysed ${at(recordedAt)}.`,
        ...bodyLines,
    ].join("\n");
}

/** The note for one conversation, or null when nothing was checked in it. */
export function caseNote(sessionKey: string | undefined, now = new Date()): string | null {
    const all = registry();

    // Expired evidence is never read back, even if nothing was recorded since (audit P1-F).
    expire(all, Date.now());

    const entry = sessionKey ? all.get(sessionKey) : undefined;

    if (!entry || (entry.lookups.size === 0 && entry.cves.size === 0 && entry.emails.length === 0)) {
        return null;
    }

    const parts = [`**Case note** · ${at(now.toISOString())} · from the evidence checked in this conversation`];

    if (entry.lookups.size > 0) {
        parts.push("", `**Indicators (${entry.lookups.size})**`, ...[...entry.lookups.values()].map(lookupLine));
    }

    if (entry.cves.size > 0) {
        parts.push("", `**Vulnerabilities (${entry.cves.size})**`, ...[...entry.cves.entries()].map(([id, item]) => cveLine(id, item.view, item.at)));
    }

    if (entry.emails.length > 0) {
        parts.push("", `**Email analysis (${entry.emails.length})**`, ...entry.emails.map((item) => emailLine(item.analysis, item.at)));
    }

    parts.push("", "-# Each line is the sources' own summary at the time shown, written without AI. No reports is not proof of safety. Re-check before closing the case.");

    return parts.join("\n");
}

export const NOTHING_TO_NOTE = "Nothing has been checked in this conversation yet, so there is no case note. Check indicators, a CVE or email headers first, then ask for the case note in the same thread.";
