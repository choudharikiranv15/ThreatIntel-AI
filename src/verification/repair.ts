import type { AccuracyCategory } from "./accuracy-log.js";

import type { HeaderAnalysisPayload } from "../email/analyze.js";
import { canonicalIpv6, refang } from "../lookup/indicator.js";
import type { LookupPayload } from "../lookup/lookup.js";
import type { LookupSourceId } from "../lookup/sources.js";
import type { InvestigationView } from "../tool-result.js";
import { checkAnswer } from "./check-answer.js";
import { checkEmailAnswer } from "./check-email.js";
import { checkIndicatorAnswer, detectionCount, engineTotal } from "./check-indicators.js";

/*
 * Deterministic repair of an answer the evidence check found wrong (QA suite
 * 01, 2026-12-08). Asking the model to revise failed in production: the
 * revision kept the unsupported claim (Q1, Q6), or came back as the silent
 * NO_REPLY token, so the analyst got nothing (Q10). The repair works sentence
 * by sentence, with the same checkers, so each change is made only where the
 * check found the problem:
 *
 *   - a wrong figure is replaced with the value from the structured result of
 *     the provider the sentence names, for the indicator or CVE the sentence is
 *     about; the sentence keeps its own attribution;
 *   - when the sources disagree about that value (two lookups of the indicator
 *     differ, or the investigation records a CVSS or severity conflict), the
 *     sentence is removed and the disagreement shown: no value is chosen;
 *   - any other unsupported claim (a version, a CVE, a KEV status, an email
 *     check result, "safe", a service that was not checked, an ATT&CK
 *     technique no source states and that is not labelled a hypothesis) is
 *     removed with its sentence.
 *
 * Nothing is invented: a sentence is corrected from the evidence, or removed.
 * Every change is returned, for the note under the answer and the audit log.
 */

export type Finding = { category: AccuracyCategory; text: string };

export type Evidence = {
    views: InvestigationView[];
    /** The latest lookup of each indicator. */
    lookups: LookupPayload[];
    /** Every lookup of each indicator in the conversation, oldest first, by lowercase indicator. */
    history?: ReadonlyMap<string, LookupPayload[]>;
    emails: HeaderAnalysisPayload[];
    /** ATT&CK technique IDs a tool result in the conversation named. */
    techniques?: ReadonlySet<string>;
    /** The only CVE this turn investigated: an answer that names no investigated CVE is about it. */
    turnTarget?: string;
};

/**
 * The line that tells the CVE checks what an answer is about: the investigated
 * CVEs it names, or, when it names none, the one CVE this turn investigated
 * (QA re-run 2026-12-08: a Log4Shell answer that never wrote its CVE id was
 * not checked at all). Empty when neither applies.
 */
export function cveContext(answer: string, views: ReadonlyArray<{ target: string }>, turnTarget?: string): string {
    const targets = new Set(views.map((view) => view.target.toUpperCase()));
    const relevant = [...new Set((answer.match(/\bCVE-\d{4}-\d{4,7}\b/gi) ?? []).map((id) => id.toUpperCase()))].filter((id) => targets.has(id));

    if (relevant.length > 0) return `${relevant.join(" ")}.\n`;

    return turnTarget && targets.has(turnTarget.toUpperCase()) ? `${turnTarget.toUpperCase()}.\n` : "";
}

export type Change = Finding & { kind: "corrected" | "removed" | "flagged" };

export type RepairResult = { text: string; changes: Change[] };

/* ------------------------------ ATT&CK labelling ------------------------------ */

const TECHNIQUE_ID = /\bT1\d{3}(?:\.\d{3})?\b/g;
const HAS_TECHNIQUE = /\bT1\d{3}(?:\.\d{3})?\b/;
const HYPOTHESIS = /\bhypothes[ie]s\b|\bhypothesi[sz]ed\b/i;
const OBSERVATION = /\b(?:because|based on|given (?:that|the)|since|observed|consistent with|indicat(?:es|ing|ed)|suggest(?:s|ing|ed)?)\b/i;
/** A heading or label line such as "**ATT&CK hypotheses:**" or "### Hypotheses". */
const LABEL_LINE = /^\s*(?:#{1,6}\s+.*|[*_]{2}[^*_]+[*_]{2}:?\s*|[^.!?|]{1,100}:\s*)$/;

/**
 * Per line: whether an ATT&CK mapping there is an analytical hypothesis made
 * properly, labelled as one (on the line or by the heading above it) and with
 * the observation behind it.
 */
export function hypothesisLines(lines: string[]): boolean[] {
    let section = false;

    return lines.map((line) => {
        if (LABEL_LINE.test(line) && !HAS_TECHNIQUE.test(line)) {
            section = HYPOTHESIS.test(line);
            return false;
        }

        return OBSERVATION.test(line) && (section || HYPOTHESIS.test(line));
    });
}

/** Technique IDs stated as fact that no source in the conversation named. */
export function unlabelledTechniques(answer: string, seen: ReadonlySet<string> | undefined): string[] {
    const lines = answer.split("\n");
    const labelled = hypothesisLines(lines);
    const found = new Set<string>();

    lines.forEach((line, index) => {
        if (labelled[index]) return;
        for (const id of line.match(TECHNIQUE_ID) ?? []) if (!seen?.has(id)) found.add(id);
    });

    return [...found];
}

export const techniqueFinding = (id: string): Finding => ({
    category: "attack",
    text: `ATT&CK technique ${id} is named, but no source in this conversation names it, and it is not labelled a hypothesis with the observation behind it.`,
});

/* ------------------------------ Sentence repair ------------------------------ */

const BULLET = /^(\s*(?:[-*•>]|\d+[.)])\s+)/;
const ONLY_LABEL = /^\s*(?:[-*•>]|\d+[.)])?\s*(?:[*_]{2}[^*_]*[*_]{2}|#+\s.*|[^.!?]{0,60}:)?\s*$/;
const CVSS_VERSIONS = new Set(["2.0", "3.0", "3.1", "4.0"]);

const sourceFacts = (lookup: LookupPayload | undefined, source: LookupSourceId) =>
    (lookup?.sources.find((result) => result.source === source)?.facts ?? null) as Record<string, unknown> | null;

/** What each provider's figure is called in the structured result. */
const FIGURES = {
    abuseConfidence: { source: "abuseipdb", name: "AbuseIPDB confidence", fact: (f: Record<string, unknown>) => Number(f.abuseConfidenceScore ?? 0), unit: "%" },
    abuseReports: { source: "abuseipdb", name: "AbuseIPDB report count", fact: (f: Record<string, unknown>) => Number(f.totalReports ?? 0), unit: "" },
    otxReports: { source: "otx", name: "OTX report count", fact: (f: Record<string, unknown>) => Number(f.pulseCount ?? 0), unit: "" },
} as const;

type FigureKind = keyof typeof FIGURES;

const FIGURE_FINDING: Array<[FigureKind, RegExp]> = [
    ["abuseConfidence", /^(.+?): the answer gives an AbuseIPDB confidence of (\d+)%, but the lookup returned/],
    ["abuseReports", /^(.+?): the answer gives (\d+) AbuseIPDB reports, but the lookup returned/],
    ["otxReports", /^(.+?): the answer gives (\d+) OTX reports, but the lookup returned/],
];

/** The figure exactly as the checker reads it from the sentence, so the same number is replaced. */
const FIGURE_IN_SENTENCE: Record<FigureKind, RegExp> = {
    abuseConfidence: /confidence[^0-9%]{0,30}(\d{1,3})\s*%?|(\d{1,3})\s*%\s*(?:abuse|confidence)/i,
    abuseReports: /(\d[\d,]*)(?=\s+(?:abuse\s+)?reports?\b)/i,
    otxReports: /(\d[\d,]*)(?=\s+(?:otx\s+|community\s+)?(?:pulses?|reports?)\b(?!\s+(?:each|apiece|per)\b))/i,
};

function replaceFirstNumber(sentence: string, pattern: RegExp, value: string): string {
    return sentence.replace(pattern, (match) => match.replace(/\d[\d,]*/, value));
}

/** The values each lookup of the indicator in this conversation returned, when they differ. */
function disagreement(evidence: Evidence, indicator: string, source: LookupSourceId, read: (f: Record<string, unknown>) => number): number[] | null {
    const values = [...new Set((evidence.history?.get(indicator.toLowerCase()) ?? [])
        .map((lookup) => sourceFacts(lookup, source))
        .filter((facts): facts is Record<string, unknown> => facts !== null)
        .map(read))];

    return values.length > 1 ? values : null;
}

type Outcome = { text: string | null; changes: Change[] };

/** Corrects or removes one sentence, given what the checkers found in it. */
function repairSentence(sentence: string, found: Finding[], evidence: Evidence, recheck: (s: string) => Finding[]): Outcome {
    const changes: Change[] = [];
    const remove = (reason: Finding, kind: "removed" | "flagged" = "removed"): Outcome => ({ text: null, changes: [...changes.filter((c) => c.kind !== "corrected"), { ...reason, kind }] });
    let text = sentence;

    for (const finding of found) {
        const f = finding.text;
        let m: RegExpMatchArray | null = null;
        const figure = FIGURE_FINDING.find(([, pattern]) => (m = f.match(pattern)));

        if (figure && m) {
            const [kind] = figure;
            const spec = FIGURES[kind];
            const indicator = (m as RegExpMatchArray)[1];
            const claimed = (m as RegExpMatchArray)[2];
            const lookup = evidence.lookups.find((l) => l.indicator === indicator);
            const facts = sourceFacts(lookup, spec.source);
            const differ = disagreement(evidence, indicator, spec.source, spec.fact);

            if (differ) {
                return remove({ category: "indicator", text: `${indicator}: lookups in this conversation returned different ${spec.name} values (${differ.map((v) => `${v}${spec.unit}`).join(", ")}), so the stated ${claimed}${spec.unit} was removed rather than replaced.` }, "flagged");
            }

            if (!facts) return remove(finding);

            const actual = String(spec.fact(facts));
            text = replaceFirstNumber(text, FIGURE_IN_SENTENCE[kind], actual);
            changes.push({ kind: "corrected", category: "indicator", text: `${indicator}: ${spec.name} ${claimed}${spec.unit} → ${actual}${spec.unit}, from the ${spec.source === "otx" ? "OTX" : "AbuseIPDB"} result.` });
            continue;
        }

        if ((m = f.match(/^(.+?): the answer gives (\d+) VirusTotal detections(?: of \d+ engines)?, but the lookup returned/))) {
            const [, indicator, claimed] = m;
            const facts = sourceFacts(evidence.lookups.find((l) => l.indicator === indicator), "virustotal");
            const suspiciousOnly = /\bsuspicious\b/i.test(text) && !/\bmalicious\b/i.test(text);
            const read = (x: Record<string, unknown>) => Number((suspiciousOnly ? x.suspicious : x.malicious) ?? 0);
            const differ = disagreement(evidence, indicator, "virustotal", read);

            if (differ) {
                return remove({ category: "indicator", text: `${indicator}: lookups in this conversation returned different VirusTotal detection counts (${differ.join(", ")}), so the stated ${claimed} was removed rather than replaced.` }, "flagged");
            }

            if (!facts) return remove(finding);

            const actual = read(facts);
            const engines = typeof facts.engines === "number" ? String(facts.engines) : null;
            const ratio = /\b(\d{1,3})(\s*(?:\/|of|out of)\s*)(\d{1,3})\b/i;
            // The same number the checker read, never the engine total beside it.
            const quoted = detectionCount(text);

            if (!quoted) return remove(finding);

            const statedTotal = engineTotal(text);
            const claimedTotal = statedTotal && engines && String(statedTotal.value) !== engines ? ` of ${statedTotal.value}` : "";

            if (quoted.ratio) {
                text = text.replace(ratio, (_, _n, sep, total) => `${actual}${sep}${engines ?? total}`);
            } else {
                // The stated engine total first, so the detection count's position still holds.
                if (claimedTotal && statedTotal && statedTotal.index > quoted.index) {
                    text = text.slice(0, statedTotal.index) + text.slice(statedTotal.index).replace(/^\d{1,3}/, engines as string);
                }
                text = text.slice(0, quoted.index) + text.slice(quoted.index).replace(/^\d{1,3}/, String(actual));
            }
            changes.push({ kind: "corrected", category: "indicator", text: `${indicator}: VirusTotal detections ${claimed}${claimedTotal} → ${actual}${engines ? ` of ${engines} engines` : ""}, from the VirusTotal result.` });
            continue;
        }

        if ((m = f.match(/^(CVE-\d{4}-\d{4,7}): the answer states CVSS base score ([\d.]+), but the evidence shows ([\d.]+|no score)\.$/))) {
            const [, target, claimed] = m;
            const view = evidence.views.find((v) => v.target.toUpperCase() === target.toUpperCase());
            const conflict = view?.summary.correlations.items.find((item) => item.topic === "cvss" && item.classification === "conflict");

            if (conflict) {
                const values = conflict.values.map((v) => `${v.value} (${v.source})`).join(", ");
                return remove({ category: "vulnerability", text: `${target}: the sources disagree on the CVSS score (${values}), so the stated ${claimed} was removed rather than replaced.` }, "flagged");
            }

            const score = view?.summary.cvss.baseScore;

            if (score === null || score === undefined || CVSS_VERSIONS.has(claimed)) return remove(finding);

            const source = view?.summary.cvss.source;
            const attribution = source && !text.toLowerCase().includes(source.toLowerCase()) ? ` (${source})` : "";
            let first = true;

            text = text.replace(new RegExp(`(?<![\\d.:/])${claimed.replace(".", "\\.")}(?![\\d])`, "g"), () => {
                const out = first ? `${score}${attribution}` : String(score);
                first = false;
                return out;
            });
            changes.push({ kind: "corrected", category: "vulnerability", text: `${target}: CVSS base score ${claimed} → ${score}${source ? `, as ${source} scores it` : ""}, from the investigation.` });
            continue;
        }

        if ((m = f.match(/^(CVE-\d{4}-\d{4,7}): the answer states severity (\w+), but the evidence shows (.+)\.$/))) {
            const [, target, claimed] = m;
            const view = evidence.views.find((v) => v.target.toUpperCase() === target.toUpperCase());
            const conflict = view?.summary.correlations.items.find((item) => (item.topic === "severity" || item.topic === "cvss") && item.classification === "conflict");
            const severity = view?.summary.cvss.severity;

            if (conflict) {
                const values = conflict.values.map((v) => `${v.value} (${v.source})`).join(", ");
                return remove({ category: "vulnerability", text: `${target}: the sources disagree on severity (${values}), so the stated ${claimed} was removed rather than replaced.` }, "flagged");
            }

            if (!severity) return remove(finding);

            text = text.replace(new RegExp(`\\b${claimed}\\b`, "i"), (word) =>
                word === word.toUpperCase() ? severity.toUpperCase() : word[0] === word[0].toUpperCase() ? severity[0].toUpperCase() + severity.slice(1).toLowerCase() : severity.toLowerCase());
            changes.push({ kind: "corrected", category: "vulnerability", text: `${target}: severity ${claimed} → ${severity.toUpperCase()}${view?.summary.cvss.source ? `, as ${view.summary.cvss.source} rates it` : ""}, from the investigation.` });
            continue;
        }

        // Every other finding is an unsupported claim: the sentence goes.
        return remove(finding);
    }

    // A correction stands only if the corrected sentence now passes every check.
    const remaining = recheck(text);

    if (remaining.length > 0) {
        return remove({ category: remaining[0].category, text: `${remaining[0].text} The sentence could not be corrected from the evidence, so it was removed.` });
    }

    return { text, changes };
}

/** Repairs every sentence the checkers find wrong; other sentences are left exactly as written. */
export function repairAnswer(answer: string, evidence: Evidence): RepairResult {
    // The CVEs the whole answer is about, so a sentence is attributed as it is in the full answer.
    const context = cveContext(answer, evidence.views, evidence.turnTarget) || null;
    const lines = answer.split("\n");
    const labelled = hypothesisLines(lines);
    const changes: Change[] = [];

    const check = (sentence: string, lineIndex: number): Finding[] => [
        ...(context ? checkAnswer(context + sentence, evidence.views) : []).map((text) => ({ category: "vulnerability" as const, text })),
        ...checkIndicatorAnswer(sentence, evidence.lookups).map((text) => ({ category: "indicator" as const, text })),
        ...checkEmailAnswer(sentence, evidence.emails).map((text) => ({ category: "email" as const, text })),
        ...(labelled[lineIndex] ? [] : [...new Set(sentence.match(TECHNIQUE_ID) ?? [])].filter((id) => !evidence.techniques?.has(id)).map(techniqueFinding)),
    ];

    const out: string[] = [];
    // Each heading or label line, where it is in the output and how many lines it had under it.
    const sections: Array<{ at: number; line: string; under: number }> = [];

    lines.forEach((line, index) => {
        if (!line.trim()) {
            out.push(line);
            return;
        }

        if (LABEL_LINE.test(line) && !HAS_TECHNIQUE.test(line)) sections.push({ at: out.length, line, under: 0 });
        else if (sections.length > 0) sections[sections.length - 1].under += 1;

        const bullet = line.match(BULLET)?.[1] ?? "";
        const parts = line.slice(bullet.length).split(/(?<=[.!?;])(\s+)/);
        const kept: string[] = [];
        let changed = false;

        for (let i = 0; i < parts.length; i += 2) {
            const sentence = parts[i];
            const found = sentence.trim() ? check(sentence, index) : [];

            if (found.length === 0) {
                kept.push(sentence, parts[i + 1] ?? "");
                continue;
            }

            const result = repairSentence(sentence, found, evidence, (s) => check(s, index));
            changes.push(...result.changes);
            changed = true;
            if (result.text !== null) kept.push(result.text, parts[i + 1] ?? "");
        }

        const rebuilt = (bullet + kept.join("")).replace(/\s+$/, "");

        if (!changed) out.push(line);
        else if (rebuilt.trim() && !ONLY_LABEL.test(rebuilt)) out.push(rebuilt);
    });

    // A heading whose every line was removed goes too; one that was empty to begin with stays.
    for (let i = sections.length - 1; i >= 0; i--) {
        const { at, line, under } = sections[i];
        const end = sections[i + 1]?.at ?? out.length;

        if (out[at] === line && under > 0 && out.slice(at + 1, end).every((kept) => !kept.trim())) out.splice(at, 1);
    }

    return { text: out.join("\n").replace(/\n{3,}/g, "\n\n").trim(), changes };
}

/* ------------------------------ Indicator integrity ------------------------------ */

/*
 * QA Q8: the user's message and the lookup had 44d88612fea8a8f36de82e1278abb02f;
 * the answer also carried 44d88612fea808f36de82e1278abb02f, one character off.
 * Every indicator in an answer (MD5, SHA-1, SHA-256, IPv4, IPv6, domain, URL)
 * is compared, normalised, with the indicators the user gave and the tools
 * returned in the conversation:
 *
 *   - an exact match (defanged or not, any case) is left exactly as written;
 *   - a hash within two characters of exactly one known hash of the same type
 *     is replaced with that hash as the user gave it: no real file is that
 *     close to another by chance;
 *   - an address, domain or URL that close to a known one is flagged, never
 *     replaced: a nearby address or a lookalike domain is often a real,
 *     different thing; so is a hash close to two or more known hashes;
 *   - a value close to nothing known is left alone: it may be the user's own.
 */

export type IndicatorKind = "md5" | "sha1" | "sha256" | "ipv4" | "ipv6" | "domain" | "url";

type Token = { raw: string; index: number; kind: IndicatorKind; norm: string };

export type KnownIndicator = { exact: string; kind: IndicatorKind; fromUser: boolean };
export type KnownIndicators = Map<string, KnownIndicator>;

// A backslash is never part of a URL: in JSON text it escapes the quote that ends one.
const URL_TOKEN = /\b(?:hxxps?|https?|ftp|fxp)(?:\[:\]|:)\/\/[^\s<>"'`|\\]+/gi;
const HASH_TOKEN = /(?<![a-z0-9])(?:[a-f0-9]{64}|[a-f0-9]{40}|[a-f0-9]{32})(?![a-z0-9])/gi;
const DOT = String.raw`(?:\.|\[\.\]|\(\.\)|\{\.\}|\[dot\])`;
const OCTET = "(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)";
const IPV4_TOKEN = new RegExp(`(?<![\\w.])${OCTET}(?:${DOT}${OCTET}){3}(?![\\w]|\\.\\d|\\[\\.\\]\\d)`, "gi");
const IPV6_TOKEN = /(?<![\w:.])[a-f0-9]{0,4}(?::[a-f0-9]{0,4}){2,7}(?![\w:])/gi;
const DOMAIN_TOKEN = new RegExp(`(?<![\\w.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?${DOT})+(?:[a-z]{2,24}|xn--[a-z0-9-]+)(?![\\w-]|\\.[a-z0-9])`, "gi");
const FILE_EXTENSIONS = new Set(["exe", "dll", "js", "ts", "py", "ps1", "sh", "bat", "cmd", "vbs", "hta", "lnk", "msi", "iso", "zip", "rar", "7z", "txt", "pdf", "doc", "docx", "xls", "xlsx", "xlsm", "ppt", "pptx", "json", "md", "html", "htm", "php", "asp", "aspx", "jsp", "png", "jpg", "jpeg", "gif", "log", "csv", "xml", "yml", "yaml", "eml", "img", "tmp", "dat", "bin", "jar", "apk"]);
const LOOKALIKE_CONTEXT = /\b(?:impersonat\w*|typo-?squat\w*|look-?alike|mimic\w*|spoof\w*|imitat\w*|masquerad\w*|homoglyph\w*|resembl\w*|fake|clone\w*|legitimate|genuine|real|official)\b/i;

const HASH_LENGTHS: Record<number, IndicatorKind> = { 32: "md5", 40: "sha1", 64: "sha256" };

function normalizeUrl(raw: string): string | null {
    try {
        const url = new URL(refang(raw));
        if (!/^(https?|ftp):$/.test(url.protocol)) return null;
        url.hash = "";
        url.username = "";
        url.password = "";
        return url.toString();
    } catch {
        return null;
    }
}

/** Trailing punctuation and unbalanced closing brackets belong to the sentence, not the URL. */
function trimUrl(raw: string): string {
    let value = raw.replace(/[.,;:!?*_]+$/, "");

    while (/[)\]]$/.test(value) && (value.match(/[([]/g) ?? []).length < (value.match(/[)\]]/g) ?? []).length) {
        value = value.slice(0, -1).replace(/[.,;:!?*_]+$/, "");
    }

    return value;
}

/** Every indicator in a text, with its position and normalised form. */
export function indicatorTokens(text: string): Token[] {
    const tokens: Token[] = [];
    let masked = text;

    for (const match of text.matchAll(URL_TOKEN)) {
        const raw = trimUrl(match[0]);
        const norm = normalizeUrl(raw);

        if (norm) tokens.push({ raw, index: match.index, kind: "url", norm });
        masked = masked.slice(0, match.index) + " ".repeat(match[0].length) + masked.slice(match.index + match[0].length);
    }

    for (const match of masked.matchAll(HASH_TOKEN)) {
        tokens.push({ raw: match[0], index: match.index, kind: HASH_LENGTHS[match[0].length], norm: match[0].toLowerCase() });
    }

    for (const match of masked.matchAll(IPV4_TOKEN)) {
        tokens.push({ raw: match[0], index: match.index, kind: "ipv4", norm: refang(match[0]).replace(/\[\.\]|\(\.\)|\{\.\}|\[dot\]/gi, ".") });
    }

    for (const match of masked.matchAll(IPV6_TOKEN)) {
        const canonical = match[0].length >= 6 && /[a-f]|::/i.test(match[0]) ? canonicalIpv6(match[0]) : null;
        if (canonical) tokens.push({ raw: match[0], index: match.index, kind: "ipv6", norm: canonical });
    }

    for (const match of masked.matchAll(DOMAIN_TOKEN)) {
        const norm = refang(match[0]).replace(/\[\.\]|\(\.\)|\{\.\}|\[dot\]/gi, ".").toLowerCase().replace(/\.$/, "");
        if (!FILE_EXTENSIONS.has(norm.split(".").at(-1) ?? "")) tokens.push({ raw: match[0], index: match.index, kind: "domain", norm });
    }

    return tokens.sort((a, b) => a.index - b.index);
}

/** Adds a text's indicators to the known set; the user's own form of a value wins over a tool's. */
export function addKnownIndicators(known: KnownIndicators, text: string, fromUser: boolean, limit = 2000): void {
    for (const token of indicatorTokens(text)) {
        const entries: Array<[string, KnownIndicator]> = [[token.norm, { exact: token.raw, kind: token.kind, fromUser }]];

        // A URL's host is known too, so the answer may name it on its own.
        if (token.kind === "url") {
            const host = new URL(token.norm).hostname.replace(/^\[|\]$/g, "");
            const kind: IndicatorKind = /^\d+(?:\.\d+){3}$/.test(host) ? "ipv4" : host.includes(":") ? "ipv6" : "domain";
            entries.push([host, { exact: host, kind, fromUser: false }]);
        }

        for (const [norm, entry] of entries) {
            const existing = known.get(norm);

            if (!existing || (entry.fromUser && !existing.fromUser)) {
                if (!existing && known.size >= limit) return;
                known.set(norm, entry);
            }
        }
    }
}

function hamming(a: string, b: string): number {
    let d = 0;
    for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) d += 1;
    return d;
}

function levenshtein(a: string, b: string): number {
    const row = Array.from({ length: b.length + 1 }, (_, i) => i);

    for (let i = 1; i <= a.length; i++) {
        let prev = row[0];
        row[0] = i;
        for (let j = 1; j <= b.length; j++) {
            const temp = row[j];
            row[j] = Math.min(row[j] + 1, row[j - 1] + 1, prev + (a[i - 1] === b[j - 1] ? 0 : 1));
            prev = temp;
        }
    }

    return row[b.length];
}

const isHash = (kind: IndicatorKind) => kind === "md5" || kind === "sha1" || kind === "sha256";

/** Two adjacent characters swapped, as in "evil.cmo". */
function swapped(a: string, b: string): boolean {
    if (a.length !== b.length) return false;
    const diff = [...a].flatMap((c, i) => (c === b[i] ? [] : [i]));
    return diff.length === 2 && diff[1] === diff[0] + 1 && a[diff[0]] === b[diff[1]] && a[diff[1]] === b[diff[0]];
}

/*
 * Close enough to be a copy of a known value gone wrong, and not plausibly a
 * different real one: a hash two characters off; an address with one octet
 * changed by a slip; a domain one character off or with two swapped (so
 * gitlab.com is not mistaken for github.com); a URL or IPv6 address, long
 * enough that two characters off is still a copy.
 */
function near(token: Token, entry: KnownIndicator, norm: string): boolean {
    if (entry.kind !== token.kind) return false;
    if (isHash(token.kind)) return hamming(norm, token.norm) <= 2;

    if (token.kind === "ipv4") {
        const a = norm.split(".");
        const b = token.norm.split(".");
        const changed = a.flatMap((octet, i) => (octet === b[i] ? [] : [i]));
        return changed.length === 1 && levenshtein(a[changed[0]], b[changed[0]]) <= 2;
    }

    if (token.kind === "domain") {
        return Math.min(norm.length, token.norm.length) >= 6 && (levenshtein(norm, token.norm) <= 1 || swapped(norm, token.norm));
    }

    return Math.abs(norm.length - token.norm.length) <= 2 && levenshtein(norm, token.norm) <= 2;
}

/** Spans inside code (fenced blocks and inline), where a note would break the code. */
export function codeSpans(text: string): Array<[number, number]> {
    const spans: Array<[number, number]> = [];
    for (const match of text.matchAll(/```[\s\S]*?(?:```|$)|`[^`\n]+`/g)) spans.push([match.index, match.index + match[0].length]);
    return spans;
}

export const UNVERIFIED_MARK = "(⚠ not an exact match for any indicator you gave or a tool returned)";

/*
 * SOC rerun s14 (2026-12-27): the answer shortened the attachment's SHA-256 to
 * "275a…fc695ec2ef..." where the hash reads "…fc695ec2fe…", two characters
 * swapped. A shortened hash (8 or more hex characters, at least one a digit,
 * before an ellipsis, optionally with a tail after it) is compared with the
 * known hashes' start and end: a correct abbreviation is left alone; one
 * within two characters of exactly one known hash becomes that full hash;
 * one close to several is flagged; one close to nothing is left alone.
 */
const SHORT_HASH_TOKEN = /(?<![a-z0-9])([a-f0-9]{8,63})(?:\.{3}|…)([a-f0-9]{4,56})?(?![a-z0-9])/gi;

type ShortHash = { raw: string; index: number; head: string; tail: string };

function shortHashes(text: string): ShortHash[] {
    const urls = [...text.matchAll(URL_TOKEN)].map((m) => [m.index, m.index + m[0].length] as const);
    const out: ShortHash[] = [];

    for (const match of text.matchAll(SHORT_HASH_TOKEN)) {
        const head = match[1].toLowerCase();
        const tail = (match[2] ?? "").toLowerCase();

        if (!/\d/.test(head + tail) || urls.some(([start, end]) => match.index >= start && match.index < end)) continue;
        out.push({ raw: match[0], index: match.index, head, tail });
    }

    return out;
}

/** Characters that differ between a shortened hash and a full one, or null when the full one is too short to be it. */
function shortDistance(short: ShortHash, full: string): number | null {
    if (short.head.length + short.tail.length >= full.length) return null;
    return hamming(short.head, full.slice(0, short.head.length)) + (short.tail ? hamming(short.tail, full.slice(-short.tail.length)) : 0);
}

export type IntegrityResult = { text: string; changes: Change[] };

/** Where a mark after an indicator goes: past the end of a markdown link target, so the link still works. */
function afterLinkTarget(text: string, start: number, end: number): number {
    if (!/\]\(<?$/.test(text.slice(Math.max(0, start - 3), start))) return end;

    let at = end;
    if (text[at] === ">") at++;
    return text[at] === ")" ? at + 1 : end;
}

export function checkIndicatorIntegrity(answer: string, known: ReadonlyMap<string, KnownIndicator> | undefined): IntegrityResult {
    const changes: Change[] = [];

    if (!known || known.size === 0) return { text: answer, changes };

    const code = codeSpans(answer);
    const edits: Array<{ index: number; length: number; text: string }> = [];
    const entries = [...known.entries()];

    for (const token of indicatorTokens(answer)) {
        const markAt = afterLinkTarget(answer, token.index, token.index + token.raw.length);
        if (known.has(token.norm) || answer.startsWith(` ${UNVERIFIED_MARK}`, markAt)) continue;

        const matches = entries.filter(([norm, entry]) => near(token, entry, norm));

        if (matches.length === 0) continue;

        const lineStart = answer.lastIndexOf("\n", token.index) + 1;
        const lineEnd = answer.indexOf("\n", token.index);
        const line = answer.slice(lineStart, lineEnd === -1 ? undefined : lineEnd);

        // A sentence about a lookalike names the real domain on purpose.
        if ((token.kind === "domain" || token.kind === "url") && LOOKALIKE_CONTEXT.test(line)) continue;

        if (isHash(token.kind) && matches.length === 1) {
            const [norm, entry] = matches[0];
            const off = hamming(token.norm, norm);
            edits.push({ index: token.index, length: token.raw.length, text: entry.exact });
            changes.push({ kind: "corrected", category: "indicator", text: `${token.raw} → ${entry.exact}: ${off} character${off > 1 ? "s" : ""} off the ${token.kind.toUpperCase()} ${entry.fromUser ? "you gave" : "a tool returned"}.` });
            continue;
        }

        const inCode = code.some(([start, end]) => token.index >= start && token.index < end);

        if (!inCode) edits.push({ index: markAt, length: 0, text: ` ${UNVERIFIED_MARK}` });
        changes.push({
            kind: "flagged",
            category: "indicator",
            text: `${token.raw} is close to ${matches.length === 1 ? matches[0][1].exact : `${matches.length} known indicators`} but matches none exactly; left as written for you to check.`,
        });
    }

    const hashes = entries.filter(([, entry]) => isHash(entry.kind));

    for (const short of hashes.length ? shortHashes(answer) : []) {
        const end = short.index + short.raw.length;

        // Already handled as a full-length hash, or already marked.
        if (edits.some((e) => e.index < end && short.index < e.index + Math.max(e.length, 1)) || answer.startsWith(` ${UNVERIFIED_MARK}`, end)) continue;

        const scored = hashes.map(([norm, entry]) => ({ entry, off: shortDistance(short, norm) })).filter((s): s is { entry: KnownIndicator; off: number } => s.off !== null);

        if (scored.some((s) => s.off === 0)) continue;

        const close = scored.filter((s) => s.off <= 2);

        if (close.length === 1) {
            const { entry, off } = close[0];
            edits.push({ index: short.index, length: short.raw.length, text: entry.exact });
            changes.push({ kind: "corrected", category: "indicator", text: `${short.raw} → ${entry.exact}: the shortened ${entry.kind.toUpperCase()} had ${off} character${off > 1 ? "s" : ""} different from the one ${entry.fromUser ? "you gave" : "a tool returned"}.` });
        } else if (close.length > 1) {
            const inCode = code.some(([start, stop]) => short.index >= start && short.index < stop);

            if (!inCode) edits.push({ index: end, length: 0, text: ` ${UNVERIFIED_MARK}` });
            changes.push({ kind: "flagged", category: "indicator", text: `${short.raw} is close to ${close.length} known hashes but matches none exactly; left as written for you to check.` });
        }
    }

    let text = answer;

    for (const edit of edits.sort((a, b) => b.index - a.index)) {
        text = text.slice(0, edit.index) + edit.text + text.slice(edit.index + edit.length);
    }

    return { text, changes };
}

/* ------------------------------ The note ------------------------------ */

const NOTE_LIMIT = 8;

/** The note under a changed answer: every change, so the reader sees what the check did. */
export function changeNote(changes: ReadonlyArray<Pick<Change, "kind" | "text">>): string {
    if (changes.length === 0) return "";

    const label: Record<Change["kind"], string> = { corrected: "Corrected", removed: "Removed", flagged: "Flagged" };
    const lines = changes.slice(0, NOTE_LIMIT).map((change) => `-# ${label[change.kind]}: ${change.text.replace(/\s+/g, " ").trim()}`);

    if (changes.length > NOTE_LIMIT) lines.push(`-# …and ${changes.length - NOTE_LIMIT} more, in the accuracy log.`);

    return `\n\n-# 🔎 ThreatIntel evidence check changed this answer to match the tool results:\n${lines.join("\n")}`;
}
