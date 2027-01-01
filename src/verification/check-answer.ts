import type { InvestigationView } from "../tool-result.js";
import { vendorRowsFor, type ProductRow } from "./evidence-cache.js";
import { checkProductClaims } from "./product-claims.js";
import { verifyCvssClaim, verifyKevClaim } from "./verify-claim.js";

/*
 * Deterministic check of the LLM's final answer against the investigation
 * results it was given. It only grades concrete, checkable claims (CVE ids,
 * CVSS score, severity, KEV state, version numbers). It is a floor against
 * fabrication, not a proof that the reasoning is correct.
 */

const CVE_PATTERN = /\bCVE-\d{4}-\d{4,}\b/gi;

const CVSS_SCORE_PATTERN =
    /\b(?:cvss|base\s+score)\b[^a-z0-9]*(?:(?:base\s+)?score\b)?[^a-z0-9]*(?:(?:of|is|was)\b)?[^a-z0-9]*(\d{1,2}(?:\.\d+)?)(?!\d|\.\d)/gi;

const SEVERITY_PATTERN =
    /\bseverity\b[^a-z0-9]*(?:(?:is|of|rating|level)\b[^a-z0-9]*)*(critical|high|medium|low)\b/i;

const VERSION_CONTEXT_PATTERN =
    /\b(?:affected|vulnerable|fixed|patched|versions?|upgrade|update\s+to)\b/i;

const VERSION_PATTERN = /\b\d+\.\d+\.\d+(?:\.\d+)*\b/g;

const KEV_PATTERN = /\bkev\b|known exploited vulnerabilit/i;

const KEV_UNCERTAIN_PATTERN =
    /\b(?:if|whether|would|unknown|unavailable|could\s+not|cannot)\b/i;

const KEV_NEGATIVE_PATTERN =
    /\b(?:not|isn't|aren't|wasn't|absent|absence|no)\b/i;

const KEV_POSITIVE_PATTERN =
    /\b(?:listed|included|added|present|appears)\b/i;

/* A segment correcting a claim repeats it; that is not asserting it. */
const REJECTED_CLAIM_PATTERN =
    /\b(?:incorrect|inaccurate|wrong|false|claimed|claims?|contradict\w*|rather\s+than|instead\s+of|not\s+correct|not\s+accurate)\b/i;

const NO_CONFLICT_PATTERN =
    /\bno\s+(?:conflicts?|disagreements?)\b/i;

const SOURCES_AGREE_PATTERN =
    /\bsources?\s+(?:all\s+|fully\s+)?agree\b|\bfully\s+agree\b/i;

/* Limits an agreement claim to what it is about, when it says. */
const AGREEMENT_TOPICS: [string, RegExp][] = [
    ["cvss", /\b(?:cvss|score)\b/i],
    ["severity", /\b(?:severity|rating)\b/i],
    ["exploitation", /\b(?:kev|exploit\w*)\b/i],
    ["vendor_assessment", /\b(?:vendor|products?)\b/i],
    ["fixed_version", /\b(?:fix\w*|patch\w*)\b/i],
];

const ALL_VENDOR_PRODUCTS_PATTERN =
    /(?<!\bnot\s)\b(?:all|every)\b[^.]*\bred\s*hat\b[^.]*\b(?:products?|packages?)\b[^.]*?\b(not\s+affected|unaffected|not\s+vulnerable|affected|vulnerable|fixed)\b/i;

const VENDOR_PRODUCTS_ALL_PATTERN =
    /\bred\s*hat\b[^.]*\b(?:products?|packages?)\b[^.]*?\b(?:are|is)\s+all\s+(not\s+affected|unaffected|not\s+vulnerable|affected|vulnerable|fixed)\b/i;

const NO_VENDOR_PRODUCTS_PATTERN =
    /\bno\s+(?:[\w-]+\s+){0,2}red\s*hat\b[^.]*\b(?:products?|packages?)\b[^.]*\b(?:affected|vulnerable)\b/i;

const FRESH_RETRIEVAL_PATTERN =
    /\b(?:just|freshly|newly)\s+(?:retrieved|fetched|pulled|obtained|checked|queried)\b|\bretrieved\s+just\s+now\b/i;

export function claimsFreshRetrieval(answer: string): boolean {
    return FRESH_RETRIEVAL_PATTERN.test(answer);
}

function findCves(text: string): string[] {
    return Array.from(
        new Set(
            (text.match(CVE_PATTERN) ?? []).map((id) => id.toUpperCase()),
        ),
    );
}

/* Version numbers and vector strings must not be mistaken for scores. */
function withoutCvssVersions(text: string): string {
    return text
        .replace(/CVSS:\d\.\d\/\S+/gi, " ")
        .replace(/\bversion\s+\d(?:\.\d)?\b/gi, " ")
        .replace(/\bv\s*\d(?:\.\d)?\b/gi, " ")
        .replace(/\bcvss\s+(?:2\.0|3\.0|3\.1|4\.0)\b/gi, "cvss");
}

function kevClaim(segment: string): boolean | null {
    if (
        !KEV_PATTERN.test(segment) ||
        KEV_UNCERTAIN_PATTERN.test(segment)
    ) {
        return null;
    }

    if (KEV_NEGATIVE_PATTERN.test(segment)) {
        return false;
    }

    return KEV_POSITIVE_PATTERN.test(segment) ? true : null;
}

/* A sweeping claim about Red Hat products, checked against every row's status. */
function checkVendorClaim(
    segment: string,
    view: InvestigationView,
    findings: Set<string>,
): void {
    const counts = view.summary.vendorImpact.statusCounts;
    const count = (status: string) => counts[status] ?? 0;
    const { total } = view.summary.vendorImpact;

    const all =
        segment.match(ALL_VENDOR_PRODUCTS_PATTERN)?.[1] ??
        segment.match(VENDOR_PRODUCTS_ALL_PATTERN)?.[1];

    const none = NO_VENDOR_PRODUCTS_PATTERN.test(segment);

    if (!all && !none) {
        return;
    }

    const breakdown = JSON.stringify(counts);

    if (total === 0) {
        findings.add(
            `${view.target}: the answer makes a claim about all Red Hat products, but no Red Hat assessment was retrieved.`,
        );

        return;
    }

    const claimed = all?.toLowerCase().replace(/\s+/g, " ");

    const exceptions = none
        ? count("affected") + count("fixed") + count("unknown")
        : claimed === "fixed"
            ? total - count("fixed")
            : claimed === "affected" || claimed === "vulnerable"
                ? count("not_affected") + count("unknown")
                : total - count("not_affected");

    if (exceptions > 0) {
        findings.add(
            `${view.target}: the answer makes a claim about all Red Hat products, but ${exceptions} of ${total} rows do not support it (${breakdown}).`,
        );
    }
}

function checkAgreementClaim(
    segment: string,
    view: InvestigationView,
    findings: Set<string>,
): void {
    const { items, omitted } = view.summary.correlations;

    if (
        NO_CONFLICT_PATTERN.test(segment) &&
        items.some((item) => item.classification === "conflict")
    ) {
        findings.add(
            `${view.target}: the answer says there is no conflict, but the evidence records an unresolved conflict.`,
        );
    }

    if (!SOURCES_AGREE_PATTERN.test(segment)) {
        return;
    }

    const topics = AGREEMENT_TOPICS
        .filter(([, pattern]) => pattern.test(segment))
        .map(([topic]) => topic);

    const relevant = topics.length > 0
        ? items.filter((item) => topics.includes(item.topic))
        : items;

    const supported =
        omitted === 0 &&
        relevant.length > 0 &&
        relevant.every((item) => item.classification === "agreement");

    if (!supported) {
        findings.add(
            `${view.target}: the answer says the sources agree, but the comparisons do not establish that. Report their classifications instead.`,
        );
    }
}

function checkSegment(
    segment: string,
    view: InvestigationView,
    findings: Set<string>,
): void {
    const { target, summary, facts } = view;
    const factProvenance = facts;
    const text = withoutCvssVersions(segment);

    for (const match of text.matchAll(CVSS_SCORE_PATTERN)) {
        const baseScore = Number(match[1]);

        if (baseScore > 10) {
            continue;
        }

        const { state } = verifyCvssClaim({
            claim: { baseScore },
            observed: summary.cvss,
            factProvenance,
        });

        // Reporting another source's score from a known conflict is accurate.
        const reportedConflict = summary.correlations.items.some(
            (correlation) =>
                correlation.topic === "cvss" &&
                correlation.values.some((item) => item.value === baseScore),
        );

        if (state !== "confirmed" && !reportedConflict) {
            findings.add(
                `${target}: the answer states CVSS base score ${baseScore}, but the evidence shows ${summary.cvss.baseScore ?? "no score"}.`,
            );
        }
    }

    // Red Hat publishes its own severity scale, separate from CVSS.
    const severity = /red\s*hat/i.test(segment)
        ? null
        : text.match(SEVERITY_PATTERN)?.[1];

    if (severity) {
        const { state } = verifyCvssClaim({
            claim: { severity },
            observed: summary.cvss,
            factProvenance,
        });

        if (state !== "confirmed") {
            findings.add(
                `${target}: the answer states severity ${severity.toUpperCase()}, but the evidence shows ${summary.cvss.severity ?? "no severity"}.`,
            );
        }
    }

    checkAgreementClaim(segment, view, findings);
    checkVendorClaim(segment, view, findings);

    // Product claims are checked against every row when the full rows are
    // available, and otherwise against the rows the tool result showed.
    const cached = vendorRowsFor(view.target);

    const rows: ProductRow[] = cached ?? view.summary.vendorImpact.items.map((item) => ({
        productName: item.product,
        packageName: item.package,
        status: item.status as ProductRow["status"],
        cpe: null,
    }));

    for (const finding of checkProductClaims(
        view.target,
        segment,
        view.summary.vendorImpact.total === 0 ? [] : rows,
        cached !== undefined || view.summary.vendorImpact.omitted === 0,
    )) {
        findings.add(finding);
    }

    const listed = kevClaim(segment);

    if (listed !== null) {
        const { state } = verifyKevClaim({
            claim: { listed },
            observed: summary.kevStatus,
            factProvenance,
        });

        if (state !== "confirmed") {
            findings.add(
                `${target}: the answer states CISA KEV ${listed ? "listed" : "not listed"}, but the evidence shows ${summary.kevStatus}.`,
            );
        }
    }
}

export function mentionsInvestigated(
    answer: string,
    views: InvestigationView[],
): boolean {
    const targets = new Set(
        views.map((view) => view.target.toUpperCase()),
    );

    return findCves(answer).some((id) => targets.has(id));
}

export function checkAnswer(
    answer: string,
    views: InvestigationView[],
): string[] {
    const viewsByTarget = new Map(
        views.map((view) => [view.target.toUpperCase(), view]),
    );

    const answerCves = findCves(answer);

    const relevant = answerCves.filter((id) => viewsByTarget.has(id));

    const findings = new Set<string>();

    const evidenceText = JSON.stringify(views).toUpperCase();

    // With evidence retrieved, a CVE found in none of it is reported whatever
    // else the answer is about: an answer naming only an invented CVE is not
    // outside this check (retest 2027-01-01, E07).
    if (views.length > 0) {
        for (const id of answerCves) {
            if (!evidenceText.includes(id)) {
                findings.add(
                    `${id} is mentioned in the answer but does not appear in any retrieved evidence.`,
                );
            }
        }
    }

    // Claims about a CVE are graded only against that CVE's own evidence.
    if (relevant.length === 0) {
        return Array.from(findings);
    }

    for (const segment of answer.split(/\n|(?<=[.!?;])\s+/)) {
        if (REJECTED_CLAIM_PATTERN.test(segment)) {
            continue;
        }

        for (const version of segment.match(VERSION_PATTERN) ?? []) {
            if (
                VERSION_CONTEXT_PATTERN.test(segment) &&
                !evidenceText.includes(version)
            ) {
                findings.add(
                    `Version ${version} is stated in the answer but does not appear in the retrieved evidence.`,
                );
            }
        }

        // Claims are attributed to the CVE named in the segment. With several
        // investigated CVEs and none named, attribution would be a guess.
        const segmentCves = findCves(segment);

        const owner =
            segmentCves.length === 1
                ? segmentCves[0]
                : segmentCves.length === 0 && relevant.length === 1
                    ? relevant[0]
                    : null;

        const view = owner ? viewsByTarget.get(owner) : undefined;

        if (view) {
            checkSegment(segment, view, findings);
        }
    }

    return Array.from(findings);
}
