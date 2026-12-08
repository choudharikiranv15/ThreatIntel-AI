/**
 * The activity report's text (roadmap phase 3): deterministic, linked to its
 * records, and silent about sections whose data does not exist yet.
 */

import { activityReport, renderReport } from "../src/report/weekly.js";

const failures: string[] = [];
const assert = (condition: boolean, message: string) => { if (!condition) failures.push(message); };

const rows: Record<string, unknown[]> = {
    "GROUP BY priority": [{ priority: "P1", n: 2 }, { priority: "P3", n: 5 }],
    "state_reason = 'listed in the CISA KEV digest'": [{ n: 9 }],
    "priority IN ('P1', 'P2')": [{ priority: "P1", title: "PAN-OS [critical] flaw", url: "https://security.paloaltonetworks.com/CVE-2024-3400", cves: ["CVE-2024-3400"] }],
    "FROM public.watchlist": [{ n: 4 }],
    "FROM public.watch_events": [{ n: 1, targets: ["CVE-2024-3094"] }],
    "count(DISTINCT target)": [{ total: 6, targets: 3 }],
    "GROUP BY target": [{ target: "CVE-2024-3400", n: 3 }],
    "FROM public.indicator_lookups": [{ lookups: 12, indicators: 10, reported: 4 }],
};

const fake = (missing: string[] = []) => async <T>(text: string): Promise<{ rows: T[] }> => {
    if (missing.some((table) => text.includes(table))) throw new Error(`relation "${missing[0]}" does not exist`);
    const key = Object.keys(rows).find((k) => text.includes(k));
    if (text.includes("FROM public.analyst_feedback")) return { rows: [{ fp: 2, confirmed: 1 }] as T[] };
    if (text.includes("FROM public.answer_checks")) return { rows: [{ outcome: "clean", n: 20 }, { outcome: "revision_requested", n: 2 }] as T[] };
    if (text.includes("FROM public.service_events")) return { rows: [{ total: 15, failed: 1, within: 9 }] as T[] };
    return { rows: (key ? rows[key] : []) as T[] };
};

const now = new Date("2026-11-28T12:00:00Z");
const owner = await activityReport(7, true, fake(), now);
assert(owner.text.startsWith("**ThreatIntel activity report, 2026-11-21 to 2026-11-28** (7 days)"), owner.text.split("\n")[0]!);
assert(owner.text.includes("**Threat feed:** 7 posts (P1 2, P2 0, P3 5), plus 9 exploited vulnerabilities outside our scope in the KEV digest."), "feed line");
assert(owner.text.includes("- P1 [PAN-OS critical flaw](<https://security.paloaltonetworks.com/CVE-2024-3400>) (CVE-2024-3400)"), `linked highlight without brackets: ${owner.text}`);
assert(owner.text.includes("[CVE-2024-3400](<https://nvd.nist.gov/vuln/detail/CVE-2024-3400>) (3)"), "investigated CVEs link to NVD");
assert(owner.text.includes("12 lookups of 10 indicators; 4 were reported") && owner.text.includes("2 false-positive marks, 1 confirmations"), "lookups and feedback");
assert(owner.text.includes("22 answers checked against evidence; 2 drafts needed correcting") && owner.text.includes("15 AI answers, 1 failed, 9 within 90 seconds"), "owner sections");
assert(renderReport(owner) === owner.text, "the same records always give the same text");

const analyst = await activityReport(7, false, fake(), now);
assert(!analyst.text.includes("Answer accuracy") && !analyst.text.includes("Service health") && analyst.accuracy === undefined, "owner sections are left out for analysts");

const early = await activityReport(7, true, fake(["analyst_feedback", "service_events"]), now);
assert(early.feedback === null && early.health === null && !early.text.includes("Analyst feedback") && !early.text.includes("Service health"), "a missing table leaves its section out, never shows zero");
assert((await activityReport(400, false, fake(), now)).period.days === 31, "at most 31 days");
console.log("✓ the report text is deterministic, linked, and leaves out what it cannot count");

if (failures.length > 0) {
    console.error("\n❌ Activity report logic tests FAILED\n");
    for (const failure of failures) console.error(`  - ${failure}`);
    process.exitCode = 1;
} else {
    console.log("\nActivity report logic tests PASSED");
}
