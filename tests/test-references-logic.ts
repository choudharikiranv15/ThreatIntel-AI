/*
 * To-do item 3: a CVE answer's sources and links grouped by category, by code,
 * at delivery: NVD record, vendor advisory, CISA KEV, FIRST EPSS, remediation
 * and technical research.
 */
import fs from "node:fs";
import path from "node:path";

import { viewFromResult, type InvestigationView } from "../src/tool-result.js";
import type { InvestigationResult } from "../src/types.js";
import { registerAnswerGate } from "../src/verification/answer-gate.js";
import { referencesFor, rememberReferences } from "../src/verification/evidence-cache.js";
import { EXPLOITATION_HEADING } from "../src/verification/exploitation-block.js";
import { linkLabel, listedReferences, referenceGroup, REFERENCES_HEADING, referencesSection, withReferences } from "../src/verification/references.js";

const failures: string[] = [];
const assert = (condition: unknown, message: string) => { if (!condition) failures.push(message); };

const result = JSON.parse(fs.readFileSync(path.join(process.cwd(), "tests/fixtures/cve/log4shell-result.json"), "utf8")) as InvestigationResult;
const log4shell = viewFromResult(result);
const variant = (summary: Partial<InvestigationView["summary"]>, providerResults = log4shell.providerResults, evidence = log4shell.evidence): InvestigationView =>
    ({ ...log4shell, summary: { ...log4shell.summary, ...summary }, providerResults, evidence });

{
    // NVD's tags decide first.
    assert(referenceGroup({ url: "https://logging.apache.org/log4j/2.x/security.html", tags: ["Mitigation", "Vendor Advisory"] }) === "vendor", "Vendor Advisory tag");
    assert(referenceGroup({ url: "https://example.org/x", tags: ["Patch", "Third Party Advisory"] }) === "remediation", "Patch tag");
    assert(referenceGroup({ url: "https://example.org/x", tags: ["Release Notes"] }) === "remediation", "Release Notes tag");
    assert(referenceGroup({ url: "http://packetstormsecurity.com/files/1/x.html", tags: ["Exploit", "Patch"] }) === "research", "exploit code is research, even tagged Patch");
    assert(referenceGroup({ url: "https://www.kb.cert.org/vuls/id/930724", tags: ["Third Party Advisory", "US Government Resource"] }) === "research", "a CERT note is research");
    // Without tags, the address.
    assert(referenceGroup({ url: "https://github.com/apache/logging-log4j2/pull/608" }) === "remediation", "a pull request");
    assert(referenceGroup({ url: "https://github.com/x/y/commit/abc123" }) === "remediation", "a commit");
    assert(referenceGroup({ url: "https://tools.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-apache-log4j-qRuKNEbd" }) === "vendor", "a Cisco advisory");
    assert(referenceGroup({ url: "https://www.oracle.com/security-alerts/alert-cve-2021-44228.html" }) === "vendor", "an Oracle alert");
    assert(referenceGroup({ url: "https://www.debian.org/security/2021/dsa-5020" }) === "vendor", "a Debian advisory");
    assert(referenceGroup({ url: "https://support.apple.com/kb/HT213189" }) === "vendor", "an Apple note");
    assert(referenceGroup({ url: "http://www.openwall.com/lists/oss-security/2021/12/10/1" }) === "research", "a mailing list post");
    assert(referenceGroup({ url: "https://twitter.com/someone/status/1" }) === "research", "anything else is research");
    console.log("✓ Groups: NVD's tags first (Vendor Advisory, Patch, Mitigation, Release Notes, Exploit), then the link's address");
}

{
    const groups = listedReferences([
        { references: [
            { url: "http://example.org/advisory/1" },
            { url: "https://example.org/advisory/1/" },
            { url: "https://example.org/r" },
            { url: "javascript:alert(1)" },
            { url: "https://evil.example/a)b" },
            { url: "https://x.example/a b" },
            { url: "https://x.example/long... [truncated]" },
            { url: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2024-3400" },
        ] },
        { references: { items: [{ url: "https://y.example/commit/1" }], total: 4, omitted: 3 } },
        { references: "not a list" },
    ]);
    assert(JSON.stringify(groups) === JSON.stringify({ vendor: ["https://example.org/advisory/1/"], remediation: ["https://y.example/commit/1"], research: ["https://example.org/r"] }), `each address once, https first, unsafe ones and the KEV catalog (its own line) dropped, capped lists read: ${JSON.stringify(groups)}`);
    assert(linkLabel("https://github.com/apache/logging-log4j2/pull/608") === "github.com/apache/logging-log4j2", `label: ${linkLabel("https://github.com/apache/logging-log4j2/pull/608")}`);
    assert(linkLabel("https://www.debian.org/security/2021/dsa-5020") === "www.debian.org/security/2021", "label keeps two path parts");
    assert(linkLabel("https://lists.fedoraproject.org/archives/list/package-announce%40lists.fedoraproject.org/message/X/") === "lists.fedoraproject.org/archives/list", "label skips encoded parts");
    console.log("✓ Listing: each address once, https first, only plain web addresses, readable labels");
}

{
    const listed = listedReferences(result.evidence);
    const section = referencesSection(log4shell, listed)!;
    const lines = section.split("\n");
    assert(lines[0] === REFERENCES_HEADING, "heading first");
    assert(lines[1] === "- Vulnerability record (NVD): [NVD record](<https://nvd.nist.gov/vuln/detail/CVE-2021-44228>)", `NVD line: ${lines[1]}`);
    assert(lines[2].startsWith("- Vendor advisory: [Red Hat](<https://access.redhat.com/security/cve/CVE-2021-44228>), ") && / and \d+ more in the NVD record$/.test(lines[2]), `vendor line: ${lines[2]}`);
    assert(lines[3] === "- Known exploitation (CISA KEV): [listed in the catalog](<https://www.cisa.gov/known-exploited-vulnerabilities-catalog>)", `KEV line: ${lines[3]}`);
    assert(lines[4] === "- Exploitation probability (FIRST EPSS): [FIRST EPSS score](<https://api.first.org/data/v1/epss?cve=CVE-2021-44228>)", `EPSS line: ${lines[4]}`);
    assert(lines[5].startsWith("- Remediation: [OSV package fixes](<https://osv.dev/vulnerability/CVE-2021-44228>)"), `remediation line: ${lines[5]}`);
    assert(lines[6].startsWith("- Technical research: ") && lines[6].includes("and ") , `research line: ${lines[6]}`);
    assert(lines[7].startsWith("-# ") && lines[7].includes("not opened"), `the listed links are said to be unopened: ${lines[7]}`);
    assert((section.match(/\]\(</g) ?? []).length <= 13, `few links: ${(section.match(/\]\(</g) ?? []).length}`);
    const vendorShown = (lines[2].match(/\]\(</g) ?? []).length;
    assert(vendorShown === 4, `Red Hat and three listed advisories: ${vendorShown}`);
    assert(lines[2].includes("cert-portal.siemens.com") && lines[2].includes("lists.debian.org") && !lines[2].includes("ssa-479842"), `one link per site before a second from any: ${lines[2]}`);
    const sameSite = referencesSection(log4shell, { vendor: ["https://a.example/p/q/1.pdf", "https://a.example/p/q/2.pdf"], remediation: [], research: [] })!;
    assert(sameSite.includes("[a.example/…/1.pdf](<https://a.example/p/q/1.pdf>), [a.example/…/2.pdf](<https://a.example/p/q/2.pdf>)"), `labels that would repeat name the file: ${sameSite}`);
    assert(section.length < 1600, `short enough for one Discord message: ${section.length}`);
    // The tool result's capped list when the full one is not cached.
    assert(referencesSection(log4shell)!.includes("- Vendor advisory: [Red Hat]"), "falls back to the tool result's links");

    const failedRows = log4shell.providerResults.map((r) => (r.provider === "EPSS" || r.provider === "CISA_KEV" || r.provider === "NVD" ? { ...r, status: "failed" as const, error: "timeout" } : r));
    const failed = referencesSection(variant({ kevStatus: "unknown", exploitPrediction: undefined }, failedRows, log4shell.evidence.filter((e) => e.source !== "NVD" && e.source !== "EPSS" && e.source !== "CISA_KEV")), { vendor: [], remediation: [], research: [] })!;
    assert(failed.includes("- Vulnerability record (NVD): NVD could not be checked") && failed.includes("- Known exploitation (CISA KEV): the catalog could not be checked") && failed.includes("- Exploitation probability (FIRST EPSS): FIRST EPSS could not be checked"), `failed sources are said: ${failed}`);
    assert(!failed.includes("Technical research") && !failed.includes("-# "), "no empty group and no note without listed links");
    const notListed = referencesSection(variant({ kevStatus: "not-listed", exploitPrediction: null }), listed)!;
    assert(notListed.includes("- Known exploitation (CISA KEV): not listed in the [catalog](<https://www.cisa.gov/known-exploited-vulnerabilities-catalog>)") && notListed.includes("- Exploitation probability (FIRST EPSS): no score ([FIRST EPSS](<https://api.first.org/data/v1/epss?cve=CVE-2021-44228>))"), `not listed and no score are said: ${notListed}`);
    assert(referencesSection({ ...log4shell, target: "8.8.8.8" }) === null, "nothing for a target that is not a CVE");

    // Tagged links, as NVD returns them now.
    const tagged = referencesSection(log4shell, listedReferences([{ references: [
        { url: "https://logging.apache.org/log4j/2.x/security.html", tags: ["Vendor Advisory", "Mitigation"] },
        { url: "https://github.com/apache/logging-log4j2/pull/608", tags: ["Patch", "Third Party Advisory"] },
        { url: "https://access.redhat.com/security/cve/cve-2021-44228", tags: ["Vendor Advisory"] },
        { url: "http://packetstormsecurity.com/files/165225/x.html", tags: ["Exploit", "Third Party Advisory"] },
    ] }]))!;
    assert(tagged.includes("- Vendor advisory: [Red Hat](<https://access.redhat.com/security/cve/CVE-2021-44228>), [logging.apache.org/log4j/2.x](<https://logging.apache.org/log4j/2.x/security.html>)\n"), `the Red Hat page once, the Apache advisory after it: ${tagged}`);
    assert(tagged.includes("- Remediation: [OSV package fixes](<https://osv.dev/vulnerability/CVE-2021-44228>), [github.com/apache/logging-log4j2](<https://github.com/apache/logging-log4j2/pull/608>)\n") && tagged.includes("- Technical research: [packetstormsecurity.com/files/165225](<http://packetstormsecurity.com/files/165225/x.html>)\n"), `tagged groups: ${tagged}`);

    // The threat feed's own articles about the CVE lead the research group.
    const withFeed = { ...log4shell, teamContext: { statement: "", articleLinks: ["https://www.bleepingcomputer.com/news/security/log4shell-x/", "javascript:alert(1)"] } } as InvestigationView;
    const fed = referencesSection(withFeed, listed)!;
    assert(fed.includes("- Technical research: [feed: www.bleepingcomputer.com/news/security](<https://www.bleepingcomputer.com/news/security/log4shell-x/>), ") && !fed.includes("javascript") && fed.includes("-# Links marked feed are articles the threat feed collected."), `feed articles first, unsafe ones dropped: ${fed}`);

    rememberReferences("cve-2021-44228", result.evidence);
    assert(JSON.stringify(referencesFor("CVE-2021-44228")) === JSON.stringify(listed), "the full list is kept by CVE");
    console.log("✓ The section: first-hand sources linked, listed links grouped and counted, missing and failed sources said");
}

{
    const section = referencesSection(log4shell, { vendor: [], remediation: [], research: [] })!;
    const answer = "CVE-2021-44228 (Log4Shell) is a remote code execution flaw.\n\nPatch it.";
    assert(withReferences(answer, log4shell, { vendor: [], remediation: [], research: [] }) === `${answer}\n\n${section}`, "at the end");
    const footed = `${answer}\n\n-# Checked 2026-12-28.`;
    assert(withReferences(footed, log4shell, { vendor: [], remediation: [], research: [] }) === `${answer}\n\n${section}\n\n-# Checked 2026-12-28.`, "above closing small print");
    assert(withReferences(`${answer}\n\n${section}`, log4shell) === `${answer}\n\n${section}`, "never twice");
    assert(withReferences("Log4Shell is bad.", log4shell) === "Log4Shell is bad.", "not when the answer does not name the CVE");
    const open = "CVE-2021-44228:\n```\nunclosed";
    assert(withReferences(open, log4shell) === open, "never inside an open code block");

    /* Retest 2027-01-01 (A02-A06): called directly, a references section the draft wrote itself is replaced. */
    const invented = `${answer}\n\n${REFERENCES_HEADING}\n- Vendor: [advisory](<https://invented.example/advisory>)`;
    const replaced = withReferences(invented, log4shell, { vendor: [], remediation: [], research: [] });
    assert(!replaced.includes("invented.example") && replaced === `${answer}\n\n${section}`, `an invented link under the heading is replaced with the code-built section: ${replaced}`);
    const variant = withReferences(`${answer}\n\n## Evidence and references\n- https://invented.example/x`, log4shell, { vendor: [], remediation: [], research: [] });
    assert(!variant.includes("invented.example") && variant.includes(section), `in any heading form: ${variant}`);
    assert(withReferences(`Log4Shell is bad.\n\n${REFERENCES_HEADING}\n- https://invented.example/x`, log4shell) === "Log4Shell is bad.", "with no CVE named, the forged section still goes");
    console.log("✓ Placement: at the end above closing small print, once, only when the answer names the CVE; a forged section is replaced");
}

{
    type Handler = (event: unknown, ctx: unknown) => unknown;
    const handlers = new Map<string, Handler>();
    registerAnswerGate({ on: (hook: string, handler: Handler) => void handlers.set(hook, handler), logger: { warn: () => undefined, info: () => undefined } } as never, { recordCheck: () => undefined });
    const ctx = { sessionKey: "agent:main:discord:channel:refs" };
    handlers.get("message_received")!({ from: "u", content: "Tell me about CVE-2021-44228", sessionKey: ctx.sessionKey }, ctx);
    handlers.get("after_tool_call")!({ toolName: "threatintel_investigate", result: { content: [{ type: "text", text: JSON.stringify(log4shell) }] }, runId: "run-1" }, ctx);
    const reply = (text: string) => (handlers.get("reply_payload_sending")!({ payload: { text }, kind: "final", sessionKey: ctx.sessionKey }, ctx) as { payload?: { text?: string } } | undefined)?.payload?.text;
    const out = reply("CVE-2021-44228 (Log4Shell) is a remote code execution flaw in Apache Log4j2.\n\nPatch it and check where Log4j runs.");
    assert(out?.includes(EXPLOITATION_HEADING) && out.includes(REFERENCES_HEADING) && out.indexOf("Patch it and check") < out.indexOf(REFERENCES_HEADING), `the delivered answer carries both, references last: ${out}`);
    assert(out?.includes("[NVD record](<https://nvd.nist.gov/vuln/detail/CVE-2021-44228>)") && /and \d+ more in the NVD record/.test(out), "links stay wrapped, so Discord shows no previews, and the cached full list is counted");
    assert(reply("CVE-2021-44228: one more thing.") === undefined, "a second message in the same turn gets neither again");
    console.log("✓ Delivery: added with the exploitation block, once per turn, links without previews");
}

if (failures.length > 0) {
    console.error("\n❌ Reference tests FAILED\n");
    for (const failure of failures) console.error(`  - ${failure}`);
    process.exit(1);
}

console.log("\nReference tests PASSED");
