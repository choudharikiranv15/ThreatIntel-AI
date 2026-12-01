/**
 * ATT&CK mapping (roadmap phase 3): technique IDs appear only when a source
 * states them and they exist in MITRE's published data; an answer that names
 * one no source named is sent back for correction.
 */

import { ATTACK_VERSION, statedTechniques, technique, MAX_TECHNIQUES } from "../src/attack/attack.js";
import { TECHNIQUES } from "../src/attack/techniques.js";
import { formatFeedPost } from "../src/feed/format.js";
import type { EvaluatedItem } from "../src/feed/types.js";
import { namedTechniques, summarise } from "../src/lookup/lookup.js";
import { parseOtx, type SourceResult } from "../src/lookup/sources.js";
import { unsupportedTechniques } from "../src/verification/answer-gate.js";

const failures: string[] = [];
const assert = (condition: boolean, message: string) => { if (!condition) failures.push(message); };

/* 1. MITRE's data: active techniques only, with names and tactics. */
{
    assert(ATTACK_VERSION === "20.1" && Object.keys(TECHNIQUES).length > 600, `ATT&CK ${ATTACK_VERSION}: ${Object.keys(TECHNIQUES).length} techniques`);
    assert(technique("T1566.001")?.name === "Spearphishing Attachment" && technique("T1566.001")?.tactics.includes("initial-access") === true, "a sub-technique with its tactic");
    assert(technique("T1059")?.name === "Command and Scripting Interpreter", "a technique");
    assert(technique("T9999") === null && technique("T1059.999") === null, "IDs MITRE does not publish are unknown");
    assert(Object.keys(TECHNIQUES).every((id) => /^T1\d{3}(?:\.\d{3})?$/.test(id)), "every key is a technique ID");
    console.log("✓ the technique table holds MITRE's active Enterprise techniques");
}

/* 2. Only IDs written in the text, in order, checked against MITRE's data. */
{
    const text = "Initial access via T1566.001, then T1059.001 and T1059.001 again; persistence T1053.005. Also T1999 (made up), T12345 and xT1059.";
    const { known, unknown } = statedTechniques(text);
    assert(known.map((t) => t.id).join(",") === "T1566.001,T1059.001,T1053.005", `known, in order, once each: ${known.map((t) => t.id)}`);
    assert(unknown.join(",") === "T1999", `unknown IDs are kept apart, never presented: ${unknown}`);
    assert(statedTechniques("A phishing email delivered a PowerShell loader that created a scheduled task.").known.length === 0, "behaviour alone never becomes a technique");
    const many = Object.keys(TECHNIQUES).slice(0, 40).join(" ");
    assert(statedTechniques(many).known.length === MAX_TECHNIQUES, "at most 12 per text");
    console.log("✓ techniques come only from IDs a text states, checked against MITRE's data");
}

/* 3. Feed posts list the article's techniques; none when it names none. */
{
    const base = {
        source: "dfir-report", itemKey: "dfir:1", title: "From phish to domain", url: "https://thedfirreport.com/x", publishedAt: null, text: "",
        cves: [], severity: "unknown", exploitationClaim: null, products: [], platforms: [], sectors: [], iocs: [], kevListed: false,
        priority: "P3", confidence: "medium", exploitation: "none", reasons: [], matchedBioPharma: [], matchedSecurityProducts: [], matchedLogSources: [],
    } as unknown as EvaluatedItem;

    const post = formatFeedPost({ ...base, attack: ["T1566.001", "T1059.001", "T9999"] });
    assert(post.includes(`**ATT&CK Techniques (as named in the source, ATT&CK v${ATTACK_VERSION}):**`), "the section names its basis");
    assert(post.includes("- `T1566.001` Spearphishing Attachment") && post.includes("- `T1059.001` PowerShell") && !post.includes("T9999"), `known techniques only: ${post}`);
    assert(!formatFeedPost(base).includes("ATT&CK"), "no section when the article names none");
    const long = formatFeedPost({ ...base, attack: Object.keys(TECHNIQUES).slice(0, 10) });
    assert(long.includes("…and 4 more in the article.") && long.length <= 2000, "a long list is capped and stated");
    console.log("✓ feed posts list the techniques an article names, and nothing when it names none");
}

/* 4. Lookups: techniques OTX reports name, as community claims. */
{
    const parsed = parseOtx({
        pulse_info: {
            count: 3,
            pulses: [
                { name: "a", author: { username: "x" }, attack_ids: [{ id: "T1071.001", name: "Web Protocols" }, { id: "T1105" }] },
                { name: "b", author: { username: "y" }, attack_ids: ["T1071.001", "T9999", "not an id", { id: "T1105'); drop" }] },
                { name: "c", author: { username: "z" } },
            ],
        },
    });
    const pulses = (parsed.facts as { pulses: Array<{ attackIds: string[] }> }).pulses;
    assert(pulses[1]!.attackIds.join(",") === "T1071.001,T9999", `only ID-shaped values are kept: ${pulses[1]!.attackIds}`);

    const named = namedTechniques(pulses);
    assert(named.length === 2 && named[0]!.id === "T1071.001" && named[0]!.reports === 2 && named[1]!.id === "T1105", `checked and counted: ${JSON.stringify(named)}`);
    const result: SourceResult = { source: "otx", status: parsed.status, facts: parsed.facts, checkedAt: "2026-11-28T00:00:00Z", reference: null, error: null };
    const summary = summarise([result], "ipv4", new Date("2026-11-28T00:00:00Z"));
    assert(/AlienVault OTX reports name ATT&CK techniques T1071\.001 Web Protocols \(2 reports\), T1105 Ingress Tool Transfer \(1 report\) \(community-written, unverified\)\./.test(summary.statement), `stated as claims: ${summary.statement}`);
    assert(!summary.statement.includes("T9999"), "an ID MITRE does not publish is never stated");
    console.log("✓ lookups state the techniques OTX reports name, as community claims");
}

/* 5. The answer check: a technique no source named is sent back. */
{
    const seen = new Set(["T1566.001", "T1059.001"]);
    assert(unsupportedTechniques("The report names T1566.001 and T1059.001.", seen).length === 0, "named techniques pass");
    const extra = unsupportedTechniques("This looks like T1566.001 followed by T1021.002 lateral movement and T1486.", seen);
    assert(extra.length === 2 && extra.every((f) => f.category === "attack") && /T1021\.002 is named, but no source/.test(extra[0]!.text), `unsupported techniques are findings: ${JSON.stringify(extra)}`);
    assert(unsupportedTechniques("Probably T1059 (the parent technique).", seen).length === 1, "a parent technique not named by the source is not assumed");
    assert(unsupportedTechniques("Any answer with T1190.", undefined).length === 1, "with no tool results, every technique is unsupported");
    assert(unsupportedTechniques("No techniques here; see CVE-2024-3400 and port 1433.", undefined).length === 0, "ordinary text is untouched");
    console.log("✓ answers may name only techniques a source in the conversation named");
}

if (failures.length > 0) {
    console.error("\n❌ ATT&CK logic tests FAILED\n");
    for (const failure of failures) console.error(`  - ${failure}`);
    process.exitCode = 1;
} else {
    console.log("\nATT&CK logic tests PASSED");
}
