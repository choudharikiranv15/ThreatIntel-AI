/*
 * To-do item 2: several CVEs compared in one answer, each through the single-CVE
 * investigation, one at a time, with a table built by code.
 */
import fs from "node:fs";
import path from "node:path";

import { COMPACT_BUDGET, compactCve, compareCves, cveList, MAX_COMPARED, type Investigated } from "../src/compare/cves.js";
import { viewFromResult, type InvestigationView } from "../src/tool-result.js";
import type { InvestigationResult } from "../src/types.js";
import { registerAnswerGate } from "../src/verification/answer-gate.js";
import { COMPARISON_HEADING, comparisonTable, EXPLOITATION_HEADING, withComparisonTable } from "../src/verification/exploitation-block.js";

const failures: string[] = [];
const assert = (condition: unknown, message: string) => { if (!condition) failures.push(message); };

const log4shell = viewFromResult(JSON.parse(fs.readFileSync(path.join(process.cwd(), "tests/fixtures/cve/log4shell-result.json"), "utf8")) as InvestigationResult);
const other = (target: string, summary: Partial<InvestigationView["summary"]>): InvestigationView => ({ ...log4shell, target, summary: { ...log4shell.summary, ...summary } });
const second = other("CVE-2026-0001", { cvss: { version: "3.1", baseScore: 7.5, vector: null, severity: "HIGH", source: "nvd@nist.gov" }, kevStatus: "not-listed", exploitPrediction: { probability: 0.00043, percentile: 0.21, scoreDate: "2026-12-26", band: "low", evidenceId: "EPSS:CVE-2026-0001" } });
const third = other("CVE-2026-0002", { cvss: { version: null, baseScore: null, vector: null, severity: null }, kevStatus: "unknown", exploitPrediction: null });

async function main(): Promise<void> {
    {
        const list = cveList(["cve-2021-44228", "CVE-2021-44228", "CVE-2026-0001, CVE-2026-0002", "not-a-cve", "CVE-2026-0003", "CVE-2026-0004", "CVE-2026-0005", "CVE-2026-0006"]);
        assert(JSON.stringify(list.compared) === JSON.stringify(["CVE-2021-44228", "CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003", "CVE-2026-0004"]), `distinct, in order, the first ${MAX_COMPARED}: ${list.compared}`);
        assert(JSON.stringify(list.notCompared) === JSON.stringify(["CVE-2026-0005", "CVE-2026-0006"]) && JSON.stringify(list.invalid) === JSON.stringify(["not-a-cve"]), "the rest are named, and what is not a CVE ID is said");
        assert(cveList("CVE-2024-3400").compared.length === 1 && cveList(undefined).compared.length === 0, "a single string or nothing is handled");
        console.log("✓ The list: distinct CVE IDs in the order given, five compared, the rest and non-IDs named");
    }

    {
        let running = 0;
        let most = 0;
        const asked: string[] = [];
        const views: Record<string, InvestigationView> = { "CVE-2021-44228": log4shell, "CVE-2026-0001": second };
        const investigate = async (cve: string): Promise<Investigated> => {
            running += 1;
            most = Math.max(most, running);
            asked.push(cve);
            await new Promise((resolve) => setTimeout(resolve, 5));
            running -= 1;
            if (!views[cve]) throw new Error("NVD request failed: HTTP 503");
            return { view: views[cve], mode: cve === "CVE-2021-44228" ? "reused" : "refreshed" };
        };

        const result = await compareCves(["CVE-2021-44228", "CVE-2026-0001", "CVE-2026-0009", "CVE-2021-44228", "CVE-2026-1001", "CVE-2026-1002", "CVE-2026-1003", "CVE-2026-1004"], { investigate });
        const payload = JSON.parse(result.content[0].text) as { cves: Array<Record<string, unknown>>; notCompared?: string[] };

        assert(most === 1 && JSON.stringify(asked) === JSON.stringify(["CVE-2021-44228", "CVE-2026-0001", "CVE-2026-0009", "CVE-2026-1001", "CVE-2026-1002"]), `one at a time, in order: max ${most}, ${asked}`);
        assert(payload.cves.length === 5 && payload.cves[2].status === "failed" && payload.cves[2].error === "NVD request failed: HTTP 503", `a failure stays with its CVE: ${JSON.stringify(payload.cves[2])}`);
        assert(JSON.stringify(payload.notCompared) === JSON.stringify(["CVE-2026-1003", "CVE-2026-1004"]), "the CVEs over the limit are named");
        assert(result.details.investigations.length === 2 && result.details.entries.length === 5 && result.details.entries[2].error && result.details.refreshed === true, "details carry each full view and each failure");
        assert(result.content[0].text.length < 12000, `the model's part stays small: ${result.content[0].text.length}`);

        const one = JSON.stringify(compactCve({ target: log4shell.target, view: log4shell, mode: "reused" }));
        assert(one.length <= COMPACT_BUDGET && one.includes('"kevStatus":"listed"') && one.includes('"probability":0.99999') && one.includes("nvd.nist.gov"), `a compact summary keeps the signals and references: ${one.length}`);
        assert(JSON.stringify(compactCve({ target: third.target, view: third })).includes('"exploitPrediction":null'), "no EPSS score stays null, not a number");

        const empty = await compareCves(["hello"], { investigate });
        assert(/No CVE ID was given/.test(empty.content[0].text) && empty.details.investigations.length === 0, "no CVE ID: asked for, nothing investigated");

        const controller = new AbortController();
        controller.abort();
        let aborted = false;
        try { await compareCves(["CVE-2021-44228"], { investigate }, controller.signal); } catch { aborted = true; }
        assert(aborted, "an aborted call stops");
        console.log("✓ The run: one CVE at a time, failures kept per CVE, full views in details, a compact summary for the model");
    }

    {
        const table = comparisonTable([{ target: "CVE-2021-44228", view: log4shell }, { target: "CVE-2026-0001", view: second }, { target: "CVE-2026-0002", view: third }, { target: "CVE-2026-0009", error: "NVD request failed: HTTP 503" }], ["CVE-2026-1003"]);
        assert(table === [
            COMPARISON_HEADING,
            "```",
            "CVE             CVSS           EPSS      EPSS pct  CISA KEV",
            "CVE-2021-44228  10.0 Critical  99.999%   100th     listed",
            "CVE-2026-0001   7.5 High       0.043%    21st      not listed",
            "CVE-2026-0002   none           no score  -         unknown",
            "CVE-2026-0009   n/a            n/a       -         unknown",
            "```",
            "-# EPSS is FIRST's estimate of exploitation in the next 30 days, not evidence of it (scored 2026-12-07, 2026-12-26). Only CISA KEV establishes known exploitation.",
            "-# CVE-2026-0009: the investigation failed (NVD request failed: HTTP 503); n/a means not available.",
            "-# Not compared (at most five at a time): CVE-2026-1003.",
        ].join("\n"), `the table, in the order given:\n${table}`);
        assert(comparisonTable([]) === null, "no entries, no table");

        const answer = "CVE-2021-44228 needs attention first: it is in CISA KEV.\n\n**Known exploitation**\n- CVE-2021-44228: listed.";
        const placed = withComparisonTable(answer, [{ target: "CVE-2021-44228", view: log4shell }]);
        assert(placed.startsWith("CVE-2021-44228 needs attention first: it is in CISA KEV.\n\n**Comparison") && placed.endsWith("**Known exploitation**\n- CVE-2021-44228: listed.") && withComparisonTable(placed, [{ target: "CVE-2021-44228", view: log4shell }]) === placed, "after the first paragraph, once");
        // Retest 2027-01-01 (A02-A06): a comparison the draft wrote itself is replaced.
        const forgedTable = `${answer}\n\n${COMPARISON_HEADING}\n\`\`\`\nCVE-2021-44228  EPSS 99.9%  KEV listed\n\`\`\``;
        const rebuilt = withComparisonTable(forgedTable, [{ target: "CVE-2021-44228", view: log4shell }]);
        assert(!rebuilt.includes("99.9%") && rebuilt === placed, `a forged comparison is replaced with the code-built one: ${rebuilt}`);
        console.log("✓ The table: one row per CVE in order, each signal in its own column, failures and the left-out CVEs said");
    }

    {
        type Handler = (event: unknown, ctx: unknown) => unknown;
        const handlers = new Map<string, Handler>();
        const recorded: Array<{ stage: string; findings: Array<{ text: string }> }> = [];
        registerAnswerGate({ on: (hook: string, handler: Handler) => void handlers.set(hook, handler), logger: { warn: () => undefined, info: () => undefined } } as never, { recordCheck: (event) => void recorded.push(event as never) });
        const ctx = { sessionKey: "agent:main:discord:channel:qa" };
        const result = await compareCves(["CVE-2021-44228", "CVE-2026-0001"], { investigate: async (cve) => ({ view: cve === "CVE-2021-44228" ? log4shell : second, mode: "refreshed" }) });

        handlers.get("message_received")!({ from: "u", content: "Compare CVE-2021-44228 and CVE-2026-0001", sessionKey: ctx.sessionKey }, ctx);
        handlers.get("after_tool_call")!({ toolName: "threatintel_compare_cves", result, runId: "run-1" }, ctx);
        const answer = "CVE-2021-44228 needs attention first: it is in CISA KEV, and its CVSS is 9.1.\n\nCVE-2026-0001 is not in CISA KEV.";
        const out = (handlers.get("reply_payload_sending")!({ payload: { text: answer }, kind: "final", sessionKey: ctx.sessionKey }, ctx) as { payload?: { text?: string } } | undefined)?.payload?.text ?? "";

        assert(out.includes(COMPARISON_HEADING) && out.indexOf(COMPARISON_HEADING) < out.indexOf("CVE-2026-0001 is not in CISA KEV.") && !out.includes(EXPLOITATION_HEADING), `the table goes in, the single-CVE block does not: ${out}`);
        assert(!/CVSS is 9\.1/.test(out.split("\n\n-# 🔎")[0]), `a wrong figure for a compared CVE is corrected from its own view: ${out}`);
        assert(recorded.some((event) => event.stage === "delivery"), "and the correction is recorded");
        console.log("✓ Delivery: each compared CVE is evidence for the answer check, and the table is added once");
    }

    if (failures.length > 0) {
        console.error("\n❌ CVE comparison tests FAILED\n");
        for (const failure of failures) console.error(`  - ${failure}`);
        process.exit(1);
    }

    console.log("\nCVE comparison tests PASSED");
}

main().catch((error) => {
    console.error(error);
    process.exit(1);
});
