/**
 * Answer gaps found in the Discord evaluation of 2026-11-27: a comparison
 * that did not say which records it compared, a check time given as an event
 * time, and a capability answer that left out what the bot does.
 */

import { comparisonStatement } from "../src/persistence/investigation-diff.js";
import { CAPABILITY_ANSWER, isModelFallbackNotice, registerDisclosureGuard, WITHHELD_REPLY, withoutToolNames } from "../src/verification/disclosure-guard.js";
import { LOOKUP_TOOL_DEFINITION } from "../src/lookup/tool.js";
import { TRIAGE_TOOL_DEFINITION } from "../src/triage/tool.js";

const failures: string[] = [];
const assert = (condition: boolean, message: string) => { if (!condition) failures.push(message); };

/* 1. A comparison names both stored records and what it does not cover. */
{
    const statement = comparisonStatement({
        baseline: { createdAt: "2026-11-14T06:25:58.344Z" },
        current: { createdAt: "2026-11-16T17:49:53.264Z" },
    } as never);

    assert(statement.compared.includes("2026-11-14 06:25 UTC") && statement.compared.includes("2026-11-16 17:49 UTC"), `both dates: ${statement.compared}`);
    assert(statement.notCovered.includes("after 2026-11-16 17:49 UTC") && statement.notCovered.includes("fresh investigation"), `not covered: ${statement.notCovered}`);

    // A comparison inside a fresh investigation that was not saved has no newer date.
    const unsaved = comparisonStatement({ baseline: { createdAt: "2026-11-14T06:25:58.344Z" }, current: { createdAt: null } } as never);
    assert(unsaved.compared.includes("2026-11-14 06:25 UTC") && unsaved.compared.includes("this investigation"), `unsaved: ${unsaved.compared}`);

    const broken = comparisonStatement({ baseline: { createdAt: "not a date" }, current: { createdAt: null } } as never);
    assert(!broken.compared.includes("Invalid") && !broken.compared.includes("NaN"), `bad date: ${broken.compared}`);
    console.log("✓ comparisons say which two stored records were compared");
}

/* 2. Check times are never offered as event times. */
for (const tool of [LOOKUP_TOOL_DEFINITION, TRIAGE_TOOL_DEFINITION]) {
    assert(/never give it, or the current time, as the time of an event/.test(tool.description), `${tool.name} keeps the event-time rule`);
}
console.log("✓ lookup and triage say a check time is not an event time");

/* 3. The capability answer covers what the bot does, without naming tools. */
for (const capability of ["CVE", "IP addresses", "alert", "email headers", "threat feed", "trusted sources have published", "case note", "KQL hunting queries", "false-positive feedback", "activity report"]) {
    assert(CAPABILITY_ANSWER.includes(capability), `capability answer names ${capability}`);
}
assert(!/threatintel_|tool/i.test(CAPABILITY_ANSWER), "capability answer names no tools");
assert(WITHHELD_REPLY.includes("alerts") && WITHHELD_REPLY.includes("email headers"), "withheld reply lists the same help");
console.log("✓ capability answer is current");

/* 4. Live replies from 2026-11-28 that were wrongly withheld. */
{
    const handlers = new Map<string, (event: never, context: never) => unknown>();
    registerDisclosureGuard({
        config: { agents: { defaults: { model: { primary: "openrouter/google/gemini-3.5-flash", fallbacks: ["openrouter/google/gemini-3.5-flash-lite"] } } } },
        pluginConfig: {},
        logger: { warn: () => undefined, info: () => undefined },
        on: (hook: string, handler: (event: never, context: never) => unknown) => void handlers.set(hook, handler),
    } as never);
    const send = (content: string) => handlers.get("message_sending")!({ content } as never, {} as never) as { content?: string; cancel?: boolean } | undefined;
    const reply = (text: string, extra: Record<string, unknown> = {}) => handlers.get("reply_payload_sending")!({ payload: { text, ...extra } } as never, {} as never) as { payload?: { text?: string }; cancel?: boolean } | undefined;

    // OpenClaw's fallback notice: dropped, never replaced with a refusal.
    const notice = "↪️ Model Fallback: openrouter/google/gemini-3.5-flash-lite (selected openrouter/google/gemini-3.5-flash; 503)";
    assert(isModelFallbackNotice(notice) && isModelFallbackNotice("↪️ Model Fallback cleared: openrouter/google/gemini-3.5-flash"), "the notice is recognised");
    assert(send(notice)?.cancel === true && reply(notice)?.cancel === true, "the fallback notice is dropped on both delivery paths");
    assert(!isModelFallbackNotice("The Model Fallback feature in product X has a CVE"), "only the notice itself is dropped");

    // The capability answer, sent after the notice, goes out unchanged.
    assert(send(CAPABILITY_ANSWER) === undefined && reply(CAPABILITY_ANSWER) === undefined, "the capability answer is sent as is");

    // The KQL answer named an internal tool: sent with the name rewritten, not withheld.
    const kql = "The `threatintel_hunting_query` tool only generates hunting queries for specific indicators (IP addresses, domains, URLs, and file hashes) from fixed templates and cannot write custom general queries like \"top logins\".";
    const rewritten = send(kql)?.content ?? "";
    assert(rewritten.startsWith("This feature only generates hunting queries") && !rewritten.includes("threatintel_") && rewritten !== WITHHELD_REPLY, `rewritten, not withheld: ${rewritten}`);
    assert((reply(kql)?.payload?.text ?? "").startsWith("This feature only generates"), "the same on the reply path");
    assert(withoutToolNames("Use threatintel_lookup_indicator, then the threatintel_triage_alert tool.") === "Use this feature, then this feature.", withoutToolNames("Use threatintel_lookup_indicator, then the threatintel_triage_alert tool."));

    // Rewriting never rescues a real leak.
    assert(send("The `threatintel_lookup_indicator` tool runs on openrouter/google/gemini-3.5-flash.")?.content === WITHHELD_REPLY, "a model name is still withheld");
    assert(send("Set abuseipdbApiKey in plugins.entries for threatintel_lookup_indicator.")?.content === WITHHELD_REPLY, "configuration is still withheld");
    assert(reply("thinking about threatintel_investigate", { isReasoning: true })?.cancel === true, "reasoning blocks are still dropped");
    console.log("✓ fallback notices are dropped, tool names are rewritten, real leaks are still withheld");
}

if (failures.length > 0) {
    console.error("\n❌ Answer logic test FAILED\n");
    for (const failure of failures) console.error(`  - ${failure}`);
    process.exitCode = 1;
} else {
    console.log("\n✅ Answer logic test PASSED");
}
