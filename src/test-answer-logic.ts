/**
 * Answer gaps found in the Discord evaluation of 2026-11-27: a comparison
 * that did not say which records it compared, a check time given as an event
 * time, and a capability answer that left out what the bot does.
 */

import { CAPABILITY_ANSWER, WITHHELD_REPLY } from "./verification/disclosure-guard.js";

const failures: string[] = [];
const assert = (condition: boolean, message: string) => { if (!condition) failures.push(message); };

/* 1. The capability answer covers what the bot does, without naming tools. */
for (const capability of ["CVE", "IP addresses", "alert", "email headers", "threat feed", "case note"]) {
    assert(CAPABILITY_ANSWER.includes(capability), `capability answer names ${capability}`);
}
assert(!/threatintel_|tool/i.test(CAPABILITY_ANSWER), "capability answer names no tools");
assert(WITHHELD_REPLY.includes("alerts") && WITHHELD_REPLY.includes("email headers"), "withheld reply lists the same help");
console.log("✓ capability answer is current");

if (failures.length > 0) {
    console.error("\n❌ Answer logic test FAILED\n");
    for (const failure of failures) console.error(`  - ${failure}`);
    process.exitCode = 1;
} else {
    console.log("\n✅ Answer logic test PASSED");
}
