/*
 * Unix time conversions in answers, checked by arithmetic (QA 2026-12-10: the
 * model put 1796803200 at 10:00 UTC and 1796803800 on the next day).
 * Reference values from three independent converters (GNU date, Python, Node):
 * 1796803200 = 2026-12-09 08:00:00 UTC, each +60 s one minute later.
 */
import { checkTimestamps, timestampNote } from "../src/verification/check-timestamps.js";

function assert(condition: unknown, message: string): asserts condition {
    if (!condition) throw new Error(`Assertion failed: ${message}`);
}

function testReference(): void {
    for (let i = 0; i <= 10; i++) {
        const epoch = 1796803200 + i * 60;
        assert(new Date(epoch * 1000).toISOString() === `2026-12-09T08:${String(i).padStart(2, "0")}:00.000Z`, `reference ${epoch}`);
    }
    console.log("✓ Reference: 1796803200..1796803800 is 2026-12-09 08:00..08:10 UTC");
}

function testLiveAnswer(): void {
    // The answer sent on 2026-12-10 08:46 UTC, as the model wrote it.
    const lines = Array.from({ length: 11 }, (_, i) => `- \`${1796803200 + i * 60}\` = \`2026-12-${i === 10 ? "10" : "09"} 10:${String(i).padStart(2, "0")}:00 UTC\``);
    const answer = `### 1. Unix Timestamps to UTC Conversion\n${lines.join("\n")}\n\n### 2. Linux Authentication Log Timezone`;
    const { text, fixes } = checkTimestamps(answer);

    assert(fixes.length === 11, `all eleven conversions corrected: ${fixes.length}`);
    for (let i = 0; i <= 10; i++) {
        assert(text.includes(`\`${1796803200 + i * 60}\` = \`2026-12-09 08:${String(i).padStart(2, "0")}:00 UTC\``), `line ${i} corrected in place, same format: ${text}`);
    }
    assert(!text.includes("2026-12-10") && text.endsWith("### 2. Linux Authentication Log Timezone"), "nothing else changes");
    const note = timestampNote(fixes);
    assert(note.includes("Corrected: Unix time 1796803200 is 2026-12-09 08:00:00 UTC, not 2026-12-09 10:00:00 UTC.") && note.includes("…and 5 more"), `the note says what changed: ${note}`);
    console.log("✓ The live answer's eleven wrong conversions are corrected in place and listed");
}

function testShapes(): void {
    const cases: Array<[string, string]> = [
        ["| 1796803200 | 2026-12-09 10:00 |", "| 1796803200 | 2026-12-09 08:00 |"],
        ["1796803200 → 2026-12-09T10:00:00Z", "1796803200 → 2026-12-09T08:00:00Z"],
        ["1796803200 (10:00 UTC)", "1796803200 (08:00 UTC)"],
        ["epoch 1796803200 is 2026-12-09 10:40:00 UTC", "epoch 1796803200 is 2026-12-09 08:00:00 UTC"],
        ["2026-12-09 10:00:00 UTC (1796803200)", "2026-12-09 08:00:00 UTC (1796803200)"],
        ["1796803200123 = 2026-12-09 08:00:00.999 UTC", "1796803200123 = 2026-12-09 08:00:00.123 UTC"],
        ["1796803200 = 2026-12-10", "1796803200 = 2026-12-09"],
    ];
    for (const [input, expected] of cases) {
        const { text, fixes } = checkTimestamps(input);
        assert(text === expected && fixes.length === 1, `${input} -> ${text}`);
    }

    const untouched = [
        "1796803200 = 2026-12-09 08:00:00 UTC",
        "1796803200 = 2026-12-09 09:00 CET",
        "1796803200 = 2026-12-09 10:00+02:00",
        "The flows run from 1796803200 to 1796803800; the auth log says Dec 09 10:05:12.",
        "Account 123456789012 at 2026-12-09 10:00:00 UTC",
        "Ticket 4242424242 was opened; the alert fired at 2026-12-09 10:00 UTC.",
        "The window 1796803200 to 1796803800 (2026-12-09 08:00 to 08:10 UTC) is correct.",
        "Build 1234567890, version 2.3",
        "Quoted evidence:\n```\n1796803200 2026-12-09 10:00:00 UTC ACCEPT\n```",
    ];
    for (const input of untouched) {
        const { text, fixes } = checkTimestamps(input);
        assert(text === input && fixes.length === 0, `left alone: ${input} -> ${text}`);
    }
    console.log("✓ Tables, arrows, bare times, milliseconds and dates are corrected; other zones, distant dates and non-times are left alone");
}

/* SOC baseline 2026-12-10, s08: a label between each number and its date, one per line. The first fix swapped the lines' corrections. */
function testLabelledLines(): void {
    const answer = [
        "- **1796803200 (epoch seconds):** 2027-02-09 00:00:00 UTC",
        "- **1796803800 (epoch seconds):** 2027-02-09 00:10:00 UTC",
        "- **1796803200123 (epoch milliseconds):** 2027-02-09 00:00:00.123 UTC",
        "- **2026-12-09T10:05:12+02:00:** 2026-12-09 08:05:12 UTC",
    ].join("\n");
    const { text, fixes } = checkTimestamps(answer);
    const expected = [
        "- **1796803200 (epoch seconds):** 2026-12-09 08:00:00 UTC",
        "- **1796803800 (epoch seconds):** 2026-12-09 08:10:00 UTC",
        "- **1796803200123 (epoch milliseconds):** 2026-12-09 08:00:00.123 UTC",
        "- **2026-12-09T10:05:12+02:00:** 2026-12-09 08:05:12 UTC",
    ].join("\n");
    assert(text === expected && fixes.length === 3, `each line keeps its own number: ${text}`);
    assert(fixes.map((f) => f.epoch).join() === "1796803200,1796803800,1796803200123", "fixes in order");

    // A correct conversion is still claimed by its own number, so the next number cannot take it.
    const correctThenBare = "1796803200 = 2026-12-09 08:00:00 UTC, 1796803800";
    assert(checkTimestamps(correctThenBare).fixes.length === 0, "a correct date belongs to the number before it");
    // A date on the line above is never taken.
    const above = "Window ends 2026-12-09 08:10:00 UTC\n1796803200";
    assert(checkTimestamps(above).fixes.length === 0, "no pairing across lines");
    console.log("✓ s08 shape: labelled numbers keep their own date, one per line; no number takes another's");
}

function main(): void {
    testReference();
    testLiveAnswer();
    testShapes();
    testLabelledLines();
    console.log("Timestamp check tests PASSED");
}

try {
    main();
} catch (error) {
    console.error("Timestamp check tests FAILED");
    console.error(error);
    process.exitCode = 1;
}
