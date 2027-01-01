/**
 * Analyst feedback (roadmap phase 2): analysts mark indicators and feed posts
 * as false positives or confirm them; the team sees counts and dates only.
 */

import { cleanReason, feedbackStatement, handleFeedback, MARKS_PER_HOUR, type FeedbackAbout, type FeedbackStore, type Verdict } from "../src/feedback/feedback.js";
import { historyStatement } from "../src/memory/history.js";
import { privacyRestoresParamsFor } from "../src/privacy/index.js";

const failures: string[] = [];
const assert = (condition: boolean, message: string) => { if (!condition) failures.push(message); };

type Mark = { about: FeedbackAbout; target: string; verdict: Verdict; reason: string | null; markedBy: string; withdrawn: boolean; at: string };

function memoryStore(perHour = 0) {
    const marks: Mark[] = [];
    const store: FeedbackStore = {
        feedItemByUrl: async (url) => (url.replace(/\/$/, "") === "https://unit42.example/akira" ? { itemKey: "unit42:akira", title: "Akira loader returns" } : null),
        marksLastHour: async () => perHour,
        upsert: async (mark, maxPerHour) => {
            if (perHour >= maxPerHour) return "rate_limited";
            for (const m of marks) if (m.about === mark.about && m.target === mark.target && m.markedBy === mark.markedBy) m.withdrawn = true;
            marks.push({ ...mark, withdrawn: false, at: "2026-11-27T10:00:00.000Z" });
            return "recorded";
        },
        withdraw: async (about, target, by) => {
            const active = marks.filter((m) => m.about === about && m.target === target && m.markedBy === by && !m.withdrawn);
            active.forEach((m) => (m.withdrawn = true));
            return active.length;
        },
        counts: async (about, target) => {
            const active = marks.filter((m) => m.about === about && m.target === target && !m.withdrawn);
            return { falsePositive: active.filter((m) => m.verdict === "false_positive").length, confirmed: active.filter((m) => m.verdict === "confirmed").length, lastAt: active.length ? "2026-11-27T10:00:00.000Z" : null };
        },
        recent: async () => marks.map((m) => ({ about: m.about, target: m.target, title: null, verdict: m.verdict, reason: m.reason, at: m.at, withdrawn: m.withdrawn })),
    };

    return { marks, store };
}

const analyst = (id: string) => ({ id, isOwner: false });

/* 1. Marking an indicator: normalised, one active mark per analyst, counts only. */
{
    const { marks, store } = memoryStore();
    const first = await handleFeedback({ about: "indicator", target: "8.8.8[.]8", verdict: "false_positive", reason: "Google DNS, our resolvers use it" }, analyst("a1"), store);
    assert(first.recorded === true && first.target === "8.8.8.8" && marks[0]?.target === "8.8.8.8", `defanged input is normalised: ${JSON.stringify(first)}`);
    assert(first.teamFeedback === "Marked a false positive by 1 analyst (latest 2026-11-27).", `team sees a count and date: ${first.teamFeedback}`);
    assert(!JSON.stringify(first).includes("a1") && !JSON.stringify(first).includes("resolvers"), "the reply names neither who nor why");

    await handleFeedback({ about: "indicator", target: "8.8.8.8", verdict: "confirmed" }, analyst("a1"), store);
    await handleFeedback({ about: "indicator", target: "8.8.8.8", verdict: "false_positive", reason: "allowlisted" }, analyst("a2"), store);
    const counts = await store.counts("indicator", "8.8.8.8");
    assert(counts.falsePositive === 1 && counts.confirmed === 1, `a second mark replaces the analyst's first: ${JSON.stringify(counts)}`);

    const gone = await handleFeedback({ action: "withdraw", about: "indicator", target: "8.8.8.8" }, analyst("a2"), store);
    assert(gone.withdrawn === true && gone.teamFeedback === "Confirmed malicious by 1 analyst (latest 2026-11-27).", `withdrawal: ${JSON.stringify(gone)}`);
    const none = await handleFeedback({ action: "withdraw", about: "indicator", target: "8.8.8.8" }, analyst("a3"), store);
    assert(none.withdrawn === false, "withdrawing nothing says so");
    console.log("✓ indicator marks are normalised, one per analyst, withdrawable, and shown as counts");
}

/* 2. Feed posts are found by their article link; anything else is refused. */
{
    const { store } = memoryStore();
    const post = await handleFeedback({ about: "feed_post", target: "https://unit42.example/akira/", verdict: "false_positive", reason: "not our sector" }, analyst("a1"), store);
    assert(post.recorded === true && post.target === "Akira loader returns", `feed post by link: ${JSON.stringify(post)}`);
    const unknown = await handleFeedback({ about: "feed_post", target: "https://elsewhere.example/x", verdict: "false_positive", reason: "x" }, analyst("a1"), store);
    assert(unknown.error === "not_found", "an article the feed never posted is refused");
    const notLink = await handleFeedback({ about: "feed_post", target: "javascript:alert(1)", verdict: "false_positive", reason: "x" }, analyst("a1"), store);
    assert(notLink.error === "invalid_target", "only http links identify a feed post");
    console.log("✓ feed posts are identified by the article they linked");
}

/* 3. Refusals: private values, missing reason, bad verdict, unknown requester, rate limit. */
{
    const { marks, store } = memoryStore();
    const priv = await handleFeedback({ about: "indicator", target: "10.20.30.40", verdict: "false_positive", reason: "internal" }, analyst("a1"), store);
    assert(typeof priv.error === "string" && marks.length === 0, `a private address is never stored: ${JSON.stringify(priv)}`);
    assert((await handleFeedback({ about: "indicator", target: "1.2.3.4", verdict: "false_positive", reason: "   " }, analyst("a1"), store)).error === "reason_required", "a false positive needs a reason");
    assert((await handleFeedback({ about: "indicator", target: "1.2.3.4", verdict: "benign" }, analyst("a1"), store)).error === "invalid_verdict", "unknown verdicts are refused");
    assert((await handleFeedback({ about: "indicator", target: "1.2.3.4", verdict: "confirmed" }, { id: "unknown", isOwner: false }, store)).error === "unknown_requester", "an unknown requester cannot mark");
    for (const id of ["", "   ", " unknown ", "UNIDENTIFIED", undefined, null]) {
        assert((await handleFeedback({ about: "indicator", target: "1.2.3.4", verdict: "confirmed" }, { id, isOwner: false }, store)).error === "unknown_requester", `a blank or placeholder requester cannot mark: ${JSON.stringify(id)}`);
    }
    const padded = memoryStore();
    await handleFeedback({ about: "indicator", target: "1.2.3.4", verdict: "confirmed" }, analyst("  a9  "), padded.store);
    assert(padded.marks[0]?.markedBy === "a9", `a padded id is trimmed, not a second identity: ${JSON.stringify(padded.marks[0]?.markedBy)}`);
    assert((await handleFeedback({ about: "host", target: "1.2.3.4", verdict: "confirmed" }, analyst("a1"), store)).error === "invalid_target", "only indicators and feed posts");
    const limited = memoryStore(MARKS_PER_HOUR);
    assert((await handleFeedback({ about: "indicator", target: "1.2.3.4", verdict: "confirmed" }, analyst("a1"), limited.store)).error === "rate_limited" && limited.marks.length === 0, "marks are limited per hour");
    assert(marks.length === 0, "nothing refused was stored");
    console.log("✓ private values, reasonless false positives, unknown verdicts and requesters are refused");
}

/* 4. Reasons are plain text, owner-only, and keep their placeholders. */
{
    assert(cleanReason("  ok‮\u0000 <@123>\n\nfine ".repeat(1)) === "ok <@123> fine", `control and direction characters removed: ${JSON.stringify(cleanReason("  ok‮\u0000 <@123>\n\nfine "))}`);
    assert((cleanReason("x".repeat(500)) ?? "").length === 300 && cleanReason(42) === null && cleanReason("   ") === null, "reasons are clipped; non-text is none");

    const { store } = memoryStore();
    await handleFeedback({ about: "indicator", target: "1.2.3.4", verdict: "false_positive", reason: "scanner run by PII_NAME_1a2b3c4d" }, analyst("a1"), store);
    const denied = await handleFeedback({ action: "review" }, analyst("a1"), store);
    assert(denied.error === "owner_only", "analysts cannot read reasons");
    const review = await handleFeedback({ action: "review", days: 7 }, { id: "owner", isOwner: true }, store);
    const text = JSON.stringify(review);
    assert(text.includes("scanner run by PII_NAME_1a2b3c4d") && !text.includes("a1"), "the owner reads reasons, never who");
    assert(privacyRestoresParamsFor("threatintel_lookup_indicator") && !privacyRestoresParamsFor("threatintel_feedback"), "real values are never restored into a stored reason");
    console.log("✓ reasons are plain text, visible to the owner only, and stored with placeholders");
}

/* 5. Team memory shows marks as counts beside lookups and feed mentions. */
{
    const none = feedbackStatement({ falsePositive: 0, confirmed: 0, lastAt: null });
    const both = feedbackStatement({ falsePositive: 2, confirmed: 1, lastAt: "2026-11-20T00:00:00Z" });
    assert(none === null && both === "Marked a false positive by 2 analysts and confirmed malicious by 1 analyst (latest 2026-11-20).", `statement: ${both}`);
    const history = historyStatement({ previousLookups: 2, analysts: 2, firstAt: "2026-11-01T00:00:00Z", lastAt: "2026-11-20T00:00:00Z", feed: [], feedback: { falsePositive: 2, confirmed: 0, lastAt: "2026-11-20T00:00:00Z" } }, new Date("2026-11-28T00:00:00Z"));
    assert(/Looked up 2 times.*Marked a false positive by 2 analysts \(latest 2026-11-20\)\./.test(history), `team memory: ${history}`);
    console.log("✓ team memory includes analyst marks as counts and dates");
}

if (failures.length > 0) {
    console.error("\n❌ Feedback logic tests FAILED\n");
    for (const failure of failures) console.error(`  - ${failure}`);
    process.exitCode = 1;
} else {
    console.log("\nFeedback logic tests PASSED");
}
