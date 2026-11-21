/*
 * The lookup fast path, offline: which messages it answers and which go to the
 * model, the replies it writes, and that a failure falls back to the model.
 */
import { detectFastPath, stripMentions } from "./fastpath/intent.js";
import { registerFastPath } from "./fastpath/index.js";
import type { Indicator } from "./lookup/indicator.js";
import type { LookupSourceId, SourceResult } from "./lookup/sources.js";

function assert(condition: unknown, message: string): asserts condition {
    if (!condition) {
        throw new Error(`Assertion failed: ${message}`);
    }
}

/* ---------------------------------- Intent --------------------------------- */

function testIntent(): void {
    const fast = [
        "<@1538204745137655858> check 185.220.101[.]47",
        "@ThreatIntel AI 8.8.8.8",
        "check these: 8.8.8.8, opmanager[.]pro and 275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
        "is hxxps://login-paypa1[.]com/verify malicious?",
        "triage 45.33.10.9 45.33.10.10",
        "lookup 10.0.0.5",
        "what about evil.top",
    ];
    const model = [
        "tell me about CVE-2024-3400",
        "why is 8.8.8.8 flagged by VirusTotal?",
        "which tools do you use?",
        "check the email headers I pasted",
        "/status",
        "",
        "Received: from mail.example.com (unknown [185.220.101.47]) by mx.example.org with ESMTP id 42; Wed, 18 Nov 2026 08:02:05 +0000",
        "compare 8.8.8.8 with what we saw last week",
        `check ${"8.8.8.8 ".repeat(400)}`,
        "check this please",
    ];

    for (const message of fast) assert(detectFastPath(message), `fast path: ${message}`);
    for (const message of model) assert(!detectFastPath(message), `goes to the model: ${message.slice(0, 60)}`);

    assert(stripMentions("<@123> <@!456> check 8.8.8.8") === "check 8.8.8.8", "mentions are removed");

    console.log("✓ Only indicator checks take the fast path; questions, CVEs, headers and commands go to the model");
}

/* ---------------------------------- Replies -------------------------------- */

const make = (source: LookupSourceId, status: SourceResult["status"], facts: Record<string, unknown> | null = null): SourceResult => ({
    source,
    status,
    checkedAt: "2026-11-22T10:15:00.000Z",
    reference: status === "success" ? `https://example.test/${source}` : null,
    facts,
    error: status === "not_configured" ? "No key." : null,
});

function fakeDeps(options: { throws?: boolean } = {}) {
    const seen: { requester: string[]; lookups: string[] } = { requester: [], lookups: [] };

    return {
        seen,
        deps: {
            fetchSource: async (source: LookupSourceId, indicator: Indicator): Promise<SourceResult> => {
                if (options.throws) throw new Error("db down");
                seen.lookups.push(`${source}:${indicator.value}`);
                // A source's own text trying to ping the channel.
                if (source === "greynoise" && indicator.value === "45.33.10.9") {
                    return make(source, "success", { riot: true, classification: "benign", name: "@everyone <@1068526780845146223>" });
                }
                if (source === "abuseipdb" && indicator.value === "185.220.101.47") {
                    return make(source, "success", { abuseConfidenceScore: 100, totalReports: 301, distinctReporters: 91, isWhitelisted: false });
                }
                return make(source, "observed_absence");
            },
            store: {
                cachedResult: async () => null,
                callsToday: async () => 0,
                lookupsLastHour: async (by: string) => (seen.requester.push(by), options.throws ? Promise.reject(new Error("db down")) : 0),
                recordLookup: async () => undefined,
            },
            history: async () => null,
        },
    };
}

type Handler = (event: Record<string, unknown>, context: Record<string, unknown>) => Promise<{ handled: boolean; text: string } | undefined>;

function register(deps: ReturnType<typeof fakeDeps>["deps"], config: Record<string, unknown> = {}) {
    const hooks = new Map<string, Handler>();
    const logs: string[] = [];

    registerFastPath(
        { on: (name: string, handler: Handler) => hooks.set(name, handler), logger: { info: (m: string) => logs.push(m), warn: (m: string) => logs.push(m) } } as never,
        { abuseipdbApiKey: "k", virustotalApiKey: "k", ...config },
        deps,
    );

    return { hook: hooks.get("before_dispatch"), logs };
}

async function testReplies(): Promise<void> {
    const fake = fakeDeps();
    const { hook, logs } = register(fake.deps);

    assert(hook, "the fast path is on by default");

    /* One indicator: a lookup, answered from the evidence. */
    const one = await hook!({ content: "<@1538> check 185.220.101[.]47" }, { senderId: "1068526780845146223" });

    assert(one?.handled && one.text.startsWith("**`185.220.101.47`** · IPv4"), `a single lookup is answered: ${one?.text}`);
    assert(/Reported as malicious or abusive by AbuseIPDB \(abuse confidence 100%, 301 reports from 91 reporters\)/.test(one!.text), "with the sources' own statement");
    assert(one!.text.includes("[AbuseIPDB](<https://example.test/abuseipdb>)") && one!.text.includes("Checked 2026-11-22 10:15 UTC"), "with record links that do not unfurl, and the check time");
    assert(/without AI/.test(one!.text) && /No reports is not proof of safety/.test(one!.text), "and says it was answered without AI");
    assert(fake.seen.requester[0] === "1068526780845146223", "the requester id matches the one the tools record");

    /* Several: a triage, ranked. */
    const many = await hook!({ content: "check 185.220.101.47, 45.33.10.9 and 10.0.0.5" }, { senderId: "1" });

    assert(many?.handled && /^\*\*Triage: 2 indicators\*\* \(1 flagged, 0 low confidence, 1 no reports\)/.test(many.text), `several are triaged: ${many?.text.slice(0, 120)}`);
    assert(many!.text.indexOf("🔴 `185.220.101.47`") < many!.text.indexOf("⚪ `45.33.10.9`") && many!.text.includes("**Look first:** `185.220.101.47`"), "flagged first, with a look-first line");
    assert(/1 internal value kept on the server/.test(many!.text), "internal values are named as not sent");

    /* Internal only: refused, explained, nothing sent. */
    const before = fake.seen.lookups.length;
    const internal = await hook!({ content: "lookup 10.0.0.5" }, { senderId: "1" });

    assert(internal?.handled && /internal or private values/.test(internal.text) && fake.seen.lookups.length === before, `an internal value is refused without any request: ${internal?.text}`);

    /* Questions are left alone. */
    assert((await hook!({ content: "tell me about CVE-2024-3400" }, { senderId: "1" })) === undefined, "a question goes to the model");

    /* Hostile text cannot ping anyone or break the reply. */
    const hostile = await hook!({ content: "check 45.33.10.9" }, { senderId: "1" });

    assert(hostile && /everyone/.test(hostile.text), `the source's text is shown: ${hostile?.text}`);
    assert(!/@everyone|<@\d/.test(hostile!.text), "but no mention in it can ping anyone");
    assert(logs.every((l) => !/185\.220|45\.33|10\.0\.0\.5/.test(l)), "logs carry counts, never indicators");

    /* A failure falls back to the model instead of failing silently. */
    const broken = register(fakeDeps({ throws: true }).deps);

    assert((await broken.hook!({ content: "check 185.220.101.47" }, { senderId: "1" })) === undefined && broken.logs.some((l) => /passing the message to the model/.test(l)), "a lookup failure falls back to the model");

    /* It can be turned off. */
    assert(register(fake.deps, { lookupFastPath: false }).hook === undefined, "lookupFastPath=false turns it off");

    console.log("✓ Fast-path replies come from the evidence, rank triage results, refuse internal values, and fall back on failure");
}

async function main(): Promise<void> {
    testIntent();
    await testReplies();
    console.log("Fast path logic tests PASSED");
}

main().catch((error) => {
    console.error("Fast path logic tests FAILED");
    console.error(error);
    process.exitCode = 1;
});
