/*
 * Audit P2 hardening, offline: retry delays stay within their cap, a
 * baseline needs NVD and CISA KEV among its answers, the IPv4 helper refuses
 * malformed text on its own, and an internationalised name is looked up in
 * the same DNS form whether given bare or in a URL. No network is used.
 */
import { parseIndicator, isPublicIpv4 } from "../src/lookup/indicator.js";
import { backoffMs, fetchWithRetry } from "../src/sources/request-signal.js";
import type { InvestigationResult } from "../src/types.js";
import { allChecksComplete } from "../src/watch/alerts.js";

function assert(condition: unknown, message: string): asserts condition {
    if (!condition) {
        throw new Error(`Assertion failed: ${message}`);
    }
}

async function testRetryCap(): Promise<void> {
    const policy = { attempts: 3, maxDelayMs: 10, budgetMs: 60_000 };

    for (const attempt of [1, 2, 5]) {
        assert(backoffMs(attempt, policy, () => 0.999) <= 10, `attempt ${attempt} with the largest jitter stays within the 10 ms cap: ${backoffMs(attempt, policy, () => 0.999)}`);
    }
    assert(backoffMs(1, { ...policy, maxDelayMs: 30_000 }, () => 0) === 500, "below the cap, the backoff is unchanged");

    // A network error's retry goes through the same cap.
    const waits: number[] = [];
    const realFetch = globalThis.fetch;
    let calls = 0;

    globalThis.fetch = (async () => {
        calls += 1;
        if (calls < 3) throw new TypeError("fetch failed");
        return new Response("{}", { status: 200 });
    }) as typeof fetch;

    try {
        const response = await fetchWithRetry("https://api.first.org/data/v1/epss", { method: "GET" }, { timeoutMs: 1000, retry: policy, sleep: async (ms) => void waits.push(ms) });
        assert(response.status === 200 && waits.length === 2 && waits.every((ms) => ms <= 10), `every retry wait is within the cap: ${waits.join(",")}`);
    } finally {
        globalThis.fetch = realFetch;
    }

    console.log("✓ Retry waits, jitter included, never pass the configured cap");
}

function testBaselineCompleteness(): void {
    const result = (providers: Array<[string, string]>) =>
        ({ providerResults: providers.map(([provider, status]) => ({ provider, status })) }) as unknown as InvestigationResult;

    assert(!allChecksComplete(result([])), "no answers is not all answered");
    assert(!allChecksComplete(result([["OSV", "success"], ["EPSS", "success"]])), "answers without NVD and CISA KEV cannot be a baseline");
    assert(!allChecksComplete(result([["NVD", "success"], ["CISA_KEV", "success"], ["OSV", "timeout"]])), "a source that did not answer still blocks it");
    assert(allChecksComplete(result([["NVD", "success"], ["CISA_KEV", "observed_absence"], ["OSV", "success"]])), "every source answering, the core ones included, is complete");

    console.log("✓ A baseline needs answers, NVD and CISA KEV among them");
}

function testIpv4Helper(): void {
    for (const bad of ["", "1.2.3", "1.2.3.4.5", "256.1.1.1", "010.0.0.1", "1.2.3.4 ", "fd00::1", "example.com", "8.8.8.8/24"]) {
        assert(!isPublicIpv4(bad), `not a public IPv4 address: ${JSON.stringify(bad)}`);
    }
    assert(isPublicIpv4("8.8.8.8") && !isPublicIpv4("10.1.2.3"), "well-formed addresses keep their answer");

    console.log("✓ The IPv4 helper refuses malformed text on its own");
}

function testPunycode(): void {
    const bare = parseIndicator("exämple-bank.com");
    const inUrl = parseIndicator("https://exämple-bank.com/login");

    assert(!("error" in bare) && bare.value === "xn--exmple-bank-m8a.com" && /DNS form of the internationalised name/.test(bare.note ?? ""), `a bare internationalised name is looked up in its DNS form, and says so: ${JSON.stringify(bare)}`);
    assert(!("error" in inUrl) && inUrl.value.startsWith("https://xn--exmple-bank-m8a.com/"), `the same host in a URL has the same form: ${JSON.stringify(inUrl)}`);
    assert(!("error" in parseIndicator("EXAMPLE-bank.COM")) && (parseIndicator("EXAMPLE-bank.COM") as { value: string }).value === "example-bank.com", "ASCII names are only lower-cased");
    assert("error" in parseIndicator("exämple.local"), "an internal suffix is still refused after conversion");
    assert("error" in parseIndicator("ex ample.com"), "a name that cannot be converted is refused");

    console.log("✓ An internationalised name has one DNS form, bare or in a URL");
}

async function main(): Promise<void> {
    await testRetryCap();
    testBaselineCompleteness();
    testIpv4Helper();
    testPunycode();
    console.log("Hardening logic tests PASSED");
}

main().catch((error) => {
    console.error("Hardening logic tests FAILED");
    console.error(error);
    process.exitCode = 1;
});
