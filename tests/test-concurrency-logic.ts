/*
 * Many requests at once, offline: the model-traffic governor (rate,
 * concurrency, daily cap, provider cooldowns), the privacy gateway under a
 * burst against a fake provider, and the per-service lookup slots. Nothing is
 * dropped: work waits its turn, or is told plainly that it could not run.
 */
import http from "node:http";
import type { AddressInfo } from "node:net";

import { Semaphore } from "../src/limits.js";
import type { Indicator } from "../src/lookup/indicator.js";
import { lookupSource, SERVICE_SLOTS } from "../src/lookup/sources.js";
import { createGatewayHandler } from "../src/privacy/gateway.js";
import { Governor, retryAfterSeconds, type Clock } from "../src/privacy/governor.js";
import { Redactor } from "../src/privacy/redact.js";

function assert(condition: unknown, message: string): asserts condition {
    if (!condition) {
        throw new Error(`Assertion failed: ${message}`);
    }
}

const tick = () => new Promise<void>((resolve) => setImmediate(resolve));

function fakeClock(start = Date.parse("2026-11-22T10:00:00Z")): Clock & { advance: (ms: number) => void } {
    let now = start;

    return {
        now: () => now,
        advance: (ms) => (now += ms),
        // Time passes as the waiter sleeps, and other work gets to run in between.
        sleep: async (ms) => {
            now += ms;
            await tick();
        },
    };
}

/* --------------------------------- Governor -------------------------------- */

async function testGovernor(): Promise<void> {
    /* Per-minute rate: two go now; the third waits for the window or is refused past the budget. */
    const strict = new Governor({ "*": { rpm: 2, concurrency: 5 } }, 20_000, fakeClock());
    const a = await strict.acquire("gemini/x");
    const b = await strict.acquire("gemini/x");
    const c = await strict.acquire("gemini/x");

    assert("release" in a && "release" in b, "requests within the rate go straight through");
    assert("refused" in c && c.refused === "busy" && c.retryAfterSeconds >= 39, `past the wait budget, the third is refused with a retry time: ${JSON.stringify(c)}`);

    const patientClock = fakeClock();
    const patient = new Governor({ "*": { rpm: 2, concurrency: 5 } }, 120_000, patientClock);

    await patient.acquire("k");
    await patient.acquire("k");

    const started = patientClock.now();
    const third = await patient.acquire("k");

    assert("release" in third && patientClock.now() - started >= 59_000, "with a long enough budget, it waits for the minute window instead of failing");

    /* Concurrency: the second waits for the first to finish. */
    const oneAtATime = new Governor({ "*": { rpm: 100, concurrency: 1 } }, 20_000, fakeClock());
    const first = await oneAtATime.acquire("k");
    let secondGranted = false;
    const second = oneAtATime.acquire("k").then((slot) => ((secondGranted = "release" in slot), slot));

    await tick();
    assert(!secondGranted, "a second request does not start while the first is in flight");

    if ("release" in first) first.release();

    const secondSlot = await second;

    assert(secondGranted && "release" in secondSlot, "and starts as soon as the first finishes");

    /* Daily cap and provider cooldowns. */
    const daily = new Governor({ "*": { rpm: 100, concurrency: 5, rpd: 1 } }, 20_000, fakeClock());

    await daily.acquire("k");
    const over = await daily.acquire("k");

    assert("refused" in over && over.refused === "daily", "a daily cap refuses at once, so the next model is tried");

    const cooling = new Governor({ "*": { rpm: 100, concurrency: 5 } }, 5_000, fakeClock());

    cooling.coolDown("gemini/x", 60);
    const cooled = await cooling.acquire("gemini/x");
    const other = await cooling.acquire("gemini/y");

    assert("refused" in cooled && "release" in other, "after a provider's 429, that model rests; others carry on");

    /* Limits resolve exact, then per provider, then the default. */
    const g = new Governor({ "gemini/a": { rpm: 1, concurrency: 1 }, "gemini/*": { rpm: 2, concurrency: 2 }, "*": { rpm: 3, concurrency: 3 } });

    assert(g.limitFor("gemini/a").rpm === 1 && g.limitFor("gemini/b").rpm === 2 && g.limitFor("mistral/c").rpm === 3, "limits resolve from most to least specific");
    assert(retryAfterSeconds("7") === 7 && retryAfterSeconds(null, '{"error":{"details":[{"retryDelay":"17s"}]}}') === 17 && retryAfterSeconds(null, "{}") === null, "retry times are read from the header or a Gemini body");

    console.log("✓ The governor keeps models within rate, concurrency and daily caps, and rests a model after a 429");
}

/* ---------------------------- Gateway under a burst ---------------------------- */

async function listen(handler: http.RequestListener): Promise<{ server: http.Server; port: number }> {
    const server = http.createServer(handler);

    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
    return { server, port: (server.address() as AddressInfo).port };
}

async function testGateway(): Promise<void> {
    let inFlight = 0;
    let peak = 0;
    let hits = 0;
    let mode: "ok" | "429-short" | "429-long" = "ok";
    let shortServed = false;

    const upstream = await listen((req, res) => {
        req.resume();
        req.on("end", () => {
            hits += 1;

            if (mode === "429-long" || (mode === "429-short" && !shortServed)) {
                shortServed = true;
                res.writeHead(429, { "content-type": "application/json", "retry-after": mode === "429-long" ? "120" : "1" });
                return res.end('{"error":{"message":"slow down"}}');
            }

            inFlight += 1;
            peak = Math.max(peak, inFlight);
            setTimeout(() => {
                inFlight -= 1;
                res.writeHead(200, { "content-type": "application/json" });
                res.end('{"choices":[{"message":{"content":"ok"}}]}');
            }, 80);
        });
    });

    const governor = new Governor({ "test/*": { rpm: 1000, concurrency: 2 }, "*": { rpm: 1000, concurrency: 2 } }, 15_000);
    const handler = createGatewayHandler(
        { port: 0, maxBodyBytes: 100_000, upstreams: { test: `http://127.0.0.1:${upstream.port}/v1` } },
        new Redactor(),
        { info: () => undefined, warn: () => undefined },
        fetch,
        governor,
    );
    const gateway = await listen((req, res) => void handler(req, res));
    const call = (model = "m") =>
        fetch(`http://127.0.0.1:${gateway.port}/test/chat/completions`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ model, messages: [{ role: "user", content: "hi" }] }) });

    try {
        /* Twelve at once: every one is answered, and the provider never sees more than two at a time. */
        const burst = await Promise.all(Array.from({ length: 12 }, () => call()));

        assert(burst.every((r) => r.status === 200), `every request in the burst is answered: ${burst.map((r) => r.status)}`);
        assert(peak <= 2 && peak >= 1, `the provider never sees more than the model's concurrency: peak ${peak}`);

        /* A provider 429 with a short Retry-After: waited out and retried, the caller just gets the answer. */
        mode = "429-short";
        const retried = await call("short");

        assert(retried.status === 200 && governor.counts.cooldowns === 1, "a short provider 429 is retried after its delay");

        /* A long one: the caller gets a 429 at once (so OpenClaw tries the next model), and the model rests. */
        mode = "429-long";
        const before = hits;
        const refused = await call("long");

        assert(refused.status === 429 && Number(refused.headers.get("retry-after")) >= 100, "a long provider 429 is passed back with its retry time");

        const rested = await call("long");

        assert(rested.status === 429 && hits === before + 1 && (await rested.json()).error.type === "rate_limit_exceeded", "while a model rests, nothing more is sent to it");
    } finally {
        gateway.server.close();
        upstream.server.close();
    }

    console.log("✓ Under a burst, the gateway answers every request, paces the provider, and hands back 429s only when a model must rest");
}

/* ------------------------------ Lookup services ------------------------------ */

async function testServiceSlots(): Promise<void> {
    /* The semaphore itself. */
    const sem = new Semaphore(2);
    let active = 0;
    let most = 0;
    const order: number[] = [];

    await Promise.all(Array.from({ length: 6 }, (_, i) => sem.run(5_000, async () => {
        order.push(i);
        active += 1;
        most = Math.max(most, active);
        await new Promise((resolve) => setTimeout(resolve, 20));
        active -= 1;
    })));

    assert(most === 2 && order.join() === "0,1,2,3,4,5", `at most two at once, in arrival order: ${most} ${order}`);

    const held = new Semaphore(1);

    await held.acquire(1000);
    assert((await held.acquire(30)) === false && held.waiting === 0, "a caller that cannot get a slot in time is told so, and leaves the queue");

    /* Lookups: a burst to one service queues; it never fails for being many. */
    const realFetch = globalThis.fetch;
    let inFlight = 0;
    let peak = 0;

    globalThis.fetch = (async () => {
        inFlight += 1;
        peak = Math.max(peak, inFlight);
        await new Promise((resolve) => setTimeout(resolve, 30));
        inFlight -= 1;
        return new Response(JSON.stringify({ noise: false, riot: false }), { status: 404 });
    }) as typeof fetch;

    try {
        const options = { timeoutMs: 2000, retry: { attempts: 1, maxDelayMs: 1, budgetMs: 1 }, keys: {} };
        const ips: Indicator[] = Array.from({ length: 8 }, (_, i) => ({ value: `45.33.${i}.9`, type: "ipv4" }));
        const results = await Promise.all(ips.map((ip) => lookupSource("greynoise", ip, options)));

        assert(results.every((r) => r.status === "observed_absence"), `every lookup in the burst completes: ${results.map((r) => r.status)}`);
        assert(peak <= 2, `GreyNoise never sees more than its two slots: ${peak}`);

        /* When the wait runs out, the answer says so: never dropped. */
        const slow = Array.from({ length: 4 }, (_, i) => lookupSource("greynoise", { value: `45.34.${i}.9`, type: "ipv4" }, { ...options, slotWaitMs: 5 }));
        const statuses = (await Promise.all(slow)).map((r) => r.status);

        assert(statuses.filter((s) => s === "observed_absence").length === 2 && statuses.filter((s) => s === "rate_limited").length === 2, `a lookup that cannot start in time is reported as rate limited: ${statuses}`);
        assert(SERVICE_SLOTS.greynoise.inFlight === 0 && SERVICE_SLOTS.greynoise.waiting === 0, "every slot is given back");
    } finally {
        globalThis.fetch = realFetch;
    }

    console.log("✓ Lookups under a burst queue per service and finish; a wait that runs out is reported, not dropped");
}

async function main(): Promise<void> {
    await testGovernor();
    await testGateway();
    await testServiceSlots();
    console.log("Concurrency logic tests PASSED");
}

main().catch((error) => {
    console.error("Concurrency logic tests FAILED");
    console.error(error);
    process.exitCode = 1;
});
