/**
 * Gemini 3 thought signatures through the privacy gateway. On 2026-11-28 a
 * tool answer failed with "LLM request failed." because Gemini 3.5 Flash got
 * its tool call back without a signature (HTTP 400). The gateway now keeps
 * each signature from the response and puts it back on the next request.
 */

import http from "node:http";
import type { AddressInfo } from "node:net";

import { createGatewayHandler } from "../src/privacy/gateway.js";
import { Redactor } from "../src/privacy/redact.js";
import { isGeminiUpstream, SKIP_VALIDATOR, ThoughtSignatures } from "../src/privacy/thought-signatures.js";

const failures: string[] = [];
const assert = (condition: boolean, message: string) => { if (!condition) failures.push(message); };
const bytes = (text: string) => new TextEncoder().encode(text);

/* 1. Signatures are learned from a stream, even when split across chunks. */
{
    const cache = new ThoughtSignatures();
    const seen = cache.observer();
    const first = 'data: {"choices":[{"delta":{"tool_calls":[{"index":0,"id":"call_A","type":"function","function":{"name":"threatintel_hunting_query","arguments":""}}]}}]}\n\n';
    const second = 'data: {"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{\\"scenario\\":\\"top_sign_ins\\"}"},"extra_content":{"google":{"thought_signature":"SIG-AAAA"}}}]}}]}\n\ndata: [DONE]\n\n';
    seen.push(bytes(first.slice(0, 40)));
    seen.push(bytes(first.slice(40) + second.slice(0, 77)));
    seen.push(bytes(second.slice(77)));
    seen.end();
    const callA = { id: "call_A", name: "threatintel_hunting_query", arguments: '{"scenario":"top_sign_ins"}' };
    assert(cache.get(callA) === "SIG-AAAA", `signature matched to its call by index: ${cache.get(callA)}`);
    assert(cache.get({ ...callA, arguments: '{ "scenario": "top_sign_ins" }' }) === "SIG-AAAA", "the same arguments spaced differently are the same call");

    // A plain JSON (non-streamed) answer.
    const json = cache.observer();
    json.push(bytes('{"choices":[{"message":{"role":"assistant","tool_calls":[{"id":"call_B","type":"function","function":{"name":"x","arguments":"{}","thought_signature":"SIG-B"}}]}}]}'));
    json.end();
    assert(cache.get({ id: "call_B", name: "x", arguments: "{}" }) === "SIG-B", "a signature in a JSON answer is learned too");

    // Garbage never throws and teaches nothing.
    const junk = cache.observer();
    junk.push(bytes("data: {not json\n\n"));
    junk.push(bytes("\u0000\u0001"));
    junk.end();
    assert(cache.size === 2, "malformed responses teach nothing");
    console.log("✓ signatures are learned from streamed and plain answers");
}

/* 2. Requests get signatures back: the real one when known, Google's placeholder otherwise. */
{
    const cache = new ThoughtSignatures();
    cache.remember({ id: "call_A", name: "t", arguments: "{}" }, "SIG-AAAA");
    const body = {
        model: "gemini-3.5-flash",
        messages: [
            { role: "user", content: "write a kql query to fetch top logins" },
            { role: "assistant", content: null, tool_calls: [
                { id: "call_A", type: "function", function: { name: "t", arguments: "{}" } },
                { id: "call_Z", type: "function", function: { name: "t", arguments: "{}" } },
                { id: "call_K", type: "function", function: { name: "t", arguments: "{}" }, extra_content: { google: { thought_signature: "KEEP" } } },
            ] },
            { role: "tool", tool_call_id: "call_A", content: "{}" },
        ],
    };
    const added = cache.inject(body as never);
    const calls = body.messages[1]!.tool_calls as Array<{ extra_content?: { google?: { thought_signature?: string } } }>;
    assert(added === 2, `two calls needed a signature: ${added}`);
    assert(calls[0]!.extra_content?.google?.thought_signature === "SIG-AAAA", "the real signature is put back");
    assert(calls[1]!.extra_content?.google?.thought_signature === SKIP_VALIDATOR, "an unknown call gets Google's placeholder");
    assert(calls[2]!.extra_content?.google?.thought_signature === "KEEP", "an existing signature is never replaced");
    assert(isGeminiUpstream("gemini", "http://127.0.0.1:1/x") && isGeminiUpstream("g2", "https://generativelanguage.googleapis.com/v1beta/openai") && !isGeminiUpstream("openrouter", "https://openrouter.ai/api/v1"), "only Gemini upstreams");

    // A repeated call id with a different call never gets that signature (audit P2).
    const reused = { messages: [{ role: "assistant", content: null, tool_calls: [
        { id: "call_A", type: "function", function: { name: "other_tool", arguments: "{}" } },
        { id: "call_A", type: "function", function: { name: "t", arguments: '{"x":1}' } },
    ] }] };
    cache.inject(reused as never);
    const reusedCalls = reused.messages[0]!.tool_calls as Array<{ extra_content?: { google?: { thought_signature?: string } } }>;
    assert(reusedCalls.every((c) => c.extra_content?.google?.thought_signature === SKIP_VALIDATOR), "the same id on another tool or other arguments gets the placeholder, not the earlier signature");
    console.log("✓ requests carry each tool call's signature");
}

/* 3. End to end through the gateway: the second turn reaches Gemini with the signature. */
{
    const listen = async (handler: http.RequestListener) => {
        const server = http.createServer(handler);
        await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
        return { server, port: (server.address() as AddressInfo).port };
    };
    const bodies: Array<Record<string, unknown>> = [];

    // A fake Gemini: the first call returns a tool call with a signature; the second
    // refuses, as the real one does, unless the tool call comes back with it.
    const gemini = await listen((req, res) => {
        let raw = "";
        req.on("data", (c) => (raw += c));
        req.on("end", () => {
            const body = JSON.parse(raw) as { messages: Array<{ tool_calls?: Array<{ extra_content?: { google?: { thought_signature?: string } } }> }> };
            bodies.push(body);
            const call = body.messages.flatMap((m) => m.tool_calls ?? [])[0];

            if (!call) {
                res.writeHead(200, { "content-type": "text/event-stream" });
                res.write('data: {"choices":[{"delta":{"tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"threatintel_hunting_query","arguments":"{}"}}]}}]}\n\n');
                res.write('data: {"choices":[{"delta":{"tool_calls":[{"index":0,"extra_content":{"google":{"thought_signature":"REAL-SIG"}}}]},"finish_reason":"tool_calls"}]}\n\n');
                res.end("data: [DONE]\n\n");
            } else if (call.extra_content?.google?.thought_signature === "REAL-SIG") {
                res.writeHead(200, { "content-type": "text/event-stream" });
                res.end('data: {"choices":[{"delta":{"content":"Here is the query."}}]}\n\ndata: [DONE]\n\n');
            } else {
                res.writeHead(400);
                res.end();
            }
        });
    });

    const handler = createGatewayHandler(
        { port: 0, maxBodyBytes: 65536, upstreams: { gemini: `http://127.0.0.1:${gemini.port}/v1beta/openai` } },
        new Redactor(),
        { info: () => undefined, warn: () => undefined },
    );
    const gateway = await listen((req, res) => void handler(req, res));
    const post = (messages: unknown[]) =>
        fetch(`http://127.0.0.1:${gateway.port}/gemini/chat/completions`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ model: "gemini-3.5-flash", stream: true, messages }) });

    try {
        const first = await post([{ role: "user", content: "write a kql query to fetch top logins" }]);
        const streamed = await first.text();
        assert(first.status === 200 && streamed.includes("REAL-SIG") && streamed.includes("[DONE]"), "the first answer streams back unchanged");

        // OpenClaw sends the tool call back without the signature, as it does through this gateway.
        const second = await post([
            { role: "user", content: "write a kql query to fetch top logins" },
            { role: "assistant", content: null, tool_calls: [{ id: "call_1", type: "function", function: { name: "threatintel_hunting_query", arguments: "{}" } }] },
            { role: "tool", tool_call_id: "call_1", content: "{\"queries\":[]}" },
        ]);
        const answer = await second.text();
        assert(second.status === 200 && answer.includes("Here is the query."), `the second turn succeeds instead of HTTP 400: ${second.status}`);
        assert(JSON.stringify(bodies[1]).includes("REAL-SIG"), "Gemini received the real signature");
    } finally {
        gateway.server.close();
        gemini.server.close();
    }
    console.log("✓ through the gateway, a tool answer's second turn reaches Gemini with its signature");
}

if (failures.length > 0) {
    console.error("\n❌ Thought signature tests FAILED\n");
    for (const failure of failures) console.error(`  - ${failure}`);
    process.exitCode = 1;
} else {
    console.log("\nThought signature tests PASSED");
}
