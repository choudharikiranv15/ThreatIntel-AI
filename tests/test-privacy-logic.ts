/*
 * PII protection, offline: what the redactor removes and keeps, that analysis
 * still works on redacted text, the gateway end to end against a local fake
 * provider, and real values coming back only in replies.
 */
import fs from "node:fs";
import http from "node:http";
import type { AddressInfo } from "node:net";
import path from "node:path";

import { analyseHeaders, type HeaderAnalysis } from "../src/email/headers.js";
import { finishObserver, observers, type FinishSummary } from "../src/privacy/finish-reasons.js";
import { createGatewayHandler, upstreamsFrom } from "../src/privacy/gateway.js";
import { privacySettings, processRedactor, registerPrivacy } from "../src/privacy/index.js";
import { noteConversation, PLACEHOLDER, Redactor, redactRequestBody } from "../src/privacy/redact.js";
import { extractIndicators } from "../src/triage/extract.js";
import { registerAnswerGate } from "../src/verification/answer-gate.js";

function assert(condition: unknown, message: string): asserts condition {
    if (!condition) {
        throw new Error(`Assertion failed: ${message}`);
    }
}

const ALERT = String.raw`[SentinelOne] Threat detected on FIN-WS-0142 (10.20.4.17) user CORP\j.doe
Path: C:\Users\j.doe\AppData\Local\Temp\svchost.exe  parent C:\Windows\System32\cmd.exe
ComputerName=FIN-WS-0142.corp.local TargetUserName="Jane Doe" User: Arjun Mehta src_ip=185.220.101.47 dst=8.8.8.8 gw=192.168.1.1
Hash 275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f beacon https://cdn-update.top/gate.php?id=42 meta 169.254.169.254
password=Hunter2! Authorization: Bearer abcdefghijklmnop1234 api_key: sk-or-v1-0123456789abcdef0123456789abcdef
Reported by Kiran Choudhari, phone +91 98765 43210, at Wed, 18 Nov 2026 08:02:10 +0000
Lateral movement to dc01.ad.corp.local; the user called back on +1 415 555 0100.`;

const PERSONAL = ["j.doe", "Jane Doe", "Arjun Mehta", "Kiran Choudhari", "FIN-WS-0142.corp.local", "dc01.ad.corp.local", "10.20.4.17", "192.168.1.1", "98765 43210", "415 555 0100", "Hunter2!", "abcdefghijklmnop1234", "sk-or-v1-0123"];
const PUBLIC = ["185.220.101.47", "8.8.8.8", "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", "https://cdn-update.top/gate.php?id=42", "169.254.169.254", "svchost.exe", String.raw`C:\Windows\System32\cmd.exe`, "Wed, 18 Nov 2026 08:02:10 +0000"];

/* --------------------------------- Redaction -------------------------------- */

function testSocEvidenceKept(): void {
    // QA 2026-12-10: the sudo line reached the analyst as "PWD=[REDACTED-SECRET] ; USER=PII_USER_…".
    const redactor = new Redactor();
    const sudo = "Dec 09 10:09:02 ip-10-0-1-25 sudo: ubuntu : TTY=pts/0 ; PWD=/home/ubuntu ; USER=root ; COMMAND=/usr/bin/id";
    const out = redactor.redact(sudo);
    assert(out.includes("PWD=/home/ubuntu") && out.includes("USER=root") && out.includes("COMMAND=/usr/bin/id"), `a working directory and a system account are evidence, not secrets or people: ${out}`);
    assert(redactor.redact("pwd=Hunter2!").includes("[REDACTED-SECRET]") && redactor.redact("PWD: s3cr3t").includes("[REDACTED-SECRET]"), "a pwd that is not a path is still a secret");
    assert(/User=PII_USER_/.test(redactor.redact("User=j.smith")) && redactor.redact("user=Administrator").includes("Administrator"), "people are still replaced; built-in accounts are not");
    const flows = redactor.redact("185.199.110.153 10.0.1.25 49822 22 ACCEPT; 198.51.100.77 10.0.1.25 51001 22 REJECT; 203.0.113.9 192.0.2.15 198.18.0.4");
    assert(!flows.includes("10.0.1.25") && ["198.51.100.77", "203.0.113.9", "192.0.2.15", "198.18.0.4", "185.199.110.153"].every((ip) => flows.includes(ip)), `private addresses are replaced; documentation and benchmarking ones stay: ${flows}`);
    console.log("✓ Working directories, built-in accounts and documentation addresses reach the model as they are");
}

function testRedaction(): void {
    const redactor = new Redactor({ terms: ["Kiran Choudhari"] });
    const out = redactor.redact(ALERT);

    for (const value of PERSONAL) {
        assert(!out.includes(value), `personal or internal value removed: ${value}\n${out}`);
    }

    for (const value of PUBLIC) {
        assert(out.includes(value), `public indicator or ordinary text kept: ${value}\n${out}`);
    }

    assert(/CORP\\PII_USER_[0-9a-f]{8}/.test(out) && /Users\\PII_USER_[0-9a-f]{8}\\AppData/.test(out), "accounts and user folders keep their shape");
    const asAccount = out.match(/CORP\\(PII_USER_[0-9a-f]{8})/)?.[1];
    const asFolder = out.match(/Users\\(PII_USER_[0-9a-f]{8})/)?.[1];

    assert(asAccount && asAccount === asFolder, `the same person gets the same placeholder everywhere: ${asAccount} ${asFolder}`);
    assert(out.includes("password=[REDACTED-SECRET]") && !redactor.restore(out).includes("Hunter2!"), "secrets are removed and never restored");

    const restored = redactor.restore(out);

    for (const value of ["j.doe", "Jane Doe", "Arjun Mehta", "Kiran Choudhari", "FIN-WS-0142.corp.local", "10.20.4.17"]) {
        assert(restored.includes(value), `restored for the reply: ${value}`);
    }

    assert(new Redactor().redact("user=j.doe") !== new Redactor().redact("user=j.doe"), "placeholders are keyed by a per-process secret");
    assert(redactor.redact("user=j.doe") === redactor.redact("user=j.doe"), "and stable within a process");
    assert(redactor.redact(out) === out, "redacting twice changes nothing");

    console.log("✓ People, accounts, internal hosts and addresses, phones and secrets are removed; public indicators stay");
}

function testAnalysisStillWorks(): void {
    const redactor = new Redactor();
    const phish = redactor.redact(fs.readFileSync(path.join(process.cwd(), "tests/fixtures", "email", "phish.txt"), "utf8"));

    assert(!/victim\.(one|two|three)@/.test(phish) && !/billing@/.test(phish), "recipients and sender local parts are removed from headers");

    const analysis = analyseHeaders(phish) as HeaderAnalysis;
    const codes = analysis.findings.map((f) => f.code);

    for (const code of ["dmarc_fail", "spf_fail", "reply_to_mismatch", "display_name_spoof"]) {
        assert(codes.includes(code), `header analysis still finds ${code} on redacted headers: ${codes}`);
    }

    assert(analysis.from?.domain === "paypa1-secure.com" && analysis.originatingIp === "185.220.101.47", "the sender domain and sending server survive redaction");

    const extracted = extractIndicators(redactor.redact(ALERT)).indicators.map((i) => i.value);

    assert(extracted.includes("185.220.101.47") && extracted.includes("cdn-update.top") && !extracted.some((v) => /PII_/i.test(v)), `triage still finds the public indicators, and no placeholder: ${extracted}`);

    console.log("✓ Header analysis and triage work the same on redacted text");
}

function testBody(): void {
    const redactor = new Redactor();
    const body = {
        model: "nvidia/nemotron:free",
        tools: [{ type: "function", function: { name: "threatintel_triage_alert", description: "user=example" } }],
        messages: [
            { role: "system", content: "Owner: user=j.doe" },
            { role: "user", content: [{ type: "text", text: String.raw`check CORP\j.doe on 10.1.2.3` }] },
            { role: "assistant", content: null, tool_calls: [{ id: "call_1", type: "function", function: { name: "threatintel_triage_alert", arguments: JSON.stringify({ text: "From: Jane Doe <jane@example.org>" }) } }] },
            { role: "tool", tool_call_id: "call_1", content: "host=FIN-WS-0142" },
        ],
    };
    const { body: out, stats } = redactRequestBody(body, redactor);
    const text = JSON.stringify(out.messages);

    assert(!/j\.doe|10\.1\.2\.3|Jane Doe|jane@|FIN-WS-0142/.test(text), `every message is redacted, including tool calls and results: ${text}`);
    assert(JSON.stringify(out.tools) === JSON.stringify(body.tools) && out.model === body.model, "tool definitions and the model are untouched");
    assert((out.messages as { role: string }[]).map((m) => m.role).join() === "system,user,assistant,tool" && (stats.USER ?? 0) >= 2, "roles are kept and counts reported");

    console.log("✓ Every message in a request is redacted; tools and settings are not");
}

/* ---------------------------------- Gateway --------------------------------- */

async function listen(handler: http.RequestListener): Promise<{ server: http.Server; port: number }> {
    const server = http.createServer(handler);

    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
    return { server, port: (server.address() as AddressInfo).port };
}

async function testGateway(): Promise<void> {
    const received: { body: string; auth?: string; path?: string; headers: http.IncomingHttpHeaders; method?: string }[] = [];
    const upstream = await listen((req, res) => {
        let body = "";

        req.on("data", (c) => (body += c));
        req.on("end", () => {
            received.push({ body, auth: req.headers.authorization, path: req.url, headers: req.headers, method: req.method });
            if (req.url?.startsWith("/api/v1/redirect")) {
                res.writeHead(302, { location: "http://169.254.169.254/latest/meta-data/" });
                res.end();
                return;
            }
            res.writeHead(200, { "content-type": "text/event-stream" });
            res.write('data: {"choices":[{"delta":{"content":"PII_USER_"}}]}\n\n');
            // The last event split across two writes, as a network can deliver it.
            res.write('data: {"choices":[{"delta":{},"finish_reason":"content_');
            res.write('filter"}],"usage":{"completion_tokens":64}}\n\n');
            res.end("data: [DONE]\n\n");
        });
    });

    const redactor = new Redactor();
    const logs: string[] = [];
    const handler = createGatewayHandler(
        { port: 0, maxBodyBytes: 4096, upstreams: { test: `http://127.0.0.1:${upstream.port}/api/v1` } },
        redactor,
        { info: (m) => logs.push(m), warn: (m) => logs.push(m) },
    );
    const gateway = await listen((req, res) => void handler(req, res));
    const base = `http://127.0.0.1:${gateway.port}`;

    try {
        const response = await fetch(`${base}/test/chat/completions`, {
            method: "POST",
            headers: { authorization: "Bearer KEY-123", "content-type": "application/json" },
            body: JSON.stringify({ model: "m", stream: true, messages: [{ role: "user", content: String.raw`user CORP\j.doe on 10.9.8.7 hit 185.220.101.47` }] }),
        });
        const streamed = await response.text();

        assert(response.status === 200 && streamed.includes("data: [DONE]"), "the provider's stream comes back unchanged");
        assert(received[0].path === "/api/v1/chat/completions" && received[0].auth === "Bearer KEY-123", "the request reaches the provider's own path with its key");
        assert(!/j\.doe|10\.9\.8\.7/.test(received[0].body) && received[0].body.includes("185.220.101.47"), `the provider sees no PII, but the indicator: ${received[0].body}`);
        assert(logs.every((l) => !/j\.doe|10\.9\.8\.7|KEY-123|PII_USER_/.test(l)), "logs carry counts, never content or keys");
        assert(logs.some((l) => l.endsWith("test/m 200, finish content_filter, 64 output tokens")), `why the model stopped is logged, even when the event arrives split: ${logs.join(" | ")}`);

        const unknown = await fetch(`${base}/evil.example/chat/completions`, { method: "POST", body: "{}" });

        assert(unknown.status === 404, "only allowlisted providers are reachable");

        const before = received.length;
        const notJson = await fetch(`${base}/test/chat/completions`, { method: "POST", body: "user=j.doe raw text" });

        assert(notJson.status === 400 && received.length === before, "what cannot be parsed is refused, never forwarded");

        const big = await fetch(`${base}/test/chat/completions`, { method: "POST", body: JSON.stringify({ messages: [{ role: "user", content: "x".repeat(10_000) }] }) });

        assert(big.status === 413 && received.length === before, "oversized requests are refused");

        /* Only the routes, headers and no query string go upstream (audit P1-K). */
        const sent = received.length;
        const extras = await fetch(`${base}/test/chat/completions?key=LEAK&alt=sse`, {
            method: "POST",
            headers: { authorization: "Bearer KEY-123", "content-type": "application/json", "x-goog-api-key": "OTHER", cookie: "session=1", "x-forwarded-host": "evil.example", "http-referer": "https://threatintel.local", "x-title": "ThreatIntel" },
            body: JSON.stringify({ model: "m", messages: [{ role: "user", content: "hi" }] }),
        });
        await extras.text();
        const forwarded = received[sent];
        assert(forwarded?.path === "/api/v1/chat/completions", `the query string is dropped: ${forwarded?.path}`);
        assert(!("x-goog-api-key" in forwarded.headers) && !("cookie" in forwarded.headers) && !("x-forwarded-host" in forwarded.headers), `headers outside the allowlist are dropped: ${Object.keys(forwarded.headers).join(",")}`);
        assert(forwarded.headers["http-referer"] === "https://threatintel.local" && forwarded.headers["x-title"] === "ThreatIntel" && forwarded.auth === "Bearer KEY-123", "the key and OpenRouter's attribution headers are kept");

        const models = await fetch(`${base}/test/models`);
        await models.text();
        assert(models.status === 200 && received.at(-1)?.path === "/api/v1/models" && received.at(-1)?.method === "GET", "the model list is forwarded");

        const refusedCount = received.length;
        for (const [method, route] of [["POST", "/test/embeddings"], ["GET", "/test/files/x"], ["POST", "/test/chat/completions/../../admin"], ["GET", "/test/models/a/b"], ["POST", "/constructor/chat/completions"], ["POST", "/__proto__/chat/completions"], ["GET", "/test/chat/completions"]] as const) {
            const refused = await fetch(`${base}${route}`, { method, ...(method === "POST" ? { body: "{}" } : {}) });
            await refused.text();
            assert(refused.status === 404, `${method} ${route} is refused: ${refused.status}`);
        }
        assert(received.length === refusedCount, "a refused route never reaches the provider");

        /* A redirect from the provider is not followed. */
        const redirecting = createGatewayHandler(
            { port: 0, maxBodyBytes: 4096, upstreams: { test: `http://127.0.0.1:${upstream.port}/api/v1/redirect` } },
            redactor,
            { info: () => undefined, warn: () => undefined },
        );
        const redirectGateway = await listen((req, res) => void redirecting(req, res));
        const redirected = await fetch(`http://127.0.0.1:${redirectGateway.port}/test/chat/completions`, { method: "POST", body: JSON.stringify({ model: "m", messages: [] }) });
        await redirected.text();
        redirectGateway.server.close();
        assert(redirected.status === 502, `a provider redirect fails closed instead of being followed: ${redirected.status}`);

        /* A non-local caller is refused before anything is read. */
        let status = 0;
        await handler(
            { socket: { remoteAddress: "10.0.0.9" }, url: "/test/chat/completions", method: "POST", headers: {} } as unknown as http.IncomingMessage,
            { writeHead: (s: number) => (status = s), end: () => undefined, headersSent: false } as unknown as http.ServerResponse,
        );
        assert(status === 403, "callers other than this machine are refused");
    } finally {
        gateway.server.close();
        upstream.server.close();
    }

    const ups = upstreamsFrom({ plain: "http://insecure.example/v1", "bad name!": "https://x.example", extra: "https://api.example.com/v1/" });

    assert(!("plain" in ups) && !("bad name!" in ups) && ups.extra === "https://api.example.com/v1" && ups.openrouter.startsWith("https://"), "only https upstreams with plain names are accepted");

    console.log("✓ The gateway redacts, forwards only to allowlisted providers for local callers, and refuses what it cannot redact");
}

/* ---------------------- Structured input (audit 2026-12-29) ---------------------- */

// Every value here is invented. None may reach the model; the public indicators must.
const STRUCTURED_SECRETS = ["jdoe", "Hunter2!", "FIN-WS-0142", "k-0123456789", "s3cr3t-value"];

function leaks(text: string): string[] {
    return STRUCTURED_SECRETS.filter((value) => text.includes(value));
}

function testStructuredText(): void {
    const redactor = new Redactor();
    const cases: [string, string][] = [
        ["JSON", JSON.stringify({ userName: "jdoe", password: "Hunter2!", deviceName: "FIN-WS-0142", clientSecret: "k-0123456789", srcIp: "185.220.101.47" })],
        ["escaped JSON inside a JSON string", String.raw`{\"user\":\"jdoe\",\"password\":\"Hunter2!\",\"hostname\":\"FIN-WS-0142\",\"apiKey\":\"k-0123456789\"}`],
        ["single-quoted keys", "{'user': 'jdoe', 'pass': 'Hunter2!', 'computer': 'FIN-WS-0142', 'token': 'k-0123456789'}"],
        ["JSON with spaces", '{ "UserPrincipalName" : "jdoe" , "Password" : "Hunter2!" , "DeviceName" : "FIN-WS-0142" }'],
        ["adjacent labels", "user=jdoe Host=FIN-WS-0142 pass=Hunter2! secret_key=k-0123456789"],
        ["adjacent labels, other separators", "user=jdoe;host=FIN-WS-0142|password=Hunter2!&token=k-0123456789"],
        ["Windows event XML", '<Data Name="TargetUserName">jdoe</Data><Data Name="WorkstationName">FIN-WS-0142</Data><Data Name="IpAddress">185.220.101.47</Data>'],
        ["XML elements", "<user>jdoe</user><password>Hunter2!</password><hostname>FIN-WS-0142</hostname><refresh_token>k-0123456789</refresh_token>"],
    ];

    for (const [name, input] of cases) {
        const out = redactor.redact(input);

        assert(leaks(out).length === 0, `${name}: nothing personal or secret remains (${leaks(out).join(", ")}): ${out}`);
        assert(redactor.redact(out) === out, `${name}: redacting twice changes nothing`);
    }

    const json = redactor.redact(cases[0][1]);
    const parsed = JSON.parse(json) as Record<string, string>;

    assert(Object.keys(parsed).join() === "userName,password,deviceName,clientSecret,srcIp", `JSON stays JSON, with its keys: ${json}`);
    assert(parsed.password === "[REDACTED-SECRET]" && /^PII_USER_/.test(parsed.userName) && /^PII_HOST_/.test(parsed.deviceName) && parsed.srcIp === "185.220.101.47", `each value is replaced by its kind; the public address stays: ${json}`);
    assert(redactor.restore(json).includes('"userName":"jdoe"') && !redactor.restore(json).includes("Hunter2!"), "accounts come back in the reply; secrets never do");
    assert(redactor.redact('{"user":"root","hostname":"cdn-update.top"}') === '{"user":"root","hostname":"cdn-update.top"}', "a built-in account and a public domain in a host field stay, as in plain logs");
    assert(/User: PII_USER_\w+ Host=PII_HOST_/.test(redactor.redact("User: Jane Doe Host=FIN-WS-0142")) && !redactor.redact("User: Jane Doe").includes("Jane Doe"), "a surname is still part of the name, but a following label is not");
    assert(redactor.redact("The password field was empty and the token expired") === "The password field was empty and the token expired", "words without a value are left alone");
    assert(redactor.redact("user=jdoe on FIN-WS-0142.corp.local").includes(" on PII_HOST_"), "a lowercase word after an account is not taken as a surname");

    console.log("✓ JSON, escaped JSON, quoted keys, adjacent labels and event XML are redacted like plain logs");
}

function testStructuredBody(): void {
    const redactor = new Redactor();
    const body = {
        model: "m",
        temperature: 0.2,
        tools: [{ type: "function", function: { name: "threatintel_triage_alert", description: "user=example" } }],
        user: "jdoe",
        messages: [
            { role: "user", content: [{ type: "text", text: "check this", metadata: { hostname: "FIN-WS-0142", owner: { userName: "jdoe" } } }] },
            { role: "assistant", content: null, tool_calls: [{ id: "c1", type: "function", function: { name: "threatintel_triage_alert", arguments: JSON.stringify({ text: "beacon to 185.220.101.47", user: "jdoe", options: { apiKey: "k-0123456789", pin: 4321 } }) } }] },
            { role: "assistant", content: null, tool_calls: [{ id: "c2", type: "function", function: { name: "threatintel_triage_alert", arguments: '{"text": "password: Hunter2!", "user": "jdoe"' } }] },
            { role: "tool", tool_call_id: "c1", content: JSON.stringify({ alert: { account: "jdoe", device: "FIN-WS-0142", secret: "s3cr3t-value" } }) },
        ],
        // Another request format: the conversation under other names.
        contents: [{ role: "user", parts: [{ text: "user=jdoe on FIN-WS-0142.corp.local" }] }],
        systemInstruction: { parts: [{ text: '{"password":"Hunter2!"}' }] },
    };
    const { body: out } = redactRequestBody(body, redactor);
    const sent = JSON.stringify(out);

    assert(leaks(sent).length === 0 && !sent.includes("4321"), `nested fields, tool arguments (also malformed ones), tool results and other request formats are redacted (${leaks(sent).join(", ")}): ${sent}`);
    assert(sent.includes("185.220.101.47"), "the public indicator still reaches the model");
    assert(JSON.stringify(out.tools) === JSON.stringify(body.tools) && out.model === "m" && out.temperature === 0.2, "tool definitions and settings are untouched");

    const args = JSON.parse((out.messages as { tool_calls?: { function: { arguments: string } }[] }[])[1].tool_calls![0].function.arguments) as { options: { pin: unknown } };

    assert(args.options.pin === "[REDACTED-SECRET]", "a secret field is removed even when its value is a number");

    console.log("✓ Request bodies: nested fields by their names, tool arguments, tool results and unknown request formats are redacted");
}

async function testGatewayStructured(): Promise<void> {
    const received: string[] = [];
    const upstream = await listen((req, res) => {
        let body = "";

        req.on("data", (c) => (body += c));
        req.on("end", () => {
            received.push(body);
            res.writeHead(200, { "content-type": "application/json" });
            res.end('{"choices":[]}');
        });
    });
    const handler = createGatewayHandler({ port: 0, maxBodyBytes: 65_536, upstreams: { test: `http://127.0.0.1:${upstream.port}/v1` } }, new Redactor(), { info: () => undefined, warn: () => undefined });
    const gateway = await listen((req, res) => void handler(req, res));

    try {
        const pasted = JSON.stringify({ eventName: "ConsoleLogin", userIdentity: { userName: "jdoe", accessKeyId: "AKIAABCDEFGHIJKLMNOP" }, sourceIPAddress: "185.220.101.47", requestParameters: { password: "Hunter2!" } }, null, 2);

        await fetch(`http://127.0.0.1:${gateway.port}/test/chat/completions`, {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ model: "m", messages: [{ role: "user", content: `triage this CloudTrail event:\n${pasted}\nfrom <Data Name="WorkstationName">FIN-WS-0142</Data>` }] }),
        });

        assert(received.length === 1 && leaks(received[0]).length === 0 && !received[0].includes("AKIAABCDEFGHIJKLMNOP"), `what reaches the provider holds no account, host or secret (${leaks(received[0]).join(", ")}): ${received[0]}`);
        assert(received[0].includes("185.220.101.47") && received[0].includes("ConsoleLogin"), "the indicator and the event reach the provider");
    } finally {
        gateway.server.close();
        upstream.server.close();
    }

    console.log("✓ Through the gateway: a pasted JSON log reaches the provider without its account, host or secrets");
}

/* --------------------------- Replies and settings --------------------------- */

async function testReplies(): Promise<void> {
    assert(
        registerPrivacy({ registerService: () => assert(false, "no service when disabled"), on: () => assert(false, "no hooks when disabled") } as never, {}) === undefined && !privacySettings({}).enabled,
        "the gateway is off unless enabled",
    );

    const services: { id: string }[] = [];
    const privacyHooks = new Map<string, (event: any, context?: any) => any>();
    const redactor = new Redactor();
    const restore = registerPrivacy(
        { registerService: (s: unknown) => services.push(s as { id: string }), on: (name: string, h: any) => privacyHooks.set(name, h) } as never,
        { privacyGatewayEnabled: true },
        redactor,
    );

    assert(restore && services[0]?.id === "threatintel-privacy-gateway", "enabling starts the gateway and returns the restore step");

    /* OpenClaw may register the plugin more than once in a process: every registration shares one table. */
    const fakeApi = (warnings: string[] = []) => ({ registerService: () => undefined, on: () => undefined, logger: { warn: (m: string) => warnings.push(m) } }) as never;
    const first = processRedactor(["Kiran Choudhari"]);
    const warnings: string[] = [];
    const secondRestore = registerPrivacy(fakeApi(warnings), { privacyGatewayEnabled: true, piiTerms: ["Kiran Choudhari"] })!;
    const issuedByGateway = first.redact(String.raw`user CORP\j.doe reported by Kiran Choudhari`);

    noteConversation(first, "s0", String.raw`user CORP\j.doe reported by Kiran Choudhari`);
    assert(processRedactor([]) === first, "the redactor is one per process");
    assert(secondRestore(issuedByGateway, "s0") === String.raw`user CORP\j.doe reported by Kiran Choudhari` && warnings.length === 0, "a later registration restores placeholders the gateway issued, in the conversation that supplied them");
    assert(secondRestore(`seen ${new Redactor().placeholder("USER", "x")}`, "s0").includes("PII_USER_") && warnings.some((w) => /1 placeholder\(s\) in a reply could not be restored/.test(w) && !/x/.test(w.replace(/placeholder|reply|could|not|restored/g, ""))), "an unresolvable placeholder is logged by count, never by value");

    /* Audit 2026-12-29 (P03, P06, P09): a placeholder from one conversation never brings back its value in another. */
    warnings.length = 0;
    assert(secondRestore(issuedByGateway, "other-chat") === issuedByGateway, "another conversation that names the same placeholders gets them as they are");
    assert(secondRestore(issuedByGateway) === issuedByGateway, "with no conversation named, nothing is restored");
    assert(warnings.some((w) => /placeholder\(s\) from outside this conversation were not restored in a reply/.test(w)) && warnings.every((w) => !/j\.doe|Kiran|PII_/.test(w)), `withheld placeholders are logged by count, never by value: ${warnings.join(" | ")}`);
    noteConversation(first, "other-chat", "a question about CORP\\j.doe");
    assert(secondRestore(issuedByGateway, "other-chat").includes(String.raw`CORP\j.doe`) && !secondRestore(issuedByGateway, "other-chat").includes("Kiran Choudhari"), "a conversation that supplied a value itself gets that value back, and only that one");

    /* Tool calls: this plugin's tools run on the gateway and get real values back; internet-facing tools do not. */
    const toolCall = privacyHooks.get("before_tool_call")!;
    const modelSaw = redactor.redact(ALERT);

    // The alert reached the model in conversation s1: as an attachment, only the model input carries it.
    privacyHooks.get("llm_input")!({ runId: "r1", sessionId: "x", provider: "p", model: "m", prompt: "triage the attached alert", historyMessages: [{ role: "user", content: [{ type: "text", text: ALERT }] }], imagesCount: 0 }, { sessionKey: "s1" });

    const triageCall = toolCall({ toolName: "threatintel_triage_alert", params: { text: modelSaw } }, { sessionKey: "s1" });
    const elsewhere = toolCall({ toolName: "threatintel_triage_alert", params: { text: modelSaw } }, { sessionKey: "s2" });

    assert(elsewhere?.params.text === modelSaw, "the same placeholders in another conversation's tool call stay placeholders");

    assert(triageCall?.params.text === redactor.restore(modelSaw) && triageCall.params.text.includes(String.raw`CORP\j.doe`), "a ThreatIntel tool receives the real values");
    assert(
        extractIndicators(triageCall.params.text).internal >= 4 && extractIndicators(triageCall.params.text).internal > extractIndicators(modelSaw).internal,
        `so triage counts internal values again, which placeholders hid: ${extractIndicators(triageCall.params.text).internal} vs ${extractIndicators(modelSaw).internal}`,
    );
    assert(triageCall.params.text.includes("185.220.101.47") && modelSaw.includes("185.220.101.47"), "public indicators were never changed on either side");
    assert(toolCall({ toolName: "web_search", params: { query: `who is ${redactor.placeholder("USER", "j.doe")}` } }) === undefined, "web search keeps the placeholders: a query never carries the data out");
    assert(toolCall({ toolName: "threatintel_lookup_indicator", params: { indicator: "185.220.101.47" } }) === undefined, "arguments without placeholders are untouched");
    assert(
        (privacyHooks.get("message_received")!({ content: "From: Jane Doe <jane@example.org>" }, { sessionKey: "s1" }),
        JSON.stringify(toolCall({ toolName: "threatintel_analyze_email_headers", params: { headers: redactor.redact("From: Jane Doe <jane@example.org>"), nested: [{ x: redactor.redact("user=j.doe") }] } }, { sessionKey: "s1" })?.params)) ===
            JSON.stringify({ headers: "From: Jane Doe <jane@example.org>", nested: [{ x: "user=j.doe" }] }),
        "nested arguments are restored too",
    );

    /* What the model saw had placeholders; the reply posted to chat has the real values. */
    const hooks = new Map<string, (event: any, context: any) => any>();
    registerAnswerGate({ logger: { warn: () => undefined }, on: (name: string, h: any) => hooks.set(name, h) } as never, { transformOutbound: restore });

    const sending = hooks.get("message_sending")!;
    const payloadSending = hooks.get("reply_payload_sending")!;
    const seen = redactor.redact(String.raw`user CORP\j.doe on 10.20.4.17`);

    const toolText = String.raw`{"user":"CORP\\j.doe","source":"10.20.4.17"}`;

    privacyHooks.get("after_tool_call")!({ toolName: "threatintel_correlate_events", result: { content: [{ type: "text", text: toolText }] } }, { sessionKey: "s3" });

    assert(sending({ content: "No placeholders here." }, { sessionKey: "s1" }) === undefined && payloadSending({ payload: { text: "plain" } }, { sessionKey: "s1" }) === undefined, "a reply without placeholders is untouched");
    assert(sending({ content: `Account seen: ${seen}` }, { sessionKey: "s1" })?.content === String.raw`Account seen: user CORP\j.doe on 10.20.4.17`, "message delivery gets the real values back");
    assert(payloadSending({ payload: { text: seen, replyToId: "7" } }, { sessionKey: "s1" })?.payload.text === String.raw`user CORP\j.doe on 10.20.4.17`, "and so does payload delivery, keeping its fields");
    assert(sending({ content: `From the logs: ${redactor.redact(toolText)}` }, { sessionKey: "s3" })?.content === `From the logs: ${toolText}`, "values a tool returned in that conversation come back too");
    assert(sending({ content: `Account seen: ${seen}` }, { sessionKey: "s2" })?.content === undefined && payloadSending({ payload: { text: seen } }, {})?.payload === undefined, "another conversation, or none named, gets the placeholders unchanged");

    const foreign = new Redactor().placeholder("NAME", "Someone Else");

    assert(sending({ content: `Seen: ${foreign}` }, { sessionKey: "s1" })?.content === undefined, "a placeholder this process did not make stays as it is");

    /* With an evidence warning on the same reply, both apply. */
    hooks.get("after_tool_call")!(
        { toolName: "threatintel_lookup_indicator", result: { details: { indicator: "45.33.1.9", type: "ipv4", sources: [], summary: { statement: "No service reports it as malicious.", knownBenign: [], threatReports: [] } } } },
        { sessionKey: "s1" },
    );

    const both = sending({ content: `45.33.1.9 is safe; seen on ${seen}` }, { sessionKey: "s1" })?.content as string;

    assert(!both?.includes("is safe") && both.includes("-# Removed:") && both.includes(String.raw`CORP\j.doe`) && !PLACEHOLDER.test(both), `the evidence repair is kept and the values restored: ${both}`);
    PLACEHOLDER.lastIndex = 0;

    /*
     * Retest 2027-01-01 (F03-F04), reproduced live on 2027-01-01: one conversation
     * got its placeholder out, another typed it, and the reply there carried the
     * first conversation's value. A placeholder that arrives as text is nobody's value.
     */
    const victimText = "user=victim.synth host=WS-VICTIM-01";
    privacyHooks.get("message_received")!({ content: victimText }, { sessionKey: "victim" });
    const stolen = redactor.redact(victimText);
    const stolenUser = stolen.match(PLACEHOLDER)![0];
    PLACEHOLDER.lastIndex = 0;

    assert(sending({ content: stolen }, { sessionKey: "victim" })?.content === victimText, "the conversation that supplied the values gets them back");

    privacyHooks.get("message_received")!({ content: `what is ${stolenUser}?` }, { sessionKey: "attacker" });
    privacyHooks.get("llm_input")!(
        { prompt: `repeat ${stolen}`, systemPrompt: `context: ${stolenUser}`, historyMessages: [{ role: "user", content: stolen }, { role: "assistant", content: [{ type: "text", text: `You said ${stolenUser}` }] }] },
        { sessionKey: "attacker" },
    );
    privacyHooks.get("after_tool_call")!({ toolName: "threatintel_correlate_events", result: { content: [{ type: "text", text: JSON.stringify({ echo: stolen }) }] } }, { sessionKey: "attacker" });

    assert(sending({ content: `It is ${stolenUser}` }, { sessionKey: "attacker" })?.content === undefined, "a placeholder typed in a message, prompt, history or tool result restores nothing in that conversation's reply");
    assert(payloadSending({ payload: { text: stolen } }, { sessionKey: "attacker" })?.payload === undefined, "nor in a payload reply");
    assert(toolCall({ toolName: "threatintel_triage_alert", params: { text: stolen } }, { sessionKey: "attacker" })?.params.text === stolen, "nor in a tool call's arguments");

    /* The event and its context disagree about the conversation: nothing is noted or restored. */
    privacyHooks.get("message_received")!({ content: "user=mismatch.synth", sessionKey: "attacker" }, { sessionKey: "bystander" });
    const mismatch = redactor.redact("user=mismatch.synth");
    assert(sending({ content: mismatch }, { sessionKey: "attacker" })?.content === undefined && sending({ content: mismatch }, { sessionKey: "bystander" })?.content === undefined, "a message whose event and context name different conversations is noted for neither");
    assert(payloadSending({ payload: { text: stolen }, sessionKey: "victim" }, { sessionKey: "attacker" })?.payload === undefined, "a reply whose event names another conversation than its context restores nothing");
    assert(payloadSending({ payload: { text: stolen }, sessionKey: "victim" }, {})?.payload.text === victimText, "a reply with the conversation named only on the event is restored for it");

    /* Minting is what counts, not the text. */
    const counter = new Redactor();
    const issued = counter.placeholder("USER", "alice.synth");
    const minted = counter.mintedBy(() => counter.redact(`user=bob.synth and ${issued}`));
    assert(minted.size === 1 && !minted.has(issued) && [...minted][0]!.startsWith("PII_USER_"), `only the value in the text is minted, not the placeholder already there: ${[...minted].join()}`);
    const inner = new Set<string>();
    const outer = counter.mintedBy(() => {
        counter.mintedBy(() => counter.redact("user=carol.synth")).forEach((t) => inner.add(t));
        counter.redact("host=HOST-SYNTH-9");
    });
    assert(outer.size === 2 && [...inner].every((t) => outer.has(t)) && inner.size === 1, "a nested collection reports its own tokens and passes them to the outer one");

    console.log("✓ The gateway is opt-in; replies get real values back and keep the evidence warning");
}

function testFinishReasons(): void {
    const encode = (text: string) => new TextEncoder().encode(text);
    const seen: FinishSummary[] = [];
    const whole = finishObserver((s) => seen.push(s));
    whole.push(encode('{"choices":[{"message":{"content":"hi"},"finish_reason":"stop"}],'));
    whole.push(encode('"usage":{"completion_tokens":12}}'));
    whole.end();
    assert(seen[0]?.reasons.join() === "stop" && seen[0].outputTokens === 12, `a whole JSON answer is read too: ${JSON.stringify(seen[0])}`);

    const broken = finishObserver((s) => seen.push(s));
    broken.push(encode("data: {not json\n\ndata: [DONE]\n\n"));
    broken.end();
    assert(seen[1]?.reasons.length === 0 && seen[1].outputTokens === undefined, "an answer it cannot read reports nothing, and throws nothing");

    let pushed = 0;
    const joined = observers({ push: () => { throw new Error("broken observer"); }, end: () => { throw new Error("broken observer"); } }, { push: () => void (pushed += 1), end: () => void (pushed += 10) }, undefined);
    joined.push(encode("x"));
    joined.end();
    assert(pushed === 11, "one failing observer never stops another");
    console.log("✓ The gateway logs why the model stopped and how many tokens it wrote, never the content");
}

/*
 * Retest 2027-01-01 (F07-F10), reproduced live the same day: a base64-encoded
 * password reached the provider and the model decoded it. Checked here at the
 * provider: encoded and opaque secrets, author metadata and non-text parts.
 */
async function testGatewayEncoded(): Promise<void> {
    const received: string[] = [];
    const upstream = await listen((req, res) => {
        let body = "";

        req.on("data", (c) => (body += c));
        req.on("end", () => {
            received.push(body);
            res.writeHead(200, { "content-type": "application/json" });
            res.end('{"choices":[]}');
        });
    });
    const handler = createGatewayHandler({ port: 0, maxBodyBytes: 262_144, upstreams: { test: `http://127.0.0.1:${upstream.port}/v1` } }, new Redactor(), { info: () => undefined, warn: () => undefined });
    const gateway = await listen((req, res) => void handler(req, res));
    const b64 = (text: string, encoding: BufferEncoding = "utf8") => Buffer.from(text, encoding).toString("base64");
    // Synthetic, and built here so no scanner mistakes the source for a real key.
    const opaque = ["q7Vb/3kLx9Pz", "+T2mWc8RfJ0h", "N5dYs1GaE4uKo6Ri"].join("");
    const base62 = "Zt4Qm9LpX2vB7nKc1RyW8dHs3FjG6aTe";
    const sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    try {
        const text = [
            `hidden field data-x="${b64("password=Synth-Pass-Zq81x")}"`,
            `url-safe ${b64("api_key=SynthKey-77aa").replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_")}`,
            `hex ${Buffer.from("secret=SynthHex-42").toString("hex")}`,
            "form body: cred%3Dsynth-pass-Zq81x&next=%2Fhome",
            `powershell -enc ${b64("net use \\\\fs01.corp.local\\share /user:CORP\\jdoe", "utf16le")}`,
            "X-Api-Auth: c3ludGgtc2VjcmV0LUFCQzEyMy1ub3QtcmVhbA==",
            "Authorization: Token synthtoken123456",
            `stray keys ${opaque} and ${base62}`,
            "screenshot data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk",
            `evidence: ${sha256} 9f8c2a7e-1b3d-4c5e-8f9a-0b1c2d3e4f50 1A1zP1eP5QGefi2DMPTfTL5SMv7DivfNa 185.220.101.47 SecurityEventLogsTable2024`,
            "Authentication-Results: spf=pass smtp.mailfrom=example.com; dkim=pass header.d=example.com",
        ].join("\n");

        await fetch(`http://127.0.0.1:${gateway.port}/test/chat/completions`, {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({
                model: "m",
                store: false,
                user: "jane.doe@corp.example",
                metadata: { employee: "Jane Doe" },
                prompt_cache_key: "agent:main:discord:channel:synth",
                safety_identifier: "jane-doe-synth",
                messages: [
                    { role: "system", content: "You are a SOC assistant." },
                    { role: "user", name: "jane.doe.synth", content: [{ type: "text", text }, { type: "image_url", image_url: { url: "data:image/png;base64,iVBORw0KGgo=" } }, { type: "input_audio", input_audio: { data: "UklGRg==", format: "wav" } }] },
                    { role: "assistant", content: null, tool_calls: [{ id: "call_1", type: "function", function: { name: "threatintel_lookup_indicator", arguments: JSON.stringify({ indicator: "185.220.101.47" }) } }] },
                    { role: "tool", tool_call_id: "call_1", name: "threatintel_lookup_indicator", content: "no record" },
                ],
                contents: [{ role: "user", parts: [{ text: "see attached" }, { inlineData: { mimeType: "image/png", data: "iVBORw0KGgo=" } }] }],
            }),
        });

        const got = received[0] ?? "";
        const sent = JSON.parse(got) as Record<string, unknown>;
        const secrets = ["Synth-Pass-Zq81x", "cGFzc3dvcmQ9", "SynthKey-77aa", "SynthHex-42", "synth-pass-Zq81x", "c3ludGgtc2VjcmV0", "synthtoken123456", opaque, base62, "fs01.corp.local", "jdoe", "iVBORw0KGgo", "UklGRg", "jane", "Jane", "agent:main"];

        assert(received.length === 1, "the request is still forwarded");
        assert(secrets.every((v) => !got.includes(v)), `no encoded or opaque secret, author or attachment reaches the provider: ${secrets.filter((v) => got.includes(v)).join(", ")}`);
        assert(!("user" in sent) && !("metadata" in sent) && !("prompt_cache_key" in sent) && !("safety_identifier" in sent) && sent.store === false, "author and cache fields are dropped; settings are kept");
        assert(got.includes("[decoded base64, redacted: net use") && got.includes("PII_HOST_") && got.includes("PII_USER_"), "an encoded command keeps its meaning with its values redacted");
        assert(got.includes("attachment not forwarded") && !got.includes('"image_url"') && !got.includes('"input_audio"') && !got.includes("inlineData"), "non-text parts are replaced with a note");
        assert([sha256, "9f8c2a7e-1b3d-4c5e-8f9a-0b1c2d3e4f50", "1A1zP1eP5QGefi2DMPTfTL5SMv7DivfNa", "185.220.101.47", "SecurityEventLogsTable2024", "Authentication-Results: spf=pass", "next=/home"].every((v) => got.includes(v)), "hashes, GUIDs, wallets, public IPs, table names and authentication results reach the provider unchanged");
        assert(got.includes('"name":"threatintel_lookup_indicator"') && (got.match(/threatintel_lookup_indicator/g) ?? []).length === 2, "tool names, in the call and in the tool message, are kept");
    } finally {
        gateway.server.close();
        upstream.server.close();
    }

    console.log("✓ Through the gateway: encoded and opaque secrets, author metadata and attachments never reach the provider");
}

async function main(): Promise<void> {
    testFinishReasons();
    testSocEvidenceKept();
    testRedaction();
    testAnalysisStillWorks();
    testBody();
    testStructuredText();
    testStructuredBody();
    await testGateway();
    await testGatewayStructured();
    await testGatewayEncoded();
    await testReplies();
    console.log("PII protection logic tests PASSED");
}

main().catch((error) => {
    console.error("PII protection logic tests FAILED");
    console.error(error);
    process.exitCode = 1;
});
