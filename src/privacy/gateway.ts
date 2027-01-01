import http from "node:http";

import { Governor, retryAfterSeconds } from "./governor.js";
import { redactRequestBody, type RedactionStats, type Redactor } from "./redact.js";
import { finishObserver, observers } from "./finish-reasons.js";
import { isGeminiUpstream, ThoughtSignatures } from "./thought-signatures.js";

/*
 * The privacy gateway: a loopback-only endpoint that OpenClaw uses as its
 * model provider. Each request's conversation is redacted, then forwarded to
 * the real provider; the response streams back untouched. It forwards only to
 * an allowlist of providers, only for local callers, and refuses what it
 * cannot parse rather than forwarding it unredacted.
 */

export const DEFAULT_UPSTREAMS: Record<string, string> = {
    openrouter: "https://openrouter.ai/api/v1",
    gemini: "https://generativelanguage.googleapis.com/v1beta/openai",
    groq: "https://api.groq.com/openai/v1",
    cerebras: "https://api.cerebras.ai/v1",
    mistral: "https://api.mistral.ai/v1",
    sarvam: "https://api.sarvam.ai/v1",
};

export type GatewaySettings = {
    port: number;
    upstreams: Record<string, string>;
    maxBodyBytes: number;
};

type Logger = { info: (message: string) => void; warn: (message: string) => void };

/*
 * What is forwarded, and nothing else (audit P1-K): the provider's key, the
 * content negotiation an OpenAI-compatible client needs, and OpenRouter's
 * optional attribution headers. Any other header, every query string, and
 * every route but chat completions and the model list are dropped or refused.
 */
const FORWARD_REQUEST_HEADERS = new Set(["authorization", "accept", "content-type", "user-agent", "http-referer", "x-title"]);

/** The OpenAI-compatible routes OpenClaw uses: POST for a completion, GET for the model list. */
export function allowedRoute(method: string | undefined, path: string[]): boolean {
    if (path.some((segment) => !/^[A-Za-z0-9._:-]{1,120}$/.test(segment) || segment === "." || segment === "..")) return false;
    if (method === "POST") return path.length === 2 && path[0] === "chat" && path[1] === "completions";
    if (method === "GET") return path[0] === "models" && path.length <= 2;
    return false;
}
const DROP_RESPONSE_HEADERS = new Set(["content-encoding", "content-length", "transfer-encoding", "connection", "keep-alive"]);

/** Only https provider addresses are allowed as upstreams. */
export function upstreamsFrom(overrides: Record<string, unknown> | undefined): Record<string, string> {
    const out: Record<string, string> = { ...DEFAULT_UPSTREAMS };

    for (const [name, url] of Object.entries(overrides ?? {})) {
        if (/^[a-z0-9-]{1,40}$/.test(name) && typeof url === "string" && /^https:\/\/[^\s/]+(\/[^\s]*)?$/.test(url)) {
            out[name] = url.replace(/\/+$/, "");
        }
    }

    return out;
}

const isLoopback = (address: string | undefined) => address === "127.0.0.1" || address === "::1" || address === "::ffff:127.0.0.1";

function fail(res: http.ServerResponse, status: number, message: string): void {
    res.writeHead(status, { "content-type": "application/json" });
    res.end(JSON.stringify({ error: { message: `privacy gateway: ${message}`, type: "privacy_gateway" } }));
}

async function readBody(req: http.IncomingMessage, limit: number): Promise<Buffer | null> {
    const chunks: Buffer[] = [];
    let size = 0;

    for await (const chunk of req) {
        size += (chunk as Buffer).length;

        if (size > limit) return null;
        chunks.push(chunk as Buffer);
    }

    return Buffer.concat(chunks);
}

/** A provider's own 429 is retried once when it asks for no more than this. */
const SHORT_RETRY_SECONDS = 8;

function busy(res: http.ServerResponse, retryAfter: number, message: string): void {
    res.writeHead(429, { "content-type": "application/json", "retry-after": String(retryAfter) });
    res.end(JSON.stringify({ error: { message: `privacy gateway: ${message}`, type: "rate_limit_exceeded", code: 429 } }));
}

export function createGatewayHandler(
    settings: GatewaySettings,
    redactor: Redactor,
    logger: Logger,
    fetchImpl: typeof fetch = fetch,
    governor: Governor = new Governor(),
    signatures: ThoughtSignatures = new ThoughtSignatures(),
): (req: http.IncomingMessage, res: http.ServerResponse) => Promise<void> {
    const totals: RedactionStats = {};
    let requests = 0;

    return async (req, res) => {
        try {
            if (!isLoopback(req.socket.remoteAddress)) {
                return fail(res, 403, "local callers only");
            }

            const url = new URL(req.url ?? "/", "http://127.0.0.1");
            const [, name, ...rest] = url.pathname.split("/");
            // Own keys only: "constructor" or "__proto__" is not a provider.
            const upstream = name && Object.hasOwn(settings.upstreams, name) ? settings.upstreams[name] : undefined;

            if (!upstream || rest.length === 0) {
                return fail(res, 404, "unknown provider");
            }

            if (req.method !== "POST" && req.method !== "GET") {
                return fail(res, 405, "method not allowed");
            }

            if (!allowedRoute(req.method, rest)) {
                return fail(res, 404, "route not allowed; only chat completions and the model list are forwarded");
            }

            const headers: Record<string, string> = {};

            for (const [key, value] of Object.entries(req.headers)) {
                if (FORWARD_REQUEST_HEADERS.has(key) && typeof value === "string") headers[key] = value;
            }

            let body: string | undefined;
            let model = "";
            const gemini = isGeminiUpstream(name ?? "", upstream);

            if (req.method === "POST") {
                const raw = await readBody(req, settings.maxBodyBytes);

                if (raw === null) {
                    return fail(res, 413, "request too large");
                }

                let parsed: unknown;

                try {
                    parsed = JSON.parse(raw.toString("utf8"));
                } catch {
                    // Never forward what cannot be redacted.
                    return fail(res, 400, "request is not JSON; not forwarded");
                }

                if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
                    return fail(res, 400, "unexpected request shape; not forwarded");
                }

                const { body: redacted, stats } = redactRequestBody(parsed as Record<string, unknown>, redactor);

                for (const [kind, n] of Object.entries(stats)) {
                    totals[kind as keyof RedactionStats] = (totals[kind as keyof RedactionStats] ?? 0) + (n ?? 0);
                }

                // Gemini 3 refuses a tool call sent back without its thought signature.
                if (gemini) signatures.inject(redacted);

                body = JSON.stringify(redacted);
                model = typeof (parsed as { model?: unknown }).model === "string" ? ((parsed as { model: string }).model) : "";
                headers["content-type"] = "application/json";
            }

            requests += 1;

            if (requests % 50 === 1) {
                // Counts only: what was redacted and how traffic was paced, never the content.
                logger.info(`threatintel privacy gateway: ${requests} requests; redacted so far ${JSON.stringify(totals)}; pacing ${JSON.stringify(governor.counts)}`);
            }

            // The query string is never forwarded.
            const target = `${upstream}/${rest.join("/")}`;

            // Model listings and other reads are not paced; completions are, per provider and model.
            if (req.method !== "POST") {
                const response = await fetchImpl(target, { method: req.method, headers, redirect: "error" });

                return await relay(response, res);
            }

            const key = `${name}/${model || "unknown"}`;

            for (let attempt = 0; ; attempt += 1) {
                const slot = await governor.acquire(key);

                if ("refused" in slot) {
                    // OpenClaw treats a 429 as "try the next model in the chain".
                    return busy(
                        res,
                        slot.retryAfterSeconds,
                        slot.refused === "daily" ? `today's limit for ${key} is used` : `${key} is at its rate limit; try another model`,
                    );
                }

                try {
                    // A provider never redirects an API call; one that does is not followed.
                    const response = await fetchImpl(target, { method: "POST", headers, body, redirect: "error" });

                    if (response.status !== 429) {
                        const finish = finishObserver(({ reasons, outputTokens }) =>
                            logger.info(
                                `threatintel privacy gateway: ${key} ${response.status}, finish ${reasons.join(",") || "not given"}, ${outputTokens ?? "unknown"} output tokens`,
                            ),
                        );

                        return await relay(response, res, observers(gemini ? signatures.observer() : undefined, finish));
                    }

                    const text = await response.text().catch(() => "");
                    const wait = retryAfterSeconds(response.headers.get("retry-after"), text) ?? 30;

                    // Nothing more goes to this model until the provider is ready again.
                    governor.coolDown(key, wait);

                    if (attempt === 0 && wait <= SHORT_RETRY_SECONDS) {
                        continue;
                    }

                    return busy(res, Math.max(1, Math.ceil(wait)), `the provider rate-limited ${key}`);
                } finally {
                    slot.release();
                }
            }
        } catch {
            if (!res.headersSent) {
                fail(res, 502, "the provider could not be reached");
            } else {
                res.end();
            }
        }
    };
}

/** Streams a provider's answer back as it is, holding the caller's slot until it ends. */
async function relay(response: Response, res: http.ServerResponse, observer?: { push: (chunk: Uint8Array) => void; end: () => void }): Promise<void> {
    const outHeaders: Record<string, string> = {};

    response.headers.forEach((value, key) => {
        if (!DROP_RESPONSE_HEADERS.has(key)) outHeaders[key] = value;
    });

    res.writeHead(response.status, outHeaders);

    if (response.body) {
        for await (const chunk of response.body as unknown as AsyncIterable<Uint8Array>) {
            // A caller that went away stops the stream, and with it the slot.
            if (res.destroyed) break;
            res.write(chunk);

            try {
                observer?.push(chunk);
            } catch {
                // Learning signatures never disturbs the answer.
            }
        }
    }

    try {
        observer?.end();
    } catch {
        // As above.
    }

    res.end();
}

export function createPrivacyGatewayService(settings: GatewaySettings, redactor: Redactor, governor?: Governor) {
    let server: http.Server | null = null;

    return {
        id: "threatintel-privacy-gateway",
        async start(ctx: { logger?: Logger }) {
            // Without a gateway logger nothing is logged. The handler writes only info lines today,
            // so the fallback's warn is a required no-op of the Logger shape, never called (audit P2).
            const logger = ctx.logger ?? { info: () => undefined, warn: () => undefined };

            const handler = createGatewayHandler(settings, redactor, logger, fetch, governor);

            server = http.createServer((req, res) => void handler(req, res));

            await new Promise<void>((resolve, reject) => {
                server!.once("error", reject);
                server!.listen(settings.port, "127.0.0.1", () => resolve());
            });

            logger.info(`threatintel privacy gateway listening on 127.0.0.1:${settings.port}`);
        },
        async stop() {
            await new Promise<void>((resolve) => (server ? server.close(() => resolve()) : resolve()));
            server = null;
        },
    };
}
