/**
 * Ends a provider request on timeout, or when the caller aborts the tool call.
 */
export function requestSignal(
  timeoutMs: number,
  signal?: AbortSignal,
): AbortSignal {
  const timeout = AbortSignal.timeout(timeoutMs);

  return signal
    ? AbortSignal.any([timeout, signal])
    : timeout;
}

/**
 * How hard to retry a transient provider failure. Retries never change what a
 * final failure means: after the last attempt it is still an error or timeout,
 * never an absence.
 */
export type RetryPolicy = {
  /** Total attempts, including the first. */
  attempts: number;

  /** Longest single wait, including a server's Retry-After. */
  maxDelayMs: number;

  /** No retry starts once this much time has passed since the first attempt. */
  budgetMs: number;
};

/* An analyst is waiting, so one quick retry. */
export const INTERACTIVE_RETRY: RetryPolicy = {
  attempts: 2,
  maxDelayMs: 2_000,
  budgetMs: 8_000,
};

/* Scheduled monitoring can afford to wait out a rate limit. */
export const MONITOR_RETRY: RetryPolicy = {
  attempts: 3,
  maxDelayMs: 30_000,
  budgetMs: 90_000,
};

const RETRYABLE_STATUSES = new Set([408, 425, 429, 500, 502, 503, 504]);

const TRANSIENT_CODES = new Set([
  "ECONNRESET",
  "ECONNREFUSED",
  "ETIMEDOUT",
  "EAI_AGAIN",
  "ENOTFOUND",
  "UND_ERR_CONNECT_TIMEOUT",
  "UND_ERR_SOCKET",
]);

function isTransientError(error: unknown): boolean {
  if (error instanceof DOMException && error.name === "TimeoutError") {
    return true;
  }

  const code = (error as { cause?: { code?: unknown } } | null)?.cause?.code;

  // fetch reports network failures as a TypeError carrying the system code.
  return (
    error instanceof TypeError ||
    (typeof code === "string" && TRANSIENT_CODES.has(code))
  );
}

function retryAfterMs(response: Response): number | undefined {
  const header = response.headers.get("retry-after");

  if (!header) {
    return undefined;
  }

  const seconds = Number(header);

  if (Number.isFinite(seconds)) {
    return Math.max(0, seconds * 1000);
  }

  const date = Date.parse(header);

  return Number.isFinite(date) ? Math.max(0, date - Date.now()) : undefined;
}

/** Exponential backoff with jitter, never longer than the policy's cap: the jitter is added before the cap, not after. */
export function backoffMs(attempt: number, policy: RetryPolicy, random: () => number = Math.random): number {
  const base = 500 * 2 ** (attempt - 1);

  return Math.min(policy.maxDelayMs, base + Math.floor(random() * 250));
}

function wait(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(signal.reason);
      return;
    }

    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);

    const onAbort = () => {
      clearTimeout(timer);
      reject(signal?.reason);
    };

    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

export type FetchWithRetryOptions = {
  timeoutMs: number;
  signal?: AbortSignal;
  retry?: RetryPolicy;
  /** Test seam; production uses real timers. */
  sleep?: (ms: number, signal?: AbortSignal) => Promise<void>;
};

const MAX_REDIRECTS = 3;

/** Raised when a server redirects somewhere this client does not follow. */
export class RedirectRefused extends Error {
  constructor(reason: string) {
    super(`redirect not followed: ${reason}`);
    this.name = "RedirectRefused";
  }
}

const siteOf = (host: string) => host.toLowerCase().replace(/^www\./, "");

/**
 * Whether a redirect from the address first asked for may be followed (audit
 * P1-K): https on the default port, no credentials in the URL, a host name
 * rather than an address, and the same site (the host itself, a subdomain
 * of it, or the host it is a subdomain of, with "www." ignored). A service
 * cannot send this client to another site or to an internal address.
 */
export function redirectAllowed(from: URL, to: URL): boolean {
  if (to.protocol !== "https:" || to.username || to.password || (to.port && to.port !== "443")) return false;

  const host = to.hostname.toLowerCase();

  // An address literal, a single-label name or an internal suffix is never followed.
  if (/^\[|^\d+(?:\.\d+){3}$/.test(host) || !host.includes(".") || /\.(?:local|internal|localhost|lan|home|corp)$/.test(host)) return false;

  const a = siteOf(from.hostname);
  const b = siteOf(host);

  return a === b || b.endsWith(`.${a}`) || a.endsWith(`.${b}`);
}

/**
 * One request, following redirects by hand: each hop is checked by
 * redirectAllowed against the address first asked for, at most three hops.
 * A caller that passes redirect: "manual" gets the redirect response itself
 * and applies its own rule.
 */
async function fetchFollowing(url: string, init: RequestInit): Promise<Response> {
  if (init.redirect === "manual") return fetch(url, init);

  const first = new URL(url);
  let target = url;

  for (let hop = 0; hop <= MAX_REDIRECTS; hop += 1) {
    const response = await fetch(target, { ...init, redirect: "manual" });
    const location = response.headers.get("location");

    if (response.status < 300 || response.status >= 400 || !location) return response;

    await response.body?.cancel().catch(() => undefined);

    const next = new URL(location, target);

    if (!redirectAllowed(first, next)) throw new RedirectRefused(`${first.hostname} sent it elsewhere`);

    target = next.toString();
  }

  throw new RedirectRefused("too many redirects");
}

/**
 * fetch, retrying timeouts, network errors, and HTTP 408/425/429/5xx with
 * backoff that respects Retry-After. Each attempt gets its own timeout. The
 * final response or error is returned unchanged, so callers keep their own
 * handling of 404 (absence) and other statuses.
 */
export async function fetchWithRetry(
  url: string,
  init: Omit<RequestInit, "signal">,
  options: FetchWithRetryOptions,
): Promise<Response> {
  const policy = options.retry ?? INTERACTIVE_RETRY;
  const sleep = options.sleep ?? wait;
  const started = Date.now();

  for (let attempt = 1; ; attempt += 1) {
    let delay: number;

    try {
      const response = await fetchFollowing(url, {
        ...init,
        signal: requestSignal(options.timeoutMs, options.signal),
      });

      if (
        !RETRYABLE_STATUSES.has(response.status) ||
        attempt >= policy.attempts
      ) {
        return response;
      }

      delay = Math.min(
        policy.maxDelayMs,
        retryAfterMs(response) ?? backoffMs(attempt, policy),
      );

      if (Date.now() - started + delay > policy.budgetMs) {
        return response;
      }

      await response.body?.cancel().catch(() => undefined);
    } catch (error) {
      // A caller's abort is final; so are errors a retry cannot fix.
      if (
        options.signal?.aborted ||
        attempt >= policy.attempts ||
        !isTransientError(error)
      ) {
        throw error;
      }

      delay = backoffMs(attempt, policy);

      if (Date.now() - started + delay > policy.budgetMs) {
        throw error;
      }
    }

    await sleep(delay, options.signal);
  }
}

/**
 * A response body as text, read only up to maxBytes: a server that sends more
 * is cut off instead of filling the gateway's memory. Throws when the limit
 * is passed, so a truncated page is never parsed as if it were whole.
 */
/**
 * A JSON body read within maxBytes. An answer over the limit is reported as
 * too large rather than as unreadable, so it is stated as such, never as data.
 */
export async function readJsonLimited(response: Response, maxBytes: number): Promise<{ body: unknown; tooLarge: boolean }> {
  try {
    const text = await readTextLimited(response, maxBytes);

    try {
      return { body: JSON.parse(text) as unknown, tooLarge: false };
    } catch {
      return { body: null, tooLarge: false };
    }
  } catch (error) {
    return { body: null, tooLarge: /larger than/.test(String((error as Error)?.message)) };
  }
}

export async function readTextLimited(response: Response, maxBytes: number): Promise<string> {
  const declared = Number(response.headers.get("content-length"));

  if (Number.isFinite(declared) && declared > maxBytes) {
    await response.body?.cancel().catch(() => undefined);
    throw new Error(`response larger than ${maxBytes} bytes`);
  }

  if (!response.body) {
    return "";
  }

  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  for (;;) {
    const { done, value } = await reader.read();

    if (done) break;

    total += value.byteLength;

    if (total > maxBytes) {
      await reader.cancel().catch(() => undefined);
      throw new Error(`response larger than ${maxBytes} bytes`);
    }

    chunks.push(value);
  }

  return new TextDecoder().decode(Buffer.concat(chunks));
}
