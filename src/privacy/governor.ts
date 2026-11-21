/*
 * The rate governor for model traffic. Every model call passes the privacy
 * gateway, so this is the one place that can pace them: per model, it keeps
 * requests within a per-minute rate and a number in flight, makes requests
 * wait their turn rather than hit the provider's limit, backs off after a
 * provider says 429, and gives up quickly enough (a 429 to OpenClaw) that the
 * next model in the fallback chain is tried instead of everyone waiting.
 */

export type ModelLimit = {
    /** Requests started per rolling minute. */
    rpm: number;
    /** Requests in flight at once; a streamed answer holds its slot until it ends. */
    concurrency: number;
    /** Requests per UTC day, when the plan has a known daily cap. */
    rpd?: number;
};

/* Conservative defaults for free tiers; override per key with privacyGatewayLimits. */
export const DEFAULT_LIMITS: Record<string, ModelLimit> = {
    "gemini/gemini-3.5-flash": { rpm: 9, concurrency: 3 },
    "gemini/gemini-3.5-flash-lite": { rpm: 14, concurrency: 3 },
    "gemini/*": { rpm: 9, concurrency: 3 },
    "openrouter/*": { rpm: 16, concurrency: 2 },
    "mistral/*": { rpm: 50, concurrency: 1 },
    "groq/*": { rpm: 25, concurrency: 2 },
    "cerebras/*": { rpm: 25, concurrency: 2 },
    "sarvam/*": { rpm: 20, concurrency: 2 },
    "orcarouter/*": { rpm: 8, concurrency: 2 },
    "*": { rpm: 20, concurrency: 2 },
};

export type Clock = { now: () => number; sleep: (ms: number) => Promise<void> };

const realClock: Clock = { now: () => Date.now(), sleep: (ms) => new Promise((resolve) => setTimeout(resolve, ms)) };

type State = { starts: number[]; inFlight: number; day: string; dayCount: number; coolUntil: number };

export type Slot = { release: () => void };

export type Refusal = { refused: "daily" | "busy"; retryAfterSeconds: number };

const POLL_MS = 200;

export class Governor {
    private readonly states = new Map<string, State>();
    readonly counts = { granted: 0, waited: 0, refusedBusy: 0, refusedDaily: 0, cooldowns: 0 };

    constructor(
        private readonly limits: Record<string, ModelLimit> = DEFAULT_LIMITS,
        private readonly maxWaitMs = 20_000,
        private readonly clock: Clock = realClock,
    ) {}

    /** The limit for a provider and model: exact, then the provider's, then the default. */
    limitFor(key: string): ModelLimit {
        const provider = key.split("/")[0];

        return this.limits[key] ?? this.limits[`${provider}/*`] ?? this.limits["*"] ?? { rpm: 20, concurrency: 2 };
    }

    private state(key: string): State {
        const day = new Date(this.clock.now()).toISOString().slice(0, 10);
        let state = this.states.get(key);

        if (!state) {
            state = { starts: [], inFlight: 0, day, dayCount: 0, coolUntil: 0 };
            this.states.set(key, state);
        }

        if (state.day !== day) {
            state.day = day;
            state.dayCount = 0;
        }

        return state;
    }

    /** Waits for a slot within the minute rate, the concurrency and any cooldown; refuses past the wait budget. */
    async acquire(key: string): Promise<Slot | Refusal> {
        const limit = this.limitFor(key);
        const started = this.clock.now();
        let waited = false;

        for (;;) {
            const now = this.clock.now();
            const state = this.state(key);

            while (state.starts.length > 0 && now - state.starts[0] >= 60_000) state.starts.shift();

            if (limit.rpd !== undefined && state.dayCount >= limit.rpd) {
                this.counts.refusedDaily += 1;
                const midnight = Date.parse(`${state.day}T00:00:00Z`) + 86_400_000;

                return { refused: "daily", retryAfterSeconds: Math.max(1, Math.ceil((midnight - now) / 1000)) };
            }

            const rateWait = state.starts.length >= limit.rpm ? state.starts[0] + 60_000 - now : 0;
            const coolWait = Math.max(0, state.coolUntil - now);
            const busy = state.inFlight >= limit.concurrency;

            if (rateWait <= 0 && coolWait <= 0 && !busy) {
                state.starts.push(now);
                state.inFlight += 1;
                state.dayCount += 1;
                this.counts.granted += 1;
                if (waited) this.counts.waited += 1;

                let released = false;

                return {
                    release: () => {
                        if (!released) {
                            released = true;
                            state.inFlight -= 1;
                        }
                    },
                };
            }

            const wait = Math.max(rateWait, coolWait, busy ? POLL_MS : 0);

            // Past the budget, hand back a 429 so the next model in the chain is tried.
            if (now - started + wait > this.maxWaitMs) {
                this.counts.refusedBusy += 1;
                return { refused: "busy", retryAfterSeconds: Math.max(1, Math.ceil(wait / 1000)) };
            }

            waited = true;
            await this.clock.sleep(Math.min(wait, 1000) + Math.floor(Math.random() * 50));
        }
    }

    /** After a provider's 429: nothing more is sent for this model until the cooldown ends. */
    coolDown(key: string, seconds: number): void {
        const state = this.state(key);

        state.coolUntil = Math.max(state.coolUntil, this.clock.now() + Math.min(Math.max(seconds, 1), 3600) * 1000);
        this.counts.cooldowns += 1;
    }
}

/** Seconds from a Retry-After header, or a Gemini-style "retryDelay": "17s" in the body. */
export function retryAfterSeconds(header: string | null, body?: string): number | null {
    if (header) {
        const seconds = Number(header);

        if (Number.isFinite(seconds) && seconds >= 0) return seconds;

        const date = Date.parse(header);

        if (!Number.isNaN(date)) return Math.max(0, Math.ceil((date - Date.now()) / 1000));
    }

    const delay = body?.match(/"retryDelay"\s*:\s*"(\d+(?:\.\d+)?)s"/);

    return delay ? Math.ceil(Number(delay[1])) : null;
}
