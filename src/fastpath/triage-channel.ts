/*
 * Auto-triage channels (#soc-triage). OpenClaw lets these channels through
 * without an @mention (requireMention: false), so every message reaches the
 * plugin, which decides:
 *
 *   - mentions the bot: answered as anywhere else (model, tools, fast path);
 *   - holds public indicators: triaged straight from the evidence, no model;
 *   - holds only internal values: a short note that nothing was sent out;
 *   - anything else: ignored, so the channel's own discussion stays quiet.
 *
 * The same holds in the threads the bot opens there. A thread started from a
 * message has that message's id, so the ids of messages seen in a triage
 * channel identify its threads.
 */

const MAX_THREADS = 5000;

export type TriageRoute = "model" | "triage" | "internal_only" | "ignore";

/** Discord channel ids from settings: digits only. */
export function triageChannelIds(value: unknown): string[] {
    return (Array.isArray(value) ? value : [])
        .map((entry) => String(entry).trim().replace(/^channel:/i, ""))
        .filter((id) => /^\d{5,25}$/.test(id));
}

/** The bot is addressed by name ("@ThreatIntel AI", as Discord mentions arrive) or by a raw mention of its id. */
export function mentionsBot(text: string, botUserId?: string): boolean {
    return /(?:^|[\s(])@ThreatIntel(?:\s*AI)?\b/i.test(text) || (Boolean(botUserId) && new RegExp(`<@!?${botUserId}>`).test(text));
}

/** Which ids a message's routing fields carry (conversation, session key, channel). */
export function idsIn(...values: Array<string | undefined | null>): Set<string> {
    const ids = new Set<string>();

    for (const value of values) for (const match of String(value ?? "").matchAll(/\d{15,25}/g)) ids.add(match[0]);
    return ids;
}

export class TriageChannels {
    private readonly channels: Set<string>;
    private readonly threads = new Set<string>();

    constructor(channelIds: string[]) {
        this.channels = new Set(channelIds);
    }

    get enabled(): boolean {
        return this.channels.size > 0;
    }

    /** Remembers a message seen in a triage channel: a thread started from it carries its id. */
    noteMessage(messageId: string | undefined, ...routing: Array<string | undefined | null>): void {
        if (!messageId || !/^\d{15,25}$/.test(messageId)) return;
        if (![...idsIn(...routing)].some((id) => this.channels.has(id))) return;

        this.threads.delete(messageId);
        this.threads.add(messageId);
        if (this.threads.size > MAX_THREADS) this.threads.delete(this.threads.values().next().value as string);
    }

    /** Whether a message is in a triage channel or one of its threads. */
    covers(...routing: Array<string | undefined | null>): boolean {
        return [...idsIn(...routing)].some((id) => this.channels.has(id) || this.threads.has(id));
    }
}

/** What to do with a message in a triage channel. */
export function routeTriageMessage(text: string, found: { indicators: number; internal: number }, botUserId?: string): TriageRoute {
    if (mentionsBot(text, botUserId)) return "model";
    if (found.indicators > 0) return "triage";
    if (found.internal > 0) return "internal_only";
    return "ignore";
}

export const INTERNAL_ONLY_REPLY =
    "Only internal values in this message (private addresses or internal hosts), so nothing was sent to outside services. Mention me if you want to discuss it.\n-# Answered from the sources only, without AI.";
