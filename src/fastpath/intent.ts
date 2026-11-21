import { parseIndicator } from "../lookup/indicator.js";
import { refangText } from "../triage/extract.js";

/*
 * Is a message only a request to check indicators? Then it can be answered
 * from the evidence alone, without an AI model. Deliberately narrow: any word
 * outside a short list of lookup words sends the message to the model as
 * before, so a question is never mistaken for a lookup.
 */

const MAX_FAST_PATH_INPUT = 1500;

const LOOKUP_WORDS = new Set(`check checks lookup look up triage enrich investigate scan analyse analyze reputation rep rate
of for on in these this that the a an ip ips address addresses domain domains url urls link links hash hashes sha256 sha1 md5
file files ioc iocs indicator indicators please pls kindly and or is are it they malicious safe bad clean ok what about can
you quick quickly me tell with`.split(/\s+/));

export type FastPathIntent = {
    /** The text the indicators are taken from, with mentions removed. */
    text: string;
};

/** Removes the bot mention and Discord mention tokens. */
export function stripMentions(raw: string): string {
    return raw
        .replace(/<@[!&]?\d+>/g, " ")
        .replace(/^\s*@?threat\s*intel(?:\s*ai)?[\s,:]*/i, " ")
        .trim();
}

/** "case note", "casenote", "case summary", "ticket note", alone. */
export function isCaseNoteRequest(raw: unknown): boolean {
    return typeof raw === "string" && /^(?:write\s+(?:a|the|me\s+a)\s+)?(?:case[\s-]?notes?|case\s+summary|ticket\s+note)(?:\s+please)?[\s.!?]*$/i.test(stripMentions(raw));
}

export function detectFastPath(raw: unknown): FastPathIntent | null {
    if (typeof raw !== "string") return null;

    const text = stripMentions(raw);

    // Commands, long pastes and empty messages go to the model as before.
    if (!text || text.startsWith("/") || text.length > MAX_FAST_PATH_INPUT) return null;

    let indicators = 0;

    for (const token of refangText(text).split(/[\s,;|]+/)) {
        const bare = token.replace(/^[("'`<[]+|[)"'`>\].,:!?]+$/g, "");

        if (!bare) continue;

        const parsed = parseIndicator(bare);

        // An indicator, or an internal value the lookup will refuse and explain.
        if (!("error" in parsed) || parsed.error === "not_public") {
            if (!("error" in parsed) && parsed.type === "domain" && LOOKUP_WORDS.has(bare.toLowerCase())) continue;
            indicators += 1;
            continue;
        }

        if (!LOOKUP_WORDS.has(bare.toLowerCase().replace(/[?!.:]+$/, ""))) {
            return null;
        }
    }

    return indicators > 0 ? { text } : null;
}
