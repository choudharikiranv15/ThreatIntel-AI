import { splitHeaders } from "./headers.js";
import { splitMessage } from "./message.js";

/*
 * An email file attached to a message (.eml, or a .txt holding a whole
 * message) reaches the model as text. Asking the model to copy that text into
 * a tool call wastes its context and cannot be trusted to keep base64 exact,
 * so the original is kept here, per conversation, as OpenClaw delivered it,
 * and the email tool reads it from here when asked to use the attachment.
 *
 * Shared through globalThis: the plugin can be registered more than once in
 * one process, and the hook that captures and the tool that reads must see
 * the same store.
 */

const MAX_SESSIONS = 100;
const MAX_TEXT = 256 * 1024;
const TTL_MS = 30 * 60 * 1000;

export type AttachedMessage = { name: string; text: string; at: number };

const KEY = Symbol.for("threatintel-ai.email.attached");
const registry = ((globalThis as Record<symbol, unknown>)[KEY] ??= new Map<string, AttachedMessage>()) as Map<string, AttachedMessage>;

/* OpenClaw escapes "<file" inside file text, so a block's content never holds another opener: stopping there keeps this linear. */
const FILE_BLOCK = /<file name="([^"]{0,300})"(?: mime="[^"]{0,120}")?>\n((?:(?!<file\b)[\s\S])*?)\n<\/file>/g;
const WRAPPED = /<<<EXTERNAL_UNTRUSTED_CONTENT id="([0-9a-f]{1,64})">>>\n[\s\S]{0,500}?\n---\n([\s\S]*)\n<<<END_EXTERNAL_UNTRUSTED_CONTENT id="\1">>>/;

function unescapeAttr(value: string): string {
    return value.replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&amp;/g, "&");
}

/** A whole message: mail headers first, then a body. */
export function looksLikeMessage(text: string): boolean {
    const { headerText, body } = splitMessage(text);
    const names = new Set(splitHeaders(`${headerText}\n`).map((h) => h.name));

    return body.trim().length > 0 && names.has("from") && (names.has("received") || names.has("message-id") || names.has("mime-version") || names.has("date"));
}

/** The email messages among a prompt's attached files, unwrapped to their original text. */
export function attachedMessages(prompt: string): { name: string; text: string }[] {
    const found: { name: string; text: string }[] = [];

    for (const block of prompt.matchAll(FILE_BLOCK)) {
        const wrapped = block[2].match(WRAPPED);
        const text = wrapped ? wrapped[2] : block[2];

        if (text.length <= MAX_TEXT && looksLikeMessage(text)) {
            found.push({ name: unescapeAttr(block[1]).slice(0, 100), text });
        }
    }

    return found;
}

/** Keeps the latest attached message for this conversation. Returns its file name, if one was found. */
export function captureAttachedMessage(sessionKey: string | undefined, prompt: unknown, now = Date.now()): string | null {
    if (!sessionKey || typeof prompt !== "string" || !prompt.includes("<file ")) return null;

    const messages = attachedMessages(prompt);
    const latest = messages[messages.length - 1];

    if (!latest) return null;

    registry.delete(sessionKey);
    registry.set(sessionKey, { ...latest, at: now });

    for (const [key, value] of registry) {
        if (registry.size <= MAX_SESSIONS && now - value.at <= TTL_MS) break;
        registry.delete(key);
    }

    return latest.name;
}

export function attachedMessage(sessionKey: string | undefined, now = Date.now()): AttachedMessage | null {
    const entry = sessionKey ? registry.get(sessionKey) : undefined;

    return entry && now - entry.at <= TTL_MS ? entry : null;
}

export function clearAttachedForTesting(): void {
    registry.clear();
}
