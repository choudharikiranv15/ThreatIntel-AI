import type { OpenClawPluginApi } from "openclaw/plugin-sdk/plugin-entry";

import { runLookup, type LookupDeps } from "../lookup/lookup.js";
import { extractIndicators } from "../triage/extract.js";
import { triageSettings, type TriagePluginConfig } from "../triage/tool.js";
import { runTriage } from "../triage/triage.js";
import { formatLookupReply, formatRefusal, formatTriageReply } from "./format.js";
import { caseNote, NOTHING_TO_NOTE, recordLookup } from "../memory/case-note.js";
import { requesterId } from "../requester.js";
import { detectFastPath, isCaseNoteRequest } from "./intent.js";
import { INTERNAL_ONLY_REPLY, routeTriageMessage, triageChannelIds, TriageChannels } from "./triage-channel.js";

/*
 * The lookup fast path. A message that only asks to check indicators is
 * answered straight from the evidence: no AI model is called, so it is quick,
 * uses no model quota, sends nothing to an AI provider, and works even when
 * every model is rate-limited. Anything else goes to the model as before, and
 * an unexpected failure here also falls back to the model.
 */

export const UNCONFIRMED_CONVERSATION = "This conversation could not be confirmed, so no case note is written. Ask again in the thread where the evidence was checked.";

/**
 * The conversation a message belongs to. The gateway's context key is the
 * trusted one; the event's own key is used only when the context has none.
 * When both are present and differ, the message is tied to no conversation:
 * its evidence is not recorded and no case note is read (audit P1-F).
 */
export function conversationKey(eventKey: unknown, contextKey: unknown): { key: string | undefined; mismatch: boolean } {
    const trusted = typeof contextKey === "string" && contextKey ? contextKey : undefined;
    const claimed = typeof eventKey === "string" && eventKey ? eventKey : undefined;

    if (trusted && claimed && trusted !== claimed) return { key: undefined, mismatch: true };

    return { key: trusted ?? claimed, mismatch: false };
}

export type FastPathConfig = TriagePluginConfig & { lookupFastPath?: boolean; triageChannels?: string[]; triageBotUserId?: string };

export function registerFastPath(
    api: Pick<OpenClawPluginApi, "on"> & { logger?: { info?: (m: string) => void; warn: (m: string) => void } },
    config: FastPathConfig,
    deps: LookupDeps = {},
): void {
    if (config.lookupFastPath === false) {
        return;
    }

    const settings = triageSettings(config);
    const triageChannels = new TriageChannels(triageChannelIds(config.triageChannels));
    const botUserId = typeof config.triageBotUserId === "string" && /^\d{15,25}$/.test(config.triageBotUserId) ? config.triageBotUserId : undefined;

    /** Evidence-only answer for the indicators in a text: one lookup, or a triage of them all. */
    const answer = async (text: string, requester: string, sessionKey: string | undefined, found: ReturnType<typeof extractIndicators>): Promise<string> => {
        if (found.indicators.length === 1 && found.overCap.length === 0 && found.internal === 0) {
            const result = await runLookup(found.indicators[0].value, requester, settings.lookup, deps);

            if (!("error" in result)) recordLookup(sessionKey, result);
            return "error" in result ? formatRefusal(result) : formatLookupReply(result);
        }

        const result = await runTriage(text, requester, settings, deps);

        if (!("error" in result)) for (const each of result.lookups) recordLookup(sessionKey, each);
        return "error" in result ? formatRefusal(result) : formatTriageReply(result.payload);
    };

    api.on("before_dispatch", async (event, context) => {
        const conversation = conversationKey(event.sessionKey, context.sessionKey);
        const sessionKey = conversation.key;

        if (conversation.mismatch) api.logger?.warn("threatintel fast path: the message's conversation did not match the gateway's; evidence is not kept for it");

        // #soc-triage: no mention needed; triage indicators, ignore chat.
        if (triageChannels.enabled && triageChannels.covers(context.conversationId, sessionKey)) {
            const text = event.content ?? event.body ?? "";
            const found = extractIndicators(text, { maxIndicators: settings.maxIndicators, infrastructure: settings.infrastructure });
            const route = routeTriageMessage(text, { indicators: found.indicators.length, internal: found.internal }, botUserId);

            if (route === "ignore") return { handled: true };
            if (route === "internal_only") return { handled: true, text: INTERNAL_ONLY_REPLY };

            if (route === "triage") {
                try {
                    const reply = await answer(text, requesterId(String(context.senderId ?? event.senderId ?? "")) ?? "unknown", sessionKey, found);

                    api.logger?.info?.(`threatintel triage channel: answered ${found.indicators.length} indicator(s) without a model`);
                    return { handled: true, text: reply };
                } catch {
                    api.logger?.warn("threatintel triage channel: lookup failed; nothing posted");
                    return { handled: true, text: "The lookup services could not be reached just now, so nothing was checked. Try again in a few minutes, or mention me to ask about it." };
                }
            }
            // Mentioned: answered as anywhere else, below.
        }

        // A case note is written from the conversation's evidence; no model needed.
        if (isCaseNoteRequest(event.content ?? event.body)) {
            api.logger?.info?.("threatintel fast path: case note written without a model");
            if (conversation.mismatch) return { handled: true, text: UNCONFIRMED_CONVERSATION };
            return { handled: true, text: caseNote(sessionKey) ?? NOTHING_TO_NOTE };
        }

        const intent = detectFastPath(event.content ?? event.body);

        if (!intent) {
            return undefined;
        }

        // The same requester id the tools record, so the hourly limit counts both paths together.
        const requester = requesterId(String(context.senderId ?? event.senderId ?? "")) ?? "unknown";

        try {
            const found = extractIndicators(intent.text, { maxIndicators: settings.maxIndicators, infrastructure: settings.infrastructure });
            const text = await answer(intent.text, requester, sessionKey, found);

            // Counts only, never the indicators.
            api.logger?.info?.(`threatintel fast path: answered ${found.indicators.length} indicator(s) without a model`);
            return { handled: true, text };
        } catch {
            api.logger?.warn("threatintel fast path: lookup failed; passing the message to the model");
            return undefined;
        }
    });
}
