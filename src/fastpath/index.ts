import type { OpenClawPluginApi } from "openclaw/plugin-sdk/plugin-entry";

import { runLookup, type LookupDeps } from "../lookup/lookup.js";
import { extractIndicators } from "../triage/extract.js";
import { triageSettings, type TriagePluginConfig } from "../triage/tool.js";
import { runTriage } from "../triage/triage.js";
import { formatLookupReply, formatRefusal, formatTriageReply } from "./format.js";
import { detectFastPath } from "./intent.js";

/*
 * The lookup fast path. A message that only asks to check indicators is
 * answered straight from the evidence: no AI model is called, so it is quick,
 * uses no model quota, sends nothing to an AI provider, and works even when
 * every model is rate-limited. Anything else goes to the model as before, and
 * an unexpected failure here also falls back to the model.
 */

export type FastPathConfig = TriagePluginConfig & { lookupFastPath?: boolean };

export function registerFastPath(
    api: Pick<OpenClawPluginApi, "on"> & { logger?: { info?: (m: string) => void; warn: (m: string) => void } },
    config: FastPathConfig,
    deps: LookupDeps = {},
): void {
    if (config.lookupFastPath === false) {
        return;
    }

    const settings = triageSettings(config);

    api.on("before_dispatch", async (event, context) => {
        const intent = detectFastPath(event.content ?? event.body);

        if (!intent) {
            return undefined;
        }

        // The same requester id the tools record, so the hourly limit counts both paths together.
        const requester = String(context.senderId ?? event.senderId ?? "unknown");

        try {
            const found = extractIndicators(intent.text, { maxIndicators: settings.maxIndicators, infrastructure: settings.infrastructure });
            let text: string;

            if (found.indicators.length === 1 && found.overCap.length === 0 && found.internal === 0) {
                const result = await runLookup(found.indicators[0].value, requester, settings.lookup, deps);

                text = "error" in result ? formatRefusal(result) : formatLookupReply(result);
            } else {
                const result = await runTriage(intent.text, requester, settings, deps);

                text = "error" in result ? formatRefusal(result) : formatTriageReply(result.payload);
            }

            // Counts only, never the indicators.
            api.logger?.info?.(`threatintel fast path: answered ${found.indicators.length} indicator(s) without a model`);
            return { handled: true, text };
        } catch {
            api.logger?.warn("threatintel fast path: lookup failed; passing the message to the model");
            return undefined;
        }
    });
}
