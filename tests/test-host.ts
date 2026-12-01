/*
 * One stand-in for OpenClaw's hook runner, shared by every test that
 * registers the plugin. Hand-built copies in each suite kept one handler per
 * hook and hid real behaviour twice (audit TI-01, TI-09); this one composes
 * handlers the way OpenClaw does:
 *
 * - every handler runs, in descending priority (registration order breaks ties);
 * - observation hooks (after_tool_call, model_call_ended, agent_end,
 *   message_received, llm_output) return nothing;
 * - before_dispatch: the first handler that returns handled: true wins and
 *   the rest are skipped;
 * - message_sending: each handler sees the original event; the last rewrite
 *   wins, and a cancel stands;
 * - reply_payload_sending: each handler sees the latest payload; a cancel stops;
 * - before_prompt_build: appended and prepended context from every handler is
 *   joined;
 * - anything else (before_agent_finalize, before_tool_call): the first result.
 */

export type Row = Record<string, unknown>;
export type HookHandler = (event: Row, context: Row) => unknown;

const OBSERVATION = new Set(["after_tool_call", "model_call_ended", "agent_end", "message_received", "llm_output", "llm_input", "model_call_started"]);

export function createHookHost() {
    const registered = new Map<string, { handler: HookHandler; priority: number; order: number }[]>();
    let order = 0;

    function on(name: string, handler: HookHandler, options?: { priority?: number }): void {
        registered.set(name, [...(registered.get(name) ?? []), { handler, priority: options?.priority ?? 0, order: order++ }]);
    }

    function get(name: string): HookHandler | undefined {
        const list = registered.get(name);

        if (!list?.length) return undefined;

        const ordered = [...list].sort((a, b) => b.priority - a.priority || a.order - b.order).map((entry) => entry.handler);

        if (OBSERVATION.has(name)) {
            return (event, context) => {
                for (const handler of ordered) handler(event, context);
                return undefined;
            };
        }

        if (name === "before_dispatch") {
            return async (event, context) => {
                for (const handler of ordered) {
                    const result = (await handler(event, context)) as Row | undefined;
                    if (result?.handled === true) return result;
                }
                return undefined;
            };
        }

        if (name === "message_sending") {
            return (event, context) => {
                let result: Row | undefined;

                for (const handler of ordered) {
                    const next = handler(event, context) as Row | undefined;
                    if (next) result = { ...result, ...Object.fromEntries(Object.entries(next).filter(([, v]) => v !== undefined)) };
                }

                return result;
            };
        }

        if (name === "reply_payload_sending") {
            return (event, context) => {
                let payload = event.payload;
                let result: Row | undefined;

                for (const handler of ordered) {
                    const next = handler({ ...event, payload }, context) as Row | undefined;

                    if (next) {
                        payload = next.payload ?? payload;
                        result = { ...result, ...next, payload };
                        if (next.cancel === true) break;
                    }
                }

                return result;
            };
        }

        if (name === "before_prompt_build") {
            return (event, context) => {
                const parts: Record<string, string[]> = {};

                for (const handler of ordered) {
                    const next = handler(event, context) as Row | undefined;
                    for (const [key, value] of Object.entries(next ?? {})) if (typeof value === "string") (parts[key] ??= []).push(value);
                }

                const joined = Object.fromEntries(Object.entries(parts).map(([key, values]) => [key, values.join("\n\n")]));
                return Object.keys(joined).length ? joined : undefined;
            };
        }

        return (event, context) => {
            for (const handler of ordered) {
                const result = handler(event, context);
                if (result !== undefined) return result;
            }
            return undefined;
        };
    }

    return { on, get, registered };
}
