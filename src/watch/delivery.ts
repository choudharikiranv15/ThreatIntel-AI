import type { OpenClawConfig } from "openclaw/plugin-sdk/plugin-entry";

/*
 * Exactly one retry owner per alert.
 *
 * direct (default): sends without OpenClaw's delivery queue, so a failed send
 *   exists only in our outbox and only our outbox retries it.
 * openclaw_queue (fallback): OpenClaw keeps a failed send in its own queue and
 *   retries it on gateway start. Once it holds an alert, our outbox records the
 *   alert as handed off and never sends it again.
 */

export type DeliveryResult =
    | { status: "sent"; messageIds: string[] }
    | { status: "handed_off"; note: string }
    | { status: "failed"; error: string; sentBeforeError: boolean };

export type Deliverer = (text: string) => Promise<DeliveryResult>;

export type DeliveryMode = "direct" | "openclaw_queue";

function errorText(error: unknown): string {
    return error instanceof Error ? error.message : String(error);
}

type OutcomeLike = {
    status?: string;
    sentBeforeError?: boolean;
};

function messageIdsOf(results: unknown[]): string[] {
    return results
        .map((result) => (result as { messageId?: unknown }).messageId)
        .filter((id): id is string => typeof id === "string" && id.length > 0);
}

type BatchResult = {
    status: "sent" | "partial_failed" | "suppressed" | "failed";
    results?: unknown[];
    reason?: string;
    error?: unknown;
    stage?: string;
};

/** The approved path: our outbox is the only retry owner. */
export function createDirectDeliverer(
    getConfig: () => OpenClawConfig,
    target: string,
    channel = "discord",
): Deliverer {
    return async (text) => {
        const outcomes: OutcomeLike[] = [];

        try {
            const { sendDurableMessageBatch } = await import(
                "openclaw/plugin-sdk/channel-outbound"
            );

            const result = (await sendDurableMessageBatch({
                cfg: getConfig(),
                channel,
                to: target,
                payloads: [{ text }],
                // Marked internal by OpenClaw: keeps the message out of its own
                // retry queue. The delivery contract test checks it still does.
                skipQueue: true,
                durability: "best_effort",
                onPayloadDeliveryOutcome: (outcome: OutcomeLike) => {
                    outcomes.push(outcome);
                },
            } as never)) as BatchResult;

            if (result.status === "sent") {
                const messageIds = messageIdsOf(result.results ?? []);

                // Delivery reported success without a message: treat as failed, not sent.
                return messageIds.length > 0
                    ? { status: "sent", messageIds }
                    : { status: "failed", error: "Discord returned no message id.", sentBeforeError: false };
            }

            if (result.status === "suppressed") {
                return { status: "failed", error: `Delivery suppressed: ${result.reason}`, sentBeforeError: false };
            }

            return {
                status: "failed",
                error: errorText(result.error),
                sentBeforeError:
                    result.status === "partial_failed" ||
                    outcomes.some((outcome) => outcome.sentBeforeError === true),
            };
        } catch (error) {
            return {
                status: "failed",
                error: errorText(error),
                sentBeforeError: outcomes.some((outcome) => outcome.sentBeforeError === true),
            };
        }
    };
}

/**
 * The fallback. Ownership moves to OpenClaw only when its queue has the alert:
 * a failure before queueing stays ours to retry.
 */
export function createQueueDeliverer(
    getConfig: () => OpenClawConfig,
    target: string,
    channel = "discord",
): Deliverer {
    return async (text) => {
        try {
            const { sendDurableMessageBatch } = await import(
                "openclaw/plugin-sdk/channel-outbound"
            );

            const result = await sendDurableMessageBatch({
                cfg: getConfig(),
                channel,
                to: target,
                payloads: [{ text }],
                durability: "required",
            });

            if (result.status === "sent" || result.status === "partial_failed") {
                return { status: "sent", messageIds: messageIdsOf(result.results) };
            }

            if (result.status === "suppressed") {
                return {
                    status: "failed",
                    error: `Delivery suppressed: ${result.reason}`,
                    sentBeforeError: false,
                };
            }

            return result.stage === "queue"
                ? {
                    status: "failed",
                    error: `Not queued: ${errorText(result.error)}`,
                    sentBeforeError: false,
                }
                : {
                    status: "handed_off",
                    note: `OpenClaw's delivery queue now owns retries: ${errorText(result.error)}`,
                };
        } catch (error) {
            return {
                status: "failed",
                error: errorText(error),
                sentBeforeError: false,
            };
        }
    };
}
