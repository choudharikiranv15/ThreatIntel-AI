/**
 * The person a tool call is for, as the gateway reported them: trimmed, and
 * null when blank or a placeholder. Quotas and attributed records key on this
 * value, so " " or "unknown" must not become an identity of its own (audit
 * P1-E).
 */
export function requesterId(value: unknown): string | null {
    if (typeof value !== "string") return null;

    const id = value.trim();

    return id.length === 0 || id.length > 200 || /^(?:unknown|unidentified)$/i.test(id) ? null : id;
}
