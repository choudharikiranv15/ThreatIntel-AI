/**
 * The conversation a hook belongs to. The hook context comes first; an event
 * that names a different conversation than its context gets none, so nothing
 * is noted or restored for it (retest 2027-01-01, F03-F04).
 */
export function trustedSession(context: { sessionKey?: string; sessionId?: string } | undefined, event?: { sessionKey?: string }): string | undefined {
    const fromContext = context?.sessionKey;
    const fromEvent = event?.sessionKey;

    if (fromContext && fromEvent && fromContext !== fromEvent) return undefined;
    return fromContext ?? fromEvent ?? context?.sessionId;
}
