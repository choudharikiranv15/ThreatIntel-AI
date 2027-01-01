/**
 * Offline stand-in for the lookup store's reservation step, built from a
 * fake's count methods. The real reserveLookup does the same check and
 * spend in one locked transaction (tests/persistence/test-lookup.ts).
 */

import type { LookupSourceId } from "../src/lookup/sources.js";
import type { LookupReservation } from "../src/lookup/store.js";

type Counts = {
    callsToday: (source: LookupSourceId) => Promise<number>;
    lookupsLastHour: (requestedBy: string) => Promise<number>;
};

export function withReservation<T extends Counts>(store: T): T & {
    reserveLookup: (lookupId: string, indicator: unknown, requestedBy: string, request: { perUserPerHour: number | null; calls: { source: LookupSourceId; budget: number }[] }) => Promise<LookupReservation>;
    releaseLookup: (ids: string[]) => Promise<void>;
} {
    return {
        ...store,
        async reserveLookup(_lookupId, _indicator, requestedBy, request) {
            if (request.perUserPerHour !== null && (await store.lookupsLastHour(requestedBy)) >= request.perUserPerHour) {
                return { error: "rate_limited" };
            }

            const granted: LookupSourceId[] = [];
            const exhausted: LookupSourceId[] = [];

            for (const call of request.calls) {
                ((await store.callsToday(call.source)) < call.budget ? granted : exhausted).push(call.source);
            }

            return { ids: [], granted, exhausted };
        },
        async releaseLookup() {},
    };
}
