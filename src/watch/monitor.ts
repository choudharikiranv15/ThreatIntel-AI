import { randomUUID } from "node:crypto";

import { cleanDatabaseMessage } from "../persistence/db.js";
import { hashPayload } from "../persistence/evidence-hash.js";
import {
    compareWithBaseline,
    type InvestigationComparison,
} from "../persistence/investigation-diff.js";
import {
    getInvestigationContext,
    type InvestigationContext,
} from "../persistence/investigation-context.js";
import type { InvestigationResult } from "../types.js";
import { ENGINE_VERSION } from "../version.js";
import {
    allChecksComplete,
    coreChecksComplete,
    decideAlerts,
    fingerprint,
    type CandidateEvent,
} from "./alerts.js";
import type { LeaseFence, NewWatchEvent, WatchEntry, WatchEvent } from "./store.js";

/*
 * One check of one watched CVE. Every dependency is injected so the same code
 * runs in the gateway and in tests; nothing here keeps state between checks.
 */

export type CheckDependencies = {
    investigate: (target: string) => Promise<InvestigationResult>;
    /** With a fence, saves the investigation only while that check lease is held (retest 2027-01-01, OPS04). */
    persist: (result: InvestigationResult, fence?: LeaseFence) => Promise<string>;
    loadContext: (investigationId: string) => Promise<InvestigationContext | null>;
    compare: (
        baseline: InvestigationContext,
        current: InvestigationResult,
    ) => Promise<InvestigationComparison>;
    /** With a fence, saves the events only while that check lease is held. */
    insertEvents: (events: NewWatchEvent[], fence?: LeaseFence) => Promise<WatchEvent[]>;
};

export const defaultCheckDependencies = (
    investigate: CheckDependencies["investigate"],
    persist: CheckDependencies["persist"],
    insertEvents: CheckDependencies["insertEvents"],
): CheckDependencies => ({
    investigate,
    persist,
    loadContext: getInvestigationContext,
    compare: compareWithBaseline,
    insertEvents,
});

export type CheckOutcome =
    | {
        success: true;
        outcome: string;
        baselineInvestigationId: string | null;
        events: WatchEvent[];
        persistedInvestigationId: string | null;
    }
    | {
        success: false;
        outcome: string;
        error: string;
        events: WatchEvent[];
    };

/* Evidence and provider answers, ignoring when they were fetched. */
function evidenceSignature(
    providerResults: { provider: string; status: string }[],
    evidence: { source: string; facts: unknown }[],
): string {
    return hashPayload({
        providers: providerResults
            .map((item) => [item.provider, item.status])
            .sort(),
        evidence: evidence
            .map((item) => [item.source, hashPayload(item.facts)])
            .sort(),
    });
}

function sameEvidence(
    baseline: InvestigationContext,
    current: InvestigationResult,
): boolean {
    return (
        baseline.investigation.engineVersion === ENGINE_VERSION &&
        evidenceSignature(
            baseline.investigation.providerResults as { provider: string; status: string }[],
            baseline.evidence.map((item) => ({ source: item.source, facts: item.rawPayload })),
        ) ===
        evidenceSignature(current.providerResults, current.evidence)
    );
}

function toNewEvents(
    target: string,
    checkId: string,
    candidates: CandidateEvent[],
    baselineInvestigationId: string | null,
    investigationId: string | null,
): NewWatchEvent[] {
    return candidates.map((candidate) => ({
        target,
        checkId,
        kind: candidate.kind,
        fingerprint: fingerprint(target, candidate, baselineInvestigationId),
        field: candidate.field,
        scope: candidate.scope,
        before: candidate.before,
        after: candidate.after,
        explanation: candidate.explanation,
        sources: candidate.sources,
        baselineInvestigationId,
        investigationId,
        deliverable: candidate.deliverable,
    }));
}

function failure(outcome: string, error: string): CheckOutcome {
    return { success: false, outcome, error, events: [] };
}

/*
 * What a failed check says wherever the team can read it: a fixed sentence per
 * kind of failure (audit 2026-12-29, P0-D). The exception's own text can carry
 * addresses, host names or values; it goes to the gateway log only, cleaned.
 */
const CHECK_ERRORS = {
    investigation_error: "The investigation could not be completed.",
    persist_error: "The result could not be saved.",
    baseline_load_error: "The baseline could not be read.",
    comparison_error: "The comparison with the baseline could not be made.",
    event_store_error: "The changes could not be recorded.",
    lease_lost: "Another worker took over this check before its result was saved.",
} as const;
const SHOWN_AS_IS = new Set<string>([...Object.values(CHECK_ERRORS), "A source did not answer, so no baseline was set yet."]);
// Written by this code from provider names and statuses only.
const CORE_INCOMPLETE = /^NVD or CISA KEV did not answer \([A-Za-z0-9_ ,-]{1,120}\)\.$/;

function thrown(outcome: keyof typeof CHECK_ERRORS, error: unknown): CheckOutcome {
    // A lost lease is not a failure of the save: another worker has the check, and this one saved nothing.
    if (error instanceof Error && error.name === "WatchLeaseLost") return failure("lease_lost", CHECK_ERRORS.lease_lost);
    console.error(`ThreatIntel watch check failed (${outcome}): ${cleanDatabaseMessage(error) || "unknown error"}`);
    return failure(outcome, CHECK_ERRORS[outcome]);
}

/**
 * A stored check error as the team may see it: one of the fixed sentences, or
 * a generic one, so an error stored before this rule never reaches chat.
 */
export function publicCheckError(error: string | null | undefined): string | null {
    if (error === null || error === undefined) return null;
    return SHOWN_AS_IS.has(error) || CORE_INCOMPLETE.test(error) ? error : "The last check failed.";
}

/** A monitoring-failure explanation, built from what may be shown. */
export function monitoringFailureText(consecutiveFailures: number, error: string | null | undefined): string {
    return `Monitoring has failed ${consecutiveFailures} checks in a row (${publicCheckError(error) ?? "unknown error"}). Changes cannot be detected until it recovers.`;
}

export async function runWatchCheck(
    entry: WatchEntry,
    deps: CheckDependencies,
): Promise<CheckOutcome> {
    const checkId = randomUUID();
    let current: InvestigationResult;

    try {
        current = await deps.investigate(entry.target);
    } catch (error) {
        return thrown("investigation_error", error);
    }

    // Without both NVD and KEV, nothing can be concluded and the baseline must
    // not move: a provider outage is never treated as a change or an absence.
    if (!coreChecksComplete(current)) {
        const failed = current.providerResults
            .filter((item) => item.status === "error" || item.status === "timeout")
            .map((item) => `${item.provider} ${item.status}`)
            .join(", ");

        return failure("core_incomplete", `NVD or CISA KEV did not answer (${failed || current.status}).`);
    }

    const persistCurrent = async (): Promise<string> => deps.persist(current);

    /* First check: this result becomes the baseline. */
    if (!entry.baselineInvestigationId) {
        if (!allChecksComplete(current)) {
            return failure("baseline_incomplete", "A source did not answer, so no baseline was set yet.");
        }

        try {
            const id = await persistCurrent();

            return {
                success: true,
                outcome: "baseline_established",
                baselineInvestigationId: id,
                events: [],
                persistedInvestigationId: id,
            };
        } catch (error) {
            return thrown("persist_error", error);
        }
    }

    let baseline: InvestigationContext | null;

    try {
        baseline = await deps.loadContext(entry.baselineInvestigationId);
    } catch (error) {
        return thrown("baseline_load_error", error);
    }

    /* The baseline row is gone: warn once and start again from this result. */
    if (!baseline) {
        try {
            const id = await persistCurrent();

            const events = await deps.insertEvents(toNewEvents(entry.target, checkId, [{
                kind: "integrity_warning",
                field: "baseline",
                scope: entry.baselineInvestigationId,
                before: { baselineInvestigationId: entry.baselineInvestigationId },
                after: null,
                explanation:
                    "The stored baseline investigation no longer exists, so changes since it could not be determined. Monitoring restarted from a fresh baseline.",
                sources: [],
                deliverable: true,
            }], entry.baselineInvestigationId, id));

            return {
                success: true,
                outcome: "baseline_missing",
                baselineInvestigationId: id,
                events,
                persistedInvestigationId: id,
            };
        } catch (error) {
            return thrown("persist_error", error);
        }
    }

    let comparison: InvestigationComparison;

    try {
        comparison = await deps.compare(baseline, current);
    } catch (error) {
        return thrown("comparison_error", error);
    }

    const decision = decideAlerts(comparison, current);

    // Only a result where every source answered may replace the baseline; with
    // an enrichment source down, alerts still come from completed sources, and
    // dedupe stops them repeating on the next check.
    const advance =
        decision.mayAdvanceBaseline &&
        allChecksComplete(current) &&
        (decision.events.length > 0 || !sameEvidence(baseline, current));

    let persistedInvestigationId: string | null = null;

    if (advance) {
        try {
            persistedInvestigationId = await persistCurrent();
        } catch (error) {
            // Events are not recorded without the investigation they cite; the
            // next check will find the same change again.
            return thrown("persist_error", error);
        }
    }

    let events: WatchEvent[] = [];

    try {
        events = await deps.insertEvents(
            toNewEvents(
                entry.target,
                checkId,
                decision.events,
                entry.baselineInvestigationId,
                persistedInvestigationId,
            ),
        );
    } catch (error) {
        return thrown("event_store_error", error);
    }

    return {
        success: true,
        outcome: decision.outcome,
        baselineInvestigationId: persistedInvestigationId,
        events,
        persistedInvestigationId,
    };
}

export const FAILURE_ALERT_AFTER = 3;

/**
 * Monitoring's own health. After 3 failed checks in a row, one alert; when
 * checks succeed again, one recovery alert. Silence then means "nothing
 * changed", not "nothing is running".
 */
export function healthEvents(
    before: WatchEntry,
    after: WatchEntry,
    checkId: string,
): { events: NewWatchEvent[]; failureAlerted: boolean | null } {
    const base = {
        target: after.target,
        checkId,
        scope: null,
        sources: [],
        baselineInvestigationId: after.baselineInvestigationId,
        investigationId: null,
        deliverable: true,
    };

    if (
        !after.failureAlerted &&
        after.consecutiveFailures >= FAILURE_ALERT_AFTER
    ) {
        // One alert per failing episode, keyed by when the episode started.
        const episode = after.lastSuccessAt ?? after.createdAt;

        return {
            failureAlerted: true,
            events: [{
                ...base,
                kind: "monitor_failure",
                fingerprint: fingerprint(after.target, {
                    kind: "intelligence_change",
                    field: "monitor_failure",
                    scope: episode,
                    before: null,
                    after: null,
                }, null),
                field: "monitoring",
                before: { lastSuccessAt: after.lastSuccessAt },
                after: { consecutiveFailures: after.consecutiveFailures, lastError: publicCheckError(after.lastError) },
                explanation: monitoringFailureText(after.consecutiveFailures, after.lastError),
            }],
        };
    }

    if (before.failureAlerted && after.consecutiveFailures === 0) {
        return {
            failureAlerted: false,
            events: [{
                ...base,
                kind: "monitor_recovered",
                fingerprint: fingerprint(after.target, {
                    kind: "intelligence_change",
                    field: "monitor_recovered",
                    scope: after.lastSuccessAt,
                    before: null,
                    after: null,
                }, null),
                field: "monitoring",
                before: { consecutiveFailures: before.consecutiveFailures },
                after: { lastSuccessAt: after.lastSuccessAt },
                explanation: "Monitoring recovered and is checking again.",
            }],
        };
    }

    return { events: [], failureAlerted: null };
}
