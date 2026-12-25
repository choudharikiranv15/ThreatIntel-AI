/*
 * A log analysis answer has hypotheses, a severity and next steps, and never
 * calls a pair CONFIRMED that the correlation did not confirm. SOC re-run
 * 2026-12-10: s10, s11 and s12 gave no severity or next steps, and s13
 * labelled its chain CONFIRMED when the correlation confirmed nothing.
 *
 * Only judged after the correlation tool returned an answer outline in the
 * same run, so a time conversion or an indicator question is never sent back.
 */

const REQUIRED: Array<[string, RegExp]> = [
    ["Hypotheses", /\bhypothes[ie]s\b/i],
    ["Severity", /\bseverity\b/i],
    ["Next steps", /\bnext steps?\b|\brecommended (?:actions|steps)\b|\brecommendations?\b/i],
];

/*
 * "No pair is CONFIRMED", "nothing was CONFIRMED", "not CONFIRMED": saying a
 * pair is not confirmed is right (dc94f0e, s09 and s10). Only an unnegated
 * CONFIRMED counts.
 */
const NEGATED_CONFIRMED = /\b(?:no|not|never|none|nothing|neither|nor|without)\b[^.\n|]{0,40}\bCONFIRMED\b/gi;

export type LogAnswerProblems = { missing: string[]; falseConfirmed: boolean };

/** What a log analysis answer lacks; noConfirmedPair is whether the correlation confirmed no pair. */
export function logAnswerProblems(answer: string, noConfirmedPair: boolean): LogAnswerProblems {
    return {
        missing: REQUIRED.filter(([, pattern]) => !pattern.test(answer)).map(([name]) => name),
        // Upper case only: the status, not the everyday word ("confirmed by the vendor").
        falseConfirmed: noConfirmedPair && /\bCONFIRMED\b/.test(answer.replace(NEGATED_CONFIRMED, "")),
    };
}

export function hasLogAnswerProblems(problems: LogAnswerProblems): boolean {
    return problems.missing.length > 0 || problems.falseConfirmed;
}

export function logStructureInstruction(problems: LogAnswerProblems): string {
    const parts = [
        problems.missing.length > 0 ? `Your log analysis is missing: ${problems.missing.join(", ")}.` : "",
        problems.falseConfirmed ? "It calls something CONFIRMED, but the correlation confirmed no pair: use only the statuses it gave." : "",
        "Write the whole answer again under the headings of the answer outline in the correlation result (What the records show, Correlation, Disagreements and gaps, Hypotheses, Severity, Next steps), from the same tool results; call no tool unless one is missing.",
        "Keep every time, time difference and status exactly as the tool gave it, state who acted only as a hypothesis, and do not mention that the answer was rewritten.",
    ];

    return parts.filter(Boolean).join(" ");
}
