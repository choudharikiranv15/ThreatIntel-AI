/*
 * A correlation status the correlation tool never gave. SOC rerun s16 on
 * c2ad5d9 (2026-12-27): the analyst pasted a list of alerts in no log format
 * the tool reads, the tool recognised no record and returned no correlation,
 * and the answer still said "Status: UNMATCHED".
 *
 * Only judged when every correlation call of the turn returned no
 * correlation: then any CONFIRMED, POSSIBLE or UNMATCHED in the answer was
 * made up. When the tool did return correlations, which pair a status is
 * about is not known here (log-structure.ts logs a false CONFIRMED).
 *
 * A status line ("Status: UNMATCHED ...") is replaced with the fact; a status
 * anywhere else is flagged where it stands. A negated status ("not
 * CONFIRMED") is a true statement and left alone.
 */

export type StatusChange = { kind: "corrected" | "flagged"; text: string };
export type StatusResult = { text: string; changes: StatusChange[] };

const STATUS = /\b(CONFIRMED|POSSIBLE|UNMATCHED)\b/g;
const NEGATED = /\b(?:no|not|never|none|nothing|neither|nor|without)\b[^.\n|]{0,40}\b(?:CONFIRMED|POSSIBLE|UNMATCHED)\b/gi;
// "- **Correlation status:** **UNMATCHED** (no pairing ...)": the label, then the status first.
const STATUS_LINE = /^(\s*(?:[-*•>]|\d+[.)])?\s*(?:[*_]{1,2})?(?:[Cc]orrelation\s+)?[Ss]tatus(?:[*_]{1,2})?\s*:\s*(?:[*_]{1,2})?\s*)(?:[*_`]{0,2})(CONFIRMED|POSSIBLE|UNMATCHED)\b.*$/;

export const NO_STATUS_LINE = "none. The correlation tool returned no correlation for these records, so there is no CONFIRMED, POSSIBLE or UNMATCHED status.";
export const NO_STATUS_MARK = "(⚠ the correlation tool gave no status)";

/** What a correlation tool result says: whether it returned any correlation, or undefined when it cannot be read. */
export function correlationReturned(toolText: string): boolean | undefined {
    if (/"correlations"\s*:\s*\[\s*\{/.test(toolText)) return true;
    if (/"correlations"\s*:\s*\[\s*\]/.test(toolText)) return false;
    return undefined;
}

/** Replaces or flags a status in the answer when the correlation tool returned none (returned === false). */
export function checkCorrelationStatus(answer: string, returned: boolean | undefined): StatusResult {
    if (returned !== false) return { text: answer, changes: [] };

    const changes: StatusChange[] = [];
    let inFence = false;

    const lines = answer.split("\n").map((line) => {
        if (/^\s*```/.test(line)) inFence = !inFence;
        if (inFence) return line;

        // Positions of negated statuses, which stay as written.
        const negated = new Set<number>();
        for (const m of line.matchAll(NEGATED)) {
            for (const s of m[0].matchAll(STATUS)) negated.add(m.index! + s.index!);
        }
        const claimed = [...line.matchAll(STATUS)].filter((m) => !negated.has(m.index!));
        if (claimed.length === 0 || line.includes(NO_STATUS_MARK)) return line;

        const statusLine = line.match(STATUS_LINE);
        if (statusLine) {
            changes.push({ kind: "corrected", text: `the answer gave the correlation status ${statusLine[2]}, but the correlation tool returned no correlation for these records.` });
            return `${statusLine[1]}${NO_STATUS_LINE}`;
        }

        let out = line;
        for (const m of claimed.reverse()) {
            const end = m.index! + m[0].length;
            const closing = out.slice(end).match(/^[*_`]{0,3}/)![0].length;
            out = `${out.slice(0, end + closing)} ${NO_STATUS_MARK}${out.slice(end + closing)}`;
            changes.push({ kind: "flagged", text: `the answer calls something ${m[0]}, but the correlation tool returned no correlation for these records.` });
        }
        return out;
    });

    return { text: lines.join("\n"), changes: changes.reverse() };
}
