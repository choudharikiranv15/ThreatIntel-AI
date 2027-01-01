/*
 * Sections only code may write: the Exploitation intelligence block, the CVE
 * comparison table and the Evidence and references section. A reply that
 * carries one of these headings is never trusted as it is (audit 2026-12-29,
 * P1-A): whatever follows the heading is removed, and the code-built section is
 * put in its place from the current turn's evidence, or left out when there is
 * none.
 */

/** A heading's words, without Markdown marks, punctuation or case. */
const bare = (line: string) => line.replace(/[#*_`:>]/g, "").replace(/\s+/g, " ").trim().toLowerCase();

const LIST_ITEM = /^\s*(?:[-*•+]|\d+[.)])\s+\S/;
const SMALL_PRINT = /^-#\s/;
const FENCE = /^\s*```/;

/**
 * The answer without any section under this heading: the heading line and the
 * list, small-print and code-block lines that follow it. Prose after the
 * section stays. removed counts the sections taken out.
 */
export function withoutSection(answer: string, heading: string): { text: string; removed: number } {
    const target = bare(heading);
    const lines = answer.split("\n");
    const out: string[] = [];
    let removed = 0;
    let i = 0;

    while (i < lines.length) {
        if (bare(lines[i]) !== target) {
            out.push(lines[i]);
            i++;
            continue;
        }

        removed++;
        i++;

        while (i < lines.length) {
            const line = lines[i];

            if (FENCE.test(line)) {
                // The whole code block belongs to the section.
                i++;
                while (i < lines.length && !FENCE.test(lines[i])) i++;
                i++;
                continue;
            }

            if (LIST_ITEM.test(line) || SMALL_PRINT.test(line)) {
                i++;
                continue;
            }

            if (line.trim() === "") {
                // A blank line ends the section unless more of it follows.
                let next = i + 1;
                while (next < lines.length && lines[next].trim() === "") next++;
                if (next < lines.length && (LIST_ITEM.test(lines[next]) || SMALL_PRINT.test(lines[next]) || FENCE.test(lines[next]))) {
                    i = next;
                    continue;
                }
            }

            break;
        }
    }

    const text = out.join("\n").replace(/\n{3,}/g, "\n\n").trim();

    return { text: removed > 0 ? text : answer, removed };
}

/**
 * Whether the answer already carries exactly this code-built section and no
 * other under its heading: then it is left as it is, so building twice changes nothing.
 */
export function onlyCanonical(answer: string, heading: string, section: string | null): boolean {
    return section !== null && answer.includes(section) && withoutSection(answer.replace(section, ""), heading).removed === 0;
}

/** Whether the answer carries this heading in any Markdown form. */
export function hasSection(answer: string, heading: string): boolean {
    const target = bare(heading);
    return answer.split("\n").some((line) => bare(line) === target);
}

/** The small-print note for sections removed with nothing from this turn's checks to replace them. */
export const UNSUPPORTED_SECTION_NOTE = "-# Removed: a section of figures or links that no check in this conversation produced.";
