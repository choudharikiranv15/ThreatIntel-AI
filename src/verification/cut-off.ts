/*
 * An answer that stops mid-sentence. SOC baseline 2026-12-10: 3 of 16 answers
 * ended in the middle of a sentence ("flagged the risk level as", "opened to
 * the", "(typosquatted Microsoft") while the provider reported a normal stop.
 *
 * Only clear cases count, so a complete answer is never sent back: the last
 * line ends on a word no sentence ends on, leaves a bracket, code span, bold
 * or code block open, or is a long line of prose with no closing punctuation.
 * Lists, headings and tables may end without a full stop and are judged only
 * by the first two rules, plus the labelled-sentence rule below.
 */

const DANGLING_WORD = /(?:^|\s)(?:the|a|an|as|to|of|for|and|or|but|with|by|from|in|on|at|into|onto|is|are|was|were|be|been|that|which|than|its|their|this|these|those|via|per|between|because|while|whose|including|such)$/i;
const LIST_OR_HEADING = /^(?:[-*+]\s|\d+[.)]\s|#{1,6}\s|>|-#\s)/;

export function cutOff(answer: string | undefined): boolean {
    const text = (answer ?? "").replace(/\s+$/, "");

    if (!text || text === "NO_REPLY") return false;
    if ((text.match(/^\s*```/gm) ?? []).length % 2 === 1) return true;

    const last = (text.split("\n").pop() ?? "").trim();

    if (/^\|.*\|$/.test(last) || /^```/.test(last) || /^(?:\*{3,}|-{3,}|_{3,})$/.test(last)) return false;
    if (DANGLING_WORD.test(last)) return true;

    const unclosedBracket = (last.match(/\(/g) ?? []).length > (last.match(/\)/g) ?? []).length;
    const unclosedCode = (last.match(/`/g) ?? []).length % 2 === 1;
    const unclosedBold = (last.match(/\*\*/g) ?? []).length % 2 === 1;

    if (unclosedBracket || unclosedCode || unclosedBold) return true;
    if (labelledSentenceCut(last, text)) return true;

    return !LIST_OR_HEADING.test(last) && /[A-Za-z0-9,;]$/.test(last) && last.split(/\s+/).length >= 8;
}

/*
 * A labelled list item whose text is a sentence that stops: "* **Analysis:**
 * This appears to be an injection attempt targeting" (SOC re-run 2026-12-10,
 * s15), or "- `T1059 Command and Scripting Interpreter`: hypothesis, because
 * the Defender alert identifies an Emotet Trojan payload" (s13 on dc97d4d).
 * A plain list item may end without a full stop ("* Review the sent items"),
 * so only a bold or code label followed by 6 or more words ending in a
 * lowercase letter counts, and only in an answer that ends its sentences with
 * a full stop elsewhere.
 */
const LABELLED_ITEM = /^(?:[-*+]|\d+[.)])\s+(?:\*\*[^*]+\*\*|`[^`]+`):?\s+(.+)$/;

function labelledSentenceCut(last: string, text: string): boolean {
    const sentence = LABELLED_ITEM.exec(last)?.[1];

    if (!sentence || !/[a-z]$/.test(sentence) || sentence.split(/\s+/).length < 6) return false;

    return /[.!?][*_)`]*$/m.test(text.slice(0, text.length - last.length));
}

export const COMPLETION_INSTRUCTION =
    "Your answer stopped in the middle of a sentence. Write the whole answer again, complete, from the same evidence and tool results; call no tool unless one is missing. Do not mention that it was cut off.";
