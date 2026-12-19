/*
 * An answer that stops mid-sentence. SOC baseline 2026-12-10: 3 of 16 answers
 * ended in the middle of a sentence ("flagged the risk level as", "opened to
 * the", "(typosquatted Microsoft") while the provider reported a normal stop.
 *
 * Only clear cases count, so a complete answer is never sent back: the last
 * line ends on a word no sentence ends on, leaves a bracket, code span, bold
 * or code block open, or is a long line of prose with no closing punctuation.
 * Lists, headings and tables may end without a full stop and are judged only
 * by the first two rules.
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

    return !LIST_OR_HEADING.test(last) && /[A-Za-z0-9,;]$/.test(last) && last.split(/\s+/).length >= 8;
}

export const COMPLETION_INSTRUCTION =
    "Your answer stopped in the middle of a sentence. Write the whole answer again, complete, from the same evidence and tool results; call no tool unless one is missing. Do not mention that it was cut off.";
