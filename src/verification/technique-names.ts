import { ATTACK_VERSION, technique } from "../attack/attack.js";

/*
 * ATT&CK technique names in an answer, checked against MITRE's published
 * Enterprise data (src/attack/techniques.ts). SOC rerun s16 on 2cc0a33
 * (2026-12-27): the answer called T1137.005 "Inbox Rule"; ATT&CK names it
 * "Outlook Rules".
 *
 *   - "T1137.005 Inbox Rule", "T1137.005 (Inbox Rule)", "Inbox Rule (T1137.005)":
 *     a name that is not the technique's is replaced with ATT&CK's own;
 *   - an ID that is not an active technique in that data (mistyped, revoked,
 *     invented) is flagged where it stands.
 *
 * Only a name the text clearly gives is judged: a run of capitalised words
 * right next to the ID, ending at punctuation or a code or bold marker.
 * "T1078: hypothesis, because ..." and "T1078 The attacker ..." are left
 * alone, and so are IDs inside links and code blocks.
 */

export type NameChange = { kind: "corrected" | "flagged"; category: "attack"; text: string };
export type NameResult = { text: string; changes: NameChange[] };

export const UNKNOWN_TECHNIQUE_MARK = `(⚠ not an ATT&CK ${ATTACK_VERSION} technique)`;

const ID = String.raw`T1\d{3}(?:\.\d{3})?`;
const SMALL = new Set(["a", "an", "and", "as", "at", "by", "for", "from", "in", "into", "of", "on", "or", "over", "the", "to", "via", "with", "without"]);
// Capitalised words that start a sentence or a label, never a technique name.
const NOT_A_NAME = new Set(["hypothesis", "hypotheses", "hypothesised", "hypothesized", "hypothetical", "observed", "inferred", "likely", "unlikely", "possible", "possibly", "probable", "confirmed", "suspected", "stated", "source", "sources", "mapping", "mapped", "technique", "techniques", "tactic", "note", "evidence", "the", "this", "that", "these", "it", "is", "was", "if", "because", "since", "seen", "used", "uses", "not", "no", "see", "per", "also", "and", "or", "e", "id"]);
// Where a name written after the ID ends.
const NAME_END = /^(?:[`*_)\]]|[:;,.!?/|]|\s+[-–—/|]\s|\s*$|\s+\()/;
// Where a name written before "(ID)" starts.
const NAME_START = /(?:^|[\n:;,(\[—–`]|\*\*|__|(?:^|\n)[ \t]*(?:[-*•>]|\d+[.)]))[ \t]*$/;

const WORD = String.raw`[A-Z][A-Za-z0-9'&/-]*`;
const AFTER = new RegExp(String.raw`(?<![\w/.#-])(${ID})(?![\w.]|/\d)(\x60?)([ \t]+|[ \t]*[-–—][ \t]*|[ \t]*\([ \t]*)(${WORD}(?:[ \t]+(?:${WORD}|[a-z]+))*)`, "g");
const BEFORE = new RegExp(String.raw`(${WORD}(?:[ \t]+(?:${WORD}|[a-z]+)){0,8})[ \t]*\([ \t]*\x60?(${ID})\x60?[ \t]*\)`, "g");
const ANY_ID = new RegExp(String.raw`(?<![\w/.#-])(${ID})(?![\w.]|/\d)`, "g");

const IS_ID = /^T1\d{3}/;
const norm = (text: string) => text.toLowerCase().replace(/[^a-z0-9]+/g, " ").trim();

/** The names ATT&CK accepts for an ID: its own, "Parent: Sub", and for a sub-technique the parent's. */
function acceptedNames(id: string): string[] | null {
    const own = technique(id);
    if (!own) return null;
    const parent = id.includes(".") ? technique(id.split(".")[0]) : null;

    return [own.name, ...(parent ? [`${parent.name} ${own.name}`, parent.name] : [])].map(norm);
}

/** The leading run of capitalised words (small words only between them), at most eight. */
function leadingName(text: string): string {
    const words = text.split(/\s+/);
    const kept: string[] = [];

    for (const word of words.slice(0, 8)) {
        if (IS_ID.test(word)) break;
        if (/^[A-Z]/.test(word)) kept.push(word);
        else if (SMALL.has(word)) kept.push(word);
        else break;
    }
    while (kept.length > 0 && SMALL.has(kept[kept.length - 1])) kept.pop();

    return kept.join(" ");
}

/** The trailing run of capitalised words before "(ID)", at most eight. */
function trailingName(text: string): string {
    const words = text.split(/\s+/).slice(-8);
    const kept: string[] = [];

    for (const word of words.reverse()) {
        if (IS_ID.test(word)) break;
        if (/^[A-Z]/.test(word)) kept.unshift(word);
        else if (SMALL.has(word)) kept.unshift(word);
        else break;
    }
    while (kept.length > 0 && SMALL.has(kept[0])) kept.shift();

    return kept.join(" ");
}

function protectedRanges(text: string): Array<[number, number]> {
    const ranges: Array<[number, number]> = [];
    for (const m of text.matchAll(/```[\s\S]*?(?:```|$)/g)) ranges.push([m.index!, m.index! + m[0].length]);
    for (const m of text.matchAll(/\bhttps?:\/\/[^\s<>)\]]+/gi)) ranges.push([m.index!, m.index! + m[0].length]);
    return ranges;
}

type Edit = { index: number; length: number; text: string };

export function checkTechniqueNames(answer: string): NameResult {
    const ranges = protectedRanges(answer);
    const inside = (index: number) => ranges.some(([start, end]) => index >= start && index < end);
    const edits: Edit[] = [];
    const changes: NameChange[] = [];
    const taken: Array<[number, number]> = [];
    const overlaps = (start: number, end: number) => taken.some(([s, e]) => start < e && end > s);

    // The text next to the ID starts (after) or ends (before) with an accepted name: right, even when
    // the name has words the rules above cut at ("Registry Run Keys / Startup Folder").
    const written = (accepted: string[], start: number, end: number, after: boolean) => {
        const near = norm(after ? answer.slice(start, start + 120) : answer.slice(Math.max(0, end - 120), end));
        return accepted.some((a) => after
            ? near === a || near.startsWith(`${a} `)
            : near === a || near.endsWith(` ${a}`));
    };

    const judge = (id: string, name: string, start: number, after: boolean) => {
        const accepted = acceptedNames(id);
        if (!accepted || !name || NOT_A_NAME.has(name.split(/\s+/)[0].toLowerCase())) return;
        if (overlaps(start, start + name.length)) return;
        taken.push([start, start + name.length]);
        if (accepted.includes(norm(name)) || written(accepted, start, start + name.length, after)) return;

        const official = technique(id)!.name;
        edits.push({ index: start, length: name.length, text: official });
        changes.push({ kind: "corrected", category: "attack", text: `${id} is "${official}" in ATT&CK ${ATTACK_VERSION}, not "${name}".` });
    };

    // "T1137.005 Inbox Rule", "`T1137.005 Inbox Rule`", "T1137.005 (Inbox Rule)", "T1137.005 – Inbox Rule".
    for (const m of answer.matchAll(AFTER)) {
        if (inside(m.index!)) continue;
        const name = leadingName(m[4]);
        const start = m.index! + m[1].length + m[2].length + m[3].length;
        const rest = answer.slice(start + name.length);
        if (!name || !NAME_END.test(rest)) continue;
        judge(m[1], name, start, true);
    }

    // "Inbox Rule (T1137.005)".
    for (const m of answer.matchAll(BEFORE)) {
        if (inside(m.index!)) continue;
        const name = trailingName(m[1]);
        const start = m.index! + m[1].length - name.length;
        if (!name || !NAME_START.test(answer.slice(0, start))) continue;
        judge(m[2], name, start, false);
    }

    // IDs that are not active techniques.
    const flagged = new Set<string>();
    for (const m of answer.matchAll(ANY_ID)) {
        if (inside(m.index!) || technique(m[1])) continue;
        const end = m.index! + m[0].length;
        const closing = answer.slice(end).match(/^[`*_]{0,3}/)![0].length;
        if (answer.slice(end + closing).startsWith(` ${UNKNOWN_TECHNIQUE_MARK}`)) continue;
        edits.push({ index: end + closing, length: 0, text: ` ${UNKNOWN_TECHNIQUE_MARK}` });
        if (!flagged.has(m[1])) changes.push({ kind: "flagged", category: "attack", text: `${m[1]} is not an active technique in ATT&CK ${ATTACK_VERSION}; left as written for you to check.` });
        flagged.add(m[1]);
    }

    let text = answer;
    for (const edit of edits.sort((a, b) => b.index - a.index)) {
        text = text.slice(0, edit.index) + edit.text + text.slice(edit.index + edit.length);
    }

    return { text, changes };
}
