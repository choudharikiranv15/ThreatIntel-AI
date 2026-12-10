/*
 * Unix times converted in an answer, checked by arithmetic. QA 2026-12-10: the
 * model converted 1796803200 to "2026-12-09 10:00:00 UTC" (it is 08:00:00) and
 * put 1796803800 on the next day. A Unix time needs no source to check: it is
 * converted here and any date or time the answer pairs with it is corrected.
 *
 * Only a date-time written right next to the number counts as its conversion
 * ("1796803200 = 2026-12-09 10:00:00 UTC", "| 1796803200 | 2026-12-09 10:00 |",
 * "2026-12-09 10:00 UTC (1796803200)"); anything further away is left alone.
 */

export type TimestampFix = { epoch: string; stated: string; correct: string };

/* Seconds (10 digits) or milliseconds (13 digits), 2001 to 2286. */
const EPOCH = /(?<![\d.])(\d{10}|\d{13})(?![\d.])/g;
/* A UTC date-time or time as answers write it: 2026-12-09 10:00:00 UTC, 2026-12-09T10:00Z, 10:00:00 UTC. */
const DATE_TIME = /(\d{4}-\d{2}-\d{2})(?:([T ])(\d{2}):(\d{2})(?::(\d{2})(?:\.(\d{1,3}))?)?)?(\s*(?:UTC|Z|GMT))?|(?<![\d:])(\d{2}):(\d{2})(?::(\d{2}))?(\s*(?:UTC|GMT))/y;
/* What may sit between a number and its conversion: "=", "→", "is", a table cell, quotes, bold, a label such as "(epoch seconds)". */
const LABEL = String.raw`(?:\((?:unix|epoch|time|timestamp|seconds|secs?|milliseconds|ms|in|utc|\s)*\))?`;
const BETWEEN_AFTER = new RegExp(String.raw`^[\s\`*_|=:→>,-]*${LABEL}[\s\`*_|(=:→>,-]*(?:is|equals|corresponds to|converts to|in UTC|UTC)?[\s\`*_|(=:→>,-]*$`, "i");
/* Before the number, on the same line only: a date on an earlier line belongs to that line. */
const BETWEEN_BEFORE = /^[ \t`*_|(,-]*(?:epoch|unix(?: time)?)?[ \t`*_|(=:,-]*$/i;
const MAX_GAP = 40;
/* Range connectors around a date-time. */
const RANGE_AFTER = /^\s*(?:to|until|through|and|–|—|-)\s*\d/i;
const RANGE_BEFORE = /(?:\bto|\buntil|\bthrough|\band|–|—|\s-)\s*$/i;
/* A zone other than UTC right after a date-time. */
const OTHER_ZONE = /^\s*(?:[+-]\d{2}(?::?\d{2})?\b|\(?(?!UTC\b|GMT\b)[A-Z]{2,5}\b(?!-))/;

const pad = (n: number, width = 2) => String(n).padStart(width, "0");

function toDate(epoch: string): Date | null {
    const ms = epoch.length === 13 ? Number(epoch) : Number(epoch) * 1000;
    const date = new Date(ms);
    const year = date.getUTCFullYear();

    return Number.isFinite(ms) && year >= 2001 && year <= 2286 ? date : null;
}

type Stated = { start: number; end: number; text: string; date?: string; sep?: string; h?: string; m?: string; s?: string; frac?: string; zone?: string };

function readDateTime(text: string, at: number): Stated | null {
    DATE_TIME.lastIndex = at;
    const match = DATE_TIME.exec(text);

    if (!match || match[0].trim() === "") return null;

    // A bare time counts only with its zone, so "10:00" in prose is never read as a conversion.
    if (match[1]) {
        return { start: at, end: at + match[0].length, text: match[0], date: match[1], sep: match[2], h: match[3], m: match[4], s: match[5], frac: match[6], zone: match[7] };
    }

    return { start: at, end: at + match[0].length, text: match[0], h: match[8], m: match[9], s: match[10], zone: match[11] };
}

/** The correct text in the same shape as the stated one: same fields, separator and zone label. */
function rewrite(stated: Stated, date: Date): string {
    const day = `${date.getUTCFullYear()}-${pad(date.getUTCMonth() + 1)}-${pad(date.getUTCDate())}`;
    const time = stated.h !== undefined
        ? `${pad(date.getUTCHours())}:${pad(date.getUTCMinutes())}${stated.s !== undefined ? `:${pad(date.getUTCSeconds())}` : ""}${stated.frac !== undefined ? `.${pad(date.getUTCMilliseconds(), 3).slice(0, stated.frac.length)}` : ""}`
        : "";

    if (stated.date === undefined) return `${time}${stated.zone ?? ""}`;

    return `${day}${time ? `${stated.sep ?? " "}${time}` : ""}${stated.zone ?? ""}`;
}

/** Whether the stated fields agree with the true time, to the precision written. */
function agrees(stated: Stated, date: Date): boolean {
    if (stated.date !== undefined && stated.date !== `${date.getUTCFullYear()}-${pad(date.getUTCMonth() + 1)}-${pad(date.getUTCDate())}`) return false;
    if (stated.h !== undefined && (Number(stated.h) !== date.getUTCHours() || Number(stated.m) !== date.getUTCMinutes())) return false;
    if (stated.s !== undefined && Number(stated.s) !== date.getUTCSeconds()) return false;
    if (stated.frac !== undefined && Number(stated.frac.padEnd(3, "0")) !== date.getUTCMilliseconds()) return false;

    return true;
}

/** Finds the date-time written right after (or, failing that, right before) each Unix time and corrects it. */
export function checkTimestamps(answer: string): { text: string; fixes: TimestampFix[] } {
    const edits: Array<{ start: number; end: number; replacement: string; fix: TimestampFix }> = [];
    const taken = new Set<number>();
    // Fenced code holds quoted evidence (log lines), which is never changed.
    const fenced = [...answer.matchAll(/```[\s\S]*?(?:```|$)/g)].map((m) => [m.index ?? 0, (m.index ?? 0) + m[0].length] as const);
    const inFence = (at: number) => fenced.some(([start, end]) => at >= start && at < end);

    const epochs = [...answer.matchAll(EPOCH)]
        .map((match) => ({ epoch: match[1], at: match.index ?? 0, date: toDate(match[1]) }))
        .filter((each): each is { epoch: string; at: number; date: Date } => each.date !== null && !inFence(each.at));

    // A date-time in another zone, or at one end of a range, is not the conversion of the number beside it.
    const usable = (stated: Stated | null): Stated | null => {
        if (!stated || inFence(stated.start)) return null;
        if (!stated.zone && OTHER_ZONE.test(answer.slice(stated.end, stated.end + 12))) return null;
        if (RANGE_AFTER.test(answer.slice(stated.end, stated.end + 16)) || RANGE_BEFORE.test(answer.slice(Math.max(0, stated.start - 12), stated.start))) return null;
        return stated;
    };

    /*
     * First every number takes the date-time written right after it; only then
     * may one with none take a date-time right before it on the same line, so
     * no number takes the conversion of another (SOC baseline s08, 2026-12-10).
     */
    const pairs = new Map<number, Stated>();

    for (const { epoch, at } of epochs) {
        const after = answer.slice(at + epoch.length, at + epoch.length + MAX_GAP + 1);

        for (let gap = 0; gap <= Math.min(MAX_GAP, after.length); gap++) {
            if (!BETWEEN_AFTER.test(after.slice(0, gap))) continue;
            const found = readDateTime(answer, at + epoch.length + gap);

            if (found && !/\d/.test(answer.slice(at + epoch.length, found.start))) {
                const stated = usable(found);
                if (stated) {
                    pairs.set(at, stated);
                    taken.add(stated.start);
                }
                break;
            }
        }
    }

    for (const { at } of epochs) {
        if (pairs.has(at)) continue;
        // "2026-12-09 10:00:00 UTC (1796803200)": the date-time ends just before the number.
        const before = answer.slice(Math.max(0, at - 48), at);
        let stated: Stated | null = null;

        for (const candidate of before.matchAll(/\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d{1,3})?)?)?(?:\s*(?:UTC|Z|GMT))?/g)) {
            const start = at - before.length + (candidate.index ?? 0);
            const found = readDateTime(answer, start);

            if (found && !taken.has(found.start) && BETWEEN_BEFORE.test(answer.slice(found.end, at))) stated = found;
        }

        stated = usable(stated);
        if (stated) {
            pairs.set(at, stated);
            taken.add(stated.start);
        }
    }

    for (const { epoch, at, date } of epochs) {
        const stated = pairs.get(at);
        if (!stated || agrees(stated, date)) continue;

        const correct = rewrite(stated, date);
        edits.push({ start: stated.start, end: stated.end, replacement: correct, fix: { epoch, stated: stated.text.trim(), correct: correct.trim() } });
    }

    let text = answer;

    for (const edit of edits.sort((a, b) => b.start - a.start)) {
        text = `${text.slice(0, edit.start)}${edit.replacement}${text.slice(edit.end)}`;
    }

    return { text, fixes: edits.map((edit) => edit.fix).reverse() };
}

/** The line added under an answer whose Unix times were corrected. */
export function timestampNote(fixes: TimestampFix[]): string {
    if (fixes.length === 0) return "";
    const lines = fixes.slice(0, 6).map((fix) => `-# Corrected: Unix time ${fix.epoch} is ${fix.correct}, not ${fix.stated}.`);

    if (fixes.length > 6) lines.push(`-# …and ${fixes.length - 6} more Unix times.`);

    return `\n\n-# 🔎 ThreatIntel checked the Unix time conversions by arithmetic and corrected them:\n${lines.join("\n")}`;
}
