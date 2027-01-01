import { readJsonLimited } from "./request-signal.js";

/*
 * Checks shared by the CVE sources. A source's answer is read within a size
 * cap and checked against the shape the source documents before any field is
 * used: an answer in the wrong shape is a failed check, never "no record".
 */

export const isRecord = (value: unknown): value is Record<string, unknown> =>
    typeof value === "object" && value !== null && !Array.isArray(value);

export const isCount = (value: unknown): value is number =>
    typeof value === "number" && Number.isInteger(value) && value >= 0;

/** Upper bounds per source, well above any real answer; a larger one is refused while downloading. */
export const SOURCE_MAX_BYTES = {
    NVD: 10_000_000,
    CISA_KEV: 30_000_000,
    EPSS: 2_000_000,
    OSV: 10_000_000,
    REDHAT: 10_000_000,
} as const;

/** Reads a source's JSON answer within its cap, or throws a fixed sentence naming the source. */
export async function readSourceJson(response: Response, source: keyof typeof SOURCE_MAX_BYTES, label: string): Promise<unknown> {
    const maxBytes = SOURCE_MAX_BYTES[source];
    const { body, tooLarge } = await readJsonLimited(response, maxBytes);

    if (tooLarge) {
        throw new Error(`${label}'s answer was larger than ${maxBytes / 1_000_000} MB and was not read.`);
    }

    if (body === null) {
        throw new Error(`${label} returned an unreadable answer.`);
    }

    return body;
}

const DATE = /^(\d{4})-(\d{2})-(\d{2})(?:T(\d{2}):(\d{2})(?::(\d{2})(?:\.\d{1,9})?)?(Z|[+-]\d{2}:?\d{2})?)?$/;

/* No CVE-era record predates this; a date after tomorrow (allowing for time zones) has not happened. */
const EARLIEST = Date.UTC(1988, 0, 1);
const AHEAD_MS = 2 * 24 * 60 * 60 * 1000;

/** A real calendar date or timestamp that has already happened: rejects 2026-02-30, 2026-13-01 and 2099-01-01. */
export function isPlausibleDate(value: unknown, now: number = Date.now()): value is string {
    if (typeof value !== "string") return false;

    const match = DATE.exec(value);

    if (!match) return false;

    const [year, month, day, hour = 0, minute = 0, second = 0] = match.slice(1, 7).map((part) => (part === undefined ? undefined : Number(part))) as number[];
    const calendar = new Date(Date.UTC(year, month - 1, day));

    if (calendar.getUTCFullYear() !== year || calendar.getUTCMonth() !== month - 1 || calendar.getUTCDate() !== day) return false;
    if (hour > 23 || minute > 59 || second > 60) return false;

    const time = calendar.getTime();

    return time >= EARLIEST && time <= now + AHEAD_MS;
}

/** A date field that, when present, must be plausible. */
export const isAbsentOrPlausibleDate = (value: unknown, now?: number): boolean =>
    value === undefined || value === null || isPlausibleDate(value, now);
