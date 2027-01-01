/**
 * The private parts of a URL path: a recipient's address, a reset or session
 * token, a JWT, an account's UUID (retest 2027-01-01, F12-F13). A link's
 * public part, the host and the path before the first such segment, is what
 * the intelligence services get by default; the rest stays here.
 */

const MAX_DECODE_PASSES = 3;
const MAX_SEGMENT = 2048;

/** Percent-decoding, a few passes at most (so %2540 becomes @); invalid sequences stay as they are. */
export function decodedSegment(segment: string): string {
    let out = segment.slice(0, MAX_SEGMENT);

    for (let pass = 0; pass < MAX_DECODE_PASSES && /%[0-9A-Fa-f]{2}/.test(out); pass += 1) {
        const next = out.replace(/(?:%[0-9A-Fa-f]{2})+/g, (seq) => {
            try {
                return new TextDecoder("utf-8", { fatal: true }).decode(Buffer.from(seq.replace(/%/g, ""), "hex"));
            } catch {
                return seq;
            }
        });

        if (next === out) break;
        out = next;
    }

    return out;
}

const EMAIL_LIKE = /[^\s/@＠]+\s*(?:@|＠|\(at\)|\[at\])\s*[^\s/@＠]+\.[^\s/@＠.]{2,}/i;
const UUID = /[0-9a-f]{8}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{12}/i;
const JWT = /^[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*$/;

/** Text from base64 or base64url, when the segment is that and decodes to mostly printable text. */
function base64Text(segment: string): string | null {
    const body = segment.replace(/=+$/, "");

    if (body.length < 12 || !/^[A-Za-z0-9+/_-]+$/.test(body) || (/[-_]/.test(body) && /[+/]/.test(body))) return null;

    const text = Buffer.from(body.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf8");
    const printable = [...text].filter((c) => c >= " " && c <= "~").length;

    return text.length >= 6 && printable / text.length >= 0.95 ? text : null;
}

/** A long random-looking token: letters and digits mixed, the way keys, reset codes and session ids are. */
function randomToken(segment: string): boolean {
    const body = segment.replace(/[._~-]/g, "");

    if (body.length < 20 || !/^[A-Za-z0-9]+$/.test(body)) return false;
    if (/^[0-9]+$/.test(body) || /^[A-Za-z]+$/.test(body)) return false;

    const digits = (body.match(/[0-9]/g) ?? []).length;
    let switches = 0;

    for (let i = 1; i < body.length; i += 1) {
        if (/[0-9]/.test(body[i]!) !== /[0-9]/.test(body[i - 1]!) || /[A-Z]/.test(body[i]!) !== /[A-Z]/.test(body[i - 1]!)) switches += 1;
    }

    return digits >= 3 && switches / body.length >= 0.25;
}

/** Whether one path segment, once decoded, holds something private. */
export function privateSegment(raw: string): boolean {
    if (!raw) return false;

    const segment = decodedSegment(raw);

    if (EMAIL_LIKE.test(segment) || UUID.test(segment) || JWT.test(segment) || randomToken(segment)) return true;
    // A hex id of 32 characters or more: a session or reset id as often as a file hash.
    if (/^[0-9a-f]{32,}$/i.test(segment)) return true;

    const decoded = base64Text(segment);

    return decoded !== null && (EMAIL_LIKE.test(decoded) || /(?:pass(?:word)?|token|secret|key)\s*[:=]/i.test(decoded));
}

/**
 * The path up to its first private segment, and how many segments were left
 * out. The path of a phishing kit (/wp-admin/reset/) stays; what identifies
 * the person it was sent to does not.
 */
export function publicPath(pathname: string): { path: string; removed: number } {
    const segments = pathname.split("/");
    const cut = segments.findIndex((segment, i) => i > 0 && privateSegment(segment));

    if (cut === -1) return { path: pathname, removed: 0 };

    const kept = segments.slice(0, cut).join("/");

    return { path: `${kept}/`, removed: segments.slice(cut).filter(Boolean).length };
}
