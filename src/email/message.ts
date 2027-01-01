import { createHash } from "node:crypto";

import { publicPath } from "../lookup/url-privacy.js";
import { organisationalDomain, splitHeaders, type Header } from "./headers.js";

/*
 * The body of a full email message (.eml), read locally: the links it
 * carries and the files attached to it. Nothing here touches the network.
 *
 * Hashes are only worth reporting if they are exact. An attachment is hashed
 * only when its base64 encoding arrived complete and intact from the original
 * file; text the model retyped, an attachment cut short because the message
 * was too large, and other encodings (whose line endings may have changed in
 * transit) are listed without a hash and say why.
 *
 * Links lose their query string and fragment before they are checked anywhere:
 * those often carry the recipient's address or a personal token.
 */

const MAX_DEPTH = 6;
const MAX_PARTS = 150;
const MAX_URLS = 20;
const MAX_ATTACHMENTS = 20;
const MAX_NAME = 100;

export type AttachmentInfo = {
    /** Written by the sender: untrusted text. */
    name: string | null;
    contentType: string;
    /** Decoded size in bytes, when known. */
    size: number | null;
    sha256: string | null;
    /** Why there is no hash, when there is none. */
    notHashed?: string;
    /** Executable, script, macro, disk-image, or double-extension file names. */
    risky?: string;
};

export type LinkMismatch = { shown: string; target: string };

export type MessageBody = {
    /** Distinct links, query and fragment removed, Safe Links unwrapped. */
    urls: string[];
    urlsOmitted: number;
    attachments: AttachmentInfo[];
    attachmentsOmitted: number;
    /** Links whose visible text names a different domain from where they go. */
    linkMismatches: LinkMismatch[];
    /** True when any of the message was not read, for either reason below, so some content may be missing (retest 2027-01-01, M06). */
    truncated: boolean;
    /** True when part of the message did not arrive: it was cut short for size. */
    tooLarge: boolean;
    /** Parts not read because they were nested too deep or past the part limit (audit P1-L). */
    unreadParts: number;
};

/** The header block and the rest, split at the first blank line. */
export function splitMessage(raw: string): { headerText: string; body: string } {
    const text = raw.replace(/\r\n?/g, "\n").replace(/^\n+/, "");
    const blank = text.indexOf("\n\n");

    return blank === -1 ? { headerText: text, body: "" } : { headerText: text.slice(0, blank), body: text.slice(blank + 2) };
}

/* ------------------------------ MIME headers ------------------------------ */

type ContentType = { type: string; params: Record<string, string> };

const MAX_PARAM_TEXT = 4000;
const MAX_PARAMS = 40;

/* Splits at semicolons outside quotes, in one pass: header values are the sender's text. */
function splitParams(value: string): string[] {
    const parts: string[] = [];
    let current = "";
    let quoted = false;

    for (let i = 0; i < value.length && parts.length < MAX_PARAMS; i++) {
        const c = value[i];

        if (quoted && c === "\\" && i + 1 < value.length) {
            current += c + value[++i];
            continue;
        }

        if (c === '"') quoted = !quoted;

        if (c === ";" && !quoted) {
            parts.push(current);
            current = "";
            continue;
        }

        current += c;
    }

    if (parts.length < MAX_PARAMS) parts.push(current);

    return parts;
}

/** Parses "type/subtype; a=b; c=\"d\"" including RFC 2231 encoded values. */
export function parseParams(value: string | null | undefined): ContentType {
    const [head, ...rest] = splitParams((value ?? "").slice(0, MAX_PARAM_TEXT));
    const params: Record<string, string> = {};

    for (const part of rest) {
        const match = part.trim().match(/^([A-Za-z0-9!#$%&'*+.^_`|~-]+)\s*=\s*(?:"((?:[^"\\]|\\.)*)"|([^\s;]*))/);

        if (!match) continue;

        let name = match[1].toLowerCase();
        let raw = match[2] !== undefined ? match[2].replace(/\\(.)/g, "$1") : match[3];

        // filename*=utf-8''na%20me (continuations are rare in attacks' favour; take the first piece)
        if (name.endsWith("*") || /\*\d+\*?$/.test(name)) {
            const base = name.replace(/\*\d*\*?$/, "");
            const encoded = raw.match(/^[^']*'[^']*'(.*)$/);

            try {
                raw = decodeURIComponent(encoded ? encoded[1] : raw);
            } catch {
                /* keep raw */
            }

            name = base;
            if (params[name] !== undefined) continue;
        }

        params[name] = raw;
    }

    return { type: head.trim().toLowerCase() || "text/plain", params };
}

const headerOf = (headers: Header[], name: string) => headers.find((h) => h.name === name)?.value ?? null;

/* -------------------------------- Decoding -------------------------------- */

/** Strict base64: the whole part must be valid, or no hash is given. */
function decodeBase64(text: string): Buffer | null {
    const clean = text.replace(/\s+/g, "");

    if (clean.length === 0 || clean.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(clean)) {
        return null;
    }

    return Buffer.from(clean, "base64");
}

function decodeQuotedPrintable(text: string): Buffer {
    const joined = text.replace(/=\n/g, "");
    const bytes: number[] = [];

    for (let i = 0; i < joined.length; i++) {
        const hex = joined[i] === "=" ? joined.slice(i + 1, i + 3) : "";

        if (/^[0-9A-Fa-f]{2}$/.test(hex)) {
            bytes.push(parseInt(hex, 16));
            i += 2;
        } else {
            const code = joined.charCodeAt(i);

            if (code < 0x80) {
                bytes.push(code);
            } else {
                bytes.push(...Buffer.from(joined[i], "utf8"));
            }
        }
    }

    return Buffer.from(bytes);
}

function decodeText(body: string, encoding: string, charset: string | undefined): string {
    let bytes: Buffer;

    if (encoding === "base64") {
        bytes = decodeBase64(body) ?? Buffer.alloc(0);
    } else if (encoding === "quoted-printable") {
        bytes = decodeQuotedPrintable(body);
    } else {
        return body;
    }

    try {
        return new TextDecoder(charset && /^(utf-?8|us-ascii)$/i.test(charset) ? "utf-8" : charset || "utf-8", { fatal: false }).decode(bytes);
    } catch {
        return bytes.toString("latin1");
    }
}

/* ---------------------------- Attachment names ---------------------------- */

const RISKY_EXTENSIONS = new Set(
    `exe scr com pif bat cmd ps1 psm1 vbs vbe js jse wsf wsh hta lnk msi msp dll cpl jar iso img vhd vhdx
    docm xlsm pptm dotm xltm xlam ppam one html htm shtml svg reg chm application appref-ms gadget scf url`.split(/\s+/).filter(Boolean),
);
const DOCUMENT_EXTENSIONS = new Set(["pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "jpg", "jpeg", "png", "gif", "rtf", "csv", "zip"]);

/** Printable and short: a file name is the sender's text. */
function cleanName(name: string | null | undefined): string | null {
    if (!name) return null;

    // Right-to-left overrides hide real extensions (invoice‮fdp.exe).
    const cleaned = name.replace(/[\u0000-\u001f\u007f​-‏‪-‮⁦-⁩]/g, "").trim();

    return cleaned ? cleaned.slice(0, MAX_NAME) : null;
}

export function riskOf(rawName: string | null): string | undefined {
    if (!rawName) return undefined;

    if (/[‪-‮⁦-⁩]/.test(rawName)) {
        return "the file name contains hidden direction characters that disguise its real extension";
    }

    const parts = rawName.toLowerCase().trim().split(".");
    const extension = parts.length > 1 ? parts[parts.length - 1] : "";
    const previous = parts.length > 2 ? parts[parts.length - 2] : "";

    if (RISKY_EXTENSIONS.has(extension) && DOCUMENT_EXTENSIONS.has(previous)) {
        return `double extension: looks like .${previous} but is .${extension}`;
    }

    if (RISKY_EXTENSIONS.has(extension)) {
        return `.${extension} files can run code or hide a link when opened`;
    }

    return undefined;
}

/* ---------------------------------- Links --------------------------------- */

const TEXT_URL = /\bhttps?:\/\/[^\s"'<>()[\]{}|\\^`]+/gi;
/* Attributes stop at the next "<", and anchor text at the next anchor, so no scan runs past the next tag. */
const HREF = /<a\b([^<>]{0,2000})>((?:(?!<\/?a\b)[\s\S]){0,2000}?)<\/a\s*>/gi;
const HREF_ATTR = /\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i;

function decodeEntities(text: string): string {
    return text
        .replace(/&#x([0-9a-f]{1,6});?/gi, (_m, hex: string) => safeChar(parseInt(hex, 16)))
        .replace(/&#(\d{1,7});?/g, (_m, dec: string) => safeChar(parseInt(dec, 10)))
        .replace(/&(amp|lt|gt|quot|apos|nbsp);/gi, (_m, name: string) => ({ amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: " " })[name.toLowerCase()] ?? "");
}

function safeChar(code: number): string {
    return Number.isFinite(code) && code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : "";
}

/** Microsoft Safe Links wraps every link; the real destination is its url parameter. */
function unwrap(url: URL): URL {
    if (/(^|\.)safelinks\.protection\.outlook\.com$/i.test(url.hostname)) {
        const inner = url.searchParams.get("url");

        try {
            if (inner && /^https?:\/\//i.test(inner)) return new URL(inner);
        } catch {
            /* keep the wrapper */
        }
    }

    return url;
}

/** scheme://host/path, without the query, fragment, credentials, or the path from a segment that names an address or carries a token. */
export function shareableUrl(raw: string): string | null {
    let url: URL;

    try {
        url = unwrap(new URL(raw.replace(/[.,;:!?)\]]+$/, "")));
    } catch {
        return null;
    }

    if (url.protocol !== "http:" && url.protocol !== "https:") return null;

    return `${url.protocol}//${url.host}${publicPath(url.pathname).path}`;
}

function hostOf(text: string): string | null {
    const match = text.match(/\b(?:https?:\/\/)?((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})\b/i);

    return match ? match[1].toLowerCase() : null;
}

/* --------------------------------- Parsing -------------------------------- */

type Collected = {
    urls: string[];
    attachments: AttachmentInfo[];
    linkMismatches: LinkMismatch[];
    truncated: boolean;
    parts: number;
    unread: number;
};

function collectLinks(text: string, html: boolean, into: Collected): void {
    const add = (raw: string) => {
        const url = shareableUrl(decodeEntities(raw.trim()));

        if (url && !into.urls.includes(url)) into.urls.push(url);
    };

    if (html) {
        for (const anchor of text.matchAll(HREF)) {
            const attr = anchor[1].match(HREF_ATTR);
            const href = attr ? attr[1] ?? attr[2] ?? attr[3] : null;

            if (!href || !/^\s*https?:/i.test(decodeEntities(href))) continue;

            add(href);

            // Visible text that names one site while the link goes to another.
            const shown = hostOf(decodeEntities(anchor[2].replace(/<[^<>]*>/g, " ")));
            const target = shareableUrl(decodeEntities(href.trim()));
            const targetHost = target ? new URL(target).hostname.toLowerCase() : null;

            if (shown && targetHost && organisationalDomain(shown) !== organisationalDomain(targetHost) && into.linkMismatches.length < 5) {
                into.linkMismatches.push({ shown, target: targetHost });
            }
        }

        // Links written as text inside the HTML, outside any tag.
        for (const match of decodeEntities(text.replace(/<[^<>]*>/g, " ")).matchAll(TEXT_URL)) add(match[0]);
        return;
    }

    for (const match of text.matchAll(TEXT_URL)) add(match[0]);
}

function walk(headerText: string, body: string, complete: boolean, depth: number, exact: boolean, into: Collected): void {
    into.parts += 1;

    // A part past the limits is counted, never dropped silently.
    if (depth > MAX_DEPTH || into.parts > MAX_PARTS) {
        into.unread += 1;
        return;
    }

    const headers = splitHeaders(`${headerText}\n`);
    const contentType = parseParams(headerOf(headers, "content-type"));
    const disposition = parseParams(headerOf(headers, "content-disposition"));
    const encoding = (headerOf(headers, "content-transfer-encoding") ?? "7bit").trim().toLowerCase();

    if (contentType.type.startsWith("multipart/") && contentType.params.boundary) {
        const delimiter = `--${contentType.params.boundary}`;
        const lines = body.split("\n");
        const segments: string[][] = [];
        let current: string[] | null = null;
        let closed = false;

        for (const line of lines) {
            const trimmed = line.replace(/[ \t]+$/, "");

            if (trimmed === `${delimiter}--`) {
                if (current) segments.push(current);
                current = null;
                closed = true;
                break;
            }

            if (trimmed === delimiter) {
                if (current) segments.push(current);
                current = [];
                continue;
            }

            current?.push(line);
        }

        if (current) segments.push(current);

        const ended = complete && closed;

        if (!ended) into.truncated = true;

        segments.forEach((segment, i) => {
            const part = splitMessage(segment.join("\n"));
            // Every part but an unclosed last one was followed by a delimiter, so it is whole.
            walk(part.headerText, part.body, ended || i < segments.length - 1, depth + 1, exact, into);
        });
        return;
    }

    if (contentType.type === "message/rfc822" && encoding !== "base64") {
        const inner = splitMessage(body);

        walk(inner.headerText, inner.body, complete, depth + 1, exact, into);
        return;
    }

    const rawName = disposition.params.filename ?? contentType.params.name ?? null;
    const isAttachment = disposition.type === "attachment" || rawName !== null || !/^(text\/(plain|html)|multipart\/)/.test(contentType.type);

    if (!isAttachment) {
        collectLinks(decodeText(body, encoding, contentType.params.charset), contentType.type === "text/html", into);
        return;
    }

    if (into.attachments.length >= MAX_ATTACHMENTS + 50) return;

    const name = cleanName(rawName);
    const info: AttachmentInfo = { name, contentType: contentType.type.slice(0, 100), size: null, sha256: null };
    const risk = riskOf(rawName);

    if (risk) info.risky = risk;

    if (!exact) {
        info.notHashed = "hashes are computed only from an attached .eml file, not from text relayed in chat";
    } else if (!complete) {
        info.notHashed = "the attachment arrived cut short (the message was too large), so a hash would be wrong";
    } else if (encoding !== "base64") {
        info.notHashed = `${encoding} attachments cannot be hashed exactly from text`;
    } else {
        const bytes = decodeBase64(body);

        if (bytes) {
            info.size = bytes.length;
            info.sha256 = createHash("sha256").update(bytes).digest("hex");
        } else {
            info.notHashed = "the attachment's encoding is damaged, so a hash would be wrong";
        }
    }

    into.attachments.push(info);
}

/**
 * Reads the body of a full message. exact says the text is the original file
 * as attached, not a copy relayed by the model; only then are hashes given.
 */
export function parseMessageBody(raw: string, exact: boolean): MessageBody {
    const { headerText, body } = splitMessage(raw);
    const into: Collected = { urls: [], attachments: [], linkMismatches: [], truncated: false, parts: 0, unread: 0 };

    walk(headerText, body, true, 0, exact, into);

    // Risky files first, so the cap never hides one.
    const attachments = [...into.attachments].sort((a, b) => Number(Boolean(b.risky)) - Number(Boolean(a.risky)));

    return {
        urls: into.urls.slice(0, MAX_URLS),
        urlsOmitted: Math.max(0, into.urls.length - MAX_URLS),
        attachments: attachments.slice(0, MAX_ATTACHMENTS),
        attachmentsOmitted: Math.max(0, attachments.length - MAX_ATTACHMENTS),
        linkMismatches: into.linkMismatches,
        truncated: into.truncated || into.unread > 0,
        tooLarge: into.truncated,
        unreadParts: into.unread,
    };
}

/** True when the text is a whole message with a body, not just a header block. */
export function hasBody(raw: string): boolean {
    return splitMessage(raw).body.trim().length > 0;
}
