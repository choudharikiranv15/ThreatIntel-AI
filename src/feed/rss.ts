import { removeBlocks } from "./html.js";
/*
 * A small RSS 2.0 and Atom reader for the advisory feeds this plugin uses. It
 * reads only item-level title, link, id, dates, description, full text
 * (content:encoded), categories, and attributes, and never evaluates markup.
 */

export type FeedEntry = {
    title: string;
    link: string;
    id: string;
    /** ISO time, or null when the feed gives none or an unreadable one. */
    published: string | null;
    updated: string | null;
    /** The entry body as published: usually HTML. */
    html: string;
    /** The full article (RSS content:encoded), when the feed carries it; empty otherwise. Capped. */
    fullHtml: string;
    /** The entry's categories as the feed names them (RSS <category>, Atom term). Capped. */
    categories: string[];
    attributes: Record<string, string>;
};

/* A full article in a feed is at most this long; a longer one is cut, not refused. */
export const FULL_HTML_LIMIT = 1_000_000;
const MAX_CATEGORIES = 20;
const CATEGORY_LENGTH = 80;

const NAMED_ENTITIES: Record<string, string> = {
    amp: "&",
    lt: "<",
    gt: ">",
    quot: '"',
    apos: "'",
    nbsp: " ",
};

export function decodeEntities(text: string): string {
    return text.replace(/&(#x[0-9a-f]+|#[0-9]+|[a-z]+);/gi, (whole, code: string) => {
        if (code[0] === "#") {
            const value = code[1] === "x" || code[1] === "X"
                ? Number.parseInt(code.slice(2), 16)
                : Number.parseInt(code.slice(1), 10);

            return Number.isFinite(value) && value > 0 && value <= 0x10ffff
                ? String.fromCodePoint(value)
                : whole;
        }

        return NAMED_ENTITIES[code.toLowerCase()] ?? whole;
    });
}

/** Text of an element's content: CDATA kept verbatim, entities decoded otherwise. */
function contentOf(raw: string): string {
    const cdata = raw.match(/^\s*<!\[CDATA\[([\s\S]*?)\]\]>\s*$/);

    return cdata ? cdata[1] : decodeEntities(raw);
}

function element(block: string, name: string): { content: string; attributes: string } | null {
    // Stops at the next opener of the same element, so an unclosed one is not rescanned to the end.
    const pattern = new RegExp(`<${name}(\\s[^<>]*)?(?:/>|>((?:(?!<${name}\\b)[\\s\\S])*?)</${name}>)`, "i");
    const match = block.match(pattern);

    return match ? { content: match[2] ?? "", attributes: match[1] ?? "" } : null;
}

function attributesOf(text: string): Record<string, string> {
    const attributes: Record<string, string> = {};

    for (const match of text.matchAll(/([\w:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')/g)) {
        attributes[match[1]] = decodeEntities(match[2] ?? match[3] ?? "");
    }

    return attributes;
}

function isoTime(text: string | undefined): string | null {
    if (!text) {
        return null;
    }

    let value = text.trim();

    // CISA writes two-digit years ("Thu, 12 Nov 26 12:00:00 +0000").
    value = value.replace(/^(\w{3},\s+\d{1,2}\s+\w{3}\s+)(\d{2})(\s)/, "$120$2$3");
    // MSRC writes "Z" as an RFC 822 zone ("22:46:06 Z").
    value = value.replace(/\s+Z$/, " +0000");
    // Cisco writes "2026-11-13 20:41:37.0" with no zone; it is UTC.
    value = value.replace(/^(\d{4}-\d{2}-\d{2})\s+(\d{2}:\d{2}:\d{2})(\.\d+)?$/, "$1T$2Z");

    const time = Date.parse(value);

    return Number.isNaN(time) ? null : new Date(time).toISOString();
}

function categoriesOf(block: string): string[] {
    const names: string[] = [];

    for (const match of block.matchAll(/<category(\s[^<>]*)?(?:\/>|>([\s\S]*?)<\/category>)/gi)) {
        const name = (contentOf(match[2] ?? "").trim() || attributesOf(match[1] ?? "").term || "").replace(/\s+/g, " ").trim().slice(0, CATEGORY_LENGTH);

        if (name && !names.includes(name)) names.push(name);
        if (names.length >= MAX_CATEGORIES) break;
    }

    return names;
}

export function parseFeed(xml: string): FeedEntry[] {
    const blocks = [
        ...xml.matchAll(/<item(\s[^<>]*)?>((?:(?!<item\b)[\s\S])*?)<\/item>/gi),
        ...xml.matchAll(/<entry(\s[^<>]*)?>((?:(?!<entry\b)[\s\S])*?)<\/entry>/gi),
    ];

    return blocks.map((match) => {
        const block = match[2];
        const title = contentOf(element(block, "title")?.content ?? "").replace(/\s+/g, " ").trim();

        // RSS: <link>url</link>. Atom: <link rel="alternate" href="url"/>.
        const linkElement = element(block, "link");
        let link = contentOf(linkElement?.content ?? "").trim();

        if (!link && linkElement) {
            // An Atom entry can carry several links (comments feeds, edit, self). The
            // article is rel="alternate", which is also what a link without rel means.
            const links = [...block.matchAll(/<link(\s[^<>]*?)\/?>/gi)].map((m) => attributesOf(m[1]));
            const article = links.find((a) => a.href && (a.rel === undefined || a.rel === "alternate"));

            link = (article ?? links.find((a) => a.href))?.href ?? attributesOf(linkElement.attributes).href ?? "";
        }

        const id = contentOf(element(block, "guid")?.content ?? element(block, "id")?.content ?? "").trim() || link;
        const body = element(block, "description") ?? element(block, "content") ?? element(block, "summary");

        return {
            title,
            link,
            id,
            published: isoTime(
                contentOf(element(block, "pubDate")?.content ?? element(block, "published")?.content ?? ""),
            ),
            updated: isoTime(contentOf(element(block, "updated")?.content ?? "")),
            html: contentOf(body?.content ?? ""),
            fullHtml: contentOf(element(block, "content:encoded")?.content ?? "").slice(0, FULL_HTML_LIMIT),
            categories: categoriesOf(block),
            attributes: attributesOf(match[1] ?? ""),
        };
    });
}

/** Plain text from HTML: tags removed, entities decoded, whitespace collapsed. */
export function htmlToText(html: string): string {
    return decodeEntities(
        removeBlocks(html, ["script", "style"])
            .replace(/<br\s*\/?>|<\/(p|div|li|tr|td|th|h[1-6])>/gi, "\n")
            .replace(/<[^<>]+>/g, " "),
    )
        .replace(/[ \t ]+/g, " ")
        .replace(/\s*\n\s*/g, "\n")
        .trim();
}
