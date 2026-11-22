/*
 * HTML helpers for text from feed sources, which may be broken or hostile.
 * Each runs in linear time: they execute inside the gateway, where a slow
 * parse would stall every conversation, not just the feed.
 */

/**
 * Removes whole elements such as script and style, contents included. An
 * element left unclosed runs to the end of the text, as it does in a browser.
 */
export function removeBlocks(html: string, tags: string[]): string {
    const lower = html.toLowerCase();
    const opener = new RegExp(`<(${tags.join("|")})\\b`, "gi");
    let out = "";
    let position = 0;

    for (;;) {
        opener.lastIndex = position;
        const match = opener.exec(html);

        if (!match) break;

        out += html.slice(position, match.index) + " ";

        const closer = lower.indexOf(`</${match[1].toLowerCase()}`, match.index + match[0].length);

        if (closer === -1) return out;

        const end = lower.indexOf(">", closer);

        position = end === -1 ? html.length : end + 1;
    }

    return out + html.slice(position);
}
