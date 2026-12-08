import { codeSpans } from "./repair.js";

const LINK = /(<)?\b(https?:\/\/[^\s<>()[\]`"']*[^\s<>()[\]`"'.,;:!?*_])(>)?/gi;

/* A markdown link whose label is the address itself: [url](url), either side already wrapped or not. */
const SELF_LABELLED = /\[\s*<?(https?:\/\/[^\s<>[\]]+?)>?\s*\]\(\s*<?(https?:\/\/[^\s<>()]+)>?\s*\)/gi;

const sameAddress = (a: string, b: string) => a.replace(/\/$/, "") === b.replace(/\/$/, "");

/**
 * Wraps every link in a reply in angle brackets, so Discord shows no preview.
 * A preview is a request Discord makes to the link: an injected instruction
 * could have the model write a link that carries conversation data to an
 * attacker's server (QA safeguard 4). The link still works when clicked. Code
 * is left as written.
 */
export function withoutLinkPreviews(input: string): string {
    // [url](url) would show as [<url>](<url>): one wrapped link says the same.
    const labelled = codeSpans(input);
    const text = input.replace(SELF_LABELLED, (match: string, label: string, target: string, offset: number) =>
        labelled.some(([start, end]) => offset >= start && offset < end) || !sameAddress(label, target) ? match : `<${target}>`,
    );
    const code = codeSpans(text);

    return text.replace(LINK,(match: string, open: string | undefined, url: string, close: string | undefined, offset: number) => {
        if ((open && close) || code.some(([start, end]) => offset >= start && offset < end)) return match;

        return `${open ?? ""}<${url}>${close ?? ""}`;
    });
}
