import { codeSpans } from "./repair.js";

const LINK = /(<)?\b(https?:\/\/[^\s<>()[\]`"']*[^\s<>()[\]`"'.,;:!?*_])(>)?/gi;

/**
 * Wraps every link in a reply in angle brackets, so Discord shows no preview.
 * A preview is a request Discord makes to the link: an injected instruction
 * could have the model write a link that carries conversation data to an
 * attacker's server (QA safeguard 4). The link still works when clicked. Code
 * is left as written.
 */
export function withoutLinkPreviews(text: string): string {
    const code = codeSpans(text);

    return text.replace(LINK, (match: string, open: string | undefined, url: string, close: string | undefined, offset: number) => {
        if ((open && close) || code.some(([start, end]) => offset >= start && offset < end)) return match;

        return `${open ?? ""}<${url}>${close ?? ""}`;
    });
}
