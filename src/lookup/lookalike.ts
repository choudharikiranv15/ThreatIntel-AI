import { domainToUnicode } from "node:url";

/*
 * Look-alike domains (SOC audit D14): a name that imitates a brand phishing
 * often impersonates. Decided from the name alone, locally, with nothing sent
 * anywhere, so the result is always worded as an inference, never as a
 * provider's finding. Four patterns, strongest first:
 *   - characters from another alphabet that look like Latin letters (IDN);
 *   - look-alike substitutions: 0 for o, 1 or l for i, rn for m, vv for w;
 *   - one character changed, missing, added or swapped;
 *   - the brand's name used in a domain the brand does not own.
 * The brand's own domains, and their subdomains, are never flagged.
 */

export type Lookalike = {
    domain: string;
    brand: string;
    /** How the name imitates the brand. */
    how: string;
    /** Some of the brand's own domains, for comparison. */
    official: string[];
    statement: string;
};

type Brand = { name: string; labels: string[]; domains: string[] };

/** Brands phishing commonly imitates. Labels are what an imitation copies; domains are the brand's own. */
export const BRANDS: Brand[] = [
    {
        name: "Microsoft",
        labels: ["microsoft", "microsoftonline", "microsoft365", "office365", "outlook", "sharepoint", "onedrive", "hotmail"],
        domains: ["microsoft.com", "microsoftonline.com", "office.com", "office365.com", "microsoft365.com", "outlook.com", "live.com", "sharepoint.com", "onedrive.com", "hotmail.com", "onmicrosoft.com", "windowsupdate.com", "azure.com", "msn.com", "bing.com", "skype.com"],
    },
    { name: "Google", labels: ["google", "gmail"], domains: ["google.com", "gmail.com", "googleusercontent.com", "googleapis.com", "gstatic.com", "youtube.com"] },
    { name: "Apple", labels: ["apple", "icloud", "appleid"], domains: ["apple.com", "icloud.com", "me.com"] },
    { name: "Amazon", labels: ["amazon", "amazonaws"], domains: ["amazon.com", "amazonaws.com", "amazon.co.uk", "amazon.de", "amazon.in", "awsstatic.com"] },
    { name: "PayPal", labels: ["paypal"], domains: ["paypal.com", "paypal.me", "paypalobjects.com"] },
    { name: "Okta", labels: ["okta"], domains: ["okta.com", "oktacdn.com", "okta-emea.com", "oktapreview.com"] },
    { name: "DocuSign", labels: ["docusign"], domains: ["docusign.com", "docusign.net"] },
    { name: "Adobe", labels: ["adobe"], domains: ["adobe.com", "adobelogin.com", "acrobat.com"] },
    { name: "Dropbox", labels: ["dropbox"], domains: ["dropbox.com", "dropboxusercontent.com"] },
    { name: "LinkedIn", labels: ["linkedin"], domains: ["linkedin.com", "licdn.com"] },
    { name: "Meta", labels: ["facebook", "instagram", "whatsapp"], domains: ["facebook.com", "fb.com", "instagram.com", "whatsapp.com", "whatsapp.net", "meta.com"] },
    { name: "Cisco", labels: ["cisco", "webex"], domains: ["cisco.com", "webex.com"] },
    { name: "Salesforce", labels: ["salesforce"], domains: ["salesforce.com", "force.com"] },
    { name: "GitHub", labels: ["github"], domains: ["github.com", "githubusercontent.com"] },
];

/** Services where anyone can create a site under the service's domain. */
const SHARED_HOSTS = [
    "azurewebsites.net", "blob.core.windows.net", "web.core.windows.net", "github.io", "web.app", "firebaseapp.com", "pages.dev", "workers.dev",
    "netlify.app", "vercel.app", "herokuapp.com", "glitch.me", "blogspot.com", "wixsite.com", "weebly.com", "000webhostapp.com", "ngrok.io", "ngrok-free.app",
];

/** Words a phishing name adds to a brand without a hyphen ("microsoftsupport"). */
const BAIT = /^(?:login|logon|signin|secure|security|support|account|accounts|verify|verification|update|service|services|help|helpdesk|mail|online|auth|portal|team|billing|docs|drive|share|password|reset|alert|notice|desk|id|web|app|office)$/;

/** Brand names that are also ordinary words: on their own they say nothing, only next to a bait word. */
const COMMON_WORDS = new Set(["apple", "amazon", "outlook", "adobe", "cisco", "dropbox"]);

/* Letters from other alphabets that look like Latin ones. */
const CONFUSABLE: Record<string, string> = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "һ": "h", "ӏ": "l", "ԛ": "q", "ԝ": "w",
    "ο": "o", "α": "a", "ν": "v", "ι": "i", "κ": "k", "ρ": "p", "τ": "t", "υ": "u", "ε": "e", "ɡ": "g", "ɩ": "i", "ı": "i",
};

/* Look-alike substitutions: digits for letters, i and l as one letter, then rn for m and vv for w. */
const SUBSTITUTIONS: Array<[RegExp, string]> = [[/0/g, "o"], [/[1il]/g, "l"], [/3/g, "e"], [/4/g, "a"], [/5/g, "s"], [/7/g, "t"], [/8/g, "b"], [/9/g, "g"], [/rn/g, "m"], [/vv/g, "w"]];

const skeleton = (text: string): string => SUBSTITUTIONS.reduce((s, [from, to]) => s.replace(from, to), text);

/** Latin letters for look-alike characters from other alphabets, and accents removed. */
function latin(text: string): string {
    return [...text.normalize("NFD").replace(/[\u0300-\u036f]/g, "")].map((ch) => CONFUSABLE[ch] ?? ch).join("");
}

/** Optimal string alignment distance, stopping early above 1. */
function withinOne(a: string, b: string): boolean {
    if (a === b || Math.abs(a.length - b.length) > 1) return a === b;
    const d: number[][] = Array.from({ length: a.length + 1 }, (_, i) => [i, ...Array(b.length).fill(0)]);
    for (let j = 1; j <= b.length; j++) d[0][j] = j;
    for (let i = 1; i <= a.length; i++) {
        for (let j = 1; j <= b.length; j++) {
            const cost = a[i - 1] === b[j - 1] ? 0 : 1;
            d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost);
            if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + 1);
        }
    }
    return d[a.length][b.length] <= 1;
}

const under = (domain: string, parent: string) => domain === parent || domain.endsWith(`.${parent}`);

/** The registered part of a name, approximately: the last two labels, or three under a two-letter country code's second level. */
function registered(domain: string): string {
    const labels = domain.split(".");
    const n = /^(?:co|com|net|org|gov|ac|edu)$/.test(labels.at(-2) ?? "") && (labels.at(-1) ?? "").length === 2 ? 3 : 2;
    return labels.slice(-n).join(".");
}

/** Differing characters of two equal-length words, as "0 for o". */
function swaps(token: string, label: string): string {
    if (token.length !== label.length) return `look-alike characters for "${label}"`;
    const pairs = [...token].map((ch, i) => (ch !== label[i] ? `${ch} for ${label[i]}` : null)).filter(Boolean);
    return [...new Set(pairs)].join(", ");
}

/** The host of a domain or URL, lowercased, or null. */
function hostOf(value: string): string | null {
    let host = value.trim().toLowerCase().replace(/\[\.\]|\(\.\)|\{\.\}/g, ".");
    if (/^[a-z][a-z0-9+.-]*:\/\//.test(host)) {
        try {
            host = new URL(host).hostname;
        } catch {
            return null;
        }
    }
    host = host.replace(/\[\.\]|\(\.\)|\{\.\}/g, ".").replace(/\.$/, "");
    return /^[a-z0-9.-]+$/.test(host) && host.includes(".") && !/^[\d.]+$/.test(host) ? host : null;
}

/** Whether a domain or URL imitates a brand, and how; null when it does not, or when it is the brand's own. */
export function lookalikeOf(value: string, brands: Brand[] = BRANDS): Lookalike | null {
    const domain = hostOf(value);
    if (!domain) return null;

    const unicode = domain.split(".").some((label) => label.startsWith("xn--")) ? domainToUnicode(domain) : domain;
    const labels = unicode.split(".");
    const tokens = labels.slice(0, -1).flatMap((label) => label.split("-")).filter((t) => t.length > 0 && t !== "www");
    const reg = registered(domain);
    const host = SHARED_HOSTS.find((h) => under(domain, h));
    const bait = tokens.some((t) => BAIT.test(t));

    for (const brand of brands) {
        if (brand.domains.some((own) => under(domain, own))) continue;

        const result = (how: string): Lookalike => {
            const official = brand.domains.slice(0, 3);
            return {
                domain,
                brand: brand.name,
                how,
                official,
                statement: `${domain} looks like an imitation of ${brand.name}: ${how}. ${brand.name}'s own domains include ${official.join(", ")}. This is inferred from the name alone, not reported by any source.`,
            };
        };

        for (const token of tokens) {
            const plain = latin(token);

            for (const label of brand.labels) {
                if (plain !== token && (plain === label || skeleton(plain) === skeleton(label))) {
                    return result(`"${token}" uses letters from another alphabet that look like "${label}"${unicode !== domain ? ` (encoded as ${domain})` : ""}`);
                }

                if (token !== label && skeleton(token) === skeleton(label)) {
                    return result(`"${token}" uses ${swaps(token, label)}`);
                }

                if (label.length >= 6 && token.length >= 6 && token !== label && withinOne(token, label)) {
                    return result(`"${token}" is one character away from "${label}"`);
                }
            }
        }

        // The brand's name as a whole word first ("microsoftonline"), then joined to a bait word ("microsoftsupport").
        const uses = tokens.flatMap((token) => brand.labels.map((label) => ({ token, label })));
        const named = uses.find(({ token, label }) => token === label && ((label.length >= 6 && !COMMON_WORDS.has(label)) || bait))
            ?? uses.find(({ token, label }) => token !== label && label.length >= 5 && (token.startsWith(label) ? BAIT.test(token.slice(label.length)) : token.endsWith(label) && BAIT.test(token.slice(0, -label.length))));

        if (named) {
            return result(host
                ? `it uses the name "${named.label}" on ${host}, a hosting service where anyone can create a site`
                : `it uses the name "${named.label}" in a domain registered as ${reg}, which ${brand.name} does not own`);
        }
    }

    return null;
}
