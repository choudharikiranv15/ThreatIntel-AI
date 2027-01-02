import { statedTechniques } from "../attack/attack.js";
import type { CisaKevCatalog } from "../sources/cisa-kev.js";
import { fetchWithRetry, MONITOR_RETRY, readTextLimited, type RetryPolicy } from "../sources/request-signal.js";
import { extractIocs, extractIocsFromIndicatorFile, finalizeIocs, indicatorFileLinks } from "./iocs.js";
import { htmlToText, parseFeed, type FeedEntry } from "./rss.js";
import { RESEARCH_SOURCES, type FeedSourceId, type Ioc, type RawItem, type Severity } from "./types.js";

/*
 * One adapter per source. Each turns the source's own format into RawItems and
 * reports only what the source states: no product, link, or indicator is
 * inferred. A source that fails throws, and the cycle records it on its own.
 */

const TEXT_LIMIT = 30_000;
const HTML_LIMIT = 1_000_000;

const CVE = /\bCVE-\d{4}-\d{4,}\b/g;

export function cvesIn(text: string): string[] {
    return [...new Set((text.match(CVE) ?? []).map((cve) => cve.toUpperCase()))];
}

/* ------------------------------- Severity ------------------------------- */

function fromScore(score: number): Severity {
    if (score >= 9) return "critical";
    if (score >= 7) return "high";
    if (score >= 4) return "medium";
    if (score > 0) return "low";
    return "unknown";
}

function fromWord(word: string | undefined): Severity {
    const value = word?.toLowerCase();

    return value === "critical" || value === "high" || value === "medium" || value === "low"
        ? value
        : "unknown";
}

/** The highest severity the source states, by word label or CVSS score. */
export function severityIn(text: string): Severity {
    const label = text.match(/\b(?:Severity|Security Impact Rating|Max(?:imum)? Severity Rating)\s*:?\s*(Critical|High|Medium|Moderate|Low)\b/i);
    const scores = [
        // "CVSS v3.1 Base Score: 9.8". A number followed by "/" is a vector's version, not a score.
        ...[...text.matchAll(/\bCVSS\s*(?:v?\d(?:\.\d)?)?\s*(?:Base\s*)?(?:Score)?\s*[:=]?\s*(?:of\s*)?(\d{1,2}\.\d)\b(?![\d.]*\/)/gi)].map((match) => match[1]),
        // CISA ICS tables: "CVSS Version / Base Score / Base Severity / Vector String / 3.1 / 9.8 / …".
        ...[...text.matchAll(/CVSS Version\s+Base Score\s+Base Severity\s+Vector String\s+[\d.]+\s+(\d{1,2}\.\d)\b/gi)].map((match) => match[1]),
    ]
        .map(Number)
        .filter((score) => score > 0 && score <= 10);

    const byScore = scores.length > 0 ? fromScore(Math.max(...scores)) : "unknown";
    const byLabel = fromWord(label?.[1] === "Moderate" ? "medium" : label?.[1]);

    const rank: Severity[] = ["unknown", "low", "medium", "high", "critical"];

    return rank.indexOf(byScore) >= rank.indexOf(byLabel) ? byScore : byLabel;
}

/* ------------------------------ Exploitation ----------------------------- */

const DENIED = [
    /\bno known public exploitation\b/i,
    /\bnot aware of any (?:public announcements or )?(?:malicious use|exploitation|active exploitation)\b/i,
    /\bnot (?:been |currently )?(?:known to (?:be|have been) )?(?:actively |publicly )?exploited\b/i,
    /\bno (?:evidence|indication|reports?) of (?:active |in-the-wild )?exploitation\b/i,
];

const REPORTED = [
    /\bexploited in the wild\b/i,
    // Google, in Chrome releases: "Google is aware that an exploit for CVE-2026-1234 exists in the wild."
    /\bexploits? for CVE-\d{4}-\d{4,7}(?:\s+and\s+CVE-\d{4}-\d{4,7})? exists? in the wild\b/i,
    /\bknown to be exploited\b/i,
    /\b(?:is|are|has been|have been) (?:actively )?exploited\b/i,
    /\bactive(?:ly)? exploit(?:ed|ation)\b/i,
    /\baware of (?:\w+ ){0,3}(?:exploitation|attacks?|malicious use)\b/i,
    /\bexploitation (?:has been|was) (?:observed|detected|reported)\b/i,
    /\blimited,? targeted (?:attacks?|exploitation)\b/i,
    // How news headlines say it. "Could exploit" describes capability, not an attack, and does not match.
    /\b(?:hackers?|attackers?|threat actors?|cybercriminals?|ransomware (?:gangs?|groups?|operators?)|state-sponsored hackers?|APT ?\d+) (?:are |have |have been |now |actively )?(?:exploit(?:s|ed|ing)?|weaponi[sz](?:e|es|ed|ing))\b/i,
    /\bexploited in (?:the wild|(?:zero-day )?attacks?)\b/i,
    /\bunder active (?:attack|exploitation)\b/i,
];

/**
 * What the source's own text claims. A denial wins: CISA ICS advisories carry
 * a standard "no known public exploitation" sentence, and "an attacker could
 * exploit" describes capability, not an attack.
 */
export function exploitationClaimIn(text: string): "reported" | "denied" | null {
    if (DENIED.some((pattern) => pattern.test(text))) {
        return "denied";
    }

    return REPORTED.some((pattern) => asserted(pattern, text)) ? "reported" : null;
}

// "could be exploited in the wild", "may have been exploited", "if exploited": possibility, not a report.
// Only in the same clause, just before: "which can allow RCE, is actively exploited" is a report.
const HEDGE = /\b(?:could|may|might|would|can|cannot|should|if|whether|unless|potentially|possibly|likely to|risk of)\b[^.!?\n,;:]{0,25}$/i;

/** Whether some match of the pattern is stated as fact rather than as a possibility. */
function asserted(pattern: RegExp, text: string): boolean {
    const global = new RegExp(pattern.source, pattern.flags.includes("g") ? pattern.flags : `${pattern.flags}g`);

    for (const match of text.matchAll(global)) {
        const before = text.slice(Math.max(0, (match.index ?? 0) - 60), match.index);
        if (!HEDGE.test(before) && !HEDGE.test(match[0].split(/\b(?:exploit|weaponi)/i)[0] ?? "")) return true;
    }

    return false;
}

/* -------------------------------- Helpers -------------------------------- */

function item(
    source: FeedSourceId,
    itemKey: string,
    fields: Partial<RawItem> & Pick<RawItem, "title" | "url">,
): RawItem {
    const text = (fields.text ?? "").slice(0, TEXT_LIMIT);
    const all = `${fields.title}\n${text}`;

    return {
        source,
        itemKey,
        publishedAt: null,
        cves: cvesIn(all),
        severity: severityIn(all),
        // A news headline is often the only place the article says "exploited".
        exploitationClaim: exploitationClaimIn(fields.news ? all : text),
        products: [],
        platforms: [],
        sectors: [],
        iocs: [],
        kevListed: false,
        ...fields,
        text,
    };
}

/** Drops tracking parameters and fragments that make one page look like many. */
export function canonicalUrl(url: string): string {
    try {
        const parsed = new URL(url.trim());

        parsed.hash = parsed.hash.startsWith("#gcp-") ? parsed.hash : "";

        for (const key of [...parsed.searchParams.keys()]) {
            if (/^(utm_|vs_)/i.test(key)) {
                parsed.searchParams.delete(key);
            }
        }

        return parsed.toString();
    } catch {
        return url.trim();
    }
}

function lastPathSegment(url: string): string {
    return new URL(url).pathname.replace(/\/+$/, "").split("/").pop() ?? url;
}

/* -------------------------------- Adapters ------------------------------- */

export function parseKev(catalog: CisaKevCatalog, since: Date): RawItem[] {
    return (catalog.vulnerabilities ?? [])
        .filter((entry) => entry.cveID && entry.dateAdded && new Date(`${entry.dateAdded}T00:00:00Z`) >= since)
        .map((entry) => {
            const cve = entry.cveID!.toUpperCase();
            // The catalog's notes usually start with the vendor's advisory link.
            const vendorLink = entry.notes?.match(/https?:\/\/[^\s;]+/)?.[0];
            const product = [entry.vendorProject, entry.product].filter(Boolean).join(" ");

            return item("cisa-kev", `kev:${cve}`, {
                title: `${cve} ${entry.vulnerabilityName ?? ""}`.trim(),
                url: vendorLink ?? `https://nvd.nist.gov/vuln/detail/${cve}`,
                publishedAt: new Date(`${entry.dateAdded}T00:00:00Z`).toISOString(),
                text: [
                    entry.shortDescription,
                    entry.knownRansomwareCampaignUse === "Known" ? "Known to be used in ransomware campaigns." : "",
                ].join(" "),
                cves: [cve],
                severity: "unknown",
                products: product ? [product] : [],
                kevListed: true,
                exploitationClaim: null,
            });
        });
}

function parseCisa(source: "cisa-advisories" | "cisa-ics", entries: FeedEntry[]): RawItem[] {
    return entries
        // KEV additions are covered by the catalog itself.
        .filter((entry) => !/\bAdds? .*Known Exploited Vulnerabilit/i.test(entry.title))
        .map((entry) => {
            const html = entry.html.slice(0, HTML_LIMIT);
            const text = htmlToText(html);
            const sectors = text.match(/critical infrastructure sectors?\s*:?\s*([^\n]+?)(?:\s+Countries\/Areas Deployed|\n|$)/i)?.[1];
            const ics = /\/ics-(?:advisories|medical-advisories)\//.test(entry.link);

            return item(source, `cisa:${lastPathSegment(entry.link)}`, {
                title: entry.title,
                url: canonicalUrl(entry.link),
                publishedAt: entry.published ?? entry.updated,
                text,
                products: ics ? [entry.title] : [],
                sectors: sectors ? sectors.split(/\s*,\s*/).map((sector) => sector.trim()).filter(Boolean) : [],
                iocs: extractIocs(html, canonicalUrl(entry.link)),
            });
        });
}

function parseMsrc(entries: FeedEntry[]): RawItem[] {
    return entries
        // Only first publications; later revisions are mostly informational edits.
        .filter((entry) => /^1\.0+$/.test(entry.attributes.Revision ?? ""))
        .map((entry) =>
            item("msrc", `msrc:${entry.id}`, {
                title: entry.title,
                url: canonicalUrl(entry.link),
                publishedAt: entry.published,
                text: htmlToText(entry.html),
                products: [entry.title.replace(CVE, "").trim()].filter(Boolean),
                platforms: ["Microsoft"],
            }),
        );
}

type VendorSource = "paloalto" | "fortinet" | "cisco" | "aws" | "gcp" | "splunk" | "okta" | "connectwise" | "chrome";

/* FortiGuard is the advisories' publisher and FortiCare a support plan, not affected products. */
const NOT_FORTINET_PRODUCTS = new Set(["FortiGuard", "FortiCare"]);

/** Fortinet product names in an advisory (FortiOS, FortiProxy, FortiClientEMS...), each once, at most eight. */
export function fortinetProductsIn(text: string): string[] {
    const names = text.match(/\bForti[A-Z][A-Za-z]{1,20}\b/g) ?? [];
    return [...new Set(names.filter((name) => !NOT_FORTINET_PRODUCTS.has(name)))].slice(0, 8);
}

const VENDOR_NAMES: Record<VendorSource, string> = {
    paloalto: "Palo Alto Networks",
    fortinet: "Fortinet",
    cisco: "Cisco",
    aws: "AWS",
    gcp: "Google Cloud",
    splunk: "Splunk",
    okta: "Okta",
    connectwise: "ConnectWise",
    chrome: "Google Chrome",
};

/*
 * Chrome Releases also announces Dev, Beta, Android and ChromeOS builds. The
 * desktop Stable and Extended Stable updates are the ones that list security
 * fixes, and say when "an exploit … exists in the wild".
 */
const OKTA_DEVELOPER_LIBRARY = /\bSDKs?\b|\blibrar(?:y|ies)\b/i;

const CHROME_SECURITY_RELEASE = /^\s*(?:Stable Channel Update for Desktop|Extended Stable Update for Desktop)\s*$/i;

function parseVendor(
    source: VendorSource,
    entries: FeedEntry[],
): RawItem[] {
    return entries.map((entry) => {
        let url = canonicalUrl(entry.link);
        const text = htmlToText(entry.html);

        if (source === "aws") {
            // The feed links to an RSS redirect; the bulletin itself is linked in the body.
            url = canonicalUrl(entry.html.match(/https:\/\/aws\.amazon\.com\/security\/security-bulletins\/[^"'<\s]+/)?.[0] ?? url);
        }

        if (source === "cisco") {
            url = canonicalUrl(entry.id.startsWith("http") ? entry.id : url);
        }

        if (source === "chrome") {
            // The feed links its posts over http; the blog serves them over https.
            url = url.replace(/^http:\/\/chromereleases\.googleblog\.com\//i, "https://chromereleases.googleblog.com/");
        }

        // Chrome Releases reuses a slug every month ("stable-channel-update-for-desktop.html"): keep the date path.
        const key = source === "gcp" ? entry.title : source === "chrome" ? new URL(url).pathname.replace(/^\/+/, "") : lastPathSegment(url);

        // Palo Alto titles are "CVE-… PAN-OS: Title (Severity: X)".
        const product = source === "paloalto"
            ? entry.title.replace(CVE, "").match(/^\s*([^:]+):/)?.[1]?.trim()
            : undefined;

        // Fortinet titles name the flaw only ("Out-of-bound write"); the text names the
        // products ("... in FortiOS and FortiSASE bgp daemon"), so a product search finds them.
        const fortinetProducts = source === "fortinet" ? fortinetProductsIn(`${entry.title}\n${text}`) : [];

        // Google Cloud gives severity in a table cell of its own.
        const tableSeverity = source === "gcp"
            ? fromWord(entry.html.match(/<td\b[^<>]*>\s*(?:<p>)?\s*(Critical|High|Medium|Low)\s*(?:<\/p>)?\s*<\/td>/i)?.[1])
            : "unknown";

        return item(source, `${source}:${key}`, {
            title: entry.title,
            url,
            publishedAt: entry.published ?? entry.updated,
            text,
            ...(tableSeverity !== "unknown" ? { severity: tableSeverity } : {}),
            // Only Palo Alto states the product in a fixed place. For the others the
            // vendor is what the feed establishes; the title, shown as the heading,
            // carries the detail, and in-scope products are added when matched.
            products: [product ?? VENDOR_NAMES[source], ...fortinetProducts],
            platforms: source === "aws" ? ["AWS"] : source === "gcp" ? ["Google Cloud"] : [],
        });
    });
}

/*
 * Research articles. The feed gives a title and summary, which are all that is
 * used for scope matching: the article page also carries sidebars and related
 * posts whose words would match by accident. Indicators are added afterwards
 * from the article's own indicator section (see enrichResearchItem).
 */
function parseResearch(source: "dfir-report" | "unit42", entries: FeedEntry[]): RawItem[] {
    return entries
        .filter((entry) => /^https:\/\//.test(entry.link))
        .map((entry) => {
            const url = canonicalUrl(entry.link);

            return item(source, `${source}:${lastPathSegment(url)}`, {
                title: entry.title,
                url,
                publishedAt: entry.published ?? entry.updated,
                text: htmlToText(entry.html),
                research: true,
            });
        });
}

/*
 * Roundups, webinars and ranked product lists are not news of one threat: a
 * weekly recap names a dozen products and would duplicate the stories it
 * summarises (The Hacker News publishes "Recap" and "ThreatsDay" every week).
 */
const NOT_A_STORY = [
    /^\W*(?:weekly\s+)?recap\b/i,
    /^\W*threatsday\b/i,
    /\+\s*\d+\s+more stories\b/i,
    /\bwebinar\b/i,
    /^\W*top\s+\d+\s+best\b/i,
    // BleepingComputer's weekly and yearly roundups.
    /^\W*the week in ransomware\b/i,
    /\bbiggest\b[\w\s,'-]{0,60}\bstories of (?:\d{4}|the year)\b/i,
];

export function isNewsStory(title: string): boolean {
    return !NOT_A_STORY.some((pattern) => pattern.test(title));
}

/*
 * News reports. Title and summary only, as for research, and the article page
 * is never read: a news site retells others' findings, so its indicators would
 * be second-hand. The "The post … appeared first on …" footer and
 * BleepingComputer's closing "[...]" are dropped.
 */
function parseNews(source: "cybersecuritynews" | "thehackernews" | "bleepingcomputer", entries: FeedEntry[]): RawItem[] {
    return entries
        .filter((entry) => /^https:\/\//.test(entry.link) && isNewsStory(entry.title))
        .map((entry) => {
            const url = canonicalUrl(entry.link);
            const text = htmlToText(entry.html.replace(/<p>\s*The post[\s\S]*?appeared first on[\s\S]*?<\/p>/gi, "")).replace(/\s*\[(?:\.\.\.|…)\]\s*$/, "");

            return item(source, `${source}:${lastPathSegment(url)}`, {
                title: entry.title,
                url,
                publishedAt: entry.published ?? entry.updated,
                text,
                news: true,
            });
        });
}

/*
 * SOCRadar's blog (socradar.io) carries three kinds of post, told apart by the
 * feed's own category:
 *   Cyber Threat Intelligence  research: indicators and ATT&CK techniques are
 *       read from the full article in the feed, so no page is fetched.
 *   Dark Web  what actors claim on forums and markets: unverified, matched on
 *       the whole post because a weekly roundup names many targets, and posted
 *       only when it names one of our tools or log sources (owner's choice,
 *       2027-01-03: attacks also come through legitimate tools).
 *   Cyber News and anything else  news: title and summary only.
 * Every article advertises SOCRadar's products: the call-to-action boxes and
 * the "How Can SOCRadar Help" or "Powered by DarkMirror" section are removed
 * before anything is read, and the publisher's own name is masked, so an
 * advertisement cannot match a scope list.
 */
const SOCRADAR_HOST = "socradar.io";
const SOCRADAR_SELF = /\b(?:the\s+)?(?:SOCRadar|DarkMirror)(?:['’]s)?(?:™)?/gi;
// A box with the brand's red border, ending with its button link or its sign-up form.
const SOCRADAR_CTA = /<div\b[^>]*style="[^"]*#FF4562[^"]*"[^>]*>[\s\S]{0,6000}?(?:<\/a>|<\/form>)\s*<\/div>/gi;
const HEADING = /<h([1-6])\b[^>]*>([\s\S]*?)<\/h\1>/gi;

/** The article without its advertising: call-to-action boxes, and any section whose heading names the publisher. */
export function withoutSocradarPromotion(html: string): string {
    let clean = html.replace(SOCRADAR_CTA, " ");

    for (let pass = 0; pass < 10; pass++) {
        const promo = [...clean.matchAll(HEADING)].find((m) => /\b(?:SOCRadar|DarkMirror)/i.test(htmlToText(m[2])));

        if (!promo || promo.index === undefined) break;

        const level = Number(promo[1]);
        const rest = clean.slice(promo.index + promo[0].length);
        const next = rest.search(new RegExp(`<h[1-${level}]\\b`, "i"));

        clean = clean.slice(0, promo.index) + (next >= 0 ? rest.slice(next) : "");
    }

    return clean;
}

const maskSocradar = (text: string): string => text.replace(SOCRADAR_SELF, "the publisher");

export function parseSocradar(entries: FeedEntry[]): RawItem[] {
    const out: RawItem[] = [];

    for (const entry of entries) {
        let url: URL;

        try {
            url = new URL(entry.link);
        } catch {
            continue;
        }

        // Only articles on SOCRadar's own site, over https.
        if (url.protocol !== "https:" || (url.hostname !== SOCRADAR_HOST && !url.hostname.endsWith(`.${SOCRADAR_HOST}`)) || !isNewsStory(entry.title)) continue;

        const clean = canonicalUrl(url.toString());
        const categories = entry.categories.map((c) => c.toLowerCase());
        const article = withoutSocradarPromotion(entry.fullHtml);
        const summary = maskSocradar(htmlToText(entry.html));
        const fields = { title: entry.title, url: clean, publishedAt: entry.published ?? entry.updated };
        const key = `socradar:${lastPathSegment(clean)}`;

        if (categories.includes("dark web")) {
            out.push(item("socradar", key, { ...fields, text: maskSocradar(htmlToText(article)) || summary, darkWeb: true }));
        } else if (categories.includes("cyber threat intelligence")) {
            out.push(item("socradar", key, {
                ...fields,
                text: summary,
                iocs: finalizeIocs(extractIocs(article, clean)),
                attack: statedTechniques(`${entry.title}\n${htmlToText(article)}`).known.map((t) => t.id),
                research: true,
            }));
        } else {
            out.push(item("socradar", key, { ...fields, text: summary, news: true }));
        }
    }

    return out;
}

/*
 * SOC Prime's blog (socprime.com): write-ups of CVEs that retell the vendor's
 * advisory, with the ATT&CK techniques and hunting guidance SOC Prime adds.
 * Read as news: matched on the title and summary, since the article also
 * promotes SOC Prime's platform and its integrations with security tools,
 * which would match a scope list by accident. The techniques the article
 * names are kept for the post's ATT&CK section. No indicators are taken:
 * they would be second-hand, and its detection rules are on SOC Prime's
 * platform, not in the feed. A write-up of a CVE the vendor's own advisory
 * already covered is held back by the usual CVE check in selection.
 */
const SOCPRIME_HOST = "socprime.com";
const SOCPRIME_SELF = /\bSOC Prime(?:['’]s)?/gi;

export function parseSocprime(entries: FeedEntry[]): RawItem[] {
    const out: RawItem[] = [];

    for (const entry of entries) {
        let url: URL;

        try {
            url = new URL(entry.link);
        } catch {
            continue;
        }

        if (url.protocol !== "https:" || (url.hostname !== SOCPRIME_HOST && !url.hostname.endsWith(`.${SOCPRIME_HOST}`)) || !isNewsStory(entry.title)) continue;

        const clean = canonicalUrl(url.toString());
        const summary = htmlToText(entry.html.replace(/<p>\s*The post[\s\S]*?appeared first on[\s\S]*?<\/p>/gi, ""))
            .replace(/\s*The post\b[\s\S]{0,400}?appeared first on\s+SOC Prime\s*\.?\s*$/i, "")
            // The excerpt can end on a button's text ("Contact Sales") before its "[…]".
            .replace(/\s*(?:Contact Sales\s*)?\[(?:\.\.\.|…)\]\s*$/i, "")
            .replace(SOCPRIME_SELF, "the publisher");

        out.push(item("socprime", `socprime:${lastPathSegment(clean)}`, {
            title: entry.title,
            url: clean,
            publishedAt: entry.published ?? entry.updated,
            text: summary,
            attack: statedTechniques(`${entry.title}\n${htmlToText(entry.fullHtml || entry.html)}`).known.map((t) => t.id),
            news: true,
        }));
    }

    return out;
}

/*
 * Fluency Security's announcements (manual.ingext.io), a JSON Feed. Only
 * entries tagged as advisories or detection releases are attack content; the
 * rest is product news and is left out. The full article is in the feed, so
 * its indicators are read from it without fetching the page.
 */
const FLUENCY_TAGS = new Set(["advisory", "detections"]);
const FLUENCY_HOST = "manual.ingext.io";
const FLUENCY_SELF = /\bFluency(?:\s+(?:Security|SIEM|Ingext))?\b/gi;

type JsonFeedItem = { id?: unknown; url?: unknown; title?: unknown; date_published?: unknown; date_modified?: unknown; content_html?: unknown; summary?: unknown; tags?: unknown };

export function parseFluency(body: string): RawItem[] {
    let feed: { version?: unknown; items?: unknown };

    try {
        feed = JSON.parse(body) as typeof feed;
    } catch {
        throw new Error("the source did not return a feed");
    }

    if (typeof feed.version !== "string" || !feed.version.startsWith("https://jsonfeed.org/version/") || !Array.isArray(feed.items)) {
        throw new Error("the source did not return a feed");
    }

    const out: RawItem[] = [];

    for (const entry of (feed.items as JsonFeedItem[]).slice(0, 100)) {
        const tags = Array.isArray(entry.tags) ? entry.tags.filter((t): t is string => typeof t === "string").map((t) => t.toLowerCase()) : [];

        if (!tags.some((tag) => FLUENCY_TAGS.has(tag)) || typeof entry.title !== "string" || typeof entry.url !== "string") continue;

        let url: URL;

        try {
            url = new URL(entry.url);
        } catch {
            continue;
        }

        // Only articles on Fluency's own site, over https.
        if (url.protocol !== "https:" || url.hostname !== FLUENCY_HOST) continue;

        const html = typeof entry.content_html === "string" ? entry.content_html.slice(0, ARTICLE_LIMIT) : "";
        const published = typeof entry.date_published === "string" ? entry.date_published : typeof entry.date_modified === "string" ? entry.date_modified : null;
        const clean = canonicalUrl(url.toString());

        out.push(item("fluency", `fluency:${lastPathSegment(clean)}`, {
            title: entry.title.slice(0, 300),
            url: clean,
            publishedAt: published,
            // The publisher's own name is not a product the article is about.
            text: htmlToText(html).replace(FLUENCY_SELF, "the publisher"),
            iocs: finalizeIocs(extractIocs(html, clean)),
            attack: statedTechniques(`${entry.title}\n${htmlToText(html)}`).known.map((t) => t.id),
            research: true,
            subscribed: true,
        }));
    }

    return out;
}

const ARTICLE_LIMIT = 3_000_000;
/* Larger bodies are refused while downloading, before they reach memory or a parser. */
const MAX_BODY_BYTES = 8_000_000;
const MAX_REDIRECTS = 3;

/** An article link from a research feed: https, on the feed's own host or a subdomain of it. */
export function articleAllowed(source: FeedSourceId, target: URL): boolean {
    const feed = FEED_URLS[source as keyof typeof FEED_URLS];

    if (!feed || target.protocol !== "https:" || target.username || target.password || (target.port && target.port !== "443")) {
        return false;
    }

    const home = new URL(feed).hostname.toLowerCase();
    const host = target.hostname.toLowerCase();

    return host === home || host.endsWith(`.${home}`);
}

/* Indicator files are fetched from this one host, on the default https port and without credentials, under the one repository the parser trusts. */
export function indicatorFileAllowed(target: URL): boolean {
    return target.protocol === "https:" && !target.username && !target.password && (!target.port || target.port === "443") &&
        target.hostname === "raw.githubusercontent.com" && target.pathname.startsWith("/The-DFIR-Report/DFIR-Report-Indicators/");
}

export type TextFetcher = (url: string, kind?: "article" | "indicator-file") => Promise<string>;

/** Adds the indicators an article publishes: its indicator section, and any trusted indicator file it links. */
export async function enrichResearchItem(raw: RawItem, fetchText: TextFetcher): Promise<RawItem> {
    const html = (await fetchText(raw.url, "article")).slice(0, ARTICLE_LIMIT);
    const iocs: Ioc[] = extractIocs(html, raw.url);

    for (const link of indicatorFileLinks(html)) {
        iocs.push(...extractIocsFromIndicatorFile((await fetchText(link, "indicator-file")).slice(0, ARTICLE_LIMIT), link));
    }

    return { ...raw, iocs: finalizeIocs(iocs) };
}

/*
 * Splunk's and Okta's feeds state no severity, so every advisory would look
 * the same. Their advisory pages do: "Highest CVSSv3.1 Score: 7.5, High"
 * (Splunk), "CVSS v3 Score: 8.7" (Okta). The highest score stated becomes the
 * item's severity, and the CVEs the page lists are added. A page that states
 * no score leaves the severity unknown, as the feed had it.
 */
export const SCORED_PAGE_SOURCES: FeedSourceId[] = ["splunk", "okta"];

const CVSS_SCORE = /\bCVSS\s*(?:v?\s*[234](?:\.\d)?\s*)?(?:Base\s+)?Score\s*:?\s*(\d{1,2}(?:\.\d)?)/gi;
const MAX_PAGE_CVES = 50;

export function severityFromScore(score: number): Severity {
    return score >= 9 ? "critical" : score >= 7 ? "high" : score >= 4 ? "medium" : score > 0 ? "low" : "unknown";
}

/** The highest CVSS score an advisory page states, or null. */
export function highestCvssScore(html: string): number | null {
    let best: number | null = null;

    for (const match of htmlToText(html).matchAll(CVSS_SCORE)) {
        const score = Number(match[1]);

        if (score >= 0 && score <= 10 && (best === null || score > best)) best = score;
    }

    return best;
}

export async function enrichAdvisoryItem(raw: RawItem, fetchText: TextFetcher): Promise<RawItem> {
    const html = (await fetchText(raw.url, "article")).slice(0, ARTICLE_LIMIT);
    const score = highestCvssScore(html);
    const cves = [...new Set([...raw.cves, ...cvesIn(htmlToText(html))])].slice(0, MAX_PAGE_CVES);

    return { ...raw, cves, ...(score !== null && severityFromScore(score) !== "unknown" ? { severity: severityFromScore(score) } : {}) };
}

/* ------------------------------- Registry -------------------------------- */

export const FEED_URLS: Record<Exclude<FeedSourceId, "cisa-kev">, string> = {
    "cisa-advisories": "https://www.cisa.gov/cybersecurity-advisories/all.xml",
    "cisa-ics": "https://www.cisa.gov/cybersecurity-advisories/ics-advisories.xml",
    msrc: "https://api.msrc.microsoft.com/update-guide/rss",
    paloalto: "https://security.paloaltonetworks.com/rss.xml",
    fortinet: "https://filestore.fortinet.com/fortiguard/rss/ir.xml",
    cisco: "https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml",
    aws: "https://aws.amazon.com/security/security-bulletins/rss/feed/",
    // Where each feed is actually served, so no request depends on a redirect (checked 2027-01-01):
    // cloud.google.com moves this feed to docs.cloud.google.com.
    gcp: "https://docs.cloud.google.com/feeds/google-cloud-security-bulletins.xml",
    "dfir-report": "https://thedfirreport.com/feed/",
    unit42: "https://unit42.paloaltonetworks.com/feed/",
    splunk: "https://advisory.splunk.com/feed.xml",
    okta: "https://trust.okta.com/security-advisories.xml",
    connectwise: "https://www.connectwise.com/company/trust/security-bulletins/rss",
    // The blog's own feed address redirects, over plain http, to FeedBurner; this is the same feed over https.
    chrome: "https://feeds.feedburner.com/GoogleChromeReleases",
    cybersecuritynews: "https://cybersecuritynews.com/feed/",
    // The site's feed address redirects to FeedBurner, which serves the same feed.
    thehackernews: "https://feeds.feedburner.com/TheHackersNews",
    bleepingcomputer: "https://www.bleepingcomputer.com/feed/",
    socradar: "https://socradar.io/feed/",
    socprime: "https://socprime.com/blog/feed/",
    fluency: "https://manual.ingext.io/splash/feed.json",
};

/** Parses one source's feed document. Exported for tests with recorded feeds. */
export function parseSource(source: Exclude<FeedSourceId, "cisa-kev">, xml: string): RawItem[] {
    if (source === "fluency") return parseFluency(xml);

    const entries = parseFeed(xml);

    switch (source) {
        case "cisa-advisories":
        case "cisa-ics":
            return parseCisa(source, entries);
        case "msrc":
            return parseMsrc(entries);
        case "dfir-report":
        case "unit42":
            return parseResearch(source, entries);
        case "cybersecuritynews":
        case "thehackernews":
        case "bleepingcomputer":
            return parseNews(source, entries);
        case "socradar":
            return parseSocradar(entries);
        case "socprime":
            return parseSocprime(entries);
        case "chrome":
            return parseVendor(source, entries.filter((entry) => CHROME_SECURITY_RELEASE.test(entry.title)));
        case "okta":
            // Developer SDKs and libraries are for teams building apps, not the Okta services the SOC runs (owner's choice).
            return parseVendor(source, entries.filter((entry) => !OKTA_DEVELOPER_LIBRARY.test(entry.title)));
        default:
            return parseVendor(source, entries);
    }
}

/** Items published within the window. Undated items are kept, since their age is unknown. */
export function withinWindow(items: RawItem[], since: Date): RawItem[] {
    return items.filter((item) => !item.publishedAt || new Date(item.publishedAt) >= since);
}

export type SourceFetcher = (source: FeedSourceId) => Promise<RawItem[]>;

/** How long an article's indicators are reused before the page is read again. */
const ARTICLE_CACHE_MS = 24 * 60 * 60 * 1000;

export function createSourceFetcher(options: {
    timeoutMs: number;
    retry?: RetryPolicy;
    since: () => Date;
    kevCatalog: () => Promise<{ catalog: CisaKevCatalog }>;
    /** Read article pages for indicators and scores (default). Off: the feed documents only. */
    pages?: boolean;
}): SourceFetcher {
    /*
     * Feed documents come from the fixed URLs above. Article pages come from
     * links inside those feeds, so each hop, redirects included, must stay
     * on the source's own site over https: a tampered feed cannot send the
     * gateway to an internal address. Every body is read within a size cap.
     */
    const get = async (url: string, accept: string, allowed?: (target: URL) => boolean): Promise<string> => {
        let target = url;

        for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
            if (allowed && !allowed(new URL(target))) {
                throw new Error("link leaves the source's site");
            }

            const response = await fetchWithRetry(
                target,
                { method: "GET", headers: { Accept: accept, "User-Agent": "ThreatIntel-AI feed reader" }, ...(allowed ? { redirect: "manual" as const } : {}) },
                { timeoutMs: options.timeoutMs, retry: options.retry ?? MONITOR_RETRY },
            );
            const location = response.headers.get("location");

            if (allowed && response.status >= 300 && response.status < 400 && location) {
                await response.body?.cancel().catch(() => undefined);
                target = new URL(location, target).toString();
                continue;
            }

            if (!response.ok) {
                await response.body?.cancel().catch(() => undefined);
                throw new Error(`HTTP ${response.status}`);
            }

            return readTextLimited(response, MAX_BODY_BYTES);
        }

        throw new Error("too many redirects");
    };

    // Each article page is read at most once a day, not on every cycle.
    const articles = new Map<string, { at: number; item: RawItem }>();

    const withPages = async (
        source: FeedSourceId,
        items: RawItem[],
        enrich: (raw: RawItem, fetchText: TextFetcher) => Promise<RawItem>,
    ): Promise<RawItem[]> => {
        const enriched: RawItem[] = [];
        let failures = 0;

        for (const raw of items) {
            const cached = articles.get(raw.itemKey);

            if (cached && Date.now() - cached.at < ARTICLE_CACHE_MS) {
                enriched.push({ ...raw, iocs: cached.item.iocs, cves: cached.item.cves, severity: cached.item.severity });
                continue;
            }

            try {
                const result = await enrich(raw, (url, kind) =>
                    get(url, "text/html, text/plain, */*", kind === "indicator-file" ? indicatorFileAllowed : (target) => articleAllowed(source, target)));

                articles.set(raw.itemKey, { at: Date.now(), item: result });
                enriched.push(result);
            } catch {
                // Left out this cycle and retried next: posting it without its
                // indicators or its severity would misstate what the source published.
                failures += 1;
            }
        }

        if (items.length > 0 && failures === items.length) {
            throw new Error(`${source}: no article page could be read`);
        }

        return enriched;
    };

    return async (source) => {
        if (source === "cisa-kev") {
            return parseKev((await options.kevCatalog()).catalog, options.since());
        }

        if (source === "fluency") {
            // A JSON Feed; its articles are complete, so no page is fetched.
            return withinWindow(parseFluency(await get(FEED_URLS[source], "application/feed+json, application/json")), options.since());
        }

        const body = await get(FEED_URLS[source], "application/rss+xml, application/atom+xml, application/xml, text/xml");

        if (!/<(rss|feed)[\s>]/i.test(body.slice(0, 2000))) {
            // A bot-check or error page answered with 200.
            throw new Error("the source did not return a feed");
        }

        // Some feeds hold years of history (MSRC lists every CVE); only recent items matter.
        const recent = withinWindow(parseSource(source, body), options.since());

        if (options.pages === false) return recent;
        if (RESEARCH_SOURCES.includes(source)) return withPages(source, recent, enrichResearchItem);
        if (SCORED_PAGE_SOURCES.includes(source)) return withPages(source, recent, enrichAdvisoryItem);

        return recent;
    };
}
