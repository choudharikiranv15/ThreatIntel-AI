import type { InvestigationView } from "../tool-result.js";
import { onlyCanonical, withoutSection } from "./canonical-sections.js";

/*
 * To-do item 3: a CVE answer's sources and links, grouped by what they are, in
 * a section built by code at delivery (never by the model, no extra LLM call):
 *
 *   **Evidence and references**
 *   - Vulnerability record (NVD): [NVD record](<https://nvd.nist.gov/vuln/detail/CVE-...>)
 *   - Vendor advisory: [Red Hat](<...>), [logging.apache.org/log4j](<...>) and 4 more
 *   - Known exploitation (CISA KEV): [listed in the catalog](<...>)
 *   - Exploitation probability (FIRST EPSS): [FIRST EPSS score](<...>)
 *   - Remediation: [OSV package fixes](<...>), [github.com/apache/logging-log4j2](<...>)
 *   - Technical research: [www.kb.cert.org/vuls](<...>) and 61 more
 *
 * The first-hand sources come from the investigation's own evidence; the other
 * links are the ones the NVD record lists, grouped by NVD's reference tags or,
 * without tags, by the link's address. Listed links are not opened.
 */

export const REFERENCES_HEADING = "**Evidence and references**";

export type ListedLink = { url: string; tags?: ReadonlyArray<string> };
export type ReferenceGroup = "vendor" | "remediation" | "research";
export type ListedReferences = Record<ReferenceGroup, string[]>;

/** At most this many links per group in an answer; the rest are counted. */
const SHOWN: Record<ReferenceGroup, number> = { vendor: 3, remediation: 3, research: 2 };

const REMEDIATION_TAGS = new Set(["patch", "mitigation", "release notes"]);

const REMEDIATION_ADDRESS = /\/commit\/|\/commits\/|\/pull\/\d|\/merge_requests\/\d|\/releases?\b|release[-_]?notes|releasenotes|changelog|\/patch(?:es)?\b|\/errata\/|\/hotfix|\/fixes\b/i;

// Advisories that vendors and distributions publish about their own products.
const VENDOR_ADDRESS = /security[-_]?advisor|securityadvisory|security[-_]alerts|security[-_]?bulletin|\/psirt|psirt\.|\/advisor(?:y|ies)\b|\/security-center\/|msrc\.|msrc-blog\.|\/security\/cve\b|\/security\/notices\b|debian-lts-announce|debian\.org\/security\/|package-announce|security\.gentoo\.org|support\.apple\.com\/(?:en-[a-z]+\/)?(?:kb\/)?ht\d|cert-portal\.siemens\.com|security\.netapp\.com|\/vuln-detail\//i;

/** The group a listed link belongs in: NVD's tags first, then its address. */
export function referenceGroup(link: ListedLink): ReferenceGroup {
    const tags = new Set((link.tags ?? []).map((tag) => tag.toLowerCase()));

    if (tags.has("vendor advisory")) return "vendor";
    if (!tags.has("exploit") && [...tags].some((tag) => REMEDIATION_TAGS.has(tag))) return "remediation";
    if (tags.has("exploit")) return "research";
    if (REMEDIATION_ADDRESS.test(link.url)) return "remediation";
    if (VENDOR_ADDRESS.test(link.url)) return "vendor";
    return "research";
}

/** Only plain web addresses go into an answer, never anything that could break the Markdown. */
const safeUrl = (url: string): boolean =>
    url.length <= 400 && /^https?:\/\/[^\s<>()[\]"'`|\\]+$/i.test(url) && !url.includes("[truncated]");

const KEV_CATALOG = /^https?:\/\/(?:www\.)?cisa\.gov\/known-exploited-vulnerabilities-catalog\b/i;

const sameLink = (url: string) => url.toLowerCase().replace(/^https?:\/\//, "").replace(/^www\./, "").replace(/\/+$/, "");

/**
 * The links that the investigation's evidence lists (NVD's references), grouped,
 * in their order with https first and each address once.
 */
export function listedReferences(evidence: ReadonlyArray<{ references?: unknown }>): ListedReferences {
    const groups: ListedReferences = { vendor: [], remediation: [], research: [] };
    const seen = new Set<string>();
    // A full list from the investigation, or the capped one ({ items }) of a tool result.
    const listOf = (references: unknown): ListedLink[] =>
        Array.isArray(references) ? references : Array.isArray((references as { items?: unknown })?.items) ? (references as { items: ListedLink[] }).items : [];
    const links = evidence.flatMap((item) => listOf(item.references))
        .filter((link) => typeof link?.url === "string" && safeUrl(link.url));

    for (const link of [...links.filter((l) => /^https:/i.test(l.url)), ...links.filter((l) => !/^https:/i.test(l.url))]) {
        const key = sameLink(link.url);
        // The Known exploitation line links the catalog itself.
        if (seen.has(key) || KEV_CATALOG.test(link.url)) continue;
        seen.add(key);
        groups[referenceGroup(link)].push(link.url);
    }
    return groups;
}

/**
 * A short, readable label: the host and up to two path parts ("github.com/apache/logging-log4j2"),
 * or with last, the host and the last part ("cert-portal.siemens.com/…/ssa-397453.pdf").
 */
export function linkLabel(url: string, last = false): string {
    const [, host = "", path = ""] = url.match(/^https?:\/\/([^/?#]+)([^?#]*)/i) ?? [];
    const parts = path.split("/").filter((part) => /^[A-Za-z0-9._~-]{1,30}$/.test(part));
    const name = host.toLowerCase().replace(/[^a-z0-9.-]/g, "");
    const label = last && parts.length > 0 ? `${name}/…/${parts[parts.length - 1]}` : [name, ...parts.slice(0, 2)].join("/");
    return label.length <= 48 ? label : `${label.slice(0, 47)}…`;
}

const link = (label: string, url: string) => `[${label}](<${url}>)`;
const hostOf = (url: string) => sameLink(url).split("/")[0];

function groupLine(title: string, first: string[], listed: string[], shown: number): string | null {
    const urls = listed.filter((url) => !first.some((own) => own.toLowerCase().includes(sameLink(url))));
    // One link per site before a second from any: several vendors over three pages of one.
    const hosts = new Set<string>();
    const firstOfSite: string[] = [];
    const later: string[] = [];
    for (const url of urls) {
        if (hosts.has(hostOf(url))) later.push(url);
        else { hosts.add(hostOf(url)); firstOfSite.push(url); }
    }
    const spread = [...firstOfSite, ...later];
    const picked = spread.slice(0, Math.max(0, shown - first.length));
    const labels = picked.map((url) => linkLabel(url));
    const links = [...first, ...picked.map((url, i) => link(labels.indexOf(labels[i]) !== labels.lastIndexOf(labels[i]) ? linkLabel(url, true) : labels[i], url))];
    if (links.length === 0) return null;
    const more = urls.length - Math.max(0, shown - first.length);
    return `- ${title}: ${links.join(", ")}${more > 0 ? ` and ${more} more in the NVD record` : ""}`;
}

/** The feed articles an investigate result names in teamContext.articleLinks, at most three. */
function feedArticles(view: InvestigationView): string[] {
    const links = (view as { teamContext?: { articleLinks?: unknown } | null }).teamContext?.articleLinks;
    return Array.isArray(links) ? links.filter((url): url is string => typeof url === "string" && safeUrl(url)).slice(0, 3) : [];
}

/** The section for a CVE investigation, or null for any other target. */
export function referencesSection(view: InvestigationView, listed?: ListedReferences): string | null {
    if (!/^CVE-\d{4}-\d{4,}$/i.test(view.target)) return null;

    const cve = view.target.toUpperCase();
    const evidence = view.evidence ?? [];
    const retrieved = (source: string) => evidence.find((item) => item.source === source);
    const status = (provider: string) => (view.providerResults ?? []).find((row) => row.provider === provider)?.status;
    const failed = (provider: string) => {
        const value = status(provider);
        return value !== undefined && value !== "success" && value !== "observed_absence";
    };
    const groups = listed ?? listedReferences(evidence);
    const lines: string[] = [];

    lines.push(retrieved("NVD")
        ? `- Vulnerability record (NVD): ${link("NVD record", `https://nvd.nist.gov/vuln/detail/${cve}`)}`
        : `- Vulnerability record (NVD): ${failed("NVD") ? "NVD could not be checked" : "no NVD record retrieved"}`);

    const redHat = retrieved("REDHAT") ? [link("Red Hat", `https://access.redhat.com/security/cve/${cve}`)] : [];
    const vendor = groupLine("Vendor advisory", redHat, groups.vendor, SHOWN.vendor + redHat.length);
    if (vendor) lines.push(vendor);

    const catalog = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog";
    const kev = view.summary.kevStatus;
    lines.push(`- Known exploitation (CISA KEV): ${kev === "listed"
        ? link("listed in the catalog", catalog)
        : kev === "not-listed"
            ? `not listed in the ${link("catalog", catalog)}`
            : failed("CISA_KEV") ? "the catalog could not be checked" : "not checked"}`);

    const epss = retrieved("EPSS");
    const prediction = view.summary.exploitPrediction;
    lines.push(`- Exploitation probability (FIRST EPSS): ${epss && safeUrl(epss.url)
        ? prediction === null ? `no score (${link("FIRST EPSS", epss.url)})` : link("FIRST EPSS score", epss.url)
        : failed("EPSS") ? "FIRST EPSS could not be checked" : prediction === null ? "no score" : "not checked"}`);

    const osv = retrieved("OSV");
    const fixes = osv && safeUrl(osv.url) ? [link("OSV package fixes", osv.url)] : [];
    const remediation = groupLine("Remediation", fixes, groups.remediation, SHOWN.remediation + fixes.length);
    if (remediation) lines.push(remediation);

    // Articles the threat feed collected about this CVE (the investigation's teamContext) come first.
    const articles = feedArticles(view).map((url) => link(`feed: ${linkLabel(url)}`, url));
    const research = groupLine("Technical research", articles, groups.research, SHOWN.research + articles.length);
    if (research) lines.push(research);

    const listedCount = groups.vendor.length + groups.remediation.length + groups.research.length;
    if (listedCount > 0) {
        lines.push(`-# ${articles.length > 0 ? "Links marked feed are articles the threat feed collected. The other advisory" : "Advisory"}, remediation and research links are the ones the NVD record lists, not opened by ThreatIntel AI; NVD's tags or the address decide the group.`);
    }

    return [REFERENCES_HEADING, ...lines].join("\n");
}

/**
 * The answer with the section at its end, above any closing small-print lines.
 * A references section the answer wrote itself, under this heading in any
 * form, is removed first (retest 2027-01-01, A02-A06); none is added when the
 * answer does not name the CVE or ends inside a code block.
 */
export function withReferences(draft: string, view: InvestigationView, listed?: ListedReferences): string {
    const section = referencesSection(view, listed);
    if (onlyCanonical(draft, REFERENCES_HEADING, section)) return draft;
    const answer = withoutSection(draft, REFERENCES_HEADING).text;

    if (!section || !answer.toUpperCase().includes(view.target.toUpperCase())) return answer;
    if ((answer.match(/```/g) ?? []).length % 2 === 1) return answer;

    const lines = answer.trimEnd().split("\n");
    let end = lines.length;
    while (end > 0 && /^-#\s/.test(lines[end - 1])) end--;
    if (end === 0) end = lines.length;

    const body = lines.slice(0, end).join("\n").trimEnd();
    const footer = lines.slice(end).join("\n");
    return [body, section, ...(footer ? [footer] : [])].join("\n\n");
}
