/*
 * Threat feed rules, offline and deterministic: parsing real recorded feeds,
 * priority, deduplication, updates, limits, IOC extraction, and formatting.
 * Database behaviour (persistence, restarts, leases, delivery) is tested in
 * persistence/test-feed.ts.
 */
import fs from "node:fs";
import path from "node:path";

import { BUNDLE_LIMIT, DIGEST_REASON, evaluate, inDigest, type ScopeConfig } from "../src/feed/classify.js";
import { CONCEPTS } from "../src/feed/concepts.js";
import { articleLink, formatFeedPost, formatKevDigest, formatQuietNotice, formatRetroHuntAlert, NO_IOCS, POST_DIVIDER } from "../src/feed/format.js";
import { parseInventory, VENDOR_EXPLOITED_REASON, withInventory } from "../src/feed/inventory.js";
import { extractIocs, extractIocsFromIndicatorFile, indicatorFileLinks, MAX_IOCS } from "../src/feed/iocs.js";
import { HOW_TO_READ, summarizeFeed } from "../src/feed/tools.js";
import { parseFeed } from "../src/feed/rss.js";
import {
    DEFAULT_SELECTION,
    headlineFrequencies,
    MAX_DIGEST_ITEMS,
    sameStory,
    sameThreat,
    selectForPublication,
    titleSimilarity,
    type Candidate,
    type RecentPost,
    type RecentCve,
    type SelectionConfig,
} from "../src/feed/select.js";
import { createSourceFetcher, enrichResearchItem, exploitationClaimIn, fortinetProductsIn, highestCvssScore, isNewsStory, parseKev, parseSource, severityFromScore, severityIn, withinWindow } from "../src/feed/sources.js";
import type { EvaluatedItem, RawItem } from "../src/feed/types.js";

function assert(condition: unknown, message: string): asserts condition {
    if (!condition) {
        throw new Error(`Assertion failed: ${message}`);
    }
}

const FIXTURES = path.join(process.cwd(), "tests/fixtures", "feed");
const fixture = (name: string) => fs.readFileSync(path.join(FIXTURES, name), "utf8");

const EMPTY: ScopeConfig = { bioPharmaTerms: [], bioPharmaProducts: [], securityProducts: [], logSources: [] };

const SCOPE: ScopeConfig = {
    bioPharmaTerms: [],
    bioPharmaProducts: ["LabWare LIMS", "DeltaV"],
    securityProducts: ["FortiGate", "CrowdStrike Falcon", "Splunk"],
    logSources: ["Microsoft 365", "Entra ID", "AWS"],
};

const NOW = new Date("2026-11-14T12:00:00.000Z");

function raw(overrides: Partial<RawItem> = {}): RawItem {
    return {
        source: "cisa-advisories",
        itemKey: `test:${Math.random().toString(36).slice(2)}`,
        title: "Generic advisory",
        url: "https://example.test/advisory",
        publishedAt: "2026-11-14T00:00:00.000Z",
        text: "",
        cves: [],
        severity: "unknown",
        exploitationClaim: null,
        products: [],
        platforms: [],
        sectors: [],
        iocs: [],
        kevListed: false,
        ...overrides,
    };
}

function evaluated(overrides: Partial<RawItem> = {}, scope = SCOPE, kev: string[] = []): EvaluatedItem {
    const item = raw(overrides);

    return { ...item, ...evaluate(item, scope, new Set(kev)) };
}

/* ------------------------------- 0. Parsing ------------------------------- */

function testParsing(): void {
    const sources = {
        "cisa-advisories": "cisa-all.xml",
        "cisa-ics": "cisa-ics.xml",
        msrc: "msrc.xml",
        paloalto: "paloalto.xml",
        fortinet: "fortinet.xml",
        cisco: "cisco.xml",
        aws: "aws.xml",
        gcp: "gcp.xml",
    } as const;

    const keys = new Map<string, string>();

    for (const [source, file] of Object.entries(sources)) {
        const items = parseSource(source as keyof typeof sources, fixture(file));

        assert(items.length > 0, `${source} must parse its recorded feed`);

        for (const item of items) {
            assert(/^https:\/\//.test(item.url), `${source} items keep the original https link: ${item.url}`);
            assert(item.publishedAt && !Number.isNaN(Date.parse(item.publishedAt)), `${source} items keep the publication time`);
            assert(item.itemKey.includes(":") && item.title.length > 0, `${source} items have a key and a title`);

            if (keys.has(item.itemKey) && keys.get(item.itemKey) !== source) {
                // The same advisory through two CISA feeds must share one key.
                assert(item.itemKey.startsWith("cisa:"), `only CISA's two feeds overlap: ${item.itemKey}`);
            }

            keys.set(item.itemKey, source);
        }
    }

    /* Source details that drive priority */
    const ics = parseSource("cisa-ics", fixture("cisa-ics.xml"));

    assert(ics.every((item) => item.severity === "critical"), `ICS severity comes from the CVSS table, not a vector's "3.1": ${ics.map((item) => item.severity)}`);
    assert(ics.every((item) => item.sectors.length > 0), "ICS advisories keep their deployment sectors");

    const msrc = parseSource("msrc", fixture("msrc.xml"));

    assert(msrc.length === 2, "MSRC revisions are skipped; only first publications are items");

    const aws = parseSource("aws", fixture("aws.xml"));

    assert(aws.every((item) => !item.url.includes("/rss/")), "AWS items link to the bulletin, not the RSS redirect");

    const cisco = parseSource("cisco", fixture("cisco.xml"));

    assert(cisco.every((item) => !item.url.includes("vs_f=")), "tracking parameters are removed from links");

    const fortinet = parseSource("fortinet", fixture("fortinet.xml"));
    const productsOf = (title: string) => fortinet.find((item) => item.title === title)?.products.join(",");

    assert(productsOf("Numeric truncation error") === "Fortinet,FortiOS,FortiSASE" && productsOf("SSLVPN Improper Certificate Validation") === "Fortinet,FortiOS", `Fortinet products come from the advisory text: ${fortinet.map((item) => item.products.join("/")).join(" | ")}`);
    assert(productsOf("Node2Shell CVEs") === "Fortinet", "an advisory naming no Fortinet product keeps the vendor only");
    assert(fortinetProductsIn("FortiGuard Labs: FortiProxy, FortiOS and FortiProxy; FortiCare").join(",") === "FortiProxy,FortiOS", "each product once; the publisher and support plan are not products");

    const gcp = parseSource("gcp", fixture("gcp.xml"));

    assert(gcp.some((item) => item.severity !== "unknown"), "Google Cloud severity is read from its table");

    /* The KEV catalog: only recent additions, all confirmed exploitation. */
    const kev = parseKev(JSON.parse(fixture("kev.json")), new Date("2000-01-01"));

    assert(kev.length === 6 && kev.every((item) => item.kevListed && item.cves.length === 1), "KEV entries are items of their own");
    assert(parseKev(JSON.parse(fixture("kev.json")), new Date("2099-01-01")).length === 0, "old KEV additions are not new intelligence");

    /* A window drops old items, so MSRC's years of history never reach the database. */
    assert(withinWindow([raw({ publishedAt: "2020-01-01T00:00:00Z" }), raw()], new Date("2026-11-10")).length === 1, "items outside the window are dropped");

    /* A bot-check page is not a feed. */
    assert(parseFeed("<!doctype html><html><title>Microsoft</title></html>").length === 0, "an HTML page yields no items");

    console.log("✓ Every source's recorded feed parses with links, dates, keys, severity, and sectors");
}

/* -------------------------- Exploitation evidence ------------------------- */

function testExploitationEvidence(): void {
    const cases: Array<[string, "reported" | "denied" | null]> = [
        ["These vulnerabilities were found during internal testing and are not known to be actively exploited.", "denied"],
        ["No known public exploitation specifically targeting these vulnerabilities has been reported to CISA at this time.", "denied"],
        ["The Cisco PSIRT is not aware of any public announcements or malicious use of the vulnerability.", "denied"],
        ["An attacker could exploit this vulnerability by sending a crafted request.", null],
        ["A successful exploit could allow the attacker to execute code.", null],
        ["Two of them are known to be actively exploited.", "reported"],
        ["Fortinet is aware of an instance of this vulnerability being exploited in the wild.", "reported"],
        ["Microsoft is aware of limited, targeted attacks.", "reported"],
        // A possibility is not a report (audit: "could be exploited in the wild").
        ["The flaw could be exploited in the wild to gain initial access.", null],
        ["This vulnerability may be actively exploited if left unpatched.", null],
        ["Unpatched systems might be exploited in attacks.", null],
        ["The bug is likely to be exploited in the wild soon.", null],
        // Hedging elsewhere in the sentence does not cancel a report.
        ["The flaw, which can allow remote code execution, is actively exploited.", "reported"],
        ["The bug could be abused, and Microsoft says it has been exploited in the wild.", "reported"],
    ];

    for (const [text, expected] of cases) {
        assert(exploitationClaimIn(text) === expected, `"${text}" should be ${expected}, got ${exploitationClaimIn(text)}`);
    }

    /* Reported is not confirmed; only KEV confirms. */
    const reported = evaluated({ exploitationClaim: "reported", products: ["FortiGate"] });
    const confirmed = evaluated({ cves: ["CVE-2026-0001"], products: ["FortiGate"] }, SCOPE, ["CVE-2026-0001"]);

    assert(reported.exploitation === "reported" && confirmed.exploitation === "confirmed", "a source's claim is reported; KEV confirms");

    /* A bundle with one KEV CVE among many does not confirm exploitation of the product. */
    const bundleCves = Array.from({ length: BUNDLE_LIMIT + 1 }, (_, index) => `CVE-2026-${1000 + index}`);
    const bundle = evaluated({ cves: bundleCves, sectors: ["Critical Manufacturing"] }, EMPTY, [bundleCves[0]]);

    assert(bundle.exploitation === "none" && bundle.priority === "ignore", `a bundled third-party KEV CVE does not make a P1: ${bundle.priority}`);
    assert(bundle.reasons.some((reason) => reason.includes("not established")), "the reason says why");

    assert(severityIn("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") === "unknown", "a vector string's version is not a score");
    assert(severityIn("CVSS v3.1 Base Score: 9.8") === "critical", "a stated base score is read");
    assert(severityIn("CVE-2026-0325 PAN-OS: Bypass (Severity: HIGH)") === "high", "a severity label is read");

    console.log("✓ Exploitation is evidence-based: denials win, capability wording is not exploitation, and only KEV confirms");
}

/* ---------------------- 1-4. Priority by category ---------------------- */

function testPriorities(): void {
    /* 1. Bio/Pharma */
    const pharma = evaluated({ title: "Ransomware campaign targets pharmaceutical manufacturers", severity: "high" });

    assert(pharma.priority === "P1", `Bio/Pharma with high severity is P1: ${pharma.priority}`);

    const lims = evaluated({ title: "LabWare LIMS authentication bypass", exploitationClaim: "reported" });

    assert(lims.priority === "P1" && lims.confidence === "high", "an in-scope Bio/Pharma product, exploited, is P1 with high confidence");

    const pharmaLow = evaluated({ title: "Clinical trial portal information disclosure", severity: "medium" });

    assert(pharmaLow.priority === "P2", "industry relevance alone does not make P1");

    const healthcare = evaluated({ title: "Hospital patient portal flaw in healthcare software", severity: "critical" }, EMPTY);

    assert(healthcare.priority === "ignore", "a healthcare mention alone is not Bio/Pharma relevance");

    const exploitedOt = evaluated({ title: "Siemens SIMATIC", cves: ["CVE-2026-0002"], sectors: ["Critical Manufacturing"] }, EMPTY, ["CVE-2026-0002"]);

    assert(exploitedOt.priority === "P1", "confirmed exploitation of manufacturing OT is P1");

    const unexploitedOt = evaluated({ title: "Siemens SIMATIC", severity: "critical", sectors: ["Critical Manufacturing", "Healthcare and Public Health"] }, EMPTY);

    assert(unexploitedOt.priority === "ignore", "an unexploited OT advisory without a configured product does not post");

    /* 2. Security products */
    const fortigate = evaluated({ title: "FortiGate SSL-VPN heap overflow", severity: "critical" });

    assert(fortigate.priority === "P2" && fortigate.matchedSecurityProducts.includes("FortiGate"), "a severe flaw in an in-scope security product is P2");

    const fortigateExploited = evaluated({ title: "FortiGate SSL-VPN heap overflow", cves: ["CVE-2026-0003"] }, SCOPE, ["CVE-2026-0003"]);

    assert(fortigateExploited.priority === "P1", "confirmed exploitation of an in-scope product is P1");

    /* 3. Log sources */
    const entra = evaluated({ title: "Entra ID token validation flaw", severity: "high" });

    assert(entra.priority === "P3" && entra.matchedLogSources.includes("Entra ID"), "a severe flaw in an in-scope log source is P3");

    const awsPlatform = evaluated({ title: "Template injection in a workbench", platforms: ["AWS"], severity: "high" });

    assert(awsPlatform.priority === "P3", "a platform named by the source counts as a log source match");

    /* 4. Unrelated */
    const unrelated = evaluated({ title: "Printer firmware update", severity: "medium" });

    assert(unrelated.priority === "ignore", "unrelated, unexploited items are filtered out");

    const lowInScope = evaluated({ title: "Splunk dashboard cosmetic issue", severity: "low" });

    assert(lowInScope.priority === "ignore", "a low-severity, unexploited in-scope item is filtered out");

    const kevUnscoped = evaluated({ title: "UnrealIRCd flaw", cves: ["CVE-2026-0004"], kevListed: true }, EMPTY);

    assert(kevUnscoped.priority === "P3", "confirmed exploitation outside scope is still P3");

    /* Advisories for the SOC's own security tools at medium or unstated severity (seen live: MSRC gives none). */
    const mediumTool = evaluated({ source: "paloalto", title: "CVE-2026-0330 PAN-OS: Authenticated RCE in Panorama", severity: "medium" }, { ...SCOPE, securityProducts: ["PAN-OS"] });

    assert(mediumTool.priority === "P3" && mediumTool.reasons.some((r) => /medium-severity advisory for an in-scope security product/.test(r)), `a medium advisory for an in-scope security product is P3: ${mediumTool.priority}`);

    const unstated = evaluated({ source: "msrc", title: "CVE-2026-122194 FortiGate Remote Code Execution Vulnerability", severity: "unknown" });

    assert(unstated.priority === "P3" && unstated.reasons.some((r) => /the source states no severity/.test(r)), "an advisory with no stated severity for an in-scope security product is P3, and says so");
    assert(evaluated({ title: "FortiGate cosmetic issue", severity: "low" }).priority === "ignore", "a low-severity advisory stays filtered");
    assert(evaluated({ source: "cybersecuritynews", title: "FortiGate logging explained for new admins", severity: "unknown", news: true }).priority === "ignore", "a news article that only mentions the tool does not qualify");

    // The advisory rule never applies to news; since 2026-12-03 an attack on the tool in a headline is posted by its own rule.
    const disabled = evaluated({ source: "cybersecuritynews", title: "Attackers disable FortiGate logging", severity: "unknown", news: true });

    assert(disabled.priority === "P2" && !disabled.reasons.some((r) => /advisory for an in-scope security product/.test(r)) && disabled.reasons.some((r) => /describes an attack on or through FortiGate/.test(r)), `a reported attack on our tool, not an advisory: ${disabled.reasons.join("; ")}`);
    assert(evaluated({ source: "unit42", title: "Loader abuses FortiGate", severity: "unknown", research: true }).priority === "ignore", "nor does a research article without indicators");
    assert(evaluated({ source: "aws", title: "Issue in an AWS SDK", severity: "unknown", platforms: ["AWS"] }).priority === "ignore", "a log-source match with no severity stays filtered");

    /* Matching is by whole word or phrase. */
    const partial = evaluated({ title: "AWSome Tool flaw", severity: "high" });

    assert(partial.priority === "ignore", "a scope term inside another word does not match");

    console.log("✓ Bio/Pharma is P1, security products P2, log sources P3, and unrelated items are filtered");
}

/* ----------------------- 5-9. Selection behaviour ----------------------- */

const candidate = (item: EvaluatedItem, published: Candidate["published"] = null): Candidate => ({ item, published });

function decide(
    candidates: Candidate[],
    config: Partial<SelectionConfig> = {},
    recent = new Map<string, RecentCve>(),
    posts: RecentPost[] = [],
) {
    return selectForPublication(candidates, recent, { ...DEFAULT_SELECTION, ...config }, NOW, posts);
}

/* ------------------------- News about our own tools ------------------------- */

function testNewsAboutOurTools(): void {
    /* Headlines say "exploited" in their own way. */
    for (const yes of [
        "Hackers Exploit Microsoft Entra Connect Health Flaw to Access Admin Emails",
        "Threat Actors Actively Exploiting FortiGate Zero-Day",
        "Critical ASP.NET Flaw Exploited in Attacks",
        "Ransomware Gangs Weaponize Citrix Bug",
        "Ivanti EPMM Under Active Exploitation",
    ]) assert(exploitationClaimIn(yes) === "reported", `a headline reporting exploitation: ${yes}`);

    for (const no of [
        "Researchers Show How Attackers Could Exploit FortiGate Flaw",
        "Hackers Test Malware Against Microsoft Defender Until It Runs",
        "How to exploit-proof your firewall",
        "Fortinet says the flaw is not known to be exploited",
    ]) assert(exploitationClaimIn(no) !== "reported", `not a report of exploitation: ${no}`);

    /* A news headline counts, through the source parser. */
    const xml = `<rss><channel><item><title>Hackers Exploit FortiGate Flaw to Gain Root Access</title><link>https://cybersecuritynews.com/fortigate-root/</link><description><![CDATA[<p>Short summary.</p>]]></description><pubDate>${NOW.toUTCString()}</pubDate></item></channel></rss>`;
    const [news] = parseSource("cybersecuritynews", xml);

    assert(news?.exploitationClaim === "reported", `the headline is read for exploitation: ${JSON.stringify(news?.exploitationClaim)}`);

    const exploitedTool = { ...news, ...evaluate(news, SCOPE, new Set()) };

    assert(exploitedTool.priority === "P2" && exploitedTool.reasons.some((r) => /news report describes exploitation \(unverified/.test(r)), "news that one of our tools is exploited is P2, marked unverified");

    /* A vendor-confirmed or fixed flaw in one of our tools, named in the headline. */
    const confirmed = evaluated({ source: "cybersecuritynews", news: true, title: "Fortinet Confirms FortiGate Vulnerabilities and Releases Workarounds" });

    assert(confirmed.priority === "P2" && confirmed.reasons.some((r) => /vendor confirmed or fixed a flaw in an in-scope security product/.test(r)), `a confirmed flaw in our tool is P2: ${confirmed.reasons.join("; ")}`);

    for (const title of ["FortiGate Vulnerability Lets Attackers Bypass Login", "FortiGate Hardening Tips for Admins", "Weekly roundup: patches released for many products"]) {
        assert(evaluated({ source: "cybersecuritynews", news: true, title, text: "FortiGate fixes a vulnerability." }).priority === "ignore", `no vendor confirmation or fix, and no attack, in the headline: ${title}`);
    }

    /* Since 2026-12-03 an attack on one of our tools is posted without a CVE (see testReportedAttacks). */
    const tested = evaluated({ source: "cybersecuritynews", news: true, title: "Hackers Test Malware Against FortiGate Until It Runs", text: "FortiGate fixes a vulnerability." });

    assert(tested.priority === "P2" && !tested.reasons.some((r) => /vendor confirmed/.test(r)), "an attack on our tool is P2, not a vendor-confirmed flaw");

    assert(!evaluated({ title: "Fortinet Confirms FortiGate Vulnerability" }).reasons.some((r) => /news report says/.test(r)), "the headline rule is for news only; vendor advisories keep their own rules");

    console.log("✓ News that our tools are exploited, or have a confirmed flaw, is posted as P2");
}

/* ---------------------- Reported attacks on our stack ---------------------- */

function testReportedAttacks(): void {
    // The production lists of 2026-12-03, AWS narrowed to the services we log.
    const ours: ScopeConfig = {
        ...EMPTY,
        securityProducts: ["Microsoft Defender", "Defender for Endpoint", "Windows Defender", "Microsoft Entra", "Entra ID", "PAN-OS", "GlobalProtect"],
        logSources: ["Microsoft 365", "Exchange Online", "SharePoint Online", "CloudTrail", "GuardDuty", "AWS IAM", "IAM Identity Center", "AWS credentials", "AWS access keys", "AWS keys", "Azure"],
    };
    const news = (title: string, text = "") => evaluated({ source: "cybersecuritynews", news: true, title, text, exploitationClaim: exploitationClaimIn(`${title}\n${text}`) === "reported" ? "reported" : null }, ours);

    /* Headlines from the feed audit of 2026-12-03 that were dropped and should be posted. */
    for (const [title, priority] of [
        ["Hackers Continue EvilTokens Phishing After Microsoft Takedown to Hijack Microsoft 365 Accounts", "P3"],
        ["Hackers Bypass MFA Through Phone Scams to Access Microsoft 365, OneDrive and SharePoint Data", "P3"],
        ["Hackers Test Malware Against Microsoft Defender Until It Runs Without Triggering an Alert", "P2"],
        ["Hackers Hide Malware in 4 Microsoft Store Apps, Then Disable Windows Defender and Infect PCs", "P2"],
        ["Hackers Steal Exposed AWS Credentials From Docker Hub Images in Just 8 Seconds", "P3"],
        ["Hackers Exploit Microsoft Entra Connect Health Flaw to Access Admin Emails and Organization Data", "P2"],
        ["Hackers Exploit Microsoft 365 Device Code Authentication to Hijack Accounts and Bypass MFA", "P3"],
    ] as const) {
        const item = news(title);
        assert(item.priority === priority, `${priority} for: ${title} (got ${item.priority}: ${item.reasons.join("; ")})`);
        assert(item.reasons.some((r) => /unverified/.test(r)), `marked unverified: ${title}`);
        assert(item.exploitation !== "confirmed", `never presented as confirmed: ${title}`);
    }

    const attack = news("Hackers Bypass MFA Through Phone Scams to Access Microsoft 365, OneDrive and SharePoint Data");

    assert(attack.exploitation === "none" && attack.reasons.some((r) => /news report describes an attack on or through Microsoft 365 \(unverified/.test(r)), `an attack is not called exploitation, and names what it hit: ${attack.reasons.join("; ")}`);

    /* Stories about our products that are not attacks, or attacks that are not about them, stay out. */
    for (const [title, text] of [
        ["Microsoft to Add Extra Validation Step for Entra ID Users Using SMS or Voice MFA", ""],
        ["Microsoft Revamps Azure and Entra ID Bug Bounty Programs, Offers Up to $100,000 for Critical Flaws", ""],
        ["Microsoft 365 Bug Blocked Users From Opening Word, Excel, and Outlook With Blank White Screen", ""],
        ["Top 10 Best Cloud Email Security Solutions (Microsoft 365 & Google) in 2026 [Ranked & Scored]", ""],
        ["Microsoft Declares Code Red After Historic 24-Hour Outage Disrupts Outlook, Teams and Copilot", ""],
        ["Hackers Advertise One-Click Google Account Hijacks and Windows Zero-Days on Dark Web", "Microsoft Defender detects some of the samples."],
        ["Microsoft Defender Vulnerability Lets Attackers Bypass Tamper Protection", ""],
        ["Researchers Show How Attackers Could Disable Microsoft Defender", ""],
        ["Hackers Use Stolen AI Prompt Data to Search AWS Cloud Storage and Secret Management Services", ""],
        ["easyDNS Data Breach Exposes Customer AWS Keys and Password Hashes", ""],
    ]) {
        const item = news(title, text);
        assert(!item.reasons.some((r) => /describes an attack/.test(r)), `not a reported attack on our stack: ${title}`);
    }

    /* Narrowed AWS: developer-tool bulletins no longer match a log source. */
    for (const title of [
        "CVE-2026-142134 - Uncontrolled search path element in the workflow linting tools in AWS HealthOmics MCP Server",
        "CVE-2026-134068 - Stack-based buffer overflow in replication origin name parsing in AWS pgactive",
    ]) {
        assert(!evaluated({ source: "aws", title }, ours).reasons.some((r) => /log sources in scope/.test(r)), `an AWS developer tool is not a log source we collect: ${title}`);
    }

    /* The rule is for news; advisories keep their own rules. */
    assert(!evaluated({ source: "msrc", title: "Attackers Target Microsoft Defender" }, ours).reasons.some((r) => /describes an attack/.test(r)), "advisories are not judged by headline");

    console.log("✓ Reported attacks on our tools and log sources are posted without a CVE, marked unverified; capability, outages and passing mentions are not");
}

/* --------------------------- The CISA KEV digest --------------------------- */

function testKevDigest(): void {
    /* Which items go to the digest. */
    const mitel = (n: number) => evaluated({ source: "cisa-kev", itemKey: `cisa-kev:CVE-2026-13327${n}`, title: `CVE-2026-13327${n} Mitel MiCollab flaw`, cves: [`CVE-2026-13327${n}`], products: ["Mitel MiCollab"], kevListed: true });
    const outside = mitel(1);

    assert(outside.priority === "P3" && inDigest(outside), "an exploited product outside every scope list goes to the digest");

    const ours = evaluated({ source: "cisa-kev", itemKey: "cisa-kev:CVE-2026-0200", title: "CVE-2026-0200 FortiGate flaw", cves: ["CVE-2026-0200"], products: ["FortiGate"], kevListed: true });

    assert(ours.priority === "P1" && !inDigest(ours), "an exploited tool of ours is posted on its own, as P1");

    const logs = evaluated({ itemKey: "x:aws", title: "AWS flaw exploited", cves: ["CVE-2026-0201"], kevListed: true });

    assert(logs.priority === "P1" && !inDigest(logs), "an exploited log source of ours is posted on its own, as P1");

    const research = evaluated({ source: "unit42", itemKey: "unit42:x", title: "Campaign exploits Mitel", research: true, kevListed: true, iocs: [{ type: "ipv4", value: "185.220.101.47", source: "x" }] });

    assert(research.priority === "P3" && !inDigest(research), "research that publishes indicators keeps its own post");
    assert(!inDigest(evaluated({ title: "Printer flaw" })), "nothing unexploited goes to the digest");

    /* Selection: digest items share one post, so they do not use the per-cycle limit. */
    const p2 = evaluated({ itemKey: "a:p2", title: "FortiGate flaw", severity: "critical" });
    const many = Array.from({ length: MAX_DIGEST_ITEMS + 2 }, (_, i) => evaluated({ source: "cisa-kev", itemKey: `cisa-kev:CVE-2026-9${String(i).padStart(3, "0")}`, title: `CVE-2026-9${String(i).padStart(3, "0")} Vendor${i} flaw`, cves: [`CVE-2026-9${String(i).padStart(3, "0")}`], products: [`Vendor${i} Appliance`], kevListed: true }));
    const decisions = decide([candidate(p2), ...many.map((item) => candidate(item))], { maxPostsPerCycle: 1, urgentBypass: false });
    const inDigestPost = [...decisions.values()].filter((d) => d.kind === "publish" && d.digest).length;

    assert(decisions.get("a:p2")?.kind === "publish", "the digest never takes a slot from one of our posts");
    assert(inDigestPost === MAX_DIGEST_ITEMS, `at most ${MAX_DIGEST_ITEMS} items per digest: ${inDigestPost}`);
    assert([...decisions.values()].filter((d) => d.kind === "defer").length === 2, "the rest wait for the next digest, never dropped");

    /* The post. */
    const post = formatKevDigest([mitel(1), mitel(2), mitel(3), evaluated({ source: "cybersecuritynews", itemKey: "n:1", title: "Hackers bypass Alpine SSH @everyone", url: "https://cybersecuritynews.com/alpine/", news: true, kevListed: true })]);

    assert(post.startsWith(POST_DIVIDER) && /Exploited elsewhere: CISA KEV additions outside our scope/.test(post), "a heading that says why it is grouped");
    assert(/- \*\*Mitel MiCollab\*\* \(3\): `CVE-2026-133271`, `CVE-2026-133272`, `CVE-2026-133273`/.test(post), `one line per product, with its count and CVEs: ${post}`);
    assert(/Alpine SSH .*<https:\/\/cybersecuritynews\.com\/alpine\/>/.test(post) && !post.includes("@everyone"), "an article is named by its title and link, and cannot ping");
    assert(post.includes("<https://www.cisa.gov/known-exploited-vulnerabilities-catalog>"), "the catalog is linked, without a preview card");
    assert(formatKevDigest(many).length <= 2000, "a full digest fits one Discord message");
    assert(DIGEST_REASON.includes("digest"), "the reason says where the item went");

    /* To-do item 1: EPSS next to each CVE where FIRST scored it, and said when it could not be checked. */
    const scores = new Map([["CVE-2026-133271", { probability: 0.842, percentile: 0.987, scoreDate: "2026-12-27" }]]);
    const scored = formatKevDigest([mitel(1), mitel(2)], scores);
    assert(/`CVE-2026-133271` \(EPSS 84\.2%\), `CVE-2026-133272`[^(]/.test(scored) && /-# EPSS: FIRST's estimate of exploitation in the next 30 days, where it has scored the CVE; not evidence of it\./.test(scored), `EPSS inline where scored: ${scored}`);
    assert(/-# EPSS could not be checked this cycle\./.test(formatKevDigest([mitel(1)], null)) && !formatKevDigest([mitel(1)]).includes("EPSS"), "a failed check is said; no EPSS asked, none shown");

    console.log("✓ Exploited products outside our scope share one KEV digest post per cycle");
}

function testSelection(): void {
    const p1 = evaluated({ itemKey: "a:p1", title: "pharmaceutical research data theft", severity: "high" });
    const p2 = evaluated({ itemKey: "a:p2", title: "FortiGate flaw", severity: "critical" });
    const p3 = evaluated({ itemKey: "a:p3", title: "Entra ID flaw", severity: "critical" });
    const ignored = evaluated({ itemKey: "a:ig", title: "Printer flaw" });

    /* 5. P1 outranks P2 and P3 when the limit is reached. */
    const limited = decide([candidate(p3), candidate(p2), candidate(p1)], { maxPostsPerCycle: 1, urgentBypass: false });

    assert(limited.get("a:p1")?.kind === "publish", "P1 is posted first");
    assert(limited.get("a:p2")?.kind === "defer" && limited.get("a:p3")?.kind === "defer", "lower priorities wait for a later cycle");

    const two = decide([candidate(p3), candidate(p2), candidate(p1)], { maxPostsPerCycle: 2, urgentBypass: false });

    assert(two.get("a:p1")?.kind === "publish" && two.get("a:p2")?.kind === "publish" && two.get("a:p3")?.kind === "defer", "P2 comes before P3");

    /* 6. Duplicates: a CVE posted recently is not posted again through another advisory. */
    const kevItem = evaluated({ itemKey: "kev:CVE-2026-0100", title: "FortiGate exploited", cves: ["CVE-2026-0100"], kevListed: true });
    const vendorItem = evaluated({ itemKey: "fortinet:FG-1", title: "FortiGate advisory", cves: ["CVE-2026-0100"], severity: "critical" }, SCOPE, ["CVE-2026-0100"]);

    const sameCycle = decide([candidate(kevItem), candidate(vendorItem)]);
    const kinds = [sameCycle.get(kevItem.itemKey)?.kind, sameCycle.get(vendorItem.itemKey)?.kind].sort();

    assert(kinds[0] === "publish" && kinds[1] === "suppress", `one underlying threat is posted once per cycle: ${kinds}`);

    const recent = new Map<string, RecentCve>([
        ["CVE-2026-0100", { itemKey: "kev:CVE-2026-0100", publishedAt: "2026-11-13T00:00:00.000Z", exploitation: "confirmed", iocCount: 0 }],
    ]);

    assert(decide([candidate(vendorItem)], {}, recent).get(vendorItem.itemKey)?.kind === "suppress", "a CVE posted yesterday is suppressed in another advisory");

    const withIocs = { ...vendorItem, iocs: [{ type: "ipv4" as const, value: "203.0.113[.]5", source: "x" }] };

    assert(decide([candidate(withIocs)], {}, recent).get(vendorItem.itemKey)?.kind === "publish", "an advisory adding indicators is worth posting");

    const partlyCovered = { ...vendorItem, cves: ["CVE-2026-0100", "CVE-2026-0101"] };

    assert(decide([candidate(partlyCovered)], {}, recent).get(vendorItem.itemKey)?.kind === "publish", "an advisory with uncovered CVEs is not a duplicate");

    const old = new Map([[...recent][0]].map(([cve, entry]) => [cve, { ...entry, publishedAt: "2026-10-01T00:00:00.000Z" }]));

    assert(decide([candidate(vendorItem)], {}, old).get(vendorItem.itemKey)?.kind === "publish", "outside the dedupe window a CVE may be posted again");

    /* Already posted, same content: never posted again. */
    const published = { lastPublishedAt: "2026-11-10T00:00:00.000Z", exploitation: "none" as const, iocCount: 0 };

    assert(decide([candidate(p2, published)]).get(p2.itemKey)?.kind === "keep", "an unchanged posted item is not reposted");

    /* 7. A material update is reconsidered and posted as an update. */
    const nowExploited = { ...p2, exploitation: "confirmed" as const, priority: "P1" as const };
    const update = decide([candidate(nowExploited, published)]).get(p2.itemKey);

    assert(update?.kind === "publish" && update.updated, "newly confirmed exploitation is posted as an update");

    const recentPost = { ...published, lastPublishedAt: "2026-11-14T06:00:00.000Z" };
    const newIocs = { ...p2, iocs: [{ type: "domain" as const, value: "evil[.]example", source: "x" }] };

    assert(decide([candidate(newIocs, recentPost)]).get(p2.itemKey)?.kind === "defer", "a non-urgent update within the cooldown waits");
    assert(decide([candidate(newIocs, published)]).get(p2.itemKey)?.kind === "publish", "after the cooldown, new indicators are posted");

    const urgentUpdate = decide([candidate({ ...nowExploited, matchedBioPharma: ["x"] }, recentPost)]).get(p2.itemKey);

    assert(urgentUpdate?.kind === "publish", "newly confirmed P1 exploitation skips the cooldown");

    /* 8. The per-cycle limit, with the urgent exception. */
    const many = Array.from({ length: 6 }, (_, index) =>
        evaluated({ itemKey: `m:${index}`, title: `FortiGate flaw ${index}`, severity: "critical", cves: [`CVE-2026-02${index}0`] }),
    );
    const capped = decide(many.map((item) => candidate(item)), { maxPostsPerCycle: 3 });

    assert([...capped.values()].filter((d) => d.kind === "publish").length === 3, "no more than the limit is posted");
    assert([...capped.values()].filter((d) => d.kind === "defer").length === 3, "the rest are kept, not discarded");

    const urgent = evaluated({ itemKey: "u:1", title: "FortiGate exploited", cves: ["CVE-2026-0300"] }, SCOPE, ["CVE-2026-0300"]);
    const withUrgent = decide([...many, urgent].map((item) => candidate(item)), { maxPostsPerCycle: 1 });

    assert(withUrgent.get("u:1")?.kind === "publish", "confirmed P1 exploitation is posted first");

    const urgentOverflow = decide(
        [urgent, { ...urgent, itemKey: "u:2", cves: ["CVE-2026-0301"] }, { ...urgent, itemKey: "u:3", cves: ["CVE-2026-0302"] }].map((item) => candidate(item)),
        { maxPostsPerCycle: 1, urgentMaxPerCycle: 1 },
    );

    assert(
        [...urgentOverflow.values()].filter((d) => d.kind === "publish").length === 2 &&
        [...urgentOverflow.values()].some((d) => d.kind === "publish" && d.urgent),
        "one urgent post may exceed the limit, and no more",
    );

    assert(
        [...decide([urgent, { ...urgent, itemKey: "u:2", cves: ["CVE-2026-0301"] }].map((item) => candidate(item)), { maxPostsPerCycle: 1, urgentBypass: false }).values()]
            .filter((d) => d.kind === "publish").length === 1,
        "with the urgent exception off, the limit holds",
    );

    /* Minimum priority and age */
    assert(decide([candidate(p3)], { minPriority: "P2" }).get(p3.itemKey)?.kind === "ignore", "items below the minimum priority are not posted");

    const stale = evaluated({ title: "FortiGate flaw", severity: "critical", publishedAt: "2026-10-01T00:00:00.000Z" });

    assert(decide([candidate(stale)]).get(stale.itemKey)?.kind === "expire", "outdated items are not posted for the first time");

    /* 9. An empty cycle posts nothing. */
    assert(decide([]).size === 0, "no candidates, no decisions");
    assert(
        [...decide([candidate(ignored)]).values()].every((d) => d.kind !== "publish"),
        "nothing meeting the threshold means nothing is posted",
    );

    console.log("✓ Selection ranks P1 first, suppresses duplicates, reconsiders real updates, and respects limits and empty cycles");
}

/* --------------------------- 10-11. Indicators --------------------------- */

const ADVISORY_HTML = `
<h2>Technical Details</h2>
<p>For example, an attacker may contact example.com or 192.0.2.1 in a lab setup.</p>
<p>Version 10.2.1.4 fixes this. See https://vendor.example/advisory for details.</p>
<h2>Indicators of Compromise</h2>
<p>The following indicators were observed:</p>
<table>
<tr><td>203.0.113[.]45</td><td>C2 server</td></tr>
<tr><td>198.51.100.7</td><td>Staging</td></tr>
<tr><td>update-check[.]example[.]net</td><td>Domain</td></tr>
<tr><td>hxxps://cdn.bad-host[.]example/payload.bin</td><td>Download URL</td></tr>
<tr><td>e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855</td><td>SHA256</td></tr>
<tr><td>D41D8CD98F00B204E9800998ECF8427E</td><td>MD5</td></tr>
<tr><td>svchost_update.exe</td><td>Dropper</td></tr>
</table>
<h2>Mitigations</h2>
<p>Block evil[.]example.org and 203.0.113.99 is our sinkhole recommendation.</p>
`;

function testIocs(): void {
    const iocs = extractIocs(ADVISORY_HTML, "https://example.test/aa26-001a");
    const values = iocs.map((ioc) => `${ioc.type}=${ioc.value}`);

    const expected = [
        "ipv4=203.0.113[.]45",
        "ipv4=198.51.100.7",
        "domain=update-check[.]example[.]net",
        "url=hxxps://cdn.bad-host[.]example/payload.bin",
        "sha256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "md5=D41D8CD98F00B204E9800998ECF8427E",
        "filename=svchost_update.exe",
    ];

    for (const value of expected) {
        assert(values.includes(value), `indicator kept exactly as published: ${value} (got ${values.join(", ")})`);
    }

    assert(values.length === expected.length, `nothing else is extracted: ${values.join(", ")}`);
    assert(!values.some((value) => /example\.com|192\.0\.2\.1|10\.2\.1\.4|vendor\.example|evil\[\.\]example\.org|203\.0\.113\.99/.test(value)), "text outside the indicator section is never an indicator");
    assert(iocs.every((ioc) => ioc.source === "https://example.test/aa26-001a"), "each indicator records its source");

    /* IPv6 indicators, plain or defanged; times, MAC addresses and non-public ranges are not. */
    const v6 = extractIocs(`<h2>Indicators of Compromise</h2><table>
<tr><td>2a03:2880:f12f:83:face:b00c:0:25de</td><td>C2</td></tr>
<tr><td>2606[:]4700[:]4700[:]0000[:]0000[:]0000[:]0000[:]1111</td><td>Staging</td></tr>
<tr><td>Seen at 12:30:45 from 00:1a:2b:3c:4d:5e</td></tr>
<tr><td>2001:db8::1</td><td>Documentation</td></tr>
<tr><td>fe80::1</td><td>Link-local</td></tr>
<tr><td>::1</td><td>Loopback</td></tr>
</table>`, "https://example.test/v6").map((ioc) => `${ioc.type}=${ioc.value}`);
    assert(v6.length === 2 && v6.includes("ipv6=2a03:2880:f12f:83:face:b00c:0:25de") && v6.includes("ipv6=2606[:]4700[:]4700[:]0000[:]0000[:]0000[:]0000[:]1111"), `public IPv6 addresses are extracted as published, nothing else: ${v6.join(", ")}`);
    const v6File = extractIocsFromIndicatorFile("```\n2a03:2880:f12f:83:face:b00c:0:25de\n2001:db8::1\n```", "x").map((ioc) => ioc.type);
    assert(v6File.join() === "ipv6", `an indicator file's public IPv6 line is extracted: ${v6File.join()}`);

    /* A URL's path keeps its case: two paths that differ only in case are two indicators. */
    const urls = extractIocs(`<h2>IOCs</h2><ul>
<li>hxxps://bad-host[.]example/Payload.bin</li>
<li>hxxps://bad-host[.]example/payload.bin</li>
<li>hxxps://BAD-HOST[.]example/Payload.bin</li>
</ul>`, "https://example.test/urls").map((ioc) => ioc.value);
    assert(urls.length === 2 && urls.includes("hxxps://bad-host[.]example/Payload.bin") && urls.includes("hxxps://bad-host[.]example/payload.bin"), `path case is kept, host case is folded: ${urls.join(", ")}`);

    /* 10. No indicator section: no indicators, and the post says so. */
    assert(extractIocs("<p>Patch now. Contact 203.0.113[.]1 for support.</p>", "x").length === 0, "without an indicator section, nothing is extracted");

    const post = formatFeedPost(evaluated({ title: "FortiGate flaw", severity: "critical" }));

    assert(post.trimEnd().endsWith(NO_IOCS), "a post without indicators says so explicitly");

    /* 11. The post keeps exact values, in code spans so Discord makes no links. */
    const withIocs = formatFeedPost({ ...evaluated({ title: "Campaign X" }), iocs });

    for (const ioc of iocs) {
        assert(withIocs.includes(`\`${ioc.value}\``), `the post shows ${ioc.value} exactly, unlinked`);
    }

    console.log("✓ Indicators come only from the indicator section, exactly as published; missing ones are stated");
}

/* ------------------------------- Formatting ------------------------------- */

function testFormat(): void {
    const item = evaluated({
        title: "CVE-2026-0325 PAN-OS: GlobalProtect Bypass (Severity: HIGH)",
        products: ["PAN-OS"],
        platforms: ["AWS"],
        url: "https://security.paloaltonetworks.com/CVE-2026-0325",
    });
    const post = formatFeedPost(item);
    const lines = post.split("\n");

    assert(lines[0] === POST_DIVIDER, "each post starts with a divider, so grouped Discord messages stay apart");
    assert(
        lines[1] === "**Threat Name:**" && lines[2] === "CVE-2026-0325 PAN-OS: GlobalProtect Bypass",
        `the threat name has its own heading: ${lines.slice(1, 3)}`,
    );

    const headings = lines.filter((line) => line.startsWith("**"));

    assert(
        JSON.stringify(headings) === JSON.stringify(["**Threat Name:**", "**Affected Tools / Products:**", "**Affected Platforms:**", "**Article:**", "**IOCs to Hunt:**"]),
        `exactly the five sections, in order: ${headings}`,
    );
    assert(post.includes("<https://security.paloaltonetworks.com/CVE-2026-0325>"), "the original link is kept");

    /* To-do item 1: EPSS for each CVE the post names, before the article link; never when not asked. */
    const withCves = evaluated({ title: "Three PAN-OS flaws", cves: ["CVE-2026-0325", "CVE-2026-0326"], url: "https://security.paloaltonetworks.com/x" });
    const scored = formatFeedPost(withCves, { epss: new Map([["CVE-2026-0325", { probability: 0.00043, percentile: 0.21, scoreDate: "2026-12-27" }]]) });
    const epssAt = scored.indexOf("**EPSS (FIRST's estimate of exploitation in the next 30 days, not evidence of it):**");
    assert(epssAt > 0 && epssAt < scored.indexOf("**Article:**"), `an EPSS section before the article: ${scored}`);
    assert(scored.includes("- `CVE-2026-0325`: 0.043%, 21st percentile (scored 2026-12-27)") && scored.includes("- `CVE-2026-0326`: no score yet"), "each CVE with its score, or no score said");
    assert(formatFeedPost(withCves, { epss: null }).includes("-# EPSS could not be checked this cycle.") && !formatFeedPost(withCves).includes("EPSS"), "a failed check is said; not asked, nothing shown");
    assert(!formatFeedPost(item, { epss: new Map() }).includes("EPSS"), "a post with no CVE has no EPSS section");
    const six = formatFeedPost(evaluated({ title: "Patch day", cves: Array.from({ length: 7 }, (_, i) => `CVE-2026-100${i}`) }), { epss: new Map() });
    assert((six.match(/: no score yet/g) ?? []).length === 5 && six.includes("- …and 2 more in the article."), "at most five CVEs listed");
    assert(!/summary|remediation|recommend/i.test(post), "no summaries or remediation text");

    /* Hostile source text */
    const hostile = formatFeedPost(evaluated({ title: "@everyone urgent <@123>", products: ["**bold** [link](https://x)"] }));

    assert(!hostile.includes("@everyone") && !hostile.includes("<@123>"), "mentions in source text cannot ping");
    assert(!hostile.includes("[link](https://x)"), "markdown links in source text are neutralised");

    const badLink = formatFeedPost(evaluated({ url: "javascript:alert(1)" }));

    assert(!badLink.includes("javascript:"), "only http and https links are posted");

    /* Length */
    const huge = formatFeedPost({
        ...evaluated({ title: "Campaign" }),
        iocs: Array.from({ length: 300 }, (_, index) => ({ type: "sha256" as const, value: "a".repeat(63) + (index % 10), source: "x" })),
    });

    assert(huge.length <= 2000 && /and \d+ more in the article/.test(huge), "long indicator lists are cut to fit one message and say how many are left");

    const gcp = formatFeedPost(evaluated({ title: "GCP-2026-079", cves: ["CVE-2026-1", "CVE-2026-2"] }));

    assert(gcp.split("\n")[2] === "GCP-2026-079: CVE-2026-1, CVE-2026-2", "a bare bulletin id is named by its CVEs");

    /* The team's inventory: named with its version, never as a verdict. */
    const inventory = parseInventory(["PAN-OS: 10.2.9", "Microsoft Defender|Defender for Endpoint: 4.18.2405", "Okta", "OS: 1", "  ", "Evil @everyone <@1>: 1.0 **x**"]);

    assert(inventory.length === 4 && inventory[1].names[1] === "Defender for Endpoint" && inventory[2].version === null, `inventory entries are parsed; too-short names are dropped: ${JSON.stringify(inventory)}`);

    const ours = formatFeedPost(evaluated({ title: "PAN-OS GlobalProtect flaw exploited", products: ["Defender for Endpoint"] }), { inventory });
    const section = ours.split("\n").slice(ours.split("\n").indexOf("**In Our Inventory:**"));

    assert(section[1]?.startsWith("PAN-OS (we run 10.2.9), Microsoft Defender (we run 4.18.2405)."), `matched products are named with the version the team runs: ${section[1]}`);
    assert(/Matched by product name only: check the affected versions/.test(ours) && !/\b(not )?affected\b(?! versions)|vulnerable|safe/i.test(section[1].replace("affected versions", "")), "it never says the team is or is not affected");
    assert(ours.indexOf("**In Our Inventory:**") > ours.indexOf("**Affected Platforms:**") && ours.indexOf("**In Our Inventory:**") < ours.indexOf("**Article:**"), "the section sits before the article link");

    const notOurs = formatFeedPost(evaluated({ title: "FortiGate flaw" }), { inventory });

    assert(!notOurs.includes("In Our Inventory"), "posts about other products are unchanged");
    const evil = formatFeedPost(evaluated({ title: "Evil @everyone <@1> flaw" }), { inventory });

    assert(evil.includes("In Our Inventory") && !/@everyone|<@1>/.test(evil), "inventory names cannot ping either");
    assert(!formatFeedPost(evaluated({ title: "Windows OS update" }), { inventory }).includes("In Our Inventory"), "a two-letter name never matches");

    console.log("✓ Posts follow the required format exactly and are safe against hostile source text");
}

/* ---------------------------- Status summary ---------------------------- */

function testStatusSummary(): void {
    const posts = [
        { title: "CVE-2026-123039 Check Point flaw", selectedAt: "2026-11-14T10:57:57.000Z", deliveryStatus: "sent" },
        { title: "CVE-2026-114713 UnrealIRCd flaw", selectedAt: "2026-11-14T10:57:57.500Z", deliveryStatus: "sent" },
        { title: "Siemens Desigo", selectedAt: "2026-11-14T07:53:48.000Z", deliveryStatus: "sent" },
    ];
    const run = { startedAt: "2026-11-16T06:07:48.000Z", status: "success", discovered: 74, newItems: 0, selected: 0, deferred: 0, error: null };

    /* The live misreading: a quiet run must read as normal, and sent posts as already delivered. */
    const quiet = summarizeFeed({ enabled: true, nextRunAt: "2026-11-16T09:07:54.000Z", lastRun: run, posts, sentTotal: 6 });

    assert(/0 of them new, and 0 were posted/.test(quiet), `the quiet run is stated plainly: ${quiet}`);
    assert(/normal when the sources publish nothing new/.test(quiet), "a quiet run is explained as normal");
    assert(/next cycle is due at 2026-11-16T09:07:54/.test(quiet), "the next cycle is given");
    assert(
        quiet.includes("Check Point") && quiet.includes("UnrealIRCd") && !quiet.includes("Siemens"),
        `the most recent batch is named by title, and only that batch: ${quiet}`,
    );
    assert(/already in the feed channel/.test(quiet), "delivered posts are said to be in the channel");

    const failed = summarizeFeed({ enabled: true, nextRunAt: null, lastRun: { ...run, status: "failed", error: "every source failed" }, posts, sentTotal: 6 });

    assert(/failed and collected nothing: every source failed/.test(failed), "a failed run is never an empty success");

    const limited = summarizeFeed({ enabled: true, nextRunAt: null, lastRun: { ...run, selected: 3, deferred: 2 }, posts, sentTotal: 6 });

    assert(/2 qualifying items wait for a later cycle/.test(limited), "deferral is explained only when it happened");

    assert(/disabled/.test(summarizeFeed({ enabled: false, nextRunAt: null, lastRun: null, posts: [], sentTotal: 0 })), "a disabled feed says so");
    assert(/Nothing has been posted yet/.test(summarizeFeed({ enabled: true, nextRunAt: null, lastRun: null, posts: [], sentTotal: 0 })), "no posts says so");

    assert(HOW_TO_READ.some((rule) => /never posted again/.test(rule)), "the reading rules state that posts are not repeated");

    console.log("✓ Feed status starts with a plain summary that cannot be read as pending posts or a failure");
}

/* ------------------------------ Quiet notice ------------------------------ */

function testQuietNotice(): void {
    /* The concept list: vetted, short, and uniform. */
    assert(CONCEPTS.length >= 40, `enough concepts that repeats are rare: ${CONCEPTS.length}`);
    assert(new Set(CONCEPTS.map((concept) => concept.question.toLowerCase())).size === CONCEPTS.length, "no concept repeats");

    for (const concept of CONCEPTS) {
        assert(/^What is .+\?$/.test(concept.question), `every question starts with "What is": ${concept.question}`);
        assert(concept.answer.length >= 60 && concept.answer.length <= 320, `answers are one or two lines: ${concept.question} (${concept.answer.length})`);
        assert((concept.answer.match(/[.!?](\s|$)/g) ?? []).length <= 3, `answers are at most a few sentences: ${concept.question}`);
        assert(!/@|<|\*\*|\]\(/.test(concept.answer + concept.question), `no mentions or markdown in a concept: ${concept.question}`);
    }

    const notice = formatQuietNotice(3, CONCEPTS[0]);
    const lines = notice.split("\n");

    assert(lines[0] === POST_DIVIDER, "the notice starts with the divider, like every feed message");
    assert(lines[1] === "There's no latest feed in the last 3 hours.", `the notice says so plainly: ${lines[1]}`);
    assert(lines[3] === "**What is NVD?**" && lines[4] === CONCEPTS[0].answer, "the concept follows as a question and a short answer");
    assert(lines.length === 5 && notice.length < 600, "the notice stays short");

    assert(formatQuietNotice(1, CONCEPTS[0]).includes("in the last hour."), "the wording follows the configured interval");

    const partial = formatQuietNotice(3, CONCEPTS[0], { failed: 2, total: 9 });

    assert(/2 of 9 sources could not be checked/.test(partial), "a notice after a partial cycle says which coverage was missing");

    console.log("✓ The quiet notice is short, honest about coverage, and carries a vetted concept");
}

/* --------------------------- Research articles --------------------------- */

const DFIR_URL = "https://thedfirreport.com/2026/06/29/example/";

async function testResearch(): Promise<void> {
    /* Feeds: title and summary only, marked as research. */
    for (const [source, file] of [["dfir-report", "dfir-report.xml"], ["unit42", "unit42.xml"]] as const) {
        const items = parseSource(source, fixture(file));

        assert(items.length === 4, `${source} parses its recorded feed`);
        assert(
            items.every((item) => item.research && item.itemKey.startsWith(`${source}:`) && /^https:\/\//.test(item.url) && item.publishedAt && item.iocs.length === 0),
            `${source} items are research items with a key, link, and date; indicators come from the article`,
        );
    }

    /* The DFIR Report "Indicators" section: exact values, including plain IPs. */
    const dfir = extractIocs(fixture("dfir-report-article-indicators.html"), DFIR_URL);
    const count = (type: string, list = dfir) => list.filter((ioc) => ioc.type === type).length;

    assert(count("domain") === 15 && count("ipv4") === 8 && count("sha256") === 3 && count("sha1") === 3 && count("md5") === 3, `the indicator section is read in full: ${dfir.length}`);
    assert(dfir.some((ioc) => ioc.value === "opmanager[.]pro") && dfir.some((ioc) => ioc.value === "192.121.22.94"), "values are kept exactly as published");
    assert(dfir[0].type === "ipv4" && dfir.at(-1)?.type === "md5", "the most huntable types come first");

    /* A section at the end of the page stops at the page furniture, and keeps the source's caution. */
    const footer = extractIocs(fixture("dfir-report-article-footer.html"), DFIR_URL);

    assert(count("url", footer) === 11 && footer.every((ioc) => !ioc.value.includes("thedfirreport.com")), `the site's own links are never indicators: ${footer.filter((ioc) => ioc.type === "url").map((ioc) => ioc.value).join(" ")}`);
    assert(footer.every((ioc) => /shared SaaS infrastructure/.test(ioc.note ?? "")), "the source's caution about its indicators is kept");
    assert(/-# Source note: .*shared SaaS infrastructure/.test(formatFeedPost({ ...evaluated({ title: "Flash Alert" }), iocs: footer })), "and shown in the post");

    /* Unit 42: defanged domains and hashes. */
    const unit42 = extractIocs(fixture("unit42-article.html"), "https://unit42.paloaltonetworks.com/x/");

    assert(count("domain", unit42) === 5 && count("sha256", unit42) === 21 && unit42.some((ioc) => ioc.value === "fonts.chrorne[.]com"), "Unit 42 indicator sections are read");

    /* An indicator section that only links to the source's GitHub dataset. */
    const github = fixture("dfir-report-article-github.html");

    assert(extractIocs(github, DFIR_URL).length === 0, "a link to GitHub is a reference, not an indicator");

    const links = indicatorFileLinks(github);

    assert(
        links.length === 1 && links[0].startsWith("https://raw.githubusercontent.com/The-DFIR-Report/DFIR-Report-Indicators/main/"),
        `the source's own indicator file is followed: ${links}`,
    );
    assert(indicatorFileLinks('<h2>Indicators</h2><p>https://github.com/someone-else/iocs/blob/main/list.md</p>').length === 0, "only trusted indicator repositories are followed");

    const file = extractIocsFromIndicatorFile(fixture("dfir-report-indicators.md"), links[0]);

    assert(file.length === 179 && file.every((ioc) => ioc.type === "domain" && ioc.source === links[0]), `the indicator file is read line by line, with its own URL as the source: ${file.length}`);
    assert(file.some((ioc) => ioc.value === "stats.us3.org"), "plain domains count inside a dedicated indicator file");
    assert(extractIocsFromIndicatorFile("# Notes\nexample.com\n203.0.113.9\n", "x").length === 0, "values outside code blocks are never indicators");

    /* Section boundaries and reference links, on a page built to contain each trap. */
    const traps = extractIocs(
        [
            "<h2>Indicators</h2>",
            "<p>hxxps://evil[.]example/payload and https://thedfirreport.com/services/ for more.</p>",
            "<p>Rules: https://github.com/example/rules and https://www.virustotal.com/gui/file/abc</p>",
            "<h5>Share this entry</h5><p>share-site[.]example</p>",
            "<footer><p>footer-host[.]example</p></footer>",
        ].join("\n"),
        DFIR_URL,
    ).map((ioc) => ioc.value);

    assert(JSON.stringify(traps) === JSON.stringify(["hxxps://evil[.]example/payload"]), `only the real indicator survives: ${traps.join(", ")}`);

    const afterFooter = extractIocs("<h2>Indicators of Compromise</h2><p>bad[.]example</p><footer><p>footer-host[.]example</p></footer>", DFIR_URL).map((ioc) => ioc.value);

    assert(JSON.stringify(afterFooter) === JSON.stringify(["bad[.]example"]), `the page footer is never part of the section: ${afterFooter.join(", ")}`);

    const ownSite = extractIocs("<h2>Indicators</h2><p>https://thedfirreport.com/contact/ https://cdn.thedfirreport.com/x hxxp://c2[.]example/a</p>", DFIR_URL).map((ioc) => ioc.value);

    assert(JSON.stringify(ownSite) === JSON.stringify(["hxxp://c2[.]example/a"]), `links to the article's own site are not indicators: ${ownSite.join(", ")}`);

    const huge = extractIocsFromIndicatorFile("```\n" + Array.from({ length: MAX_IOCS + 100 }, (_, index) => `host${index}.example.org`).join("\n") + "\n```\n", "x");

    assert(huge.length === MAX_IOCS && huge.every((ioc) => new RegExp(`lists ${MAX_IOCS + 100} indicators`).test(ioc.note ?? "")), "a very long list is capped, and says how many the source lists");

    /* Enrichment: the article and its indicator file together. */
    const [first] = parseSource("dfir-report", fixture("dfir-report.xml"));
    const enriched = await enrichResearchItem(first, async (url) =>
        url.includes("raw.githubusercontent.com") ? fixture("dfir-report-indicators.md") : github,
    );

    assert(enriched.iocs.length === 179 && enriched.url === first.url, "an article's indicators include its linked dataset");

    /* Priority: indicators make a research article worth posting; without them it is not. */
    const withIocs = evaluated({ title: "Intrusion report", research: true, iocs: dfir }, EMPTY);
    const without = evaluated({ title: "Opinion piece on AI", research: true }, EMPTY);

    assert(withIocs.priority === "P3" && withIocs.confidence === "high" && withIocs.reasons.some((reason) => /publishing 32 indicators/.test(reason)), `a research article with indicators is P3: ${withIocs.priority}`);
    assert(without.priority === "ignore", "a research article without indicators or scope is not posted");

    const claimed = evaluated({ title: "FortiGate intrusion", research: true, exploitationClaim: "reported", iocs: dfir });

    assert(claimed.reasons.some((reason) => /unverified/.test(reason)), "a research article's exploitation claim is labelled unverified");
    assert(evaluated({ title: "pharmaceutical firm breached", research: true, exploitationClaim: "reported", iocs: dfir }).priority === "P1", "scope rules still raise research items");

    /* Same threat through another article: nothing new to hunt, so no second post. */
    const posted: RecentPost[] = [{
        itemKey: "dfir-report:akira",
        title: "From Bing Search to Ransomware: Bumblebee and AdaptixC2 Deliver Akira",
        publishedAt: "2026-11-13T00:00:00.000Z",
        iocValues: new Set(dfir.map((ioc) => ioc.value.toLowerCase())),
    }];

    const repeat = evaluated({ itemKey: "unit42:akira", title: "Akira ransomware via Bumblebee", research: true, iocs: dfir.slice(0, 20) }, EMPTY);

    assert(sameThreat(repeat, posted, NOW, DEFAULT_SELECTION)?.itemKey === "dfir-report:akira", "an article whose indicators were already posted is the same threat");
    assert(decide([candidate(repeat)], {}, new Map(), posted).get("unit42:akira")?.kind === "suppress", "and is not posted again");

    const fresh = { ...repeat, iocs: [...dfir.slice(0, 5), ...unit42] };

    assert(decide([candidate(fresh)], {}, new Map(), posted).get("unit42:akira")?.kind === "publish", "new indicators are new hunting value");

    const sameTitle = evaluated({ itemKey: "x:1", title: "Bumblebee and AdaptixC2 Deliver Akira: From Bing Search to Ransomware", severity: "critical", products: ["FortiGate"] });

    assert(decide([candidate(sameTitle)], {}, new Map(), posted).get("x:1")?.kind === "suppress", "without a CVE or indicators, a near-identical title is the same threat");
    assert(titleSimilarity("BengalSEO Part 1: Anatomy of the Operation", "BengalSEO Part 2: Following the Money") < 0.7, "a series' next part is not a duplicate");
    assert(titleSimilarity("FortiGate SSL-VPN heap overflow", "Entra ID token validation flaw") === 0, "unrelated titles do not match");

    const old = [{ ...posted[0], publishedAt: "2026-10-01T00:00:00.000Z" }];

    assert(decide([candidate(repeat)], {}, new Map(), old).get("unit42:akira")?.kind === "publish", "outside the dedupe window, the threat may be posted again");

    /* Two research articles in one cycle with the same indicators: one post. */
    const twin = { ...repeat, itemKey: "dfir-report:twin", iocs: dfir };
    const both = decide([candidate(twin), candidate(repeat)]);

    assert([...both.values()].filter((d) => d.kind === "publish").length === 1 && [...both.values()].some((d) => d.kind === "suppress"), "one threat, one post, even within a cycle");

    /* An article page that cannot be read: the item waits, it is not posted without indicators. */
    const realFetch = globalThis.fetch;
    const feed = fixture("dfir-report.xml").replace(/<pubDate>[^<]*<\/pubDate>/g, `<pubDate>${new Date().toUTCString()}</pubDate>`);
    let failing = 1;

    globalThis.fetch = (async (input: string | URL | Request) => {
        const url = String(input);

        if (url.endsWith("/feed/")) return new Response(feed, { status: 200 });
        if (url.includes("raw.githubusercontent.com")) return new Response(fixture("dfir-report-indicators.md"), { status: 200 });

        failing -= 1;

        return failing >= 0 ? new Response("down", { status: 503 }) : new Response(fixture("dfir-report-article-indicators.html"), { status: 200 });
    }) as typeof fetch;

    try {
        const options = { timeoutMs: 2000, retry: { attempts: 1, maxDelayMs: 1, budgetMs: 1 }, since: () => new Date(Date.now() - 86_400_000), kevCatalog: async () => ({ catalog: {} }) };
        const partial = await createSourceFetcher(options)("dfir-report");

        assert(partial.length === 3 && partial.every((item) => item.iocs.length > 0), `an unreadable article is left out and the rest are read: ${partial.length}`);

        failing = 99;

        let threw = false;

        try {
            await createSourceFetcher(options)("dfir-report");
        } catch {
            threw = true;
        }

        assert(threw, "when no article can be read, the source counts as failed");
    } finally {
        globalThis.fetch = realFetch;
    }

    console.log("✓ Research articles add real indicators, keep source cautions, and are posted once per threat");
}

/* --------------------- Our vendors' own advisories (2026-12-08) --------------------- */

function testVendorSources(): void {
    const ours: ScopeConfig = { ...EMPTY, securityProducts: ["Splunk", "Okta", "ConnectWise", "ScreenConnect"], logSources: [] };

    /* Splunk: keyed by advisory id, attributed to Splunk, CVEs from the title. */
    const splunk = parseSource("splunk", fixture("splunk.xml"));

    assert(splunk.length === 3 && splunk.every((i) => i.source === "splunk" && /^splunk:SVD-2026-\d{4}$/.test(i.itemKey) && i.products[0] === "Splunk" && i.url.startsWith("https://advisory.splunk.com/advisories/") && i.publishedAt), `Splunk advisories parse: ${splunk.map((i) => i.itemKey).join(", ")}`);
    assert(splunk.some((i) => i.cves.includes("CVE-2026-132825")), "a CVE in a Splunk title is read");

    /* Okta: own advisories kept, developer SDK and library advisories left out. */
    const okta = parseSource("okta", fixture("okta.xml"));

    assert(okta.length === 2 && okta.every((i) => i.products[0] === "Okta" && i.url.startsWith("https://trust.okta.com/security-advisories/") && !/\bSDK\b|librar/i.test(i.title)), `Okta advisories parse without developer SDKs: ${okta.map((i) => i.title.slice(0, 50)).join(" | ")}`);

    /* ConnectWise: ScreenConnect bulletins, attributed to ConnectWise. */
    const connectwise = parseSource("connectwise", fixture("connectwise.xml"));

    assert(connectwise.length === 3 && connectwise.every((i) => i.products[0] === "ConnectWise") && connectwise.some((i) => /ScreenConnect 25\.2\.4/.test(i.title)), "ConnectWise bulletins parse");

    /* Chrome: only the desktop Stable and Extended Stable releases, which list security fixes. */
    const chrome = parseSource("chrome", fixture("chrome.xml"));

    assert(chrome.length === 2 && chrome.every((i) => /^(Stable Channel|Extended Stable) Update for Desktop$/.test(i.title) && i.products[0] === "Google Chrome" && i.url.startsWith("https://chromereleases.googleblog.com/")), `only desktop stable releases: ${chrome.map((i) => i.title).join(" | ")}`);
    assert(chrome.every((i) => /^chrome:\d{4}\/\d{2}\/[a-z0-9_-]+\.html$/.test(i.itemKey)) && new Set(chrome.map((i) => i.itemKey)).size === 2, `Chrome posts are keyed by their dated path, since the slug repeats every month: ${chrome.map((i) => i.itemKey).join(", ")}`);

    /* Google's own words for a Chrome zero-day are a report of exploitation. */
    for (const said of [
        "Google is aware that an exploit for CVE-2026-1234 exists in the wild.",
        "Google is aware that exploits for CVE-2026-1234 and CVE-2026-1235 exist in the wild.",
    ]) assert(exploitationClaimIn(said) === "reported", `Google's zero-day wording: ${said}`);
    assert(exploitationClaimIn("Access to bug details may be kept restricted until a majority of users are updated.") === null, "a routine release note reports nothing");

    /* Severity from the advisory page, as each vendor writes it. */
    assert(highestCvssScore("<p>Advisory ID: SVD-2026-1110 Published: 2026-11-18 Highest CVSSv3.1 Score:  7.5, High Last Updated</p>") === 7.5, "Splunk's 'Highest CVSSv3.1 Score'");
    assert(highestCvssScore("<dt>CVSS v3 Score:</dt><dd>8.7</dd><dt>Vector string:</dt><dd>CVSS:3.1/AV:N/AC:H</dd>") === 8.7, "Okta's 'CVSS v3 Score'");
    assert(highestCvssScore("CVSS Base Score: 6.1 ... CVSS Base Score: 9.8") === 9.8, "the highest of several scores");
    assert(highestCvssScore("No score stated. Severity is assessed separately.") === null, "a page with no score");
    assert(severityFromScore(9.8) === "critical" && severityFromScore(7.5) === "high" && severityFromScore(6.5) === "medium" && severityFromScore(3.1) === "low", "scores map to CVSS severities");

    /* Splunk and Okta: High and Critical posted, others not, unless exploited. */
    const advisory = (severity: RawItem["severity"], extra: Partial<RawItem> = {}) => evaluated({ ...splunk[0], severity, ...extra }, ours);

    assert(advisory("high").priority === "P2" && advisory("critical").priority === "P2", "a High or Critical Splunk advisory is P2");
    for (const severity of ["medium", "unknown"] as const) {
        const item = advisory(severity);
        assert(item.priority === "ignore" && item.reasons.some((r) => /posted at High or Critical, or when exploited/.test(r)), `a ${severity} Splunk advisory is not posted, and says why: ${item.reasons.join("; ")}`);
    }
    assert(advisory("low").priority === "ignore", "a low Splunk advisory is not posted (as for every source)");
    assert(advisory("medium", { exploitationClaim: "reported" }).priority !== "ignore", "an exploited Splunk advisory is posted whatever its rating");
    assert(evaluated({ ...connectwise[0], severity: "unknown" }, ours).priority === "P3", "ConnectWise keeps the usual rule: an unrated advisory for a tool we run is P3");

    /* The vendor's word on an inventory product: a Chrome zero-day posts at once. */
    const inventory = parseInventory(["Google Chrome|Chrome"]);
    const release = (claim: RawItem["exploitationClaim"], extra: Partial<RawItem> = {}) =>
        withInventory(evaluated({ ...chrome[0], exploitationClaim: claim, ...extra }, ours), inventory);

    const zeroDay = release("reported");

    assert(zeroDay.priority === "P2" && zeroDay.reasons.includes(VENDOR_EXPLOITED_REASON) && !zeroDay.reasons.some((r) => r.startsWith("not in scope")), `Google says exploited: P2 at once: ${zeroDay.reasons.join("; ")}`);
    assert(release(null).priority === "ignore", "a routine Chrome release is not posted");
    assert(withInventory(evaluated({ ...chrome[0], exploitationClaim: "reported" }, ours), []).priority === "ignore", "without Chrome in the inventory, nothing changes");
    assert(release("reported", { news: true, source: "thehackernews" }).priority === "ignore", "news saying it is exploited is not the vendor's word");

    console.log("✓ Our vendors' advisories: Splunk and Okta at High/Critical (no developer SDKs), ConnectWise, and Chrome zero-days at once");
}

/* --------------------- The Hacker News, and one story twice --------------------- */

function testTheHackerNews(): void {
    const items = parseSource("thehackernews", fixture("thehackernews.xml"));

    // The recorded feed has 7 entries: a weekly recap, a ThreatsDay roundup and a webinar are not stories.
    assert(items.length === 4, `roundups and webinars are left out: ${items.map((i) => i.title).join(" | ")}`);
    assert(items.every((item) => item.news && item.source === "thehackernews" && item.itemKey.startsWith("thehackernews:") && item.url.startsWith("https://thehackernews.com/") && item.publishedAt && item.iocs.length === 0 && item.text.length > 40), "stories are news, keyed by article, dated, with their summary and no indicators");
    for (const title of ["⚡ Recap: Exchange 0-Day, iPhone Exploit Kits", "ThreatsDay: AI Attacks Hit 100+ Firms + 17 More Stories", "How Hackers Exploit MFA: Webinar Reveals Lessons", "Top 10 Best Fraud Detection Software in 2026"]) {
        assert(!isNewsStory(title), `not a story: ${title}`);
    }
    assert(isNewsStory("TeamViewer Warns of Critical CVSS 10.0 Flaw That Could Allow Remote Code Execution"), "a story is a story");

    /* The same story from two news sites: real headline pairs from 2026-12-01 to 12-07. */
    const pairs: Array<[string, string]> = [
        ["USB2Shell Linux Kernel Flaw Lets Malicious USB Devices Gain Root Access Without Login", "New USB2shell Attack Lets Hackers Gain Root Access with a Malicious USB"],
        ["GitHub Commit History Exposes 80,409 Espionage Commands From Chinese-Speaking Hackers", "80,409 Espionage Commands by Chinese-Speaking Hackers Exposed on GitHub"],
        ["Docker Sandboxes Flaw Lets Malicious AI Agent Kit Updates Steal Developers' API Keys", "Docker Sandboxes Flaw Could Let Malicious AI Agents Steal OpenAI, Claude, and GitHub Keys"],
        ["NSA Urges Immediate Post-Quantum Migration After Undisclosed AI Cryptography Discoveries", "NSA Urges Immediate Shift to Post-Quantum Cryptography to Protect National Security Systems"],
        ["Critical JetBrains TeamCity Flaw Lets Attackers Hijack Build Agents Without Authentication", "Hackers Actively Exploit Critical JetBrains TeamCity Flaw to Hijack Build Agents"],
    ];
    const different: Array<[string, string]> = [
        ["Hackers Flood Hugging Face and GitHub With 5,000+ Fake Game Cheat Malware Lures", "Hackers Hide Password-Stealing Malware in Hugging Face AI Models, Then Trick Users Into Running It"],
        ["Google Chrome to Distrust P-256 CA Keys in March 2027 Amid Growing Cryptography Concerns", "Google Chrome to Issue Security Warnings for Websites Using Certain HTTPS Certificates Starting 2027"],
        ["Hackers Target Critical WP Rocket Flaw Allowing Unauthenticated Remote Code Execution", "Critical ManageEngine Applications Manager Flaw Allows Remote Command Execution Without Login"],
    ];
    const headlines = [...pairs.flat(), ...different.flat(), "Hackers Exploit Microsoft Entra Connect Health Flaw", "Critical Telnet Flaw Lets Hackers Gain Root Access"];
    const frequencies = headlineFrequencies(headlines);
    const thn = (title: string, cves: string[] = []) => ({ itemKey: `thehackernews:${title.length}`, title, cves });
    const csn = (title: string, cves: string[] = []) => ({ itemKey: `cybersecuritynews:${title.length}`, title, cves });

    for (const [a, b] of pairs) assert(sameStory(thn(a), csn(b), frequencies), `the same story from two sites: ${a}`);
    for (const [a, b] of different) assert(!sameStory(thn(a), csn(b), frequencies), `different stories stay apart: ${a}`);

    const [usbA, usbB] = pairs[0];

    assert(!sameStory(csn(usbA), { ...csn(usbB), itemKey: "cybersecuritynews:other" }, frequencies), "one site's own repeats keep the 70% rule");
    assert(!sameStory(thn(usbA, ["CVE-2026-1"]), csn(usbB, ["CVE-2026-2"]), frequencies), "different CVEs are different stories, whatever the words");
    assert(sameStory(thn(usbA, ["CVE-2026-1"]), csn(usbB, []), frequencies), "one side naming no CVE is no conflict");
    assert(!sameStory({ ...thn(usbA), itemKey: "unit42:x" }, csn(usbB), frequencies), "research and advisories are not news: their duplicates go by CVE and indicators");
    assert(!sameStory(thn(usbA), csn(usbB), headlineFrequencies([...headlines, usbA, usbB, "USB2Shell part 2", "USB2Shell part 3", "USB2Shell part 4"].map((t, i) => `${t} ${i}`))), "a name in many headlines is not distinctive");

    /* Selection: the second site's report of a posted story is suppressed, within 72 hours only. */
    const story = (source: "thehackernews" | "cybersecuritynews", title: string) =>
        evaluated({ source, itemKey: `${source}:${title.length}`, news: true, title, kevListed: true, cves: [] }, { ...SCOPE, securityProducts: ["TeamCity", "Docker"] });
    const posted = story("cybersecuritynews", pairs[4][1]);
    const later = story("thehackernews", pairs[4][0]);
    const post = (hoursAgo: number): RecentPost => ({ itemKey: posted.itemKey, title: posted.title, publishedAt: new Date(NOW.getTime() - hoursAgo * 3_600_000).toISOString(), iocValues: new Set(), cves: [] });

    const fresh = selectForPublication([candidate(later)], new Map(), DEFAULT_SELECTION, NOW, [post(6)], headlines);

    assert(fresh.get(later.itemKey)?.kind === "suppress", `the same story six hours later from another site is not posted again: ${JSON.stringify(fresh.get(later.itemKey))}`);
    assert(selectForPublication([candidate(later)], new Map(), DEFAULT_SELECTION, NOW, [post(80)], headlines).get(later.itemKey)?.kind === "publish", "after 72 hours it is news again");

    /* Both sites' reports arrive in one cycle: one post. */
    const both = selectForPublication([candidate(story("thehackernews", pairs[3][0])), candidate(story("cybersecuritynews", pairs[3][1]))], new Map(), { ...DEFAULT_SELECTION, maxPostsPerCycle: 5 }, NOW, [], headlines);

    assert([...both.values()].filter((d) => d.kind === "publish").length === 1 && [...both.values()].some((d) => d.kind === "suppress"), `one story in one cycle from two sites is posted once: ${JSON.stringify([...both.values()])}`);

    console.log("✓ The Hacker News: stories only, no roundups; one story from two news sites is posted once, different stories are not merged");
}

/* ------------------------------ News reports ------------------------------ */

async function testNews(): Promise<void> {
    const items = parseSource("cybersecuritynews", fixture("cybersecuritynews.xml"));

    assert(items.length === 4, `the recorded Cyber Security News feed parses: ${items.length}`);
    assert(
        items.every((item) => item.news && !item.research && item.itemKey.startsWith("cybersecuritynews:") && item.url.startsWith("https://cybersecuritynews.com/") && item.publishedAt && item.iocs.length === 0),
        "news items are marked as news, keyed by article, dated, and carry no indicators",
    );
    assert(items.every((item) => !/appeared first on/i.test(item.text)), "the site's footer is not part of the text");

    const puppet = items.find((item) => /Puppet Enterprise/.test(item.title));

    assert(puppet, "the exploited-vulnerability story is in the fixture");

    /* Secondary reporting: its exploitation claim is shown as unverified. */
    const claimed = evaluated({ ...puppet, exploitationClaim: "reported", text: `${puppet.text} FortiGate` });

    assert(claimed.priority === "P2" && claimed.reasons.some((reason) => /news report describes exploitation \(unverified/.test(reason)), `an in-scope exploitation claim from news is posted and marked unverified: ${claimed.priority} ${claimed.reasons.join("; ")}`);

    /* Out of scope and not in KEV: not posted, however alarming the headline. */
    const banks = items.find((item) => /Global Banks/.test(item.title))!;

    assert(evaluated({ ...banks, platforms: [] }, { ...SCOPE, logSources: [] }).priority === "ignore", "news outside the scope is not posted");
    assert(evaluated({ ...banks, cves: ["CVE-2026-1111"] }, { ...SCOPE, logSources: [] }, ["CVE-2026-1111"]).priority === "P3", "news naming a KEV-listed CVE is posted");

    /* Article pages are never read for a news source. */
    const realFetch = globalThis.fetch;
    const feed = fixture("cybersecuritynews.xml").replace(/<pubDate>[^<]*<\/pubDate>/g, `<pubDate>${new Date().toUTCString()}</pubDate>`);
    const requested: string[] = [];

    globalThis.fetch = (async (input: string | URL | Request) => {
        requested.push(String(input));
        return new Response(feed, { status: 200 });
    }) as typeof fetch;

    try {
        const options = { timeoutMs: 2000, retry: { attempts: 1, maxDelayMs: 1, budgetMs: 1 }, since: () => new Date(Date.now() - 86_400_000), kevCatalog: async () => ({ catalog: {} }) };
        const fetched = await createSourceFetcher(options)("cybersecuritynews");

        assert(fetched.length === 4 && requested.length === 1 && requested[0] === "https://cybersecuritynews.com/feed/", `only the feed is requested: ${requested.join(" ")}`);
    } finally {
        globalThis.fetch = realFetch;
    }

    console.log("✓ News reports are parsed, marked unverified, scope-gated, and never scraped for indicators");
}

/* -------------------- Fluency Security advisories (JSON Feed) -------------------- */

function testFluency(): void {
    const items = parseSource("fluency", fixture("fluency-splash.json"));
    const titles = items.map((i) => i.title);

    // Advisories and detection releases only; product news is left out.
    assert(items.length === 5, `five attack items of seven entries: ${titles.join(" | ")}`);
    assert(!titles.some((t) => /Reports Release|Fluency Console/.test(t)), "product news is not collected");
    assert(titles.includes("Advisory: Phished Sign-Ins Used to Hijack Workday Payroll Sessions") && titles.some((t) => t.startsWith("New AWS Detections")), "advisories and detection releases are collected");

    for (const item of items) {
        assert(item.source === "fluency" && item.itemKey.startsWith("fluency:") && item.url.startsWith("https://manual.ingext.io/splash/"), `key and link: ${item.itemKey} ${item.url}`);
        assert(item.research === true && item.subscribed === true && Boolean(item.publishedAt) && item.text.length > 200, `flags, date and text: ${item.title}`);
    }

    // Followed in full: posted even when no scope list matches, and labelled as the vendor's research.
    for (const item of items) {
        const result = evaluate(item, EMPTY, new Set());
        assert(result.priority === "P3" && result.reasons.some((r) => r.includes("a source the SOC follows in full")), `${item.title}: ${result.priority}`);
    }
    const spray = items.find((i) => i.title.includes("Microsoft 365 Password Spray"))!;
    const scoped = evaluate(spray, SCOPE, new Set());
    assert(scoped.priority !== "ignore" && scoped.matchedLogSources.includes("Microsoft 365"), `scope rules still apply first: ${scoped.priority} ${scoped.reasons.join("; ")}`);

    const selfNamed = parseSource("fluency", JSON.stringify({ version: "https://jsonfeed.org/version/1", items: [{ title: "Advisory: test", url: "https://manual.ingext.io/splash/2026-12-02-x", tags: ["advisory"], content_html: "<p>Fluency Security customers are protected. Fluency SIEM detects this.</p>" }] }))[0]!;
    const own = evaluate(selfNamed, { ...EMPTY, securityProducts: ["Fluency Security", "Fluency SIEM"] }, new Set());
    assert(own.matchedSecurityProducts.length === 0 && !own.products.includes("Fluency Security"), `the publisher is never an affected product: ${own.products}`);

    const post = formatFeedPost({ ...spray, ...evaluate(spray, EMPTY, new Set()) });
    assert(post.includes("<https://manual.ingext.io/splash/2026-11-01-m365-password-spray>") && post.length <= 2000, "the post links the advisory");

    // Only Fluency's own https pages, from a real JSON Feed.
    const doctored = JSON.stringify({
        version: "https://jsonfeed.org/version/1",
        items: [
            { title: "Advisory: elsewhere", url: "https://evil.example/x", tags: ["advisory"], content_html: "<p>x</p>" },
            { title: "Advisory: plain http", url: "http://manual.ingext.io/splash/x", tags: ["advisory"], content_html: "<p>x</p>" },
            { title: "Advisory: kept", url: "https://manual.ingext.io/splash/2026-12-01-x", tags: ["Advisory"], content_html: "<p>Ongoing attacks from 185.220.101.47.</p>", date_published: "2026-12-01T00:00:00.000Z" },
        ],
    });
    const only = parseSource("fluency", doctored);
    assert(only.length === 1 && only[0]!.title === "Advisory: kept", `off-site and plain-http links are dropped: ${only.map((i) => i.title)}`);
    for (const bad of ["<html>Just a moment...</html>", "{\"items\": []}", "not json"]) {
        let threw = false;
        try { parseSource("fluency", bad); } catch { threw = true; }
        assert(threw, `a page that is not a JSON Feed is an error, not an empty feed: ${bad}`);
    }

    // Older items are left to the posting window, as for every source.
    assert(withinWindow(items, new Date("2026-11-10T00:00:00Z")).every((i) => i.publishedAt! >= "2026-11-10"), "recent items only");
    console.log("✓ Fluency advisories and detection releases are collected from its JSON Feed and always posted");
}

/* A post stays one Discord message, whatever the source sends (audit P1-L). */
function testPostBounds(): void {
    const longUrl = `https://unit42.paloaltonetworks.com/${"a".repeat(2_400)}`;
    const many = Array.from({ length: 40 }, (_, i) => `Product number ${i} with a long descriptive name`);
    const cves = Array.from({ length: 30 }, (_, i) => `CVE-2026-${1000 + i}`);
    const attack = ["T1059", "T1059.001", "T1566", "T1566.001", "T1190", "T1133", "T1078", "T1486"];
    const item = { ...evaluated({ title: "X".repeat(500), url: longUrl, products: many, platforms: many, cves }), attack };
    const epss = new Map(cves.map((cve) => [cve, { cve, probability: 0.5, percentile: 0.9, scoreDate: "2026-12-01" }]));
    const post = formatFeedPost(item as never, { epss: epss as never });

    assert(post.length <= 1950, `a post with an oversized link, lists, techniques and scores stays in one message: ${post.length}`);
    assert(!post.includes("a".repeat(500)) && post.includes("<https://unit42.paloaltonetworks.com/> (the article's own link is"), "an oversized link is replaced by its site and the reason, never cut");
    assert(/EPSS \(FIRST/.test(post) && /ATT&CK Techniques/.test(post), "what fits is kept");

    // With a long inventory match as well, the optional sections give way, and the post says so.
    const inventory = many.map((name, i) => ({ names: [name], version: `${i}.${"9".repeat(50)}` }));
    const crowded = formatFeedPost(item as never, { epss: epss as never, inventory });
    assert(crowded.length <= 1950 && /left out to keep this to one message/.test(crowded) && /In Our Inventory/.test(crowded), `optional sections give way to the inventory, and the post says so: ${crowded.length}`);
    assert(/and \d+ more/.test(post), "long lists say how many more there are");

    const withIocs = formatFeedPost({ ...item, iocs: Array.from({ length: 80 }, (_, i) => ({ type: "ipv4" as const, value: `45.33.${i}.1`, source: longUrl })) } as never, { epss: epss as never });
    assert(withIocs.length <= 1950 && /more in the article/.test(withIocs), `with indicators too: ${withIocs.length}`);

    assert(articleLink("https://example.com/short") === "<https://example.com/short>" && articleLink("javascript:alert(1)") === null, "a normal link is posted whole, a non-web one not at all");

    const retro = formatRetroHuntAlert({ published: `https://evil.example/${"b".repeat(2_000)}`, title: "T", source: "Unit 42", url: longUrl, lookups: 2, lastAt: "2026-12-01T00:00:00Z", days: 30 });
    assert(retro.length <= 1950, `a retro-hunt alert stays in one message: ${retro.length}`);

    const digest = formatKevDigest([{ title: "Thing", cves: ["CVE-2026-1"], products: [], url: longUrl }]);
    assert(digest.length <= 1950 && !digest.includes("a".repeat(500)), "the KEV digest bounds its links too");

    console.log("✓ Oversized links, titles, lists and sections are bounded, and a post stays one message");
}

async function main(): Promise<void> {
    testFluency();
    await testResearch();
    await testNews();
    testTheHackerNews();
    testVendorSources();
    testQuietNotice();
    testStatusSummary();
    testParsing();
    testExploitationEvidence();
    testPriorities();
    testSelection();
    testKevDigest();
    testNewsAboutOurTools();
    testReportedAttacks();
    testIocs();
    testFormat();
    testPostBounds();

    console.log("Threat feed logic tests PASSED");
}

main().catch((error) => {
    console.error("Threat feed logic tests FAILED");
    console.error(error);
    process.exitCode = 1;
});
