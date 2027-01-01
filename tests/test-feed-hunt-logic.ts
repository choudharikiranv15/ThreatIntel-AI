/*
 * Ready hunting queries after P1/P2 feed posts (src/feed/hunt.ts): which posts
 * get them, what they contain, and that they always fit Discord, keep their
 * code blocks whole, and carry only validated, escaped values.
 */
import { huntingMessages, MAX_HUNT_INDICATORS } from "../src/feed/hunt.js";
import type { EvaluatedItem, Ioc } from "../src/feed/types.js";

function assert(condition: unknown, message: string): asserts condition {
    if (!condition) throw new Error(`Assertion failed: ${message}`);
}

const ioc = (type: Ioc["type"], value: string): Ioc => ({ type, value, source: "test" });

function item(overrides: Partial<EvaluatedItem> = {}): EvaluatedItem {
    return {
        source: "splunk", itemKey: "splunk:SVD-2026-1108", title: "SVD-2026-1108: Security Vulnerabilities in Splunk SOAR - November 2026",
        url: "https://advisory.splunk.com/advisories/SVD-2026-1108", publishedAt: "2026-11-18T00:00:00Z", text: "",
        cves: ["CVE-2026-130001", "CVE-2026-130002"], severity: "critical", exploitationClaim: null, products: ["Splunk"], platforms: [],
        sectors: [], iocs: [], kevListed: false, priority: "P2", exploitation: "none", confidence: "high", reasons: [], attack: [],
        ...overrides,
    } as EvaluatedItem;
}

const fences = (text: string) => (text.match(/```/g) ?? []).length;
const wellFormed = (messages: string[]) => messages.every((m) => m.length <= 1900 && fences(m) % 2 === 0 && m.startsWith("🔎 **Hunting "));

/* Which posts. */
assert(huntingMessages(item({ priority: "P3" })).length === 0, "P3 posts get no queries");
assert(huntingMessages(item(), "off").length === 0, "off sends nothing");
assert(huntingMessages(item({ cves: [], iocs: [] })).length === 0, "a post with no CVE and no indicator gets none");
assert(huntingMessages(item({ iocs: [] }), "sentinel").length === 0, "Sentinel has no standard CVE exposure table, so a CVE-only post gets none there");

/* A P2 advisory with CVEs: one message, Defender's exposure query. */
const [exposure, ...rest] = huntingMessages(item());

assert(exposure && rest.length === 0 && wellFormed([exposure]), `one well-formed message: ${exposure}`);
assert(exposure.includes("🔎 **Hunting query:** SVD-2026-1108") && exposure.includes("**Defender XDR: devices exposed to these 2 CVEs (current inventory)**"), "named after the post, headed by platform");
assert(exposure.includes('let cves = dynamic(["CVE-2026-130001", "CVE-2026-130002"]);') && exposure.includes("DeviceTvmSoftwareVulnerabilities") && exposure.includes("```kql"), "the CVEs as escaped literals in a kql block");
assert(/Not run by the bot\./.test(exposure) && /devices that have the vulnerable software now: exposure, not evidence of exploitation/.test(exposure) && !/last 30 days/.test(exposure), `a CVE-only post says the query reads current inventory, with no time window: ${exposure}`);

/* Indicators, both platforms: every kind on each, nothing dropped, filenames and internal values left out. */
const iocs = [
    ...Array.from({ length: 10 }, (_, i) => ioc("ipv4", `185.220.101.${i + 1}`)),
    ...Array.from({ length: 4 }, (_, i) => ioc("domain", `evil-${i + 1}.example.net`)),
    ioc("url", "https://evil-1.example.net/payload.exe"),
    ioc("sha256", "a".repeat(64)),
    ioc("filename", "payload.exe"),
    ioc("ipv4", "10.20.30.40"),
];
const research = huntingMessages(item({ source: "unit42", itemKey: "unit42:x", title: "Campaign Exploits Ivanti", cves: ["CVE-2026-0001"], iocs }));
const all = research.join("\n");

assert(research.length > 1 && wellFormed(research), `several well-formed messages: ${research.map((m) => m.length).join(", ")}`);
assert(research.every((m, i) => m.includes(`(${i + 1}/${research.length})`)), "numbered when there are several");
for (const heading of [
    "Defender XDR: devices exposed to CVE-2026-0001 (current inventory)", "Defender XDR: Devices and sign-ins that contacted these addresses", "Defender XDR: Connections, email and clicks involving these domains",
    "Defender XDR: Emails, clicks and connections involving these URLs", "Defender XDR: Files, processes and attachments with these hashes",
    "Sentinel: Sign-ins, firewall and cloud activity from these addresses", "Sentinel: DNS and proxy activity for these domains", "Sentinel: Proxy activity for these URLs",
]) assert(all.includes(`**${heading}**`), `query present: ${heading}`);
assert((all.match(/"185\.220\.101\.\d+"/g) ?? []).length === 20, "each of the 10 addresses on both platforms");
assert(!all.includes("10.20.30.40") && !all.includes('"payload.exe"'), "an internal address and a bare filename are never put in a query");
assert(research[research.length - 1].includes("-# From fixed templates"), "the note closes the last message");
assert(/exposure, not evidence of exploitation/.test(all) && /indicator queries search the last 30 days; no results means no match in those tables, not that you are safe/.test(all), "with both, the footer labels each kind of query");

/* IPv6 indicators are hunted like IPv4 ones. */
const v6 = huntingMessages(item({ cves: [], iocs: [ioc("ipv6", "2a03:2880:f12f:83:face:b00c:0:25de"), ioc("ipv6", "2001:db8::1")] }), "defender").join("\n");
assert(v6.includes('"2a03:2880:f12f:83:face:b00c:0:25de"') && !v6.includes("2001:db8::1") && v6.includes("Devices and sign-ins that contacted these addresses"), `a public IPv6 indicator is hunted, a documentation one is not: ${v6.slice(0, 200)}`);

/* A list too long for one query is split, never dropped. */
const longUrls = Array.from({ length: MAX_HUNT_INDICATORS }, (_, i) => ioc("url", `https://cdn-${i}.long-campaign-domain.example.org/static/payloads/stage-two/${"x".repeat(60)}/${i}.bin`));
const split = huntingMessages(item({ cves: [], iocs: longUrls }), "defender");

assert(wellFormed(split), `split messages still fit: ${split.map((m) => m.length).join(", ")}`);
assert(longUrls.every((u) => split.join("\n").includes(u.value)), "every URL is in some query");

/* Over the cap: the first ones are hunted, and the message says so. */
const many = huntingMessages(item({ cves: [], iocs: Array.from({ length: 30 }, (_, i) => ioc("ipv4", `185.220.102.${i + 1}`)) }), "defender");

assert(/first 20 of 30 indicators/.test(many.join("\n")), "the cap is stated");

/* A hostile title cannot ping or break out of the heading. */
const hostile = huntingMessages(item({ title: "@everyone `x` <@123> evil\nsecond line", cves: ["CVE-2026-1234"] }));

assert(hostile.length === 1 && !hostile[0].includes("@everyone") && !hostile[0].includes("<@1") && hostile[0].split("\n")[0].includes("'x'"), `the title is neutralised: ${hostile[0].split("\n")[0]}`);

console.log("✓ Hunting queries: P1/P2 only, Defender exposure for CVEs, Defender and Sentinel for indicators, always within Discord's limit, nothing dropped");
console.log("\nFeed hunting query tests PASSED");
