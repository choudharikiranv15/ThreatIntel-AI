/*
 * IPv6, offline: which addresses are public and may be looked up, which are
 * the organisation's own and never leave the gateway, how they are written,
 * which services are asked and how, and how triage and the privacy layer
 * treat them in free text.
 */
import { canonicalIpv6, ipv6Scope, mappedIpv4, parseIndicator, type Indicator } from "../src/lookup/indicator.js";
import { COVERS, lookupSource, resetVirusTotalCallsForTesting } from "../src/lookup/sources.js";
import { Redactor } from "../src/privacy/redact.js";
import { extractIndicators } from "../src/triage/extract.js";

function assert(condition: unknown, message: string): asserts condition {
    if (!condition) {
        throw new Error(`Assertion failed: ${message}`);
    }
}

function testParsing(): void {
    /* Public global unicast is accepted, in canonical form. */
    for (const [input, canonical] of [
        ["2001:4860:4860::8888", "2001:4860:4860::8888"],
        ["2001:4860:4860:0000:0000:0000:0000:8888", "2001:4860:4860::8888"],
        ["2606:4700:4700::1111", "2606:4700:4700::1111"],
        ["[2a03:2880:F12F:83:FACE:B00C::25DE]", "2a03:2880:f12f:83:face:b00c:0:25de"],
        ["2a01:0111:f400::1", "2a01:111:f400::1"],
    ]) {
        const parsed = parseIndicator(input);

        assert(!("error" in parsed) && parsed.type === "ipv6" && parsed.value === canonical, `${input} is a public IPv6 address written ${canonical}: ${JSON.stringify(parsed)}`);
    }

    /* The organisation's own and reserved ranges never leave. */
    for (const address of ["fd12:3456:789a::1", "fc00::5", "fe80::1ff:fe23:4567:890a", "fec0::1", "::1", "::", "ff02::1", "2001:db8::1", "3fff:1::1", "2001:2::9", "2001:10::1", "64:ff9b::1.2.3.4", "100::1"]) {
        const result = parseIndicator(address);

        assert("error" in result && result.error === "not_public", `${address} must be refused as not public`);
    }

    assert(ipv6Scope("fd00::1") === "private" && ipv6Scope("fe80::1") === "private" && ipv6Scope("2001:db8::1") === "reserved" && ipv6Scope("2400:cb00::1") === "public", "scopes");

    /* Zone ids, junk, times, and MAC addresses are not addresses. */
    for (const junk of ["2001:4860:4860::8888%eth0", "fe80::1%eth0", "2001:4860:4860::8888::1", "12:30:45", "00:1a:2b:3c:4d:5e", "gggg::1", "1:2:3:4:5:6:7:8:9", ":::"]) {
        assert("error" in parseIndicator(junk), `${junk} is refused`);
    }

    /* IPv4-mapped addresses are their IPv4 address. */
    assert(mappedIpv4("::ffff:8.8.8.8") === "8.8.8.8" && mappedIpv4("::ffff:0808:0808") === "8.8.8.8" && mappedIpv4("2001:4860::1") === null, "mapped addresses are recognised");

    const mapped = parseIndicator("::ffff:8.8.8.8");

    assert(!("error" in mapped) && mapped.type === "ipv4" && mapped.value === "8.8.8.8", "a mapped public address is looked up as IPv4");
    assert((parseIndicator("::ffff:10.0.0.1") as { error?: string }).error === "not_public", "a mapped private address is refused");

    /* URLs on IPv6 hosts. */
    const url = parseIndicator("http://[2001:4860:4860::8888]:8080/x");

    assert(!("error" in url) && url.type === "url" && url.value === "http://[2001:4860:4860::8888]:8080/x", `a URL on a public IPv6 host keeps its brackets: ${JSON.stringify(url)}`);
    assert("error" in parseIndicator("http://[fd00::1]/admin"), "a URL on a private IPv6 host is refused");
    assert(canonicalIpv6("2001:DB8:0:0:1:0:0:1") === "2001:db8::1:0:0:1", "canonical form follows RFC 5952");

    console.log("✓ Public IPv6 is accepted in canonical form; private, reserved, and malformed input is refused");
}

async function testSources(): Promise<void> {
    assert(COVERS.abuseipdb.includes("ipv6") && COVERS.otx.includes("ipv6") && COVERS.virustotal.includes("ipv6"), "AbuseIPDB, OTX, and VirusTotal answer for IPv6");
    assert(!COVERS.internetdb.includes("ipv6") && !COVERS.greynoise.includes("ipv6"), "services that answer for IPv4 only are not asked");

    const realFetch = globalThis.fetch;
    const urls: string[] = [];

    globalThis.fetch = (async (input: string | URL | Request) => {
        urls.push(String(input));
        return Response.json({});
    }) as typeof fetch;

    const ip: Indicator = { value: "2001:4860:4860::8888", type: "ipv6" };
    const options = { timeoutMs: 2000, retry: { attempts: 1, maxDelayMs: 1, budgetMs: 1 }, keys: { abuseipdb: "k", otx: "k", virustotal: "k" }, virustotalPerMinute: 10 };

    try {
        resetVirusTotalCallsForTesting();

        const internetdb = await lookupSource("internetdb", ip, options);
        const otx = await lookupSource("otx", ip, options);
        const vt = await lookupSource("virustotal", ip, options);

        await lookupSource("abuseipdb", ip, options);

        assert(internetdb.status === "not_applicable" && !urls.some((u) => u.includes("shodan")), "InternetDB is not asked about IPv6");
        assert(urls.some((u) => u.startsWith("https://otx.alienvault.com/api/v1/indicators/IPv6/")), `OTX is asked on its IPv6 endpoint: ${urls.join(" ")}`);
        assert(urls.some((u) => u === "https://www.virustotal.com/api/v3/ip_addresses/2001:4860:4860::8888"), "VirusTotal is asked on its address endpoint");
        assert(urls.some((u) => u.startsWith("https://api.abuseipdb.com/api/v2/check?ipAddress=2001%3A4860%3A4860%3A%3A8888")), "AbuseIPDB is asked with the address encoded");
        assert(otx.reference === "https://otx.alienvault.com/indicator/IPv6/2001%3A4860%3A4860%3A%3A8888" && vt.reference === "https://www.virustotal.com/gui/ip-address/2001:4860:4860::8888", "records link to the right pages");
    } finally {
        globalThis.fetch = realFetch;
        resetVirusTotalCallsForTesting();
    }

    console.log("✓ IPv6 lookups go to the services that support them, on the right endpoints");
}

function testTriageAndPrivacy(): void {
    const alert = [
        "2026-11-22T10:15:30Z sshd[812]: Failed password for root from 2a0d:5600:24:a5::2 port 51234",
        "Accepted from fe80::1c2b:3cff:fe4d:5e6f%eth0 and fd12:3456:789a:1::20",
        "NIC 00:1a:2b:3c:4d:5e at 10:15:30, std::vector, mapped ::ffff:185.220.101.47, doc 2001:db8::1",
    ].join("\n");
    const found = extractIndicators(alert);
    const values = found.indicators.map((i) => `${i.type}:${i.value}`);

    assert(values.includes("ipv6:2a0d:5600:24:a5::2"), `a public IPv6 address in a log line is found: ${values.join(" ")}`);
    assert(values.includes("ipv4:185.220.101.47"), "a mapped IPv4 address is checked as IPv4");
    assert(!values.some((v) => /fe80|fd12|2001:db8|00:1a|10:15/.test(v)), "private, documentation, MAC, and time values are never checked");
    assert(found.internal >= 2, `private IPv6 addresses are counted as kept on the gateway: ${found.internal}`);

    const redactor = new Redactor({ key: Buffer.alloc(32, 7) });
    const text = "Logon from fd12:3456:789a:1::20 and fe80::1c2b:3cff:fe4d:5e6f%eth0 to 2a0d:5600:24:a5::2; host=2a0d:5600:24:a5::2 at 10:15:30, ::1";
    const redacted = redactor.redact(text);

    assert(!/fd12|fe80/.test(redacted) && (redacted.match(/PII_IP_[0-9a-f]{8}/g) ?? []).length === 2, `private IPv6 addresses go to the model as placeholders: ${redacted}`);
    assert((redacted.match(/2a0d:5600:24:a5::2/g) ?? []).length === 2, "a public IPv6 address stays, in a host field too: it is an indicator");
    assert(redacted.includes("10:15:30") && redacted.includes("::1"), "times and loopback are left alone");
    assert(redactor.restore(redacted) === text, "the reply gets the real addresses back");

    console.log("✓ Triage finds public IPv6 in free text; private IPv6 never reaches a service or the model");
}

async function main(): Promise<void> {
    testParsing();
    await testSources();
    testTriageAndPrivacy();
    console.log("IPv6 logic tests PASSED");
}

main().catch((error) => {
    console.error("IPv6 logic tests FAILED");
    console.error(error);
    process.exitCode = 1;
});
