import { isIPv6 } from "node:net";
import { domainToASCII } from "node:url";

/*
 * Turns what an analyst pastes into one well-formed indicator, or refuses it.
 * Indicators often arrive defanged ("hxxp://evil[.]com") or inside a URL. Only
 * public indicators are accepted: a private address or internal hostname is
 * never sent to a third-party service, because the lookup itself would
 * disclose it.
 */

export type IndicatorType = "ipv4" | "ipv6" | "domain" | "url" | "md5" | "sha1" | "sha256";

export type Indicator = { value: string; type: IndicatorType; note?: string };

export type IndicatorRejection = { error: "invalid_indicator" | "not_public" | "unsupported"; message: string };

const MAX_INPUT = 2048;

/** Restores a defanged indicator to its plain form. */
export function refang(input: string): string {
    return input
        .trim()
        .replace(/^[`"'<(\[{]+|[`"'>)\]}.,;]+$/g, "")
        .replace(/^hxxp/i, "http")
        .replace(/^fxp/i, "ftp")
        .replace(/\[(\.|dot)\]|\((\.|dot)\)|\{(\.|dot)\}|\s\[dot\]\s/gi, ".")
        .replace(/\[:\]/g, ":")
        .trim();
}

const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;

/* Ranges that are not public internet addresses (RFC 6890 and related). */
const NON_PUBLIC_V4: Array<[string, number]> = [
    ["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8],
    ["169.254.0.0", 16], ["172.16.0.0", 12], ["192.0.0.0", 24], ["192.0.2.0", 24],
    ["192.88.99.0", 24], ["192.168.0.0", 16], ["198.18.0.0", 15], ["198.51.100.0", 24],
    ["203.0.113.0", 24], ["224.0.0.0", 4], ["240.0.0.0", 4],
];

function toNumber(ip: string): number {
    return ip.split(".").reduce((n, octet) => n * 256 + Number(octet), 0);
}

/** True only for one well-formed public IPv4 address; anything else, malformed included, is not public (audit P2). */
export function isPublicIpv4(ip: string): boolean {
    if (!IPV4.test(ip)) return false;

    const value = toNumber(ip);

    return !NON_PUBLIC_V4.some(([base, bits]) => {
        const size = 2 ** (32 - bits);

        return value >= toNumber(base) && value < toNumber(base) + size;
    });
}

export type Ipv4Range = { kind: "public" | "private" | "shared" | "loopback" | "link-local" | "documentation" | "benchmarking" | "multicast" | "reserved"; label: string };

/* What each non-public range is, so an answer can say so instead of dropping the address. */
const V4_RANGES: Array<[string, number, Ipv4Range]> = [
    ["10.0.0.0", 8, { kind: "private", label: "private (RFC 1918)" }],
    ["172.16.0.0", 12, { kind: "private", label: "private (RFC 1918)" }],
    ["192.168.0.0", 16, { kind: "private", label: "private (RFC 1918)" }],
    ["100.64.0.0", 10, { kind: "shared", label: "shared address space / carrier-grade NAT (RFC 6598)" }],
    ["127.0.0.0", 8, { kind: "loopback", label: "loopback (RFC 1122)" }],
    ["169.254.0.0", 16, { kind: "link-local", label: "link-local (RFC 3927)" }],
    ["192.0.2.0", 24, { kind: "documentation", label: "documentation range TEST-NET-1 (RFC 5737), not used on the internet" }],
    ["198.51.100.0", 24, { kind: "documentation", label: "documentation range TEST-NET-2 (RFC 5737), not used on the internet" }],
    ["203.0.113.0", 24, { kind: "documentation", label: "documentation range TEST-NET-3 (RFC 5737), not used on the internet" }],
    ["198.18.0.0", 15, { kind: "benchmarking", label: "benchmarking range (RFC 2544), not used on the internet" }],
    ["224.0.0.0", 4, { kind: "multicast", label: "multicast (RFC 5771)" }],
];

/** The range an IPv4 address belongs to; null when the text is not one IPv4 address. */
export function ipv4Range(ip: string): Ipv4Range | null {
    if (!IPV4.test(ip)) return null;
    const value = toNumber(ip);
    const found = V4_RANGES.find(([base, bits]) => value >= toNumber(base) && value < toNumber(base) + 2 ** (32 - bits));

    if (found) return found[2];

    return isPublicIpv4(ip) ? { kind: "public", label: "public" } : { kind: "reserved", label: "reserved (RFC 6890), not used on the internet" };
}

/* ---------------------------------- IPv6 ---------------------------------- */

/** The address as 128 bits, or null when it is not one IPv6 address. Zone ids are refused. */
function ipv6Bits(value: string): bigint | null {
    const text = value.trim().replace(/^\[|\]$/g, "");

    if (!isIPv6(text) || text.includes("%")) return null;

    let groups: string[];
    // A dotted IPv4 tail becomes its two hex groups.
    const dotted = text.match(/^(.*:)(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
    const expanded = dotted
        ? `${dotted[1]}${((Number(dotted[2]) << 8) | Number(dotted[3])).toString(16)}:${((Number(dotted[4]) << 8) | Number(dotted[5])).toString(16)}`
        : text;

    if (expanded.includes("::")) {
        const [head, tail] = expanded.split("::");
        const left = head ? head.split(":") : [];
        const right = tail ? tail.split(":") : [];

        groups = [...left, ...Array(8 - left.length - right.length).fill("0"), ...right];
    } else {
        groups = expanded.split(":");
    }

    return groups.length === 8 ? groups.reduce((acc, g) => (acc << 16n) | BigInt(parseInt(g || "0", 16)), 0n) : null;
}

const inPrefix = (bits: bigint, prefix: string, length: number) => {
    const base = ipv6Bits(prefix)!;
    const shift = BigInt(128 - length);

    return bits >> shift === base >> shift;
};

/* Inside global unicast but not for use on the internet (RFC 6890, 9637). */
const NON_PUBLIC_V6: Array<[string, number]> = [
    ["2001:db8::", 32], ["3fff::", 20], ["2001:2::", 48], ["2001:10::", 28], ["2001:20::", 28],
];
/* The organisation's own networks: unique local, link-local, and the old site-local. */
const PRIVATE_V6: Array<[string, number]> = [["fc00::", 7], ["fe80::", 10], ["fec0::", 10]];

export type Ipv6Scope = "public" | "private" | "reserved";

/** Where an IPv6 address belongs, or null when the text is not one. */
export function ipv6Scope(value: string): Ipv6Scope | null {
    const bits = ipv6Bits(value);

    if (bits === null) return null;
    if (PRIVATE_V6.some(([p, l]) => inPrefix(bits, p, l))) return "private";
    if (inPrefix(bits, "2000::", 3) && !NON_PUBLIC_V6.some(([p, l]) => inPrefix(bits, p, l))) return "public";
    return "reserved";
}

/** What a non-public IPv6 address is, for an answer to name; null when it is public or not IPv6. */
export function ipv6RangeLabel(value: string): string | null {
    const scope = ipv6Scope(value);
    const bits = ipv6Bits(value);

    if (scope === null || scope === "public" || bits === null) return null;
    if (scope === "private") return "private IPv6 (unique local or link-local)";
    if (inPrefix(bits, "2001:db8::", 32)) return "IPv6 documentation range 2001:db8::/32 (RFC 3849), not used on the internet";
    if (inPrefix(bits, "3fff::", 20)) return "IPv6 documentation range 3fff::/20 (RFC 9637), not used on the internet";
    if (bits === 1n) return "IPv6 loopback (RFC 4291)";
    return "reserved IPv6 (special use), not used on the internet";
}

/*
 * The refusal names the range, so the answer can tell the analyst what each
 * address is (SOC re-run 2026-12-10, s03: four addresses came back as one
 * "private, reserved, or documentation" line, with no range for any).
 */
function notPublic(value: string, label: string): IndicatorRejection {
    return { error: "not_public", message: `${value} is not public: ${label}. It is not sent to any external service.` };
}

/** The IPv4 address inside an IPv4-mapped IPv6 address (::ffff:a.b.c.d), if it is one. */
export function mappedIpv4(value: string): string | null {
    const bits = ipv6Bits(value);

    if (bits === null || bits >> 32n !== 0xffffn) return null;

    const v4 = Number(bits & 0xffffffffn);

    return [24, 16, 8, 0].map((s) => (v4 >>> s) & 255).join(".");
}

/** The canonical compressed lowercase form (RFC 5952). */
export function canonicalIpv6(value: string): string | null {
    if (ipv6Bits(value) === null) return null;

    try {
        return new URL(`http://[${value.trim().replace(/^\[|\]$/g, "")}]/`).hostname.slice(1, -1);
    } catch {
        return null;
    }
}

/* Suffixes that only exist inside networks, or are reserved for tests. */
const INTERNAL_SUFFIX = /\.(local|localhost|internal|intranet|lan|home|corp|private|arpa|test|example|invalid|onion)$/i;
const LABEL = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/;

/**
 * A host name in its DNS form. An internationalised name is converted to
 * punycode, as a URL's host already is, so "exämple.com" and
 * "https://exämple.com/" name the same host (audit P2).
 */
function domainOf(value: string): string | null {
    const ascii = /[^\x00-\x7f]/.test(value) ? domainToASCII(value) : value;

    if (!ascii) return null;

    const domain = ascii.toLowerCase().replace(/\.$/, "");

    if (domain.length > 253 || !domain.includes(".")) {
        return null;
    }

    const labels = domain.split(".");

    if (!labels.every((label) => LABEL.test(label)) || !/^(xn--[a-z0-9-]+|[a-z]{2,24})$/.test(labels.at(-1) ?? "")) {
        return null;
    }

    return domain;
}

const USAGE = "Give one IP address (IPv4 or IPv6), domain, URL, or file hash (MD5, SHA-1, or SHA-256).";

/*
 * A URL is looked up as a whole, so its host must pass the same public check
 * as a bare host. Credentials and the fragment are removed first: neither
 * identifies the resource, and credentials must never leave the network.
 */
function parseUrl(value: string): Indicator | IndicatorRejection {
    let url: URL;

    try {
        url = new URL(value);
    } catch {
        return { error: "invalid_indicator", message: "That URL could not be read." };
    }

    if (!/^(https?|ftp):$/.test(url.protocol)) {
        return { error: "unsupported", message: "Only http, https, and ftp URLs can be looked up." };
    }

    const host = parseIndicator(url.hostname.replace(/^\[|\]$/g, ""));

    if ("error" in host) {
        return host;
    }

    if (host.type !== "ipv4" && host.type !== "ipv6" && host.type !== "domain") {
        return { error: "invalid_indicator", message: "That URL could not be read." };
    }

    const notes: string[] = [];

    if (url.username || url.password) {
        url.username = "";
        url.password = "";
        notes.push("Credentials in the URL were removed and not sent.");
    }

    url.hash = "";
    url.hostname = host.type === "ipv6" ? `[${host.value}]` : host.value;
    notes.push(`Looked up the full URL; look up ${host.value} for the ${host.type === "domain" ? "domain" : "address"} itself.`);

    return { value: url.toString(), type: "url", note: notes.join(" ") };
}

export function parseIndicator(raw: unknown): Indicator | IndicatorRejection {
    if (typeof raw !== "string" || raw.trim().length === 0 || raw.length > MAX_INPUT) {
        return { error: "invalid_indicator", message: USAGE };
    }

    const value = refang(raw);

    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(value)) {
        return parseUrl(value);
    }

    if (value.length > 253) {
        return { error: "invalid_indicator", message: USAGE };
    }

    if (/^[a-f0-9]{64}$/i.test(value)) return { value: value.toLowerCase(), type: "sha256" };
    if (/^[a-f0-9]{40}$/i.test(value)) return { value: value.toLowerCase(), type: "sha1" };
    if (/^[a-f0-9]{32}$/i.test(value)) return { value: value.toLowerCase(), type: "md5" };

    if (IPV4.test(value)) {
        return isPublicIpv4(value) ? { value, type: "ipv4" } : notPublic(value, ipv4Range(value)!.label);
    }

    if (value.includes(":")) {
        const scope = ipv6Scope(value);

        if (scope === null) {
            return { error: "invalid_indicator", message: USAGE };
        }

        const v4 = mappedIpv4(value);

        if (v4) {
            return parseIndicator(v4);
        }

        const canonical = canonicalIpv6(value) as string;

        return scope === "public" ? { value: canonical, type: "ipv6" } : notPublic(canonical, ipv6RangeLabel(canonical)!);
    }

    const domain = domainOf(value);

    if (!domain) {
        return { error: "invalid_indicator", message: USAGE };
    }

    if (INTERNAL_SUFFIX.test(domain)) {
        return { error: "not_public", message: `${domain} is an internal or reserved name. It is not sent to any external service.` };
    }

    return /[^\x00-\x7f]/.test(value)
        ? { value: domain, type: "domain", note: `Looked up as ${domain}, the DNS form of the internationalised name.` }
        : { value: domain, type: "domain" };
}
