import type { IndicatorType } from "./indicator.js";
import { SOURCE_NAMES, type SourceResult } from "./sources.js";

/*
 * Network context for an IP address: ASN, AS organisation, ISP, country,
 * usage type, network range, hostnames and the Tor flag, from the records the
 * lookup services already returned. Each value names its source; when sources
 * disagree, every value is shown with its source rather than one picked. The
 * same one-line statement is used in every channel and reply.
 */

type Sourced = { value: string; sources: string[] };

export type NetworkContext = {
    asn: Sourced | null;
    organisation: Sourced | null;
    isp: Sourced | null;
    /** ISO country code, with the English name. */
    country: (Sourced & { name: string }) | null;
    /** Other countries some sources give, when they disagree. */
    otherCountries: Array<Sourced & { name: string }>;
    usageType: Sourced | null;
    range: Sourced | null;
    hostnames: string[];
    /** AbuseIPDB's Tor exit flag; null when not checked. */
    tor: boolean | null;
    statement: string | null;
};

const regionNames = (() => {
    try {
        return new Intl.DisplayNames(["en"], { type: "region" });
    } catch {
        return null;
    }
})();

export function countryName(code: string): string {
    try {
        return regionNames?.of(code.toUpperCase()) ?? code.toUpperCase();
    } catch {
        return code.toUpperCase();
    }
}

const clean = (value: unknown, max = 80): string | null => {
    if (typeof value !== "string" && typeof value !== "number") return null;
    const text = String(value).replace(/[\u0000-\u001f\u007f<>@`|*_~]/g, " ").replace(/\s+/g, " ").trim().slice(0, max);
    return text.length > 0 ? text : null;
};

/** Adds a value under its source, merging values that only differ in case or spacing. */
function add(into: Map<string, Sourced>, value: string | null, source: string): void {
    if (!value) return;
    const key = value.toLowerCase().replace(/[^a-z0-9]/g, "");
    const entry = into.get(key) ?? { value, sources: [] };
    // Prefer the source's proper casing ("Google LLC") over a lowercased copy ("google llc").
    if (entry.value === entry.value.toLowerCase() && value !== value.toLowerCase()) entry.value = value;
    if (!entry.sources.includes(source)) entry.sources.push(source);
    into.set(key, entry);
}

/** The value most sources agree on (first seen wins a tie), with the rest. */
function pick(values: Map<string, Sourced>): { best: Sourced | null; rest: Sourced[] } {
    const all = [...values.values()];
    const best = all.reduce<Sourced | null>((top, v) => (!top || v.sources.length > top.sources.length ? v : top), null);
    return { best, rest: all.filter((v) => v !== best) };
}

const NAME = (source: SourceResult["source"]) => SOURCE_NAMES[source];

export function networkContext(results: SourceResult[], type: IndicatorType): NetworkContext | null {
    if (type !== "ipv4" && type !== "ipv6") return null;

    const asns = new Map<string, Sourced>();
    const orgs = new Map<string, Sourced>();
    const isps = new Map<string, Sourced>();
    const countries = new Map<string, Sourced>();
    const usage = new Map<string, Sourced>();
    const ranges = new Map<string, Sourced>();
    const hostnames = new Set<string>();
    let tor: boolean | null = null;

    for (const result of results) {
        // A service with no reports can still describe the network (AbuseIPDB does).
        if ((result.status !== "success" && result.status !== "observed_absence") || !result.facts) continue;

        const f = result.facts as Record<string, unknown>;
        const source = NAME(result.source);

        switch (result.source) {
            case "abuseipdb":
                add(isps, clean(f.isp), source);
                add(countries, clean(f.countryCode, 4)?.toUpperCase() ?? null, source);
                add(usage, clean(f.usageType, 60), source);
                if (typeof f.isTor === "boolean") tor = f.isTor;
                break;
            case "virustotal": {
                const asn = typeof f.asn === "number" && f.asn > 0 ? `AS${f.asn}` : null;
                add(asns, asn, source);
                add(orgs, clean(f.asOwner), source);
                add(countries, clean(f.country, 4)?.toUpperCase() ?? null, source);
                add(ranges, clean(f.network, 50), source);
                break;
            }
            case "otx": {
                // OTX writes "AS60729 stiftung erneuerbare freiheit".
                const match = typeof f.asn === "string" ? /^AS(\d{1,10})\b\s*(.*)$/i.exec(f.asn.trim()) : null;
                if (match) {
                    add(asns, `AS${match[1]}`, source);
                    add(orgs, clean(match[2]), source);
                }
                add(countries, clean(f.country, 4)?.toUpperCase() ?? null, source);
                break;
            }
            case "internetdb":
                for (const name of Array.isArray(f.hostnames) ? f.hostnames : []) {
                    const host = clean(name, 120);
                    if (host && hostnames.size < 3) hostnames.add(host);
                }
                break;
            default:
                break;
        }
    }

    const country = pick(countries);
    const named = (v: Sourced) => ({ ...v, name: countryName(v.value) });
    const context: Omit<NetworkContext, "statement"> = {
        asn: pick(asns).best,
        organisation: pick(orgs).best,
        isp: pick(isps).best,
        country: country.best ? named(country.best) : null,
        otherCountries: country.rest.map(named),
        usageType: pick(usage).best,
        range: pick(ranges).best,
        hostnames: [...hostnames],
        tor,
    };

    return { ...context, statement: networkStatement(context) };
}

/** The fixed Network line, the same everywhere an IP address is reported. */
export function networkStatement(n: Omit<NetworkContext, "statement">): string | null {
    const parts: string[] = [];
    const by = (v: Sourced) => ` (${v.sources.join(", ")})`;

    if (n.asn || n.organisation) parts.push(`ASN: ${[n.asn?.value, n.organisation?.value].filter(Boolean).join(" ")}${by(n.asn ?? n.organisation!)}`);
    if (n.isp) parts.push(`ISP: ${n.isp.value}${by(n.isp)}`);
    if (n.country) {
        const others = n.otherCountries.map((c) => `; ${c.name} (${c.value})${by(c)}`).join("");
        parts.push(`Location: ${n.country.name} (${n.country.value})${by(n.country)}${others}`);
    }
    if (n.usageType) parts.push(`Usage: ${n.usageType.value}${by(n.usageType)}`);
    if (n.range) parts.push(`Range: ${n.range.value}${by(n.range)}`);
    if (n.hostnames.length) parts.push(`Hostname: ${n.hostnames.join(", ")} (Shodan InternetDB)`);
    if (n.tor === true) parts.push("Tor exit node (AbuseIPDB)");

    return parts.length ? parts.join(" · ") : null;
}
