import type { Indicator } from "../lookup/indicator.js";
import type { LookupPayload } from "../lookup/lookup.js";
import type { LogEvent } from "./events.js";

/*
 * A detection name in a record, checked against what the lookup of the file
 * hash in the same record found. SOC s13: the Defender alert names
 * Trojan:Win32/Emotet, but VirusTotal labels the file's hash virus.eicar/test,
 * the EICAR antivirus test file. In four runs no answer named the
 * disagreement: twice the hash was never looked up, twice the labels were
 * shown and not compared.
 *
 * Stated as facts only ("the labels do not mention Emotet"): vendors name
 * the same malware differently, so which side is right is for the analyst.
 */

export const HASH_TYPES: ReadonlyArray<Indicator["type"]> = ["md5", "sha1", "sha256"];

/** Microsoft-style detection names: Trojan:Win32/Emotet, Ransom:Win64/LockBit.A!MTB. */
const DETECTION_NAME = /\b([A-Z][A-Za-z]+):([A-Za-z0-9]+)\/([A-Za-z][A-Za-z0-9_-]*)((?:[.!][A-Za-z0-9_]+)*)/g;

type VirusTotalFacts = {
    malicious?: unknown;
    engines?: unknown;
    threatLabel?: unknown;
    flaggedMalicious?: Array<{ label?: unknown }>;
};

function labelsOf(facts: VirusTotalFacts): string[] {
    const labels = [facts.threatLabel, ...(facts.flaggedMalicious ?? []).map((f) => f.label)]
        .filter((label): label is string => typeof label === "string" && label.trim().length > 0);

    return [...new Set(labels)];
}

/** One sentence per record whose detection name the hash lookup does not bear out. */
export function hashDisagreements(events: LogEvent[], lookups: LookupPayload[]): string[] {
    const out: string[] = [];

    for (const lookup of lookups) {
        if (!HASH_TYPES.includes(lookup.type)) continue;

        const vt = lookup.sources.find((s) => s.source === "virustotal" && s.status === "success")?.facts as VirusTotalFacts | undefined;
        if (!vt) continue;

        const hash = lookup.indicator.toLowerCase();
        const malicious = typeof vt.malicious === "number" ? vt.malicious : null;
        const engines = typeof vt.engines === "number" ? vt.engines : null;
        const labels = labelsOf(vt);
        const eicar = labels.some((label) => /eicar/i.test(label));

        for (const event of events.filter((e) => e.raw.toLowerCase().includes(hash))) {
            const names = new Map([...event.raw.matchAll(DETECTION_NAME)].map((m) => [m[0], m[3]] as const));

            for (const [name, family] of names) {
                if (malicious === 0 && engines) {
                    out.push(`${event.id} names ${name}, but 0 of ${engines} VirusTotal engines flag its file hash ${lookup.indicator}. The record and the hash lookup disagree.`);
                    continue;
                }

                if (labels.length === 0 || labels.some((label) => label.toLowerCase().includes(family.toLowerCase()))) continue;

                const count = malicious !== null && engines ? ` (${malicious} of ${engines} engines flag it)` : "";
                const shown = labels.slice(0, 3).join(", ");

                out.push(
                    `${event.id} names ${name}, but VirusTotal labels its file hash ${lookup.indicator} as ${shown}${count}; none of these labels mentions ${family}.` +
                    (eicar ? " EICAR is the standard antivirus test file, a harmless test string." : "") +
                    " The record and the hash lookup disagree.",
                );
            }
        }
    }

    return out.slice(0, 10);
}
