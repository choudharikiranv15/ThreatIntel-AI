import { ATTACK_VERSION, TECHNIQUES } from "./techniques.js";

/*
 * MITRE ATT&CK techniques, only as a source states them. An ID is reported
 * when a source's own text or record names it and it exists, active, in
 * MITRE's published Enterprise data. Nothing is inferred from behaviour,
 * malware names or tags: a technique the source did not name is never added.
 */

export { ATTACK_VERSION };

export type Technique = { id: string; name: string; tactics: readonly string[] };

const TECHNIQUE_ID = /\bT1\d{3}(?:\.\d{3})?\b/g;
export const MAX_TECHNIQUES = 12;

export function technique(id: string): Technique | null {
    const entry = TECHNIQUES[id];

    return entry ? { id, name: entry[0], tactics: entry[1] } : null;
}

/**
 * Technique IDs written in a text, in order of first mention. IDs that are not
 * in MITRE's data (mistyped, revoked or invented) are returned separately and
 * never presented as techniques.
 */
export function statedTechniques(text: string): { known: Technique[]; unknown: string[] } {
    const known: Technique[] = [];
    const unknown: string[] = [];
    const seen = new Set<string>();

    for (const [id] of text.matchAll(TECHNIQUE_ID)) {
        if (seen.has(id)) continue;
        seen.add(id);

        const found = technique(id);

        if (found) {
            if (known.length < MAX_TECHNIQUES) known.push(found);
        } else if (unknown.length < MAX_TECHNIQUES) {
            unknown.push(id);
        }
    }

    return { known, unknown };
}

/** "T1059.001 PowerShell", for posts and statements. */
export const label = (t: Technique) => `${t.id} ${t.name}`;
