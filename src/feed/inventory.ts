import { matchTerms } from "./classify.js";
import type { EvaluatedItem } from "./types.js";

/*
 * The team's own inventory, from config: which products it runs and, when
 * known, which version. A feed post that names one of them says so, with the
 * version the team runs, so the analyst knows to compare.
 *
 * This is a name match, never a verdict. Advisories describe affected
 * versions in prose, ranges, and build numbers that cannot be compared
 * reliably, so the post never says the team is or is not affected.
 */

export type InventoryEntry = {
    /** The product's name and any other names it goes by. */
    names: string[];
    version: string | null;
};

export const MAX_INVENTORY = 200;
const MAX_MATCHES = 5;

/** "PAN-OS: 10.2.9", "Microsoft Defender|Defender for Endpoint: 4.18", or just "Okta". */
export function parseInventory(entries: string[] | undefined): InventoryEntry[] {
    const parsed: InventoryEntry[] = [];

    for (const raw of (entries ?? []).slice(0, MAX_INVENTORY)) {
        const separator = raw.lastIndexOf(":");
        const namePart = separator > 0 ? raw.slice(0, separator) : raw;
        const version = separator > 0 ? raw.slice(separator + 1).trim().slice(0, 60) || null : null;
        // Names shorter than three characters would match too much.
        const names = [...new Set(namePart.split("|").map((n) => n.trim().slice(0, 80)).filter((n) => n.length >= 3))];

        if (names.length > 0) parsed.push({ names, version });
    }

    return parsed;
}

/** The inventory entries an item names, by any of their names, in its title, products, or platforms. */
export function inventoryMatches(item: Pick<EvaluatedItem, "title" | "products" | "platforms">, inventory: InventoryEntry[]): InventoryEntry[] {
    if (inventory.length === 0) return [];

    const text = [item.title, ...item.products, ...item.platforms].join("\n");

    return inventory.filter((entry) => matchTerms(text, entry.names).length > 0).slice(0, MAX_MATCHES);
}
