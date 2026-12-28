import type { InvestigationView } from "../tool-result.js";

/*
 * Several CVEs compared in one answer (to-do item 2). Each CVE goes through the
 * same investigation as threatintel_investigate, with its reuse policy and
 * persistence, one at a time: no unbounded parallel work on a small VM, and no
 * burst against NVD's rate limit. The model gets a compact summary of each; the
 * full views go in the result's details, for the answer check and the
 * comparison table built by code at delivery.
 */

export const MAX_COMPARED = 5;
const CVE_ID = /^CVE-\d{4}-\d{4,}$/;

export type CveList = { compared: string[]; notCompared: string[]; invalid: string[] };

/** The distinct CVE IDs in the order given, the first five compared; anything else is named as not a CVE. */
export function cveList(input: unknown): CveList {
    const values = (Array.isArray(input) ? input : [input]).flatMap((value) => String(value ?? "").split(/[\s,;]+/)).map((value) => value.trim()).filter(Boolean);
    const seen = new Set<string>();
    const valid: string[] = [];
    const invalid: string[] = [];

    for (const value of values) {
        const cve = value.toUpperCase();
        if (!CVE_ID.test(cve)) {
            if (invalid.length < 10) invalid.push(value.slice(0, 40));
            continue;
        }
        if (seen.has(cve)) continue;
        seen.add(cve);
        valid.push(cve);
    }

    return { compared: valid.slice(0, MAX_COMPARED), notCompared: valid.slice(MAX_COMPARED), invalid };
}

export type Investigated = { view: InvestigationView; mode: "reused" | "refreshed" };
export type CompareDeps = { investigate: (cve: string, signal?: AbortSignal) => Promise<Investigated> };
export type ComparedEntry = { target: string; view?: InvestigationView; mode?: Investigated["mode"]; error?: string };

export const COMPARISON_KIND = "cve_comparison";

export type ComparisonDetails = {
    kind: typeof COMPARISON_KIND;
    entries: Array<{ target: string; error?: string }>;
    investigations: InvestigationView[];
    notCompared: string[];
    /** Whether any CVE was retrieved from the providers now, not reused from storage. */
    refreshed: boolean;
};

const clip = (text: string, limit: number) => (text.length > limit ? `${text.slice(0, limit - 1)}…` : text);

const FACT_ORDER = ["description", "kev", "cvss", "epss", "redhatSeverity", "redhatImpact"];

/** At most this many characters for one CVE, so five fit well inside one tool result. */
export const COMPACT_BUDGET = 2400;

/*
 * What the model reads about one CVE: the signals, the products and fixes, the
 * gaps and the references, shrunk step by step until it fits COMPACT_BUDGET.
 */
export function compactCve(entry: ComparedEntry): Record<string, unknown> {
    if (!entry.view) return { target: entry.target, status: "failed", error: entry.error ?? "The investigation failed." };

    const { view } = entry;
    const { summary } = view;
    const sorted = [...view.facts].filter((fact) => typeof fact.claim === "string").sort((a, b) => rank(a.field) - rank(b.field));
    const build = (size: { facts: number; text: number; rows: number; references: number }) => ({
        target: view.target,
        status: view.status,
        mode: entry.mode,
        cvss: { score: summary.cvss.baseScore, severity: summary.cvss.severity, version: summary.cvss.version, source: summary.cvss.source ?? null },
        kevStatus: summary.kevStatus,
        exploitPrediction: summary.exploitPrediction === undefined ? "not checked" : summary.exploitPrediction,
        facts: sorted.slice(0, size.facts).map((fact) => ({
            ...(fact.field ? { field: fact.field } : {}),
            claim: clip(fact.claim, fact.field === "description" ? Math.max(size.text, 300) : size.text),
            ...(fact.untrusted ? { untrusted: true } : {}),
        })),
        affectedVersions: { items: summary.affectedVersions.items.slice(0, 5), total: summary.affectedVersions.total },
        vendorImpact: { statusCounts: summary.vendorImpact.statusCounts, items: summary.vendorImpact.items.slice(0, size.rows) },
        packageFixes: { items: summary.packageFixes.items.slice(0, size.rows), total: summary.packageFixes.total },
        limitations: view.limitations.slice(0, 3).map((item) => clip(String(item), 160)),
        // Only the sources that did not answer: the rest did.
        failedSources: view.providerResults.filter((row) => row.status !== "success" && row.status !== "observed_absence").map((row) => ({ provider: row.provider, status: row.status })),
        references: view.evidence.filter((item) => typeof item.url === "string" && item.url).slice(0, size.references).map((item) => ({ source: item.source, url: item.url })),
    });

    const steps = [
        { facts: 4, text: 200, rows: 2, references: 3 },
        { facts: 3, text: 160, rows: 1, references: 2 },
        { facts: 2, text: 120, rows: 1, references: 1 },
        { facts: 1, text: 100, rows: 0, references: 1 },
    ];
    let compact = build(steps[0]);
    for (const step of steps.slice(1)) {
        if (JSON.stringify(compact).length <= COMPACT_BUDGET) break;
        compact = build(step);
    }

    return compact;
}

function rank(field: string | undefined): number {
    const at = FACT_ORDER.indexOf(field ?? "");
    return at < 0 ? FACT_ORDER.length : at;
}

export async function compareCves(input: unknown, deps: CompareDeps, signal?: AbortSignal): Promise<{ content: Array<{ type: "text"; text: string }>; details: ComparisonDetails }> {
    const list = cveList(input);
    const entries: ComparedEntry[] = [];

    for (const cve of list.compared) {
        signal?.throwIfAborted();
        try {
            const { view, mode } = await deps.investigate(cve, signal);
            entries.push({ target: cve, view, mode });
        } catch (error) {
            signal?.throwIfAborted();
            // Each failure stays with its CVE; the others are still compared.
            entries.push({ target: cve, error: clip(error instanceof Error ? error.message : String(error), 200) });
        }
    }

    const payload = {
        kind: COMPARISON_KIND,
        compared: list.compared,
        ...(list.notCompared.length > 0 ? { notCompared: list.notCompared, notComparedNote: `Only the first ${MAX_COMPARED} CVEs are compared; say which were left out and that they can be asked about next.` } : {}),
        ...(list.invalid.length > 0 ? { notCveIds: list.invalid } : {}),
        ...(list.compared.length === 0 ? { error: "No CVE ID was given. Ask for the CVE IDs, for example CVE-2024-3400." } : {}),
        cves: entries.map(compactCve),
    };

    return {
        content: [{ type: "text", text: JSON.stringify(payload) }],
        details: {
            kind: COMPARISON_KIND,
            entries: entries.map((entry) => ({ target: entry.target, ...(entry.error ? { error: entry.error } : {}) })),
            investigations: entries.flatMap((entry) => (entry.view ? [entry.view] : [])),
            notCompared: list.notCompared,
            refreshed: entries.some((entry) => entry.mode === "refreshed"),
        },
    };
}
