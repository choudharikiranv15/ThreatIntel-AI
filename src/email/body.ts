import type { LookupDeps, LookupPayload } from "../lookup/lookup.js";
import { runTriage, type TriagePayload, type TriageSettings } from "../triage/triage.js";
import { parseMessageBody, type AttachmentInfo, type LinkMismatch } from "./message.js";

/*
 * The body of a full message: its links and attachments, read locally, then
 * checked together as one triage, within the same limits as any lookup.
 * Only the links (without query strings) and the attachment hashes are sent
 * to the reputation services; the body text itself goes nowhere.
 */

export type BodyReport = {
    /** "attached file" when hashes could be computed from the original; "pasted text" otherwise. */
    source: "attached file" | "pasted text";
    urls: string[];
    urlsOmitted: number;
    attachments: AttachmentInfo[];
    attachmentsOmitted: number;
    linkMismatches: LinkMismatch[];
    /** Any of the message not read: cut short for size, or parts past the limits. */
    truncated: boolean;
    /** Part of the message did not arrive: cut short for size. */
    tooLarge: boolean;
    /** Parts nested too deep or past the part limit, which were not read. */
    unreadParts: number;
    /** The links and hashes, checked; or why they were not. */
    triage: TriagePayload | { error: string; message: string } | null;
    statement: string;
};

export function bodyStatement(report: Omit<BodyReport, "statement">): string {
    const parts: string[] = [];
    const hashed = report.attachments.filter((a) => a.sha256).length;
    const risky = report.attachments.filter((a) => a.risky);

    parts.push(
        `Body: ${report.urls.length + report.urlsOmitted} distinct link(s) and ${report.attachments.length + report.attachmentsOmitted} attachment(s)` +
        (report.attachments.length ? `, ${hashed} hashed (SHA-256)` : "") + ".",
    );

    if (report.linkMismatches.length) {
        parts.push(`High-risk sign: link text names one site but the link goes to another (${report.linkMismatches.map((m) => `shows ${m.shown}, goes to ${m.target}`).join("; ")}).`);
    }

    if (risky.length) {
        parts.push(`High-risk sign: risky attachment type (${risky.map((a) => `${a.name ?? "unnamed"}: ${a.risky}`).join("; ")}).`);
    }

    if (report.triage && "lookFirst" in report.triage) {
        parts.push(
            report.triage.lookFirst.length
                ? `Reported as malicious by at least one service: ${report.triage.lookFirst.join(", ")}.`
                : "No checked link or attachment hash was reported as malicious; that does not make them safe.",
        );
    } else if (report.triage) {
        parts.push(`Links and hashes not checked: ${report.triage.message}`);
    }

    if (report.tooLarge) parts.push("Part of the message did not arrive (it was too large), so some links or attachments may be missing.");
    if (report.unreadParts > 0) parts.push(`${report.unreadParts} part(s) of the message were not read (nested more than 6 levels deep, or past 150 parts), so some links or attachments may be missing.`);

    return parts.join(" ");
}

export async function analyseBody(
    raw: string,
    exact: boolean,
    requestedBy: string,
    settings: { triage: TriageSettings; checkIndicators: boolean },
    deps: LookupDeps = {},
): Promise<{ report: BodyReport; lookups: LookupPayload[] }> {
    const body = parseMessageBody(raw, exact);
    const hashes = body.attachments.map((a) => a.sha256).filter((h): h is string => Boolean(h));
    const indicators = [...hashes, ...body.urls];
    let triage: BodyReport["triage"] = null;
    let lookups: LookupPayload[] = [];

    if (indicators.length > 0 && settings.checkIndicators) {
        const outcome = await runTriage(indicators.join("\n"), requestedBy, settings.triage, deps);

        if ("error" in outcome) {
            // Links that are all internal or console domains are not an error worth alarming over.
            triage = outcome.error === "no_indicators" ? null : outcome;
        } else {
            triage = outcome.payload;
            lookups = outcome.lookups;
        }
    }

    const report = { source: exact ? "attached file" as const : "pasted text" as const, ...body, triage };

    return { report: { ...report, statement: bodyStatement(report) }, lookups };
}
