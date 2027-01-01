/*
 * Replay integrity, offline (audit P1-D): an investigation is stored the way
 * persistence stores it (without a database), then each piece of provenance
 * metadata outside the payload hashes is altered in turn. Replay must never
 * call such a record fully verified, and an untouched one must still verify.
 */
import { investigateCve } from "../src/engine.js";
import { hashPayload } from "../src/persistence/evidence-hash.js";
import type { InvestigationContext } from "../src/persistence/investigation-context.js";
import { replayContext, UNVERIFIED_SCOPE, VERIFIED_SCOPE } from "../src/persistence/investigation-replay.js";
import type { InvestigationResult } from "../src/types.js";
import { ENGINE_VERSION } from "../src/version.js";

function assert(condition: unknown, message: string): asserts condition {
    if (!condition) {
        throw new Error(`Assertion failed: ${message}`);
    }
}

const CVE = "CVE-2021-44228";
const AT = "2026-12-30T12:00:00.000Z";
const realFetch = globalThis.fetch;

const copy = <T>(value: T): T => JSON.parse(JSON.stringify(value)) as T;

/* A listed, scored CVE, so the record has facts from several sources and inferences. */
function serveSources(): void {
    globalThis.fetch = (async (input: string | URL | Request) => {
        const url = String(input);

        if (url.includes("nvd.nist.gov")) {
            return Response.json({
                totalResults: 1,
                vulnerabilities: [{
                    cve: {
                        id: CVE,
                        published: "2021-12-10T10:15:09.143",
                        lastModified: "2025-04-03T20:03:00.000",
                        vulnStatus: "Analyzed",
                        descriptions: [{ lang: "en", value: "Apache Log4j2 2.0-beta9 through 2.15.0 JNDI features do not protect against attacker controlled LDAP endpoints." }],
                        metrics: { cvssMetricV31: [{ source: "nvd@nist.gov", type: "Primary", cvssData: { version: "3.1", baseScore: 10, baseSeverity: "CRITICAL", vectorString: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H" } }] },
                        references: [{ url: "https://logging.apache.org/log4j/2.x/security.html", tags: ["Vendor Advisory"] }],
                    },
                }],
            });
        }

        if (url.includes("cisa.gov")) {
            return Response.json({
                catalogVersion: "2026.12.30",
                count: 2,
                vulnerabilities: [
                    { cveID: CVE, vendorProject: "Apache", product: "Log4j2", vulnerabilityName: "Apache Log4j2 Remote Code Execution Vulnerability", dateAdded: "2021-12-10", dueDate: "2021-12-24", requiredAction: "Apply updates per vendor instructions." },
                    { cveID: "CVE-2000-0001", dateAdded: "2022-01-01" },
                ],
            });
        }

        if (url.includes("api.first.org")) {
            return Response.json({ status: "OK", data: [{ cve: CVE, epss: "0.944250000", percentile: "0.999990000", date: "2026-12-30" }] });
        }

        if (url.includes("access.redhat.com")) {
            return Response.json({ name: CVE, threat_severity: "Critical", package_state: [] });
        }

        return new Response("{}", { status: 404 });
    }) as typeof fetch;
}

/* As persist-investigation.ts writes it and investigation-context.ts reads it back, through JSON. */
function stored(result: InvestigationResult): InvestigationContext {
    const evidence = result.evidence.map((item, index) => ({
        id: `00000000-0000-0000-0000-00000000000${index}`,
        sourceEvidenceId: item.id,
        source: item.source,
        sourceType: item.sourceType,
        title: item.title,
        url: item.url,
        confidence: item.confidence,
        retrievedAt: new Date(item.retrievedAt).toISOString(),
        rawPayload: copy(item.facts),
        sourceReferences: copy(item.references),
        contentSha256: hashPayload(item.facts),
    }));
    const rowOf = new Map(evidence.map((row) => [row.sourceEvidenceId, row.id]));

    return {
        investigation: {
            id: "11111111-1111-1111-1111-111111111111",
            target: result.target,
            targetType: result.targetType,
            investigationType: result.investigationType,
            status: result.status,
            summary: copy(result.summary) as Record<string, unknown>,
            providerResults: copy(result.providerResults),
            limitations: copy(result.limitations),
            analystGuidance: copy(result.analystGuidance),
            engineVersion: ENGINE_VERSION,
            createdAt: AT,
        },
        evidence,
        facts: result.factProvenance.map((fact, index) => ({
            id: `fact-row-${index}`,
            sourceFactId: fact.id,
            evidenceId: rowOf.get(fact.evidenceId) as string,
            claim: fact.claim,
            field: fact.field ?? null,
            createdAt: AT,
        })),
        inferences: result.inferenceProvenance.map((inference, index) => ({
            id: `inference-row-${index}`,
            sourceInferenceId: inference.id,
            claim: inference.claim,
            supportingFactIds: [...inference.supportingFactIds],
            supportingFacts: [],
            createdAt: AT,
        })),
    };
}

async function main(): Promise<void> {
    serveSources();

    let base: InvestigationContext;

    try {
        const result = await investigateCve(CVE, { requestTimeoutMs: 1000, retry: { attempts: 1, maxDelayMs: 1, budgetMs: 1 } });
        assert(result.evidence.length >= 3 && result.factProvenance.length >= 3, `the fixture investigation has evidence and facts: ${result.evidence.length}/${result.factProvenance.length}`);
        base = stored(result);
    } finally {
        globalThis.fetch = realFetch;
    }

    // Replay must not touch the network.
    globalThis.fetch = (async () => {
        throw new Error("replay must not use the network");
    }) as typeof fetch;

    try {
        const clean = await replayContext(copy(base));
        assert(clean.integrity.fullyVerified && clean.reproduced && clean.differences.length === 0, `an untouched record verifies: ${JSON.stringify(clean.differences)}`);
        assert(clean.scope === VERIFIED_SCOPE && clean.scope.some((line) => /evidence it cites/.test(line)), "the report states what the check covered");
        assert(clean.notCovered === UNVERIFIED_SCOPE && /returned no evidence/.test(clean.notCovered.join(" ")), "and what it could not check");

        const nvdRow = base.evidence.find((row) => row.source === "NVD")!;
        const kevRow = base.evidence.find((row) => row.source === "CISA_KEV")!;
        const nvdFact = base.facts.findIndex((fact) => fact.evidenceId === nvdRow.id);
        assert(nvdFact >= 0 && kevRow, "the fixture has an NVD fact and a KEV row");

        const alterations: Array<[string, (context: InvestigationContext) => void, RegExp]> = [
            ["a fact citing evidence that does not exist", (c) => { c.facts[nvdFact].evidenceId = "99999999-9999-9999-9999-999999999999"; }, /^facts:/],
            ["a fact citing another source's evidence", (c) => { c.facts[nvdFact].evidenceId = kevRow.id; }, /^facts:/],
            ["an evidence URL", (c) => { c.evidence.find((row) => row.source === "NVD")!.url = "https://attacker.example/advisory"; }, /^evidence:/],
            ["an evidence title", (c) => { c.evidence.find((row) => row.source === "NVD")!.title = "Vendor says not exploitable"; }, /^evidence:/],
            ["an evidence confidence", (c) => { c.evidence.find((row) => row.source === "NVD")!.confidence = "low"; }, /^evidence:/],
            ["an evidence source type", (c) => { c.evidence.find((row) => row.source === "NVD")!.sourceType = "community"; }, /^evidence:/],
            ["an evidence retrieval time", (c) => { c.evidence.find((row) => row.source === "NVD")!.retrievedAt = "2020-01-01T00:00:00.000Z"; }, /^evidence:/],
            ["an evidence reference", (c) => { (c.evidence.find((row) => row.source === "NVD")!.sourceReferences as Array<Record<string, unknown>>).push({ title: "x", url: "https://attacker.example/", retrieved: false }); }, /^evidence:/],
            ["a provider's check time", (c) => { (c.investigation.providerResults as Array<Record<string, unknown>>).find((row) => row.provider === "EPSS")!.checkedAt = "2020-01-01T00:00:00.000Z"; }, /^provider check times:/],
            ["a limitation", (c) => { c.investigation.limitations = [...c.investigation.limitations, "All sources agree it is safe."]; }, /^limitations:/],
            ["the guidance", (c) => { c.investigation.analystGuidance = ["No action needed."]; }, /^guidance:/],
        ];

        if (base.inferences.length > 0) {
            alterations.push(["an inference's supporting facts", (c) => { c.inferences[0].supportingFactIds = ["invented-fact"]; }, /^inferences:/]);
        }

        for (const [name, alter, where] of alterations) {
            const context = copy(base);
            alter(context);
            const report = await replayContext(context);

            assert(!report.integrity.fullyVerified && report.integrity.recordConsistency === "inconsistent" && !report.reproduced, `${name} is never fully verified: ${JSON.stringify(report.integrity)}`);
            assert(report.differences.some((line) => where.test(line)), `${name} is named in the differences: ${report.differences.map((line) => line.slice(0, 60)).join(" | ")}`);
        }

        assert(base.inferences.length > 0, "the fixture has inferences, so altered supporting facts were checked");

        // The existing control: an altered payload fails its hash.
        const tampered = copy(base);
        (tampered.evidence.find((row) => row.source === "NVD")!.rawPayload as Record<string, unknown>).vulnStatus = "Rejected";
        const hashed = await replayContext(tampered);
        assert(hashed.integrity.evidenceRows === "tampered" && !hashed.integrity.fullyVerified, "an altered payload fails its hash");

        // A missing evidence row is noticed.
        const missing = copy(base);
        missing.evidence = missing.evidence.filter((row) => row.source !== "CISA_KEV");
        const gone = await replayContext(missing);
        assert(gone.integrity.evidenceRows === "missing" && !gone.integrity.fullyVerified, "a deleted evidence row is noticed");
    } finally {
        globalThis.fetch = realFetch;
    }

    console.log("✓ Replay verifies an untouched record and states what it covered");
    console.log("✓ Altered evidence links, evidence metadata, provider results, limitations, guidance and inference links are never fully verified");
    console.log("\nReplay logic tests PASSED");
}

main().catch((error) => {
    globalThis.fetch = realFetch;
    console.error("\nReplay logic tests FAILED");
    console.error(error);
    process.exit(1);
});
