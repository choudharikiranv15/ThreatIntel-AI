import type {
  Evidence,
  EvidenceReference,
  ProviderResult,
} from "../types.js";
import { ENGINE_VERSION } from "../version.js";

import { fetchWithRetry, type RetryPolicy } from "./request-signal.js";
import { isCount, isPlausibleDate, isRecord, readSourceJson } from "./response-shape.js";

export interface NvdOptions {
  apiKey?: string;
  timeoutMs: number;
  signal?: AbortSignal;
  retry?: RetryPolicy;
}

interface NvdResponse {
  resultsPerPage?: number;
  startIndex?: number;
  totalResults?: number;

  vulnerabilities?: Array<{
    cve?: Record<string, unknown>;
  }>;
}

/**
 * NVD's answer as documented: a result count and a list that agree. An empty
 * list is "no record" only when NVD also says it found nothing.
 */
export function checkNvdAnswer(body: unknown): NvdResponse {
  if (!isRecord(body) || !Array.isArray(body.vulnerabilities) || !isCount(body.totalResults)) {
    throw new Error("NVD's answer was not in the expected form, so it could not be read.");
  }

  const list = body.vulnerabilities as unknown[];

  if ((body.totalResults === 0) !== (list.length === 0)) {
    throw new Error("NVD's result count does not match the records it returned.");
  }

  if (list.length > 0 && (!isRecord(list[0]) || !isRecord(list[0].cve))) {
    throw new Error("NVD's answer was not in the expected form, so it could not be read.");
  }

  return body as NvdResponse;
}

function isTimeoutError(error: unknown): boolean {
  return (
    error instanceof DOMException &&
    error.name === "TimeoutError"
  );
}

function extractReferences(
  vulnerability: Record<string, unknown>,
): EvidenceReference[] {
  const references =
    vulnerability.references;

  if (!Array.isArray(references)) {
    return [];
  }

  const result: EvidenceReference[] = [];

  for (const reference of references) {
    if (
      typeof reference !== "object" ||
      reference === null ||
      Array.isArray(reference)
    ) {
      continue;
    }

    const object =
      reference as Record<string, unknown>;

    const url = object.url;

    if (typeof url !== "string") {
      continue;
    }

    // NVD's labels (Vendor Advisory, Patch, Exploit...) let code group the links.
    const tags = Array.isArray(object.tags)
      ? object.tags
        .filter((tag): tag is string => typeof tag === "string" && tag.length <= 40)
        .slice(0, 8)
      : [];

    result.push({
      title: url,
      url,
      retrieved: false,
      ...(tags.length > 0 ? { tags } : {}),
    });
  }

  return result;
}

export async function fetchNvdCve(
  cveId: string,
  options: NvdOptions,
): Promise<ProviderResult> {
  const normalized =
    cveId.trim().toUpperCase();

  const checkedAt =
    new Date().toISOString();

  const url =
    "https://services.nvd.nist.gov/rest/json/cves/2.0?" +
    `cveId=${encodeURIComponent(normalized)}`;

  try {
    const headers: Record<string, string> = {
      Accept: "application/json",
      "User-Agent":
        `ThreatIntel-AI-Engine/${ENGINE_VERSION}`,
    };

    if (
      options.apiKey &&
      options.apiKey.trim().length > 0
    ) {
      headers.apiKey =
        options.apiKey.trim();
    }

    const response = await fetchWithRetry(
      url,
      { method: "GET", headers },
      {
        timeoutMs: options.timeoutMs,
        signal: options.signal,
        retry: options.retry,
      },
    );

    if (!response.ok) {
      // The response body is remote text and is not forwarded to the LLM.
      throw new Error(
        `NVD request failed: HTTP ${response.status} ${response.statusText}`,
      );
    }

    const data = checkNvdAnswer(
      await readSourceJson(response, "NVD", "NVD"),
    );

    const vulnerability =
      data.vulnerabilities?.[0]?.cve;

    if (!vulnerability) {
      return {
        provider: "NVD",
        status: "observed_absence",
        evidence: null,
        error: null,
        checkedAt,
      };
    }

    /*
     * Defensive verification:
     *
     * Never trust the first returned record blindly.
     */
    const returnedId =
      vulnerability.id;

    if (
      typeof returnedId !== "string" ||
      returnedId.toUpperCase() !== normalized
    ) {
      throw new Error(
        `NVD returned unexpected CVE ${String(returnedId).slice(0, 40)} for requested ${normalized}`,
      );
    }

    if (!isPlausibleDate(vulnerability.published) || !isPlausibleDate(vulnerability.lastModified)) {
      throw new Error("NVD returned a record with an impossible date.");
    }

    const evidence: Evidence = {
      id: `NVD:${normalized}`,

      source: "NVD",

      sourceType: "primary",

      retrievedAt: checkedAt,

      url,

      title:
        `NVD CVE Record - ${normalized}`,

      confidence: "high",

      facts: vulnerability,

      extractedFacts: [],

      references:
        extractReferences(vulnerability),
    };

    return {
      provider: "NVD",
      status: "success",
      evidence,
      error: null,
      checkedAt,
    };
  } catch (error) {
    const timeout =
      isTimeoutError(error);

    return {
      provider: "NVD",
      status: timeout
        ? "timeout"
        : "error",
      evidence: null,
      error:
        error instanceof Error
          ? error.message
          : String(error),
      checkedAt,
    };
  }
}