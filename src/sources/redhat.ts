import type {
  Evidence,
  ProviderResult,
} from "../types.js";
import { ENGINE_VERSION } from "../version.js";

import { fetchWithRetry, type RetryPolicy } from "./request-signal.js";
import { isRecord, readSourceJson } from "./response-shape.js";

export interface RedHatOptions {
  timeoutMs: number;
  signal?: AbortSignal;
  retry?: RetryPolicy;
}

interface RedHatCveResponse extends Record<string, unknown> {
  name?: string;
  package_state?: unknown[];
}

function isTimeoutError(
  error: unknown,
): boolean {
  return (
    error instanceof DOMException &&
    error.name === "TimeoutError"
  );
}

export async function fetchRedHatCve(
  cveId: string,
  options: RedHatOptions,
): Promise<ProviderResult> {
  const normalized =
    cveId.trim().toUpperCase();

  const checkedAt =
    new Date().toISOString();

  const url =
    `https://access.redhat.com/hydra/rest/securitydata/cve/${encodeURIComponent(normalized)}.json`;

  try {
    const response = await fetchWithRetry(
      url,
      {
        method: "GET",
        headers: {
          Accept: "application/json",
          "User-Agent":
            `ThreatIntel-AI-Engine/${ENGINE_VERSION}`,
        },
      },
      {
        timeoutMs: options.timeoutMs,
        signal: options.signal,
        retry: options.retry,
      },
    );

    /*
     * Red Hat answers 404 for CVEs it does not track. The check completed,
     * so this is an observed absence, not a provider failure.
     */
    if (response.status === 404) {
      return {
        provider: "REDHAT",
        status: "observed_absence",
        evidence: null,
        error: null,
        checkedAt,
      };
    }

    if (!response.ok) {
      // The response body is remote text and is not forwarded to the LLM.
      throw new Error(
        `Red Hat API request failed: HTTP ${response.status} ${response.statusText}`,
      );
    }

    const body =
      await readSourceJson(response, "REDHAT", "Red Hat");

    if (
      !isRecord(body) ||
      !(body.package_state === undefined || body.package_state === null || Array.isArray(body.package_state))
    ) {
      throw new Error("Red Hat's answer was not in the expected form, so it could not be read.");
    }

    const data = body as RedHatCveResponse;

    /*
     * Defensive verification:
     *
     * Verify the returned CVE identifier matches the request.
     */
    const returnedId =
      data.name;

    if (
      typeof returnedId !== "string" ||
      returnedId.toUpperCase() !== normalized
    ) {
      throw new Error(
        `Red Hat API returned unexpected CVE ${String(returnedId).slice(0, 40)} for requested ${normalized}`,
      );
    }

    /*
     * Red Hat API returns a record even for CVEs with no package data.
     *
     * An empty or missing package_state is NOT an error; it means Red Hat
     * has no specific product/package assessment for this CVE.
     */

    const evidence: Evidence = {
      id: `REDHAT:${normalized}`,

      source: "REDHAT",

      sourceType: "vendor",

      retrievedAt: checkedAt,

      url,

      title:
        `Red Hat CVE Record - ${normalized}`,

      confidence: "high",

      facts: {
        ...data,
        package_state: data.package_state ?? [],
        _http_status: response.status,
      },

      extractedFacts: [],

      references: [],
    };

    return {
      provider: "REDHAT",
      status: "success",
      evidence,
      error: null,
      checkedAt,
    };
  } catch (error) {
    const timeout =
      isTimeoutError(error);

    return {
      provider: "REDHAT",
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
