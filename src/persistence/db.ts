import { readFileSync } from "node:fs";

import { Pool, type PoolConfig } from "pg";

const LOCAL_HOSTS = new Set(["localhost", "127.0.0.1", "::1"]);

/**
 * Remote connections are encrypted by default. Certificate verification needs
 * the provider's CA, so it is opt-in: set THREATINTEL_DB_SSL=verify-full and
 * THREATINTEL_DB_SSL_CA to the CA file (Supabase offers it under Database
 * settings). THREATINTEL_DB_SSL=disable turns TLS off.
 */
export function resolveSsl(
    host: string,
    env: NodeJS.ProcessEnv,
): PoolConfig["ssl"] {
    const mode = env.THREATINTEL_DB_SSL;

    if (mode === "disable") {
        return false;
    }

    if (mode === "verify-full") {
        return {
            rejectUnauthorized: true,
            ...(env.THREATINTEL_DB_SSL_CA
                ? { ca: readFileSync(env.THREATINTEL_DB_SSL_CA, "utf8") }
                : {}),
        };
    }

    if (mode === "require") {
        return { rejectUnauthorized: false };
    }

    // Leave local connections and an explicit PGSSLMODE to pg's own handling.
    return LOCAL_HOSTS.has(host) || env.PGSSLMODE
        ? undefined
        : { rejectUnauthorized: false };
}

const host = process.env.THREATINTEL_DB_HOST ?? "localhost";

/**
 * The database is on another continent and the gateway VM is small: when its
 * CPU is busy (a build, a restart) the TLS handshake alone can pass 5 seconds,
 * and a whole feed or watch cycle was lost to "connection timeout". 15 seconds
 * still fails a dead database quickly.
 */
export const DB_CONNECT_TIMEOUT_MS = 15_000;

const poolConfig: PoolConfig = {
    host,
    ssl: resolveSsl(host, process.env),
    port: Number(process.env.THREATINTEL_DB_PORT ?? 5432),
    database: process.env.THREATINTEL_DB_NAME ?? "threatintel",
    user: process.env.THREATINTEL_DB_USER ?? "postgres",
    password: process.env.THREATINTEL_DB_PASSWORD,

    max: Number(process.env.THREATINTEL_DB_POOL_SIZE ?? 10),

    idleTimeoutMillis: 30_000,
    connectionTimeoutMillis: DB_CONNECT_TIMEOUT_MS,
};

export const db = new Pool(poolConfig);

/**
 * Database errors can name hosts, users, and project identifiers. Tool results
 * reach the LLM and chat channels, so they only get a generic message; the full
 * error goes to the gateway log.
 */
/**
 * A database error's message with nothing that identifies the server, the
 * account or the data: no addresses, host names, ports, user or database
 * names, quoted values, or key values ("Key (indicator)=(1.2.3.4)").
 * PostgreSQL puts query values in `detail`, `where` and `parameters`, which
 * are never logged.
 */
export function cleanDatabaseMessage(error: unknown): string {
    const raw = error instanceof Error ? error.message : typeof error === "string" ? error : "";

    return raw
        .replace(/\([^()]*\)=\([^()]*\)/g, "(…)=(…)")
        .replace(/\b(?:user|role|database|db|host|for user)\s+"[^"]*"/gi, (m) => `${m.split(/\s+"/)[0]} "…"`)
        .replace(/\b(?:user|role|database|host)\s+[^\s,;:"]+/gi, (m) => `${m.split(/\s+/)[0]} …`)
        .replace(/\[?[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}\]?(?::\d{2,5})?/gi, "…")
        .replace(/\b\d{1,3}(?:\.\d{1,3}){3}(?::\d{2,5})?\b/g, "…")
        .replace(/\b[a-z0-9-]+(?:\.[a-z0-9-]+)+(?::\d{2,5})?\b/gi, "…")
        .replace(/'[^']*'/g, "'…'")
        // Double quotes hold values ("invalid input syntax for type uuid: "x"") but also object names worth keeping.
        .replace(/(?<!(?:constraint|relation|column|table|index|type|function) )"[^"]*"/gi, '"…"')
        .replace(/\s+/g, " ")
        .trim()
        .slice(0, 200);
}

export function safeDatabaseError(
    action: string,
    error: unknown,
): string {
    const code = (error as { code?: unknown } | null)?.code;
    const knownCode = typeof code === "string" && /^[A-Z0-9_]{3,20}$/.test(code) ? code : null;

    // The action, the code and a cleaned message only: never the raw error object.
    console.error(`ThreatIntel ${action} failed${knownCode ? ` (${knownCode})` : ""}: ${cleanDatabaseMessage(error) || "unknown error"}`);

    return knownCode ? `${action} failed (database error ${knownCode}).` : `${action} failed (database error).`;
}

export async function checkDatabaseConnection(): Promise<void> {
    const client = await db.connect();

    try {
        await client.query("SELECT 1");
    } finally {
        client.release();
    }
}

export async function closeDatabase(): Promise<void> {
    await db.end();
}