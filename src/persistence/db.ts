import { readFileSync } from "node:fs";

import { Pool, type PoolClient, type PoolConfig } from "pg";

const LOCAL_HOSTS = new Set(["localhost", "127.0.0.1", "::1"]);

/**
 * Remote connections are encrypted and the server's certificate is verified
 * by default (audit P1-H): a connection to a server that cannot prove it is
 * the database fails instead of sending the password to it. A provider with
 * its own CA (Supabase offers it under Database settings) needs
 * THREATINTEL_DB_SSL_CA set to that file; without it only the system's
 * trusted CAs are accepted.
 *
 * THREATINTEL_DB_SSL=require encrypts without verifying and
 * THREATINTEL_DB_SSL=disable turns TLS off: both are explicit, and both are
 * reported by sslWarning. Local connections and an explicit PGSSLMODE are
 * left to pg's own handling.
 */
export function resolveSsl(
    host: string,
    env: NodeJS.ProcessEnv,
): PoolConfig["ssl"] {
    const mode = env.THREATINTEL_DB_SSL;

    if (mode === "disable") {
        return false;
    }

    if (mode === "require") {
        return { rejectUnauthorized: false };
    }

    if (mode === undefined && (LOCAL_HOSTS.has(host) || env.PGSSLMODE)) {
        return undefined;
    }

    // verify-full, no setting, or an unrecognised one: verified, never weaker.
    return {
        rejectUnauthorized: true,
        ...(env.THREATINTEL_DB_SSL_CA
            ? { ca: readFileSync(env.THREATINTEL_DB_SSL_CA, "utf8") }
            : {}),
    };
}

/** A line for the gateway log when a remote connection is not verified, or null. */
export function sslWarning(host: string, env: NodeJS.ProcessEnv): string | null {
    if (LOCAL_HOSTS.has(host)) return null;
    if (env.THREATINTEL_DB_SSL === "disable") return "threatintel database: TLS is turned off (THREATINTEL_DB_SSL=disable) for a remote server.";
    if (env.THREATINTEL_DB_SSL === "require") return "threatintel database: the server's certificate is not verified (THREATINTEL_DB_SSL=require); set THREATINTEL_DB_SSL_CA and remove it.";
    return null;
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

const weakTls = sslWarning(host, process.env);
if (weakTls) console.warn(weakTls);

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

/**
 * Runs fn in one transaction that first takes a PostgreSQL advisory lock on
 * each key, held until the transaction ends. A quota check and the write it
 * allows go inside fn, so two requests cannot both read the count under the
 * limit and both write (audit P1-E). Keys are taken in sorted order, so two
 * callers that share keys cannot deadlock.
 */
export async function withLocks<T>(keys: string[], fn: (client: PoolClient) => Promise<T>): Promise<T> {
    const client = await db.connect();
    let broken: Error | undefined;

    try {
        await client.query("BEGIN");

        if (keys.length > 0) {
            // One round trip to a distant database; the keys are locked in the order given.
            await client.query(
                `SELECT pg_advisory_xact_lock(hashtextextended(k, 0))
                 FROM unnest($1::text[]) WITH ORDINALITY AS t(k, n) ORDER BY n`,
                [[...new Set(keys)].sort()],
            );
        }

        const value = await fn(client);
        await client.query("COMMIT");

        return value;
    } catch (error) {
        await client.query("ROLLBACK").catch((rollbackError: Error) => {
            broken = rollbackError;
        });
        throw error;
    } finally {
        // A connection whose rollback failed is discarded, not reused mid-transaction.
        client.release(broken);
    }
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