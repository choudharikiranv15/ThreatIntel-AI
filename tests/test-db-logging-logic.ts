/**
 * Database errors in the logs (audit finding TI-08): the action, the error
 * code and a cleaned message only, never the raw error object with its host,
 * user, query values or stack.
 */

import { cleanDatabaseMessage, db, DB_CONNECT_TIMEOUT_MS, safeDatabaseError } from "../src/persistence/db.js";

const failures: string[] = [];
const assert = (condition: boolean, message: string) => { if (!condition) failures.push(message); };

function pgError(message: string, extra: Record<string, unknown> = {}): Error {
    return Object.assign(new Error(message), extra);
}

const cases: Array<{ error: unknown; forbidden: string[]; kept?: string[] }> = [
    { error: new Error("connection refused at db.internal.example:5432 for user admin"), forbidden: ["db.internal.example", "5432", "admin"], kept: ["connection refused"] },
    { error: pgError('password authentication failed for user "threatintel_app.abcdefghijkl"', { code: "28P01" }), forbidden: ["threatintel_app", "abcdefghijkl"], kept: ["password authentication failed"] },
    { error: pgError("connect ECONNREFUSED 10.20.30.40:5432", { code: "ECONNREFUSED" }), forbidden: ["10.20.30.40"], kept: ["connect ECONNREFUSED"] },
    { error: pgError("connect ETIMEDOUT [2600:1f18:2148:bc00::1]:6543"), forbidden: ["2600:1f18", "6543"] },
    { error: pgError('duplicate key value violates unique constraint "idx_analyst_feedback_active"', { code: "23505", detail: "Key (about, target, marked_by)=(indicator, 185.220.101.47, 1068526780845146223) already exists." }), forbidden: ["185.220.101.47", "1068526780845146223"], kept: ['constraint "idx_analyst_feedback_active"'] },
    { error: pgError("Key (indicator)=(185.220.101.47) already exists."), forbidden: ["185.220.101.47"] },
    { error: pgError('invalid input syntax for type uuid: "not-a-real-uuid-jsmith"', { code: "22P02", where: "SELECT * FROM x WHERE requested_by = 'jsmith'" }), forbidden: ["jsmith", "not-a-real-uuid"], kept: ["invalid input syntax for type uuid"] },
    { error: pgError("no pg_hba.conf entry for host \"34.122.10.5\", user \"postgres\", database \"threatintel\"", { code: "28000" }), forbidden: ["34.122.10.5", "postgres", "threatintel"] },
    { error: pgError("value too long for type character varying(300)", { code: "22001", parameters: ["a reason naming jsmith"] }), forbidden: ["jsmith"], kept: ["value too long"] },
];

const logged: string[] = [];
const original = console.error;
console.error = (...args: unknown[]) => void logged.push(args.map((a) => (typeof a === "string" ? a : JSON.stringify(a))).join(" "));

try {
    for (const { error, forbidden, kept } of cases) {
        logged.length = 0;
        const reply = safeDatabaseError("Recording feedback", error);
        const line = logged.join("\n");

        assert(logged.length === 1 && line.startsWith("ThreatIntel Recording feedback failed"), `one cleaned line: ${line}`);
        for (const word of forbidden) assert(!line.includes(word) && !reply.includes(word), `"${word}" never reaches the log or the reply: ${line}`);
        for (const word of kept ?? []) assert(line.includes(word), `the useful part stays: "${word}" in ${line}`);
        assert(!line.includes("at ") || !/\bat .*\.(js|ts):\d+/.test(line), `no stack trace: ${line}`);
        assert(!/detail|where|parameters/i.test(line), `no detail, where or parameters fields: ${line}`);
    }

    // The code is kept when it is a real PostgreSQL code, and returned to the caller.
    logged.length = 0;
    assert(safeDatabaseError("Reading", pgError("x", { code: "23505" })) === "Reading failed (database error 23505)." && logged[0]!.includes("(23505)"), "the error code is logged and returned");
    assert(safeDatabaseError("Reading", pgError("x", { code: "bad code; drop" })) === "Reading failed (database error).", "a code that is not a code is dropped");
    assert(cleanDatabaseMessage(undefined) === "" && cleanDatabaseMessage("x".repeat(500)).length === 200, "empty and long messages");
} finally {
    console.error = original;
}

// A busy VM reaching a database on another continent needs more than 5 s to connect (no connection is made here).
const poolOptions = (db as unknown as { options: { connectionTimeoutMillis?: number } }).options;
assert(DB_CONNECT_TIMEOUT_MS >= 15_000 && poolOptions.connectionTimeoutMillis === DB_CONNECT_TIMEOUT_MS, `the pool waits ${DB_CONNECT_TIMEOUT_MS} ms to connect: ${poolOptions.connectionTimeoutMillis}`);
await db.end();

if (failures.length > 0) {
    console.error("\n❌ Database logging tests FAILED\n");
    for (const failure of failures) console.error(`  - ${failure}`);
    process.exitCode = 1;
} else {
    console.log("✓ database errors are logged as action, code and a cleaned message: no host, user, value or stack");
    console.log("\nDatabase logging tests PASSED");
}
