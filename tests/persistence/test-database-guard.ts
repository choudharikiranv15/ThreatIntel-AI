/*
 * Imported first by every database suite. The suites delete rows, empty the
 * feed tables and change the app role's password, so they must only ever run
 * against a throwaway database on this machine (CI's service container, or a
 * local PostgreSQL). On 2026-11-30 they ran against production because the
 * shell held production settings; this check refuses that before any
 * connection is made.
 */
const LOCAL = new Set(["localhost", "127.0.0.1", "::1"]);
const host = (process.env.THREATINTEL_DB_HOST ?? "localhost").trim().toLowerCase();

if (!LOCAL.has(host)) {
    console.error(
        "Refusing to run a database test: THREATINTEL_DB_HOST is not this machine. "
        + "These tests delete and change data. Point them at a throwaway local database.",
    );
    process.exit(2);
}

export {};
