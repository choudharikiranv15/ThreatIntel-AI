/*
 * The watchlist relies on OpenClaw behaviour that its types mark as internal:
 * sendDurableMessageBatch with skipQueue keeps a send out of OpenClaw's own
 * retry queue, so our outbox is the only retry owner. This test fails if an
 * OpenClaw upgrade changes that, before it can cause duplicate alerts.
 *
 * Runs in a child process with a throwaway state directory, because OpenClaw
 * reads its state location once at load. The real Discord channel plugin is
 * loaded, so sends go through OpenClaw's real delivery code. No request leaves
 * the machine: DISCORD_API_URL points at a loopback port that is refused before
 * any connection, so every send fails at the platform step.
 */
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createRequire } from "node:module";

const PINNED_OPENCLAW = "2026.11.35";

/* Refused locally by Node's fetch (a blocked port), so nothing connects. */
const NO_NETWORK_DISCORD_API = "http://127.0.0.1:9/api/v10";

/*
 * OpenClaw's Discord channel is a separate plugin package. It bundles its own
 * dependencies, which npm ci rejects as a devDependency, so the test fetches
 * the pinned package with npm pack (which checks the registry's integrity
 * hash) into node_modules/.cache. The bundle makes the unpacked copy complete.
 */
const DISCORD_PLUGIN = path.join(process.cwd(), "node_modules", ".cache", `openclaw-discord-${PINNED_OPENCLAW}`, "package");

function ensureDiscordPlugin(): void {
    if (fs.existsSync(path.join(DISCORD_PLUGIN, "package.json"))) {
        return;
    }

    const dir = path.dirname(DISCORD_PLUGIN);
    fs.mkdirSync(dir, { recursive: true });

    // Under npm run, npm_execpath is npm's own CLI: running it with node needs no shell.
    const npmCli = process.env.npm_execpath;
    const args = ["pack", `@openclaw/discord@${PINNED_OPENCLAW}`, "--silent"];
    const options = { cwd: dir, encoding: "utf8" as const, timeout: CHILD_TIMEOUT_MS * 3 };
    const pack = npmCli
        ? spawnSync(process.execPath, [npmCli, ...args], options)
        : spawnSync("npm", args, { ...options, shell: process.platform === "win32" });
    const tarball = (pack.stdout ?? "").trim().split("\n").pop() ?? "";

    assert(
        pack.status === 0 && tarball.endsWith(".tgz"),
        `could not fetch @openclaw/discord@${PINNED_OPENCLAW}: ${(pack.stderr ?? "").slice(0, 300)}`,
    );

    const untar = spawnSync("tar", ["-xzf", tarball], { cwd: dir, encoding: "utf8" });
    fs.rmSync(path.join(dir, tarball), { force: true });

    assert(untar.status === 0, `could not unpack @openclaw/discord: ${(untar.stderr ?? "").slice(0, 300)}`);
}

/* A config that loads the installed Discord plugin, with a token Discord would reject. */
const CONTRACT_CONFIG = JSON.stringify({
    plugins: { load: { paths: [DISCORD_PLUGIN] }, entries: { discord: { enabled: true } } },
    channels: { discord: { enabled: true, token: "contract-test-invalid" } },
});

const CHILD_ENV = (state: string) => ({
    ...process.env,
    OPENCLAW_STATE_DIR: state,
    DISCORD_API_URL: NO_NETWORK_DISCORD_API,
});

function assert(condition: unknown, message: string): asserts condition {
    if (!condition) {
        throw new Error(`Assertion failed: ${message}`);
    }
}

const require = createRequire(import.meta.url);

function queueEntries(state: string): number {
    const file = path.join(state, "state", "openclaw.sqlite");

    if (!fs.existsSync(file)) {
        return 0;
    }

    const { DatabaseSync } = require("node:sqlite") as typeof import("node:sqlite");
    const db = new DatabaseSync(file, { readOnly: true });

    try {
        return (db.prepare("select count(*) as n from delivery_queue_entries").get() as { n: number }).n;
    } finally {
        db.close();
    }
}


/*
 * Each send runs in a child process. On a loaded machine OpenClaw's load can
 * take most of a minute, so a child gets 120 seconds, and a run that timed
 * out (and only that) is tried once more; a wrong answer fails at once.
 */
const CHILD_TIMEOUT_MS = 120_000;

type Child = ReturnType<typeof spawnSync>;

function timedOut(child: Child): boolean {
    return (child.error as NodeJS.ErrnoException | undefined)?.code === "ETIMEDOUT" || child.signal === "SIGTERM";
}

function exitOf(child: Child): string {
    return timedOut(child) ? `timed out after ${CHILD_TIMEOUT_MS / 1000}s` : `exit ${child.status ?? "?"}${child.signal ? ` (${child.signal})` : ""}`;
}

function sendOnce(skipQueue: boolean): { error: string; queued: number } {
    const first = sendOnceAttempt(skipQueue);

    return first.timedOut ? sendOnceAttempt(skipQueue) : first;
}

function runDeliverer(factory: "createDirectDeliverer" | "createQueueDeliverer") {
    const first = runDelivererAttempt(factory);

    return first.timedOut ? runDelivererAttempt(factory) : first;
}

/* One send, in a fresh process and state directory. */
function sendOnceAttempt(skipQueue: boolean): { error: string; queued: number; timedOut: boolean } {
    const state = fs.mkdtempSync(path.join(os.tmpdir(), "threatintel-delivery-contract-"));

    const child = spawnSync(
        process.execPath,
        [
            "--no-warnings",
            "--input-type=module",
            "-e",
            `
            const { sendDurableMessageBatch } = await import("openclaw/plugin-sdk/channel-outbound");
            try {
                const result = await sendDurableMessageBatch({
                    cfg: ${CONTRACT_CONFIG},
                    channel: "discord",
                    to: "channel:100000000000000009",
                    payloads: [{ text: "contract test" }],
                    skipQueue: ${skipQueue},
                });
                console.log("RESULT " + (result.status === "failed"
                    ? (result.stage ?? "no-stage") + ": " + String(result.error && result.error.message)
                    : result.status));
            } catch (error) {
                console.log("RESULT threw: " + String(error && error.message));
            }
            `,
        ],
        {
            cwd: process.cwd(),
            env: CHILD_ENV(state),
            encoding: "utf8",
            timeout: CHILD_TIMEOUT_MS,
        },
    );

    const line = (child.stdout ?? "").split("\n").find((text) => text.startsWith("RESULT ")) ?? "";
    const queued = queueEntries(state);

    try {
        fs.rmSync(state, { recursive: true, force: true });
    } catch {
        // The child has exited, so this is only a slow file handle on Windows.
    }

    return {
        error: line.slice("RESULT ".length) || `${exitOf(child)}: ${(child.stderr ?? "").slice(0, 300)}`,
        queued,
        timedOut: timedOut(child),
    };
}

/* One delivery through this plugin's own deliverer, in a fresh process and state. */
function runDelivererAttempt(factory: "createDirectDeliverer" | "createQueueDeliverer"): {
    timedOut: boolean;
    result: { status?: string } | null;
    queued: number;
    stderr: string;
} {
    const state = fs.mkdtempSync(path.join(os.tmpdir(), "threatintel-delivery-contract-"));
    const module = new URL("../src/watch/delivery.js", import.meta.url).href;

    const child = spawnSync(
        process.execPath,
        [
            "--no-warnings",
            "--input-type=module",
            "-e",
            `
            const delivery = await import(${JSON.stringify(module)});
            const deliver = delivery.${factory}(
                () => (${CONTRACT_CONFIG}),
                "channel:100000000000000009",
            );
            console.log("RESULT " + JSON.stringify(await deliver("contract test")));
            `,
        ],
        {
            cwd: process.cwd(),
            env: CHILD_ENV(state),
            encoding: "utf8",
            timeout: CHILD_TIMEOUT_MS,
        },
    );

    const line = (child.stdout ?? "").split("\n").find((text) => text.startsWith("RESULT ")) ?? "";
    const queued = queueEntries(state);

    try {
        fs.rmSync(state, { recursive: true, force: true });
    } catch {
        // The child has exited, so this is only a slow file handle on Windows.
    }

    return {
        timedOut: timedOut(child),
        result: line ? (JSON.parse(line.slice("RESULT ".length)) as { status?: string }) : null,
        queued,
        stderr: `${exitOf(child)}: ${(child.stderr ?? "").slice(0, 300)}`,
    };
}

function main(): void {
    // OpenClaw does not export its package.json, so read the installed copy.
    const installed = (
        JSON.parse(
            fs.readFileSync(path.join(process.cwd(), "node_modules", "openclaw", "package.json"), "utf8"),
        ) as { version: string }
    ).version;

    assert(
        installed === PINNED_OPENCLAW,
        `OpenClaw ${installed} is installed, but the watchlist's delivery path is verified only on ${PINNED_OPENCLAW}. Re-run this test and the isolated delivery probe before upgrading.`,
    );

    ensureDiscordPlugin();

    const discord = (
        JSON.parse(fs.readFileSync(path.join(DISCORD_PLUGIN, "package.json"), "utf8")) as { version: string }
    ).version;

    assert(
        discord === PINNED_OPENCLAW,
        `@openclaw/discord ${discord} was fetched, but this test pins it to OpenClaw's ${PINNED_OPENCLAW}.`,
    );

    console.log(`✓ OpenClaw and its Discord plugin are the pinned ${PINNED_OPENCLAW}`);

    /* Control: a normal send is queued, which proves this test can see the queue. */
    const queuedSend = sendOnce(false);

    assert(
        queuedSend.queued === 1,
        `a send without skipQueue must be queued by OpenClaw (found ${queuedSend.queued}; ${queuedSend.error})`,
    );

    console.log("✓ Control: a normal send enters OpenClaw's retry queue");

    /* The behaviour the outbox depends on */
    const directSend = sendOnce(true);

    assert(
        directSend.queued === 0,
        `skipQueue must keep the send out of OpenClaw's retry queue (found ${directSend.queued}). Our outbox would no longer be the only retry owner.`,
    );

    assert(
        directSend.error.startsWith("platform_send: "),
        `the contract send must reach the Discord adapter and fail there, never deliver (${directSend.error})`,
    );

    console.log("✓ skipQueue keeps sends out of OpenClaw's queue, so the outbox is the only retry owner");

    /* Our own deliverers, against the real OpenClaw delivery code */
    const direct = runDeliverer("createDirectDeliverer");

    assert(
        direct.result?.status === "failed" && direct.queued === 0,
        `the direct deliverer must fail without queueing, leaving retries to our outbox: ${JSON.stringify(direct)}`,
    );

    console.log("✓ The direct deliverer never puts an alert in OpenClaw's queue");

    const fallback = runDeliverer("createQueueDeliverer");

    assert(
        fallback.queued === 1 && fallback.result?.status === "handed_off",
        `once OpenClaw queues an alert, the fallback must hand it off so our outbox never resends it: ${JSON.stringify(fallback)}`,
    );

    console.log("✓ The fallback hands off exactly when OpenClaw's queue holds the alert");

    console.log("OpenClaw delivery contract tests PASSED");
}

try {
    main();
} catch (error) {
    console.error("OpenClaw delivery contract tests FAILED");
    console.error(error);
    process.exitCode = 1;
}
